"""Asynchronous append-only tamper-evident JSONL audit logger with SHA-256 hash chaining (v1.0.0)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any

from f3_firewall.models import AuditRecord

GENESIS_HASH: str = "0" * 64

_REQUIRED_FIELDS: tuple[str, ...] = (
    "sequence_id",
    "timestamp_utc",
    "decision_latency_us",
    "contract_id",
    "contract_sha256",
    "session_id",
    "agent_id",
    "subject_id",
    "context_id",
    "mcp_method",
    "target_name",
    "taint_state_before",
    "taint_state_after",
    "taint_sources",
    "verdict",
    "triggered_rule_id",
    "normative_refs",
    "rationale_ptbr",
    "human_review_required",
    "human_approver_id",
    "args_digest_sha256",
    "prev_hash",
    "entry_hash",
)


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Result of independent cryptographic verification of an audit JSONL file."""

    valid: bool
    total_records: int
    last_sequence_id: int
    last_hash: str
    failure_line: int | None = None
    failure_reason: str | None = None


@dataclass(frozen=True, slots=True)
class _FlushCommand:
    """Internal serialized flush sentinel processed exclusively by the background writer."""

    future: asyncio.Future[None]


@dataclass(frozen=True, slots=True)
class _StopCommand:
    """Internal graceful shutdown sentinel processed exclusively by the background writer."""


_QueueItem = str | _FlushCommand | _StopCommand


def compute_entry_hash(event_without_entry_hash: dict[str, Any], prev_hash: str) -> str:
    """Compute SHA-256 over canonical sorted JSON of the event concatenated with prev_hash."""
    canonical_event = json.dumps(
        event_without_entry_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(f"{canonical_event}{prev_hash}".encode("utf-8")).hexdigest()


def _utc_timestamp_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class AuditLogger:
    """Race-free non-blocking buffered JSONL audit logger with O(1) ordered SHA-256 chaining."""

    __slots__ = (
        "_path",
        "_queue_maxsize",
        "_batch_size",
        "_queue",
        "_chain_lock",
        "_lifecycle_lock",
        "_file_io_lock",
        "_sequence_id",
        "_last_hash",
        "_file",
        "_writer_task",
        "_started",
        "_closing",
        "_closed",
        "_writer_error",
    )

    def __init__(
        self,
        log_path: Path | str,
        *,
        queue_maxsize: int = 8192,
        batch_size: int = 256,
    ) -> None:
        self._path: Path = Path(log_path)
        self._queue_maxsize: int = queue_maxsize
        self._batch_size: int = batch_size
        self._queue: asyncio.Queue[_QueueItem] = asyncio.Queue(maxsize=queue_maxsize)
        self._chain_lock: asyncio.Lock = asyncio.Lock()
        self._lifecycle_lock: asyncio.Lock = asyncio.Lock()
        self._file_io_lock: threading.Lock = threading.Lock()
        self._sequence_id: int = 0
        self._last_hash: str = GENESIS_HASH
        self._file: IO[str] | None = None
        self._writer_task: asyncio.Task[None] | None = None
        self._started: bool = False
        self._closing: bool = False
        self._closed: bool = False
        self._writer_error: BaseException | None = None

    @property
    def log_path(self) -> Path:
        """Return the destination JSONL file path."""
        return self._path

    @property
    def last_hash(self) -> str:
        """Return the latest cryptographic entry hash in the chain."""
        return self._last_hash

    @property
    def sequence_id(self) -> int:
        """Return the latest emitted monotonic sequence number."""
        return self._sequence_id

    @property
    def is_active(self) -> bool:
        """Return True when the logger is started, healthy, and accepting records."""
        return (
            self._started
            and not self._closing
            and not self._closed
            and self._writer_error is None
        )

    async def __aenter__(self) -> AuditLogger:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()

    def _open_file_sync(self) -> IO[str]:
        with self._file_io_lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            return self._path.open("a", encoding="utf-8", buffering=65536)

    def _write_batch_sync(self, batch: list[str], *, do_flush: bool = False) -> None:
        with self._file_io_lock:
            if self._file is None or self._file.closed:
                raise RuntimeError("Arquivo de auditoria nao esta aberto.")
            if batch:
                self._file.write("".join(batch))
            if do_flush:
                self._file.flush()

    def _close_file_sync(self, batch: list[str]) -> None:
        with self._file_io_lock:
            if self._file is not None and not self._file.closed:
                if batch:
                    self._file.write("".join(batch))
                self._file.flush()
                self._file.close()
            self._file = None

    def _force_close_file_sync(self, *, timeout_seconds: float) -> None:
        """Best-effort bounded-timeout file close to prevent abrupt Windows shutdown deadlocks."""
        acquired = self._file_io_lock.acquire(timeout=timeout_seconds)
        if not acquired:
            return
        try:
            if self._file is not None and not self._file.closed:
                try:
                    self._file.flush()
                except Exception:
                    pass
                try:
                    self._file.close()
                except Exception:
                    pass
            self._file = None
        finally:
            self._file_io_lock.release()

    async def start(self) -> None:
        """Initialize the append-only log file and start the background writer worker."""
        async with self._lifecycle_lock:
            if self._started:
                return
            if self._closed or self._closing:
                raise RuntimeError("AuditLogger ja foi encerrado e nao pode ser reiniciado.")

            # If resuming an existing non-empty file, verify and continue its chain fail-closed.
            if self._path.exists() and self._path.stat().st_size > 0:
                verification = await asyncio.to_thread(verify_audit_file, self._path)
                if not verification.valid:
                    raise RuntimeError(
                        f"Cadeia de auditoria preexistente corrompida na linha {verification.failure_line}: "
                        f"{verification.failure_reason}"
                    )
                self._sequence_id = verification.last_sequence_id
                self._last_hash = verification.last_hash

            self._file = await asyncio.to_thread(self._open_file_sync)
            self._started = True
            self._writer_task = asyncio.create_task(self._writer_loop(), name="f3-audit-writer")

    async def _writer_loop(self) -> None:
        """Single-owner background writer draining batches and serialized flush/stop commands."""
        pending_flushes: list[asyncio.Future[None]] = []
        try:
            while True:
                item = await self._queue.get()
                batch: list[str] = []
                flush_futures: list[asyncio.Future[None]] = []
                stop_requested = False
                dequeued_count = 1

                if isinstance(item, str):
                    batch.append(item)
                elif isinstance(item, _FlushCommand):
                    flush_futures.append(item.future)
                else:
                    stop_requested = True

                # Coalesce additional queued items up to batch_size without blocking.
                while not stop_requested and len(batch) < self._batch_size:
                    try:
                        nxt = self._queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    dequeued_count += 1
                    if isinstance(nxt, str):
                        batch.append(nxt)
                    elif isinstance(nxt, _FlushCommand):
                        flush_futures.append(nxt.future)
                    else:
                        stop_requested = True
                        break

                pending_flushes = flush_futures
                try:
                    if stop_requested:
                        await asyncio.to_thread(self._close_file_sync, batch)
                        for fut in flush_futures:
                            if not fut.done():
                                fut.set_result(None)
                        pending_flushes = []
                        break

                    if batch or flush_futures:
                        await asyncio.to_thread(
                            self._write_batch_sync,
                            batch,
                            do_flush=bool(flush_futures),
                        )
                    for fut in flush_futures:
                        if not fut.done():
                            fut.set_result(None)
                    pending_flushes = []
                finally:
                    for _ in range(dequeued_count):
                        self._queue.task_done()
        except BaseException as exc:
            self._writer_error = exc
            for fut in pending_flushes:
                if not fut.done():
                    fut.set_exception(exc)
            # Drain remaining flush waiters so no caller deadlocks.
            while True:
                try:
                    rem = self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if isinstance(rem, _FlushCommand) and not rem.future.done():
                    rem.future.set_exception(exc)
                self._queue.task_done()
            try:
                await asyncio.to_thread(self._close_file_sync, [])
            except Exception:
                pass

    async def record_event_timed(
        self,
        *,
        governance_ns_base: int,
        audit_start_ns: int,
        contract_id: str,
        contract_sha256: str,
        session_id: str,
        agent_id: str,
        subject_id: str,
        context_id: str,
        mcp_method: str,
        target_name: str,
        taint_state_before: str,
        taint_state_after: str,
        taint_sources: Sequence[str],
        verdict: str,
        triggered_rule_id: str,
        normative_refs: Sequence[str],
        rationale_ptbr: str,
        human_review_required: bool,
        human_approver_id: str | None,
        args_digest_sha256: str,
    ) -> tuple[AuditRecord, int]:
        """Compute O(1) chained entry hash with single JSON serialization and strict FIFO ordering.

        Returns (AuditRecord, measured_latency_ns) where AuditRecord.decision_latency_us == measured_latency_ns // 1000.
        """
        if not self.is_active:
            raise RuntimeError("AuditLogger inativo ou encerrado; registro bloqueado (fail-closed).")

        timestamp_utc = _utc_timestamp_iso()
        sorted_sources = tuple(sorted(set(taint_sources)))
        sorted_refs = tuple(sorted(set(normative_refs)))
        sources_list = list(sorted_sources)
        refs_list = list(sorted_refs)

        async with self._chain_lock:
            if not self.is_active:
                raise RuntimeError("AuditLogger encerrado durante registro (fail-closed).")

            measured_ns = governance_ns_base + (time.perf_counter_ns() - audit_start_ns)
            decision_latency_us = measured_ns // 1000

            self._sequence_id += 1
            seq = self._sequence_id
            prev_hash = self._last_hash

            payload: dict[str, Any] = {
                "sequence_id": seq,
                "timestamp_utc": timestamp_utc,
                "decision_latency_us": decision_latency_us,
                "contract_id": contract_id,
                "contract_sha256": contract_sha256,
                "session_id": session_id,
                "agent_id": agent_id,
                "subject_id": subject_id,
                "context_id": context_id,
                "mcp_method": mcp_method,
                "target_name": target_name,
                "taint_state_before": taint_state_before,
                "taint_state_after": taint_state_after,
                "taint_sources": sources_list,
                "verdict": verdict,
                "triggered_rule_id": triggered_rule_id,
                "normative_refs": refs_list,
                "rationale_ptbr": rationale_ptbr,
                "human_review_required": human_review_required,
                "human_approver_id": human_approver_id,
                "args_digest_sha256": args_digest_sha256,
                "prev_hash": prev_hash,
            }

            # Single canonical JSON serialization (no dataclasses.asdict, no second json.dumps).
            canonical_event = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            entry_hash = hashlib.sha256(f"{canonical_event}{prev_hash}".encode("utf-8")).hexdigest()
            self._last_hash = entry_hash

            line = f'{canonical_event[:-1]},"entry_hash":"{entry_hash}"}}\n'

            # Enqueue inside _chain_lock to guarantee strict FIFO monotonic order under concurrency.
            try:
                self._queue.put_nowait(line)
            except asyncio.QueueFull:
                await self._queue.put(line)

        record = AuditRecord(
            sequence_id=seq,
            timestamp_utc=timestamp_utc,
            decision_latency_us=decision_latency_us,
            contract_id=contract_id,
            contract_sha256=contract_sha256,
            session_id=session_id,
            agent_id=agent_id,
            subject_id=subject_id,
            context_id=context_id,
            mcp_method=mcp_method,
            target_name=target_name,
            taint_state_before=taint_state_before,
            taint_state_after=taint_state_after,
            taint_sources=sorted_sources,
            verdict=verdict,
            triggered_rule_id=triggered_rule_id,
            normative_refs=sorted_refs,
            rationale_ptbr=rationale_ptbr,
            human_review_required=human_review_required,
            human_approver_id=human_approver_id,
            args_digest_sha256=args_digest_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        return record, measured_ns

    async def record_event(
        self,
        *,
        decision_latency_us: int,
        contract_id: str,
        contract_sha256: str,
        session_id: str,
        agent_id: str,
        subject_id: str,
        context_id: str,
        mcp_method: str,
        target_name: str,
        taint_state_before: str,
        taint_state_after: str,
        verdict: str,
        triggered_rule_id: str,
        rationale_ptbr: str,
        human_review_required: bool,
        args_digest_sha256: str,
        taint_sources: Sequence[str] = (),
        normative_refs: Sequence[str] = (),
        human_approver_id: str | None = None,
    ) -> AuditRecord:
        """Record a single audit event with explicit latency in microseconds."""
        now_ns = time.perf_counter_ns()
        record, _ = await self.record_event_timed(
            governance_ns_base=decision_latency_us * 1000,
            audit_start_ns=now_ns,
            contract_id=contract_id,
            contract_sha256=contract_sha256,
            session_id=session_id,
            agent_id=agent_id,
            subject_id=subject_id,
            context_id=context_id,
            mcp_method=mcp_method,
            target_name=target_name,
            taint_state_before=taint_state_before,
            taint_state_after=taint_state_after,
            taint_sources=taint_sources,
            verdict=verdict,
            triggered_rule_id=triggered_rule_id,
            normative_refs=normative_refs,
            rationale_ptbr=rationale_ptbr,
            human_review_required=human_review_required,
            human_approver_id=human_approver_id,
            args_digest_sha256=args_digest_sha256,
        )
        return record

    async def flush(self, *, timeout_seconds: float = 5.0) -> None:
        """Serialize a flush barrier through the single background writer with defensive timeout."""
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser positivo.")
        if not self._started or self._closed:
            return
        if self._writer_error is not None:
            raise RuntimeError(f"Erro no writer de auditoria: {self._writer_error}") from self._writer_error
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        try:
            await asyncio.wait_for(self._queue.put(_FlushCommand(fut)), timeout=timeout_seconds)
            await asyncio.wait_for(fut, timeout=timeout_seconds)
        except TimeoutError as exc:
            if not fut.done():
                fut.cancel()
            raise TimeoutError(
                f"Timeout defensivo ({timeout_seconds:.2f}s) ao realizar flush do AuditLogger."
            ) from exc

    async def close(self, *, timeout_seconds: float = 5.0) -> None:
        """Gracefully drain pending audit records, stop writer, and close file handle with defensive timeout."""
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser positivo.")
        try:
            await asyncio.wait_for(self._lifecycle_lock.acquire(), timeout=timeout_seconds)
        except TimeoutError:
            self._closing = True
            self._force_close_file_sync(timeout_seconds=min(timeout_seconds, 1.0))
            self._closed = True
            self._started = False
            return

        try:
            if self._closed:
                return
            self._closing = True
            if self._started:
                # Ensure all in-flight record_event calls have enqueued before sending stop sentinel.
                chain_acquired = False
                try:
                    await asyncio.wait_for(self._chain_lock.acquire(), timeout=timeout_seconds)
                    chain_acquired = True
                except TimeoutError:
                    pass
                finally:
                    if chain_acquired:
                        self._chain_lock.release()

                stop_enqueued = False
                try:
                    await asyncio.wait_for(self._queue.put(_StopCommand()), timeout=timeout_seconds)
                    stop_enqueued = True
                except TimeoutError:
                    stop_enqueued = False

                if self._writer_task is not None:
                    if stop_enqueued:
                        try:
                            await asyncio.wait_for(self._writer_task, timeout=timeout_seconds)
                        except TimeoutError:
                            self._writer_task.cancel()
                            try:
                                await asyncio.wait_for(
                                    self._writer_task, timeout=min(timeout_seconds, 1.0)
                                )
                            except (asyncio.CancelledError, TimeoutError, Exception):
                                pass
                    else:
                        self._writer_task.cancel()
                        try:
                            await asyncio.wait_for(
                                self._writer_task, timeout=min(timeout_seconds, 1.0)
                            )
                        except (asyncio.CancelledError, TimeoutError, Exception):
                            pass
                    self._writer_task = None

                self._force_close_file_sync(timeout_seconds=min(timeout_seconds, 1.0))
            self._closed = True
            self._started = False
        finally:
            self._lifecycle_lock.release()


def verify_audit_file(log_path: Path | str) -> AuditVerificationResult:
    """Independently verify 100% of SHA-256 hash chain links and monotonic sequences."""
    path = Path(log_path)
    if not path.is_file():
        return AuditVerificationResult(
            valid=False,
            total_records=0,
            last_sequence_id=0,
            last_hash=GENESIS_HASH,
            failure_line=0,
            failure_reason=f"Arquivo de auditoria nao encontrado: {path}",
        )

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    total = 0

    try:
        with path.open("r", encoding="utf-8") as fh:
            for line_number, raw_line in enumerate(fh, start=1):
                if not raw_line.endswith("\n"):
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason="Linha truncada sem terminador de nova linha.",
                    )

                stripped = raw_line.rstrip("\r\n")
                if not stripped:
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason="Linha vazia inesperada na cadeia de auditoria.",
                    )

                try:
                    data = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason=f"JSON invalido/adulterado: {exc}",
                    )

                if not isinstance(data, dict):
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason="Registro de auditoria deve ser objeto JSON.",
                    )

                missing = [f for f in _REQUIRED_FIELDS if f not in data]
                if missing:
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason=f"Campos obrigatorios ausentes: {', '.join(missing)}.",
                    )

                seq = data["sequence_id"]
                if isinstance(seq, bool) or not isinstance(seq, int) or seq != expected_seq:
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason=(
                            f"Quebra de sequencia monotonica: esperado={expected_seq}, encontrado={seq}."
                        ),
                    )

                prev_hash = data["prev_hash"]
                if not isinstance(prev_hash, str) or not hmac.compare_digest(
                    prev_hash, expected_prev_hash
                ):
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason=(
                            f"Quebra de encadeamento prev_hash: esperado={expected_prev_hash}, "
                            f"encontrado={prev_hash}."
                        ),
                    )

                entry_hash = data["entry_hash"]
                if not isinstance(entry_hash, str) or len(entry_hash) != 64:
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason="Campo 'entry_hash' malformado.",
                    )

                event_without_entry_hash = {
                    k: v for k, v in data.items() if k != "entry_hash"
                }
                recomputed = compute_entry_hash(event_without_entry_hash, prev_hash)
                if not hmac.compare_digest(entry_hash, recomputed):
                    return AuditVerificationResult(
                        valid=False,
                        total_records=total,
                        last_sequence_id=expected_seq - 1,
                        last_hash=expected_prev_hash,
                        failure_line=line_number,
                        failure_reason=(
                            f"Adulteracao detectada: entry_hash divergente "
                            f"(registrado={entry_hash}, recalculado={recomputed})."
                        ),
                    )

                expected_prev_hash = entry_hash
                expected_seq += 1
                total += 1
    except OSError as exc:
        return AuditVerificationResult(
            valid=False,
            total_records=total,
            last_sequence_id=expected_seq - 1,
            last_hash=expected_prev_hash,
            failure_line=total + 1,
            failure_reason=f"Erro de leitura do arquivo de auditoria: {exc}",
        )

    return AuditVerificationResult(
        valid=True,
        total_records=total,
        last_sequence_id=expected_seq - 1,
        last_hash=expected_prev_hash,
    )
