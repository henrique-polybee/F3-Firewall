"""Real multi-process asynchronous OS stdio pipe proxy bridge for F3-Firewall v1.0.0."""

from __future__ import annotations

import asyncio
import contextvars
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from f3_firewall.audit import AuditLogger
from f3_firewall.contracts import CapabilityContract, DomainVerifier
from f3_firewall.interceptor import F3FirewallInterceptor
from f3_firewall.models import MCPRequestEnvelope, SessionContext
from f3_firewall.wire import F3WireProxy, WireExchangeResult, encode_jsonrpc_request_frame

_A2A_METHODS: frozenset[str] = frozenset({"tasks/send", "tasks/get", "tasks/cancel"})
_PIPE_STREAM_LIMIT: int = 262_144  # 256 KiB bounded readline buffer

# Per-coroutine-task IPC measurement slot: [ipc_pipe_rtt_ns, downstream_invoked_int]
_CURRENT_IPC_METRICS: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "f3_stdio_bridge_ipc_metrics", default=None
)


@dataclass(frozen=True, slots=True)
class StdioBridgeExchangeResult:
    """Immutable telemetry and wire response of a single multi-process stdio IPC exchange."""

    wire_result: WireExchangeResult
    firewall_latency_ns: int
    ipc_pipe_rtt_ns: int
    total_e2e_latency_ns: int
    downstream_invoked: bool


def _build_downstream_jsonrpc_line(envelope: MCPRequestEnvelope) -> bytes:
    """Serialize a validated MCP/A2A request into a clean newline-delimited downstream JSON-RPC 2.0 frame."""
    params: dict[str, Any]
    if envelope.method == "tools/call":
        params = {
            "name": envelope.target_name,
            "arguments": dict(envelope.arguments),
        }
    elif envelope.method == "resources/read":
        params = {
            "uri": envelope.target_name or str(envelope.arguments.get("uri", "")),
        }
    elif envelope.method == "tools/list":
        params = {}
    elif envelope.method in _A2A_METHODS:
        params = dict(envelope.arguments)
        if "id" not in params and envelope.target_name:
            params["id"] = envelope.target_name
    else:
        params = dict(envelope.arguments)

    frame: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": envelope.request_id,
        "method": envelope.method,
        "params": params,
    }
    return (
        json.dumps(
            frame,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        + b"\n"
    )


class F3StdioBridge:
    """Real multi-process stdio IPC proxy enforcing F3WireProxy + live schema handshake over OS pipes."""

    __slots__ = (
        "_command",
        "_cwd",
        "_env",
        "_call_timeout_seconds",
        "_shutdown_timeout_seconds",
        "_interceptor",
        "_wire_proxy",
        "_process",
        "_ipc_lock",
        "_lifecycle_lock",
        "_pipe_desynced",
        "_closed",
    )

    def __init__(
        self,
        *,
        command: Sequence[str],
        contract: CapabilityContract,
        audit_logger: AuditLogger,
        hmac_secret: bytes,
        call_timeout_seconds: float = 5.0,
        shutdown_timeout_seconds: float = 3.0,
        require_live_schema_handshake: bool = True,
        domain_verifiers: Mapping[str, DomainVerifier] | None = None,
        cwd: Path | str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        if not command:
            raise ValueError("command obrigatorio para inicializar o subprocesso MCP.")
        if call_timeout_seconds <= 0:
            raise ValueError("call_timeout_seconds deve ser positivo.")
        if shutdown_timeout_seconds <= 0:
            raise ValueError("shutdown_timeout_seconds deve ser positivo.")

        self._command: tuple[str, ...] = tuple(command)
        self._cwd: str | None = str(cwd) if cwd is not None else None
        self._env: dict[str, str] | None = dict(env) if env is not None else None
        self._call_timeout_seconds: float = call_timeout_seconds
        self._shutdown_timeout_seconds: float = shutdown_timeout_seconds
        self._process: asyncio.subprocess.Process | None = None
        self._ipc_lock: asyncio.Lock = asyncio.Lock()
        self._lifecycle_lock: asyncio.Lock = asyncio.Lock()
        self._pipe_desynced: bool = False
        self._closed: bool = False

        self._interceptor: F3FirewallInterceptor = F3FirewallInterceptor(
            contract=contract,
            audit_logger=audit_logger,
            handler=self._forward_to_subprocess,
            hmac_secret=hmac_secret,
            require_live_schema_handshake=require_live_schema_handshake,
            domain_verifiers=domain_verifiers,
        )
        self._wire_proxy: F3WireProxy = F3WireProxy(self._interceptor)

    @property
    def interceptor(self) -> F3FirewallInterceptor:
        """Return the underlying F3FirewallInterceptor bound to this stdio bridge."""
        return self._interceptor

    @property
    def wire_proxy(self) -> F3WireProxy:
        """Return the underlying F3WireProxy bound to this stdio bridge."""
        return self._wire_proxy

    @property
    def pid(self) -> int | None:
        """Return the OS process ID of the live child MCP server, if running."""
        return self._process.pid if self._process is not None else None

    @property
    def is_running(self) -> bool:
        """Return True when the child MCP subprocess is alive and its pipes are synchronized."""
        return (
            self._process is not None
            and self._process.returncode is None
            and not self._pipe_desynced
            and not self._closed
        )

    async def __aenter__(self) -> F3StdioBridge:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()

    async def start(self) -> None:
        """Spawn the child MCP subprocess with real OS stdin/stdout/stderr pipes."""
        async with self._lifecycle_lock:
            if self._process is not None and self._process.returncode is None:
                return
            if self._closed:
                raise RuntimeError("F3StdioBridge ja foi encerrado e nao pode ser reiniciado.")

            self._process = await asyncio.create_subprocess_exec(
                *self._command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=_PIPE_STREAM_LIMIT,
                cwd=self._cwd,
                env=self._env,
            )
            self._pipe_desynced = False

    async def _forward_to_subprocess(self, envelope: MCPRequestEnvelope) -> Any:
        """Send a validated JSON-RPC 2.0 frame over real OS pipes and return the decoded result."""
        if self._pipe_desynced:
            raise RuntimeError("Pipe IPC dessincronizado apos timeout anterior (fail-closed).")
        proc = self._process
        if (
            proc is None
            or proc.returncode is not None
            or proc.stdin is None
            or proc.stdout is None
        ):
            raise RuntimeError("Subprocesso MCP nao esta ativo (fail-closed).")

        line_bytes = _build_downstream_jsonrpc_line(envelope)
        metrics_slot = _CURRENT_IPC_METRICS.get()

        async with self._ipc_lock:
            if self._pipe_desynced or proc.returncode is not None:
                raise RuntimeError("Subprocesso MCP indisponivel durante envio IPC (fail-closed).")

            t_ipc0 = time.perf_counter_ns()
            try:
                proc.stdin.write(line_bytes)
                await asyncio.wait_for(proc.stdin.drain(), timeout=self._call_timeout_seconds)
                raw_resp_line = await asyncio.wait_for(
                    proc.stdout.readline(), timeout=self._call_timeout_seconds
                )
            except TimeoutError as exc:
                self._pipe_desynced = True
                elapsed_ns = time.perf_counter_ns() - t_ipc0
                if metrics_slot is not None:
                    metrics_slot[0] = elapsed_ns
                    metrics_slot[1] = 1
                raise TimeoutError(
                    f"Timeout defensivo ({self._call_timeout_seconds:.2f}s) aguardando resposta IPC do subprocesso MCP."
                ) from exc

            elapsed_ns = time.perf_counter_ns() - t_ipc0
            if metrics_slot is not None:
                metrics_slot[0] = elapsed_ns
                metrics_slot[1] = 1

            if not raw_resp_line:
                self._pipe_desynced = True
                raise EOFError("Subprocesso MCP encerrou stdout antes de responder.")

            try:
                decoded = json.loads(raw_resp_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._pipe_desynced = True
                raise ValueError(f"Frame de resposta IPC malformado: {type(exc).__name__}") from exc

            if not isinstance(decoded, Mapping):
                raise ValueError("Resposta JSON-RPC do subprocesso deve ser objeto JSON.")
            if "error" in decoded and decoded["error"] is not None:
                raise RuntimeError(f"Erro retornado pelo servidor MCP downstream: {decoded['error']}")
            return decoded.get("result")

    async def send_frame_with_metrics(
        self,
        raw_frame_bytes: bytes,
        *,
        fallback_session: SessionContext | None = None,
    ) -> StdioBridgeExchangeResult:
        """Process a raw JSON-RPC 2.0 frame through F3WireProxy -> real OS stdio pipes with telemetry."""
        metrics_slot: list[int] = [0, 0]
        token = _CURRENT_IPC_METRICS.set(metrics_slot)
        t_e2e0 = time.perf_counter_ns()
        try:
            wire_res = await self._wire_proxy.handle_frame_with_metrics(
                raw_frame_bytes,
                fallback_session=fallback_session,
            )
        finally:
            _CURRENT_IPC_METRICS.reset(token)

        total_e2e_ns = time.perf_counter_ns() - t_e2e0
        return StdioBridgeExchangeResult(
            wire_result=wire_res,
            firewall_latency_ns=wire_res.decision.latency_ns,
            ipc_pipe_rtt_ns=metrics_slot[0],
            total_e2e_latency_ns=total_e2e_ns,
            downstream_invoked=bool(metrics_slot[1]),
        )

    async def send_frame(
        self,
        raw_frame_bytes: bytes,
        *,
        fallback_session: SessionContext | None = None,
    ) -> bytes:
        """Process a raw JSON-RPC 2.0 frame through F3StdioBridge and return canonical response bytes."""
        exch = await self.send_frame_with_metrics(
            raw_frame_bytes,
            fallback_session=fallback_session,
        )
        return exch.wire_result.response_bytes

    async def perform_schema_handshake(
        self,
        session: SessionContext,
        *,
        request_id: str | int = "f3-live-handshake-tools-list",
    ) -> StdioBridgeExchangeResult:
        """Execute a live tools/list call over real OS pipes to dynamically register canonical tool schemas."""
        frame = encode_jsonrpc_request_frame(
            MCPRequestEnvelope(
                request_id=request_id,
                method="tools/list",
                session=session,
            )
        )
        return await self.send_frame_with_metrics(frame)

    async def close(self) -> None:
        """Cleanly terminate the child MCP subprocess and close all Windows pipe transports."""
        async with self._lifecycle_lock:
            self._closed = True
            proc = self._process
            self._process = None
            if proc is None:
                return

            try:
                if proc.stdin is not None and not proc.stdin.is_closing():
                    proc.stdin.close()
                    try:
                        await asyncio.wait_for(proc.stdin.wait_closed(), timeout=1.0)
                    except (TimeoutError, Exception):
                        pass

                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=self._shutdown_timeout_seconds)
                    except TimeoutError:
                        try:
                            proc.terminate()
                        except ProcessLookupError:
                            pass
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=1.5)
                        except TimeoutError:
                            try:
                                proc.kill()
                            except ProcessLookupError:
                                pass
                            try:
                                await asyncio.wait_for(proc.wait(), timeout=1.5)
                            except TimeoutError:
                                pass

                # Drain residual pipe buffers and close underlying Proactor transports cleanly (zero ResourceWarning).
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            await asyncio.wait_for(stream.read(), timeout=0.5)
                        except (TimeoutError, Exception):
                            pass

                transport = getattr(proc, "_transport", None)
                if transport is not None:
                    try:
                        transport.close()
                    except Exception:
                        pass
            finally:
                self._pipe_desynced = False
