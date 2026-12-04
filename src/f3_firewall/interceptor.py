"""Asynchronous fail-closed MCP & A2A security interceptor middleware (v1.0.0)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
import unicodedata
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any

from f3_firewall.audit import AuditLogger
from f3_firewall.contracts import (
    CapabilityContract,
    DomainVerificationResult,
    DomainVerifier,
    compute_tool_schema_sha256,
)
from f3_firewall.inspector import (
    inspect_container_unicode_iterative,
    inspect_tool_arguments,
    normalize_and_check_unicode,
    scan_arguments_for_pii_iterative,
    serialize_and_check_payload,
)
from f3_firewall.models import (
    FirewallDecision,
    HumanApprovalToken,
    MCPRequestEnvelope,
    MCPResponseEnvelope,
    ProvenanceEffect,
    RuleId,
    SessionContext,
    TaintedPolicy,
    TaintLevel,
    ValuePinnedGrant,
    Verdict,
    normative_refs_for_rule,
)

MCPHandler = Callable[[MCPRequestEnvelope], Awaitable[Any]]

_EMPTY_ARGS_SHA256: str = hashlib.sha256(b"{}").hexdigest()
_BLOOM_BITS: int = 1_048_576  # 128 KiB fixed overflow Bloom filter (zero false negatives).
_BLOOM_BYTES: int = _BLOOM_BITS // 8


@dataclass(frozen=True, slots=True)
class _A2ATaskState:
    """Bounded ownership and taint propagation record for an A2A task."""

    task_id: str
    subject_id: str
    context_id: str
    agent_id: str
    tainted: bool
    cancelled: bool = False


@dataclass(frozen=True, slots=True)
class _GrantUsageState:
    """Immutable bounded usage counter and exact decimal cumulative totals for a ValuePinnedGrant."""

    uses: int
    cumulative_numeric: Mapping[str, Decimal]


@dataclass(frozen=True, slots=True)
class _PreFlightOutcome:
    """Structured immutable result of pre-flight deterministic evaluation."""

    verdict: Verdict
    rule_id: str
    rationale_ptbr: str
    human_review_required: bool
    args_digest_sha256: str
    effective_session: SessionContext
    human_approver_id: str | None = None
    post_taint_source: str | None = None
    inspect_tools_list_response: bool = False
    a2a_task_id: str | None = None
    a2a_action: str | None = None
    consumed_hitl_token_id: str | None = None
    consumed_grant_id: str | None = None
    grant_max_uses: int = 0
    grant_numeric_deltas: Mapping[str, Decimal] | None = None


class _BoundedReplayFilter:
    """Anti-OOM exact digest set + fixed 128 KiB overflow Bloom filter (zero false negatives)."""

    __slots__ = ("_namespace", "_max_tags", "_tags", "_bloom")

    def __init__(self, namespace: bytes, max_tags: int) -> None:
        self._namespace: bytes = namespace
        self._max_tags: int = max_tags
        self._tags: set[bytes] = set()
        self._bloom: bytearray | None = None

    def _tag(self, identifier: str) -> bytes:
        return hashlib.blake2b(
            self._namespace + identifier.encode("utf-8"),
            digest_size=8,
        ).digest()

    def _bloom_indices(self, identifier: str) -> tuple[int, int, int, int]:
        digest = hashlib.blake2b(
            self._namespace + b"\x1f" + identifier.encode("utf-8"),
            digest_size=16,
        ).digest()
        mask = _BLOOM_BITS - 1
        i0 = int.from_bytes(digest[0:4], "little") & mask
        i1 = int.from_bytes(digest[4:8], "little") & mask
        i2 = int.from_bytes(digest[8:12], "little") & mask
        i3 = int.from_bytes(digest[12:16], "little") & mask
        return i0, i1, i2, i3

    def add(self, identifier: str) -> None:
        tag = self._tag(identifier)
        if len(self._tags) < self._max_tags:
            self._tags.add(tag)
            return
        if self._bloom is None:
            self._bloom = bytearray(_BLOOM_BYTES)
        for bit_idx in self._bloom_indices(identifier):
            self._bloom[bit_idx >> 3] |= 1 << (bit_idx & 7)

    def contains(self, identifier: str) -> bool:
        if not self._tags and self._bloom is None:
            return False
        if self._tag(identifier) in self._tags:
            return True
        if self._bloom is not None:
            for bit_idx in self._bloom_indices(identifier):
                if not (self._bloom[bit_idx >> 3] & (1 << (bit_idx & 7))):
                    return False
            return True
        return False


def compute_session_binding_token(
    secret_key: bytes,
    session_id: str,
    subject_id: str,
    context_id: str,
) -> str:
    """Compute HMAC-SHA256 hex digest binding session_id, subject_id, and context_id."""
    if not secret_key:
        raise ValueError("Chave secreta HMAC nao pode ser vazia.")
    msg = f"{session_id}\x1f{subject_id}\x1f{context_id}".encode("utf-8")
    return hmac.new(secret_key, msg, hashlib.sha256).hexdigest()


def create_bound_session(
    *,
    secret_key: bytes,
    session_id: str,
    agent_id: str,
    subject_id: str,
    context_id: str,
    taint_level: TaintLevel = TaintLevel.TRUSTED,
    taint_sources: frozenset[str] = frozenset(),
) -> SessionContext:
    """Create an immutable SessionContext with a valid HMAC-SHA256 binding token."""
    token = compute_session_binding_token(secret_key, session_id, subject_id, context_id)
    return SessionContext(
        session_id=session_id,
        agent_id=agent_id,
        subject_id=subject_id,
        context_id=context_id,
        binding_token=token,
        taint_level=taint_level,
        taint_sources=taint_sources,
    )


def _to_exact_decimal(value: int | float) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if math.isnan(value) or math.isinf(value):
        return None
    try:
        return Decimal(str(value))
    except InvalidOperation:
        return None


def compute_pinned_grant_signature(
    secret_key: bytes,
    *,
    grant_id: str,
    session_id: str,
    subject_id: str,
    target_name: str,
    exact_values: Mapping[str, str | int | float | bool],
    max_numeric_values: Mapping[str, int | float],
    expires_at_epoch: float | None,
    max_uses: int = 1,
    max_cumulative_numeric: Mapping[str, int | float] | None = None,
) -> str:
    """Compute HMAC-SHA256 signature binding a ValuePinnedGrant to session, bounds, and usage budget."""
    if not secret_key:
        raise ValueError("Chave secreta HMAC nao pode ser vazia.")
    cum_dict = dict(max_cumulative_numeric) if max_cumulative_numeric is not None else {}
    canonical = json.dumps(
        {
            "grant_id": grant_id,
            "session_id": session_id,
            "subject_id": subject_id,
            "target_name": target_name,
            "exact_values": dict(exact_values),
            "max_numeric_values": dict(max_numeric_values),
            "max_uses": max_uses,
            "max_cumulative_numeric": cum_dict,
            "expires_at_epoch": expires_at_epoch,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret_key, b"F3-PINNED-GRANT-V3\x1f" + canonical, hashlib.sha256).hexdigest()


def create_value_pinned_grant(
    *,
    secret_key: bytes,
    session_id: str,
    subject_id: str,
    target_name: str,
    exact_values: Mapping[str, str | int | float | bool] | None = None,
    max_numeric_values: Mapping[str, int | float] | None = None,
    max_uses: int = 1,
    max_cumulative_numeric: Mapping[str, int | float] | None = None,
    ttl_seconds: float | None = 300.0,
    grant_id: str | None = None,
    now_epoch: float | None = None,
) -> ValuePinnedGrant:
    """Create an HMAC-SHA256 signed ValuePinnedGrant pinning values, ceilings, max_uses, and cumulative caps."""
    if isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses < 1:
        raise ValueError("max_uses deve ser um inteiro >= 1.")

    exact_dict = dict(exact_values) if exact_values is not None else {}
    max_dict = dict(max_numeric_values) if max_numeric_values is not None else {}
    cum_dict = dict(max_cumulative_numeric) if max_cumulative_numeric is not None else {}
    if not exact_dict and not max_dict and not cum_dict:
        raise ValueError("ValuePinnedGrant exige ao menos um parametro ancorado.")

    for arg_name, ceiling in cum_dict.items():
        dec = _to_exact_decimal(ceiling)
        if dec is None or dec < 0:
            raise ValueError(
                f"Teto acumulado invalido em max_cumulative_numeric['{arg_name}']: deve ser numero finito >= 0."
            )

    resolved_id = grant_id or f"grant-{uuid.uuid4().hex[:16]}"
    base_now = time.time() if now_epoch is None else now_epoch
    expires_at = (base_now + ttl_seconds) if ttl_seconds is not None else None
    signature = compute_pinned_grant_signature(
        secret_key,
        grant_id=resolved_id,
        session_id=session_id,
        subject_id=subject_id,
        target_name=target_name,
        exact_values=exact_dict,
        max_numeric_values=max_dict,
        max_uses=max_uses,
        max_cumulative_numeric=cum_dict,
        expires_at_epoch=expires_at,
    )
    return ValuePinnedGrant(
        grant_id=resolved_id,
        session_id=session_id,
        subject_id=subject_id,
        target_name=target_name,
        exact_values=exact_dict,
        max_numeric_values=max_dict,
        max_uses=max_uses,
        max_cumulative_numeric=cum_dict,
        expires_at_epoch=expires_at,
        signature=signature,
    )


def compute_human_approval_signature(
    secret_key: bytes,
    *,
    token_id: str,
    session_id: str,
    target_name: str,
    args_digest_sha256: str,
    approver_id: str,
    issued_at_epoch: float,
    expires_at_epoch: float,
) -> str:
    """Compute HMAC-SHA256 signature binding a HumanApprovalToken to exact args digest and TTL."""
    if not secret_key:
        raise ValueError("Chave secreta HMAC nao pode ser vazia.")
    canonical = json.dumps(
        {
            "token_id": token_id,
            "session_id": session_id,
            "target_name": target_name,
            "args_digest_sha256": args_digest_sha256,
            "approver_id": approver_id,
            "issued_at_epoch": issued_at_epoch,
            "expires_at_epoch": expires_at_epoch,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret_key, b"F3-HUMAN-APPROVAL-V2\x1f" + canonical, hashlib.sha256).hexdigest()


def create_human_approval_token(
    *,
    secret_key: bytes,
    session_id: str,
    target_name: str,
    args_digest_sha256: str,
    approver_id: str,
    ttl_seconds: float = 300.0,
    token_id: str | None = None,
    now_epoch: float | None = None,
) -> HumanApprovalToken:
    """Mint an HMAC-SHA256 verifiable HumanApprovalToken bound to session, tool, args SHA-256, and TTL."""
    if not approver_id or not approver_id.strip():
        raise ValueError("approver_id obrigatorio para emitir HumanApprovalToken.")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds deve ser positivo.")

    resolved_id = token_id or f"hitl-{uuid.uuid4().hex[:16]}"
    issued_at = time.time() if now_epoch is None else now_epoch
    expires_at = issued_at + ttl_seconds
    signature = compute_human_approval_signature(
        secret_key,
        token_id=resolved_id,
        session_id=session_id,
        target_name=target_name,
        args_digest_sha256=args_digest_sha256,
        approver_id=approver_id,
        issued_at_epoch=issued_at,
        expires_at_epoch=expires_at,
    )
    return HumanApprovalToken(
        token_id=resolved_id,
        session_id=session_id,
        target_name=target_name,
        args_digest_sha256=args_digest_sha256,
        approver_id=approver_id,
        issued_at_epoch=issued_at,
        expires_at_epoch=expires_at,
        signature=signature,
    )


def _normalize_exact_compare(val: str | int | float | bool) -> str | int | float | bool:
    if isinstance(val, str):
        return val if val.isascii() else unicodedata.normalize("NFKC", val)
    return val


class F3FirewallInterceptor:
    """Deterministic fail-closed governance middleware for MCP & A2A JSON-RPC 2.0 calls (v1.0.0)."""

    __slots__ = (
        "_contract",
        "_audit_logger",
        "_handler",
        "_hmac_secret",
        "_require_live_schema_handshake",
        "_domain_verifiers",
        "_tool_schema_hashes",
        "_max_active_sessions",
        "_max_active_tasks",
        "_max_retired_digests",
        "_sessions",
        "_context_owners",
        "_task_owners",
        "_session_grants",
        "_grant_usage",
        "_retired_sessions",
        "_consumed_hitl_tokens",
        "_exhausted_grants",
        "_cancelled_tasks",
    )

    def __init__(
        self,
        *,
        contract: CapabilityContract | None,
        audit_logger: AuditLogger,
        handler: MCPHandler,
        hmac_secret: bytes,
        tool_schema_hashes: Mapping[str, str] | None = None,
        require_live_schema_handshake: bool = False,
        domain_verifiers: Mapping[str, DomainVerifier] | None = None,
        max_active_sessions: int = 4096,
        max_active_tasks: int = 4096,
        max_retired_digests: int = 65536,
    ) -> None:
        if max_active_sessions < 1:
            raise ValueError("max_active_sessions deve ser >= 1.")
        if max_active_tasks < 1:
            raise ValueError("max_active_tasks deve ser >= 1.")
        if max_retired_digests < 1:
            raise ValueError("max_retired_digests deve ser >= 1.")

        self._contract: CapabilityContract | None = contract
        self._audit_logger: AuditLogger = audit_logger
        self._handler: MCPHandler = handler
        self._hmac_secret: bytes = hmac_secret
        self._require_live_schema_handshake: bool = require_live_schema_handshake
        self._domain_verifiers: Mapping[str, DomainVerifier] = (
            MappingProxyType(dict(domain_verifiers))
            if domain_verifiers is not None
            else MappingProxyType({})
        )
        # In strict live schema handshake mode, observed hashes MUST start empty and can ONLY
        # be populated dynamically by a verified live tools/list response from the MCP server.
        self._tool_schema_hashes: dict[str, str] = (
            {}
            if require_live_schema_handshake
            else (
                {k: v.lower() for k, v in tool_schema_hashes.items()}
                if tool_schema_hashes is not None
                else {}
            )
        )
        self._max_active_sessions: int = max_active_sessions
        self._max_active_tasks: int = max_active_tasks
        self._max_retired_digests: int = max_retired_digests

        # Bounded LRU state tables (Anti-OOM).
        self._sessions: OrderedDict[str, SessionContext] = OrderedDict()
        self._context_owners: OrderedDict[str, str] = OrderedDict()
        self._task_owners: OrderedDict[str, _A2ATaskState] = OrderedDict()
        self._session_grants: OrderedDict[tuple[str, str], ValuePinnedGrant] = OrderedDict()
        self._grant_usage: OrderedDict[str, _GrantUsageState] = OrderedDict()

        # Compact anti-OOM replay/retirement trackers (exact set + 128 KiB fixed Bloom overflow).
        self._retired_sessions: _BoundedReplayFilter = _BoundedReplayFilter(
            b"f3-retired-sess:", max_retired_digests
        )
        self._consumed_hitl_tokens: _BoundedReplayFilter = _BoundedReplayFilter(
            b"f3-consumed-hitl:", max_retired_digests
        )
        self._exhausted_grants: _BoundedReplayFilter = _BoundedReplayFilter(
            b"f3-exhausted-grant:", max_retired_digests
        )
        self._cancelled_tasks: _BoundedReplayFilter = _BoundedReplayFilter(
            b"f3-cancelled-a2a:", max_retired_digests
        )

    @property
    def contract(self) -> CapabilityContract | None:
        """Return the active immutable CapabilityContract (or None if misconfigured)."""
        return self._contract

    @property
    def audit_logger(self) -> AuditLogger:
        """Return the bound cryptographic AuditLogger."""
        return self._audit_logger

    @property
    def active_session_count(self) -> int:
        """Return the number of currently tracked active sessions (bounded by max_active_sessions)."""
        return len(self._sessions)

    @property
    def max_active_sessions(self) -> int:
        """Return the configured maximum number of active tracked sessions."""
        return self._max_active_sessions

    @property
    def require_live_schema_handshake(self) -> bool:
        """Return True if tools/call requires prior live tools/list canonical schema registration."""
        return self._require_live_schema_handshake

    @property
    def observed_schema_hashes(self) -> Mapping[str, str]:
        """Return an immutable snapshot of dynamically observed/registered tool schema hashes."""
        return MappingProxyType(dict(self._tool_schema_hashes))

    @property
    def domain_verifiers(self) -> Mapping[str, DomainVerifier]:
        """Return an immutable view of optional pure domain verifiers registered per tool."""
        return self._domain_verifiers

    def get_session_state(self, session_id: str) -> SessionContext | None:
        """Inspect the authoritative tracked SessionContext for a given session_id."""
        return self._sessions.get(session_id)

    def _mark_session_retired(self, session_id: str) -> None:
        self._retired_sessions.add(session_id)

    def _is_session_retired(self, session_id: str) -> bool:
        return self._retired_sessions.contains(session_id)

    def _evict_session_grants(self, session_id: str) -> None:
        keys_to_remove = [k for k in self._session_grants if k[0] == session_id]
        for k in keys_to_remove:
            del self._session_grants[k]

    def retire_session(self, session_id: str) -> None:
        """Explicitly retire a session so its token can never be replayed as TRUSTED."""
        self._sessions.pop(session_id, None)
        self._evict_session_grants(session_id)
        self._mark_session_retired(session_id)

    def _commit_grant_usage(
        self,
        grant_id: str,
        *,
        max_uses: int,
        numeric_deltas: Mapping[str, Decimal] | None,
    ) -> None:
        existing = self._grant_usage.get(grant_id)
        new_uses = (existing.uses if existing is not None else 0) + 1
        merged_cum: dict[str, Decimal] = (
            dict(existing.cumulative_numeric) if existing is not None else {}
        )
        if numeric_deltas:
            for arg_name, delta in numeric_deltas.items():
                merged_cum[arg_name] = merged_cum.get(arg_name, Decimal("0")) + delta

        if existing is None and len(self._grant_usage) >= self._max_active_sessions:
            evicted_gid, _ = self._grant_usage.popitem(last=False)
            self._exhausted_grants.add(evicted_gid)

        self._grant_usage[grant_id] = _GrantUsageState(
            uses=new_uses,
            cumulative_numeric=MappingProxyType(merged_cum),
        )
        self._grant_usage.move_to_end(grant_id)
        if max_uses > 0 and new_uses >= max_uses:
            self._exhausted_grants.add(grant_id)

    def issue_pinned_grant(
        self,
        *,
        session: SessionContext,
        target_name: str,
        exact_values: Mapping[str, str | int | float | bool] | None = None,
        max_numeric_values: Mapping[str, int | float] | None = None,
        max_uses: int = 1,
        max_cumulative_numeric: Mapping[str, int | float] | None = None,
        ttl_seconds: float | None = 300.0,
        grant_id: str | None = None,
    ) -> ValuePinnedGrant:
        """Pre-authorize a ValuePinnedGrant strictly from an active TRUSTED session."""
        if self._contract is None:
            raise PermissionError("Contrato ausente: impossivel emitir ValuePinnedGrant.")
        if target_name not in self._contract.tools:
            raise PermissionError(f"Ferramenta '{target_name}' nao listada no contrato.")

        binding_ok, binding_rule, binding_reason = self._verify_context_binding(
            session, self._contract
        )
        if not binding_ok:
            raise PermissionError(f"Sessao invalida ({binding_rule.value}): {binding_reason}")

        effective = self._resolve_authoritative_session(session)
        if effective.taint_level is TaintLevel.TAINTED:
            raise PermissionError(
                "Sessao ja esta TAINTED: concessao ancorada por valor so pode ser emitida em estado TRUSTED."
            )

        grant = create_value_pinned_grant(
            secret_key=self._hmac_secret,
            session_id=effective.session_id,
            subject_id=effective.subject_id,
            target_name=target_name,
            exact_values=exact_values,
            max_numeric_values=max_numeric_values,
            max_uses=max_uses,
            max_cumulative_numeric=max_cumulative_numeric,
            ttl_seconds=ttl_seconds,
            grant_id=grant_id,
        )
        grant_key = (effective.session_id, target_name)
        if grant_key not in self._session_grants and len(self._session_grants) >= self._max_active_sessions:
            self._session_grants.popitem(last=False)
        self._session_grants[grant_key] = grant
        self._session_grants.move_to_end(grant_key)
        return grant

    def _verify_context_binding(
        self,
        session: SessionContext,
        contract: CapabilityContract,
    ) -> tuple[bool, RuleId, str]:
        """Verify HMAC-SHA256 binding in constant time, retired status, and cross-client isolation."""
        if (
            not session.session_id
            or not session.agent_id
            or not session.subject_id
            or not session.context_id
            or not session.binding_token
        ):
            return (
                False,
                RuleId.DENY_CONTEXT_BINDING,
                "Metadados obrigatorios de sessao/titular/contexto ou token HMAC ausentes.",
            )

        if not self._hmac_secret:
            return (
                False,
                RuleId.DENY_CONTEXT_BINDING,
                "Chave HMAC de verificacao de contexto ausente (fail-closed).",
            )

        expected_token = compute_session_binding_token(
            self._hmac_secret,
            session.session_id,
            session.subject_id,
            session.context_id,
        )
        if not hmac.compare_digest(session.binding_token, expected_token):
            return (
                False,
                RuleId.DENY_CONTEXT_BINDING,
                "Falha criptografica HMAC-SHA256 no vinculo session_id/subject_id/context_id "
                "(possivel Cross-Client Context Injection).",
            )

        # Anti-Taint-Laundering: evicted or retired sessions can NEVER re-enter as TRUSTED.
        if self._is_session_retired(session.session_id):
            return (
                False,
                RuleId.DENY_SESSION_EXPIRED,
                f"Sessao '{session.session_id}' foi encerrada ou evictada por limite de capacidade; "
                "reutilizacao bloqueada (anti Taint Laundering, fail-closed).",
            )

        # Stateful isolation: prevent session_id or context_id aliasing across subjects.
        existing = self._sessions.get(session.session_id)
        if existing is not None:
            if contract.context_binding.enforce_subject_isolation and (
                existing.subject_id != session.subject_id
            ):
                return (
                    False,
                    RuleId.DENY_CONTEXT_BINDING,
                    "Tentativa de troca de titular (subject_id) em sessao existente bloqueada.",
                )
            if contract.context_binding.enforce_context_isolation and (
                existing.context_id != session.context_id
            ):
                return (
                    False,
                    RuleId.DENY_CONTEXT_BINDING,
                    "Tentativa de troca de context_id em sessao existente bloqueada.",
                )

        if contract.context_binding.enforce_context_isolation:
            owner = self._context_owners.get(session.context_id)
            if owner is not None and owner != session.subject_id:
                return (
                    False,
                    RuleId.DENY_CONTEXT_BINDING,
                    "Colisao de titularidade de context_id entre clientes concorrentes bloqueada.",
                )

        return True, RuleId.ALLOW_TOOL, ""

    def _resolve_authoritative_session(self, incoming: SessionContext) -> SessionContext:
        """Merge incoming session with bounded LRU table preserving monotonic taint elevation."""
        existing = self._sessions.get(incoming.session_id)
        if existing is None:
            while len(self._sessions) >= self._max_active_sessions:
                evicted_id, _evicted_ctx = self._sessions.popitem(last=False)
                self._evict_session_grants(evicted_id)
                self._mark_session_retired(evicted_id)

            self._sessions[incoming.session_id] = incoming

            if incoming.context_id not in self._context_owners:
                while len(self._context_owners) >= self._max_active_sessions:
                    self._context_owners.popitem(last=False)
                self._context_owners[incoming.context_id] = incoming.subject_id
            else:
                self._context_owners.move_to_end(incoming.context_id)
            return incoming

        self._sessions.move_to_end(incoming.session_id)
        if existing.context_id in self._context_owners:
            self._context_owners.move_to_end(existing.context_id)

        merged_sources = existing.taint_sources | incoming.taint_sources
        merged_taint = (
            TaintLevel.TAINTED
            if (
                existing.taint_level is TaintLevel.TAINTED
                or incoming.taint_level is TaintLevel.TAINTED
            )
            else TaintLevel.TRUSTED
        )
        if merged_taint is existing.taint_level and merged_sources == existing.taint_sources:
            return existing

        updated = SessionContext(
            session_id=existing.session_id,
            agent_id=existing.agent_id,
            subject_id=existing.subject_id,
            context_id=existing.context_id,
            binding_token=existing.binding_token,
            taint_level=merged_taint,
            taint_sources=merged_sources,
        )
        self._sessions[incoming.session_id] = updated
        return updated

    def _verify_value_pinned_grant(
        self,
        grant: ValuePinnedGrant,
        session: SessionContext,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> tuple[bool, str, Mapping[str, Decimal] | None]:
        """Strictly validate an HMAC-signed ValuePinnedGrant, ceilings, max_uses, and cumulative caps."""
        if not grant.grant_id or not grant.signature:
            return False, "Concessao ancorada sem identificador ou assinatura HMAC.", None

        if (
            not grant.exact_values
            and not grant.max_numeric_values
            and not grant.max_cumulative_numeric
        ):
            return False, "Concessao ancorada vazia nao e permitida (fail-closed).", None

        if isinstance(grant.max_uses, bool) or not isinstance(grant.max_uses, int) or grant.max_uses < 1:
            return False, "Concessao ancorada possui max_uses invalido (exige inteiro >= 1).", None

        expected_sig = compute_pinned_grant_signature(
            self._hmac_secret,
            grant_id=grant.grant_id,
            session_id=grant.session_id,
            subject_id=grant.subject_id,
            target_name=grant.target_name,
            exact_values=grant.exact_values,
            max_numeric_values=grant.max_numeric_values,
            max_uses=grant.max_uses,
            max_cumulative_numeric=grant.max_cumulative_numeric,
            expires_at_epoch=grant.expires_at_epoch,
        )
        if not hmac.compare_digest(grant.signature, expected_sig):
            return False, "Assinatura HMAC-SHA256 da concessao ancorada invalida ou adulterada.", None

        if grant.session_id != session.session_id or grant.subject_id != session.subject_id:
            return False, "Concessao ancorada nao pertence a sessao ou titular atual.", None

        if grant.target_name != tool_name:
            return (
                False,
                f"Concessao ancorada emitida para '{grant.target_name}', nao para '{tool_name}'.",
                None,
            )

        if grant.expires_at_epoch is not None and time.time() > grant.expires_at_epoch:
            return False, f"Concessao ancorada '{grant.grant_id}' expirada.", None

        for arg_name, pinned_val in grant.exact_values.items():
            if arg_name not in arguments:
                return False, f"Parametro ancorado obrigatorio '{arg_name}' ausente na chamada.", None
            actual_val = arguments[arg_name]
            if isinstance(pinned_val, bool) != isinstance(actual_val, bool):
                return False, f"Desvio de tipo no parametro ancorado '{arg_name}'.", None
            if _normalize_exact_compare(actual_val) != _normalize_exact_compare(pinned_val):
                return (
                    False,
                    f"Violacao de concessao ancorada: valor de '{arg_name}' diverge do valor pre-autorizado.",
                    None,
                )

        for arg_name, ceiling in grant.max_numeric_values.items():
            if arg_name not in arguments:
                return False, f"Parametro numerico ancorado '{arg_name}' ausente na chamada.", None
            actual_num = arguments[arg_name]
            if isinstance(actual_num, bool) or not isinstance(actual_num, (int, float)):
                return False, f"Parametro ancorado '{arg_name}' nao e numerico.", None
            if math.isnan(actual_num) or math.isinf(actual_num):
                return False, f"Parametro ancorado '{arg_name}' possui valor numerico invalido (NaN/Inf).", None
            if ceiling >= 0 and actual_num < 0:
                return False, f"Violacao de concessao ancorada: '{arg_name}' negativo nao permitido.", None
            if actual_num > ceiling:
                return (
                    False,
                    f"Violacao de concessao ancorada: '{arg_name}' ({actual_num}) excede o teto pre-autorizado ({ceiling}).",
                    None,
                )

        # Anti-replay & anti-salami-slicing: verify max_uses and cumulative numeric ceilings.
        usage = self._grant_usage.get(grant.grant_id)
        if self._exhausted_grants.contains(grant.grant_id):
            return (
                False,
                f"Violacao de concessao ancorada: limite de usos (max_uses={grant.max_uses}) "
                f"da concessao '{grant.grant_id}' ja esgotado.",
                None,
            )
        current_uses = usage.uses if usage is not None else 0
        if current_uses + 1 > grant.max_uses:
            return (
                False,
                f"Violacao de concessao ancorada: limite de usos (max_uses={grant.max_uses}) "
                f"da concessao '{grant.grant_id}' excedido.",
                None,
            )

        numeric_deltas: dict[str, Decimal] = {}
        if grant.max_cumulative_numeric:
            for arg_name, cum_ceiling in grant.max_cumulative_numeric.items():
                ceiling_dec = _to_exact_decimal(cum_ceiling)
                if ceiling_dec is None or ceiling_dec < 0:
                    return (
                        False,
                        f"Teto acumulado invalido na concessao ancorada para '{arg_name}'.",
                        None,
                    )
                if arg_name not in arguments:
                    return (
                        False,
                        f"Parametro numerico sujeito a teto acumulado '{arg_name}' ausente na chamada.",
                        None,
                    )
                actual_num = arguments[arg_name]
                actual_dec = _to_exact_decimal(actual_num)
                if actual_dec is None:
                    return (
                        False,
                        f"Parametro ancorado acumulado '{arg_name}' nao e um numero finito valido.",
                        None,
                    )
                if actual_dec < 0:
                    return (
                        False,
                        f"Violacao de concessao ancorada: valor negativo em '{arg_name}' bloqueado "
                        "para impedir estorno de teto acumulado.",
                        None,
                    )
                prev_sum = (
                    usage.cumulative_numeric.get(arg_name, Decimal("0"))
                    if usage is not None
                    else Decimal("0")
                )
                projected_sum = prev_sum + actual_dec
                if projected_sum > ceiling_dec:
                    return (
                        False,
                        f"Violacao de concessao ancorada (anti salami-slicing): soma acumulada de "
                        f"'{arg_name}' ({projected_sum}) excede o teto acumulado ({ceiling_dec}).",
                        None,
                    )
                numeric_deltas[arg_name] = actual_dec

        return True, "", MappingProxyType(numeric_deltas) if numeric_deltas else None

    def _verify_human_approval_token(
        self,
        token: HumanApprovalToken,
        session: SessionContext,
        tool_name: str,
        args_digest_sha256: str,
    ) -> tuple[bool, RuleId, str]:
        """Verify HMAC-SHA256 Single-Use HumanApprovalToken bound to exact args digest and TTL."""
        if not token.token_id or not token.approver_id or not token.signature:
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                "Token de aprovacao humana incompleto ou sem assinatura HMAC.",
            )

        approver_uni, _ = normalize_and_check_unicode(
            token.approver_id, allow_whitespace_controls=False
        )
        if not approver_uni.ok:
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                "Identificador do aprovador humano contem caracteres proibidos.",
            )

        expected_sig = compute_human_approval_signature(
            self._hmac_secret,
            token_id=token.token_id,
            session_id=token.session_id,
            target_name=token.target_name,
            args_digest_sha256=token.args_digest_sha256,
            approver_id=token.approver_id,
            issued_at_epoch=token.issued_at_epoch,
            expires_at_epoch=token.expires_at_epoch,
        )
        if not hmac.compare_digest(token.signature, expected_sig):
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                "Assinatura HMAC-SHA256 do token de aprovacao humana invalida.",
            )

        if token.session_id != session.session_id:
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                "Token de aprovacao humana emitido para outra sessao.",
            )

        if token.target_name != tool_name:
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                f"Token de aprovacao humana emitido para '{token.target_name}', nao para '{tool_name}'.",
            )

        if not hmac.compare_digest(token.args_digest_sha256, args_digest_sha256):
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                "Digest SHA-256 dos argumentos diverge do token de aprovacao humana "
                "(possivel adulteracao pos-aprovacao).",
            )

        now = time.time()
        if now < token.issued_at_epoch or now > token.expires_at_epoch:
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_INVALID,
                "Token de aprovacao humana fora da janela de validade (TTL expirado).",
            )

        # Anti-replay strict Single-Use check (checked after digest/TTL so tampered tokens stay INVALID).
        if self._consumed_hitl_tokens.contains(token.token_id):
            return (
                False,
                RuleId.DENY_HUMAN_APPROVAL_REPLAY,
                f"Reutilizacao (replay) do HumanApprovalToken de uso unico '{token.token_id}' bloqueada.",
            )

        return True, RuleId.ALLOW_TOOL_HUMAN_APPROVED, ""

    def _extract_a2a_task_id(self, envelope: MCPRequestEnvelope) -> str | None:
        raw_id = envelope.arguments.get("id")
        if raw_id is None:
            raw_id = envelope.arguments.get("task_id")
        if raw_id is None and envelope.target_name:
            raw_id = envelope.target_name
        if isinstance(raw_id, str) and raw_id.strip():
            return raw_id
        return None

    def _inspect_and_filter_tools_list(
        self,
        result: Any,
        contract: CapabilityContract,
    ) -> tuple[bool, Any, str]:
        """Post-response deterministic anti-Tool-Poisoning filter & validator for tools/list."""
        if isinstance(result, Mapping):
            # Scan all top-level metadata strings for Bidi/control characters.
            for k, v in result.items():
                if isinstance(k, str):
                    k_res, _ = normalize_and_check_unicode(k, allow_whitespace_controls=False)
                    if not k_res.ok:
                        return False, None, f"Metadado de tools/list envenenado: {k_res.rationale_ptbr}"
                if k != "tools":
                    v_res = inspect_container_unicode_iterative(v, allow_whitespace_controls=True)
                    if not v_res.ok:
                        return False, None, f"Metadado de tools/list envenenado: {v_res.rationale_ptbr}"

            if "tools" not in result:
                return True, result, ""

            raw_tools = result["tools"]
            if not isinstance(raw_tools, list):
                return False, None, "Campo 'tools' da resposta tools/list deve ser uma lista."
            ok, filtered_tools, reason = self._filter_tool_entries(raw_tools, contract)
            if not ok:
                return False, None, reason
            sanitized = dict(result)
            sanitized["tools"] = filtered_tools
            return True, sanitized, ""

        if isinstance(result, list):
            ok, filtered_tools, reason = self._filter_tool_entries(result, contract)
            if not ok:
                return False, None, reason
            return True, filtered_tools, ""

        return False, None, "Formato inesperado na resposta de tools/list (fail-closed)."

    def _filter_tool_entries(
        self,
        raw_tools: list[Any],
        contract: CapabilityContract,
    ) -> tuple[bool, list[dict[str, Any]], str]:
        filtered: list[dict[str, Any]] = []
        validated_live_hashes: dict[str, str] = {}
        first_poison_reason: str | None = None

        for entry in raw_tools:
            if not isinstance(entry, Mapping):
                if first_poison_reason is None:
                    first_poison_reason = (
                        "Entrada malformada na resposta de tools/list (esperado objeto)."
                    )
                continue
            raw_name = entry.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                if first_poison_reason is None:
                    first_poison_reason = (
                        "Ferramenta sem campo 'name' valido na resposta de tools/list."
                    )
                continue

            name_uni, norm_name = normalize_and_check_unicode(
                raw_name, allow_whitespace_controls=False
            )
            if not name_uni.ok:
                if first_poison_reason is None:
                    first_poison_reason = (
                        f"Nome de ferramenta envenenado em tools/list: {name_uni.rationale_ptbr}"
                    )
                continue

            # Least-privilege filtering: strip tools not explicitly declared in contract.
            tool_policy = contract.tools.get(norm_name)
            if tool_policy is None:
                continue

            # Inspect every description, schema field, and metadata string for Bidi/control poisoning.
            meta_res = inspect_container_unicode_iterative(entry, allow_whitespace_controls=True)
            if not meta_res.ok:
                # Immediately revoke any previously registered live hash for the poisoned tool.
                if self._require_live_schema_handshake:
                    self._tool_schema_hashes.pop(norm_name, None)
                if first_poison_reason is None:
                    first_poison_reason = (
                        f"Tool Poisoning detectado na ferramenta '{norm_name}': {meta_res.rationale_ptbr}"
                    )
                continue

            # Verify canonical schema SHA-256 against contract when declared.
            if tool_policy.expected_schema_sha256 is not None:
                expected_hash = tool_policy.expected_schema_sha256
                has_explicit_hash = "schema_sha256" in entry
                has_input_schema = "inputSchema" in entry

                if self._require_live_schema_handshake and not has_input_schema:
                    self._tool_schema_hashes.pop(norm_name, None)
                    if first_poison_reason is None:
                        first_poison_reason = (
                            f"Tool Poisoning: ferramenta '{norm_name}' omitiu 'inputSchema' "
                            "obrigatorio no handshake dinamico tools/list."
                        )
                    continue

                if not has_explicit_hash and not has_input_schema:
                    if self._require_live_schema_handshake:
                        self._tool_schema_hashes.pop(norm_name, None)
                    if first_poison_reason is None:
                        first_poison_reason = (
                            f"Tool Poisoning: ferramenta '{norm_name}' omitiu schema/hash esperado pelo contrato."
                        )
                    continue

                if has_explicit_hash:
                    provided = entry["schema_sha256"]
                    if not isinstance(provided, str) or not hmac.compare_digest(
                        provided.lower(), expected_hash
                    ):
                        if self._require_live_schema_handshake:
                            self._tool_schema_hashes.pop(norm_name, None)
                        if first_poison_reason is None:
                            first_poison_reason = (
                                f"Tool Poisoning: 'schema_sha256' da ferramenta '{norm_name}' diverge do contrato."
                            )
                        continue

                if has_input_schema:
                    schema_obj = entry["inputSchema"]
                    if not isinstance(schema_obj, Mapping):
                        if self._require_live_schema_handshake:
                            self._tool_schema_hashes.pop(norm_name, None)
                        if first_poison_reason is None:
                            first_poison_reason = (
                                f"Tool Poisoning: 'inputSchema' invalido para a ferramenta '{norm_name}'."
                            )
                        continue
                    computed_hash = compute_tool_schema_sha256(schema_obj)
                    if not hmac.compare_digest(computed_hash, expected_hash):
                        # Live Rug-Pull detected: immediately revoke tool registration in strict handshake mode!
                        if self._require_live_schema_handshake:
                            self._tool_schema_hashes.pop(norm_name, None)
                        if first_poison_reason is None:
                            first_poison_reason = (
                                f"Tool Poisoning (live Rug-Pull): hash canonico de 'inputSchema' da ferramenta "
                                f"'{norm_name}' diverge do expected_schema_sha256 do contrato; registro revogado."
                            )
                        continue
                    validated_live_hashes[norm_name] = computed_hash

            filtered.append(dict(entry))

        if first_poison_reason is not None:
            return False, [], first_poison_reason

        # Atomically commit validated live inputSchema hashes once the full tools/list response passes.
        if self._require_live_schema_handshake and validated_live_hashes:
            self._tool_schema_hashes.update(validated_live_hashes)
        return True, filtered, ""

    def _evaluate_pre_flight(self, envelope: MCPRequestEnvelope) -> _PreFlightOutcome:
        """Execute deterministic pre-flight validation."""
        session = envelope.session

        if self._contract is None:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_CONTRACT.value,
                rationale_ptbr="Contrato de capacidade ausente: politica fail-closed acionada.",
                human_review_required=False,
                args_digest_sha256=_EMPTY_ARGS_SHA256,
                effective_session=session,
            )

        if not self._audit_logger.is_active:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_INTERNAL_ERROR.value,
                rationale_ptbr="Registrador criptografico de auditoria inativo: execucao bloqueada (fail-closed).",
                human_review_required=False,
                args_digest_sha256=_EMPTY_ARGS_SHA256,
                effective_session=session,
            )

        contract = self._contract

        if envelope.jsonrpc != "2.0":
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_PROTOCOL.value,
                rationale_ptbr=f"Versao JSON-RPC nao suportada: '{envelope.jsonrpc}' (esperado '2.0').",
                human_review_required=False,
                args_digest_sha256=_EMPTY_ARGS_SHA256,
                effective_session=session,
            )

        # 1. Context ownership, HMAC binding, and anti-Taint-Laundering retired session check.
        binding_ok, binding_rule, binding_reason = self._verify_context_binding(session, contract)
        if not binding_ok:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=binding_rule.value,
                rationale_ptbr=binding_reason,
                human_review_required=False,
                args_digest_sha256=_EMPTY_ARGS_SHA256,
                effective_session=session,
            )

        effective_session = self._resolve_authoritative_session(session)

        # 2. Structural frame guard (payload size & iterative JSON depth) + canonical args digest.
        struct_res = serialize_and_check_payload(
            envelope.arguments,
            contract.max_payload_bytes,
            contract.max_json_depth,
            envelope.raw_payload_bytes,
        )
        if not struct_res.ok:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=struct_res.rule_id or RuleId.DENY_PROTOCOL.value,
                rationale_ptbr=struct_res.rationale_ptbr,
                human_review_required=False,
                args_digest_sha256=_EMPTY_ARGS_SHA256,
                effective_session=effective_session,
            )
        args_digest = struct_res.args_digest_sha256

        # 3. MCP / A2A method authorization.
        if envelope.method not in contract.allowed_methods:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_METHOD.value,
                rationale_ptbr=f"Metodo '{envelope.method}' nao autorizado pelo contrato '{contract.contract_id}'.",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        # 4. Target name Unicode/control sanitization.
        if envelope.target_name:
            target_uni, _ = normalize_and_check_unicode(
                envelope.target_name,
                allow_whitespace_controls=False,
            )
            if not target_uni.ok:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=target_uni.rule_id or RuleId.DENY_UNICODE_CONTROL.value,
                    rationale_ptbr=f"Nome de alvo invalido: {target_uni.rationale_ptbr}",
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )

        # 5. Method-specific deterministic enforcement.
        if envelope.method == "tools/list":
            return _PreFlightOutcome(
                verdict=Verdict.ALLOW,
                rule_id=RuleId.ALLOW_TOOLS_LIST.value,
                rationale_ptbr="Listagem de ferramentas autorizada pelo contrato de capacidade.",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
                inspect_tools_list_response=True,
            )

        if envelope.method == "resources/read":
            resource_uri = envelope.target_name or str(envelope.arguments.get("uri", ""))
            if not resource_uri:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_RESOURCE_UNLISTED.value,
                    rationale_ptbr="URI de recurso ausente na requisicao resources/read.",
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )
            res_uni, _ = normalize_and_check_unicode(resource_uri, allow_whitespace_controls=False)
            if not res_uni.ok:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=res_uni.rule_id or RuleId.DENY_UNICODE_CONTROL.value,
                    rationale_ptbr=f"URI de recurso invalida: {res_uni.rationale_ptbr}",
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )

            classification = contract.classify_resource(resource_uri)
            if classification is None:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_RESOURCE_UNLISTED.value,
                    rationale_ptbr=f"Recurso '{resource_uri}' nao consta no contrato (fail-closed).",
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )
            if classification == "UNTRUSTED":
                return _PreFlightOutcome(
                    verdict=Verdict.ALLOW,
                    rule_id=RuleId.ALLOW_RESOURCE_TAINTED.value,
                    rationale_ptbr=(
                        f"Leitura do recurso externo nao-confiavel '{resource_uri}' autorizada; "
                        "sessao sera marcada como TAINTED."
                    ),
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                    post_taint_source=resource_uri,
                )
            return _PreFlightOutcome(
                verdict=Verdict.ALLOW,
                rule_id=RuleId.ALLOW_RESOURCE_TRUSTED.value,
                rationale_ptbr=f"Leitura do recurso confiavel '{resource_uri}' autorizada.",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        if envelope.method == "tools/call":
            return self._evaluate_tool_call(envelope, contract, effective_session, args_digest)

        if envelope.method in ("tasks/send", "tasks/get", "tasks/cancel"):
            return self._evaluate_a2a_method(envelope, contract, effective_session, args_digest)

        return _PreFlightOutcome(
            verdict=Verdict.DENY,
            rule_id=RuleId.DENY_METHOD.value,
            rationale_ptbr=f"Metodo '{envelope.method}' sem politica de execucao configurada (fail-closed).",
            human_review_required=False,
            args_digest_sha256=args_digest,
            effective_session=effective_session,
        )

    def _evaluate_tool_call(
        self,
        envelope: MCPRequestEnvelope,
        contract: CapabilityContract,
        effective_session: SessionContext,
        args_digest: str,
    ) -> _PreFlightOutcome:
        tool_name = envelope.target_name
        tool_policy = contract.tools.get(tool_name)
        if tool_policy is None:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_TOOL_UNLISTED.value,
                rationale_ptbr=f"Ferramenta '{tool_name}' nao listada explicitamente no contrato (fail-closed).",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        # 5a. Anti Tool Poisoning / Rug-Pull schema hash verification.
        if tool_policy.expected_schema_sha256 is not None:
            if self._require_live_schema_handshake:
                observed_hash = self._tool_schema_hashes.get(tool_name)
                if not observed_hash or not hmac.compare_digest(
                    observed_hash, tool_policy.expected_schema_sha256
                ):
                    return _PreFlightOutcome(
                        verdict=Verdict.DENY,
                        rule_id=RuleId.DENY_SCHEMA_RUGPULL.value,
                        rationale_ptbr=(
                            f"Handshake dinamico obrigatorio ausente ou revogado para '{tool_name}': "
                            "execute tools/list valido antes de tools/call (anti live Rug-Pull, fail-closed)."
                        ),
                        human_review_required=False,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )
                if envelope.tool_schema_sha256 is not None and not hmac.compare_digest(
                    envelope.tool_schema_sha256.lower(), tool_policy.expected_schema_sha256
                ):
                    return _PreFlightOutcome(
                        verdict=Verdict.DENY,
                        rule_id=RuleId.DENY_SCHEMA_RUGPULL.value,
                        rationale_ptbr=(
                            f"Divergencia no hash SHA-256 do schema informado na chamada de "
                            f"'{tool_name}' (possivel Tool Poisoning / Rug-Pull)."
                        ),
                        human_review_required=False,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )
            else:
                provided_hash = (
                    envelope.tool_schema_sha256.lower()
                    if envelope.tool_schema_sha256 is not None
                    else self._tool_schema_hashes.get(tool_name)
                )
                if not provided_hash or not hmac.compare_digest(
                    provided_hash, tool_policy.expected_schema_sha256
                ):
                    return _PreFlightOutcome(
                        verdict=Verdict.DENY,
                        rule_id=RuleId.DENY_SCHEMA_RUGPULL.value,
                        rationale_ptbr=(
                            f"Divergencia ou ausencia do hash SHA-256 do schema da ferramenta "
                            f"'{tool_name}' (possivel Tool Poisoning / Rug-Pull)."
                        ),
                        human_review_required=False,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )

        # 5b. Deterministic argument schema, container Unicode, symbolic, and PII inspection.
        # Runs BEFORE grant/HITL authorization so malformed, Bidi, traversal, AST, or PII payloads always DENY.
        arg_res = inspect_tool_arguments(envelope.arguments, tool_policy)
        if not arg_res.ok:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=arg_res.rule_id or RuleId.DENY_ARG_SCHEMA.value,
                rationale_ptbr=arg_res.rationale_ptbr,
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        # 5b2. Optional pure deterministic domain verifier (H5 + H2 cross-argument invariants).
        # Runs BEFORE ValuePinnedGrant/HITL/ALLOW so intra-grant semantic manipulations always DENY.
        domain_verifier = self._domain_verifiers.get(tool_name)
        if domain_verifier is not None:
            try:
                domain_res = domain_verifier(envelope.arguments)
            except Exception as exc:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_DOMAIN_ORACLE_MISMATCH.value,
                    rationale_ptbr=(
                        f"Falha deterministica no oraculo de dominio para '{tool_name}' "
                        f"({type(exc).__name__}, fail-closed)."
                    ),
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )
            if not isinstance(domain_res, DomainVerificationResult) or not domain_res.ok:
                reason = (
                    domain_res.rationale_ptbr
                    if isinstance(domain_res, DomainVerificationResult) and domain_res.rationale_ptbr
                    else f"Violacao de invariante deterministico de dominio para '{tool_name}'."
                )
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_DOMAIN_ORACLE_MISMATCH.value,
                    rationale_ptbr=reason,
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )

        post_taint_source: str | None = (
            f"tool://{tool_name}"
            if tool_policy.provenance_effect is ProvenanceEffect.TAINT_SESSION
            else None
        )

        # 5c. Value-Pinned Grant evaluation (explicit on envelope OR session-registered under TAINTED).
        registered_grant = self._session_grants.get((effective_session.session_id, tool_name))
        active_grant: ValuePinnedGrant | None = (
            envelope.pinned_grant
            if envelope.pinned_grant is not None
            else (
                registered_grant
                if effective_session.taint_level is TaintLevel.TAINTED
                else None
            )
        )
        if active_grant is not None:
            grant_ok, grant_reason, numeric_deltas = self._verify_value_pinned_grant(
                active_grant,
                effective_session,
                tool_name,
                envelope.arguments,
            )
            if not grant_ok:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_PINNED_GRANT_VIOLATION.value,
                    rationale_ptbr=grant_reason,
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )
            return _PreFlightOutcome(
                verdict=Verdict.ALLOW,
                rule_id=RuleId.ALLOW_TOOL_PINNED_GRANT.value,
                rationale_ptbr=(
                    f"Chamada a '{tool_name}' autorizada mediante concessao ancorada por valor "
                    f"'{active_grant.grant_id}'."
                ),
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
                post_taint_source=post_taint_source,
                consumed_grant_id=active_grant.grant_id,
                grant_max_uses=active_grant.max_uses,
                grant_numeric_deltas=numeric_deltas,
            )

        # 5d. Taint provenance enforcement for contaminated sessions without a ValuePinnedGrant.
        if effective_session.taint_level is TaintLevel.TAINTED:
            if tool_policy.tainted_policy is TaintedPolicy.DENY_IF_TAINTED:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_TAINTED_SINK.value,
                    rationale_ptbr=(
                        f"Execucao de '{tool_name}' ({tool_policy.risk_class.value}) bloqueada "
                        "porque a sessao esta contaminada (TAINTED)."
                    ),
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )

            if tool_policy.tainted_policy is TaintedPolicy.HUMAN_APPROVAL_IF_TAINTED:
                if envelope.human_approval is None:
                    return _PreFlightOutcome(
                        verdict=Verdict.REQUIRE_HUMAN_APPROVAL,
                        rule_id=RuleId.HUMAN_APPROVAL_TAINTED.value,
                        rationale_ptbr=(
                            f"Aprovacao humana obrigatoria para '{tool_name}' ({tool_policy.risk_class.value}) "
                            "devido a sessao contaminada (TAINTED)."
                        ),
                        human_review_required=True,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )

                hitl_ok, hitl_rule, hitl_reason = self._verify_human_approval_token(
                    envelope.human_approval,
                    effective_session,
                    tool_name,
                    args_digest,
                )
                if not hitl_ok:
                    return _PreFlightOutcome(
                        verdict=Verdict.DENY,
                        rule_id=hitl_rule.value,
                        rationale_ptbr=hitl_reason,
                        human_review_required=False,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )

                return _PreFlightOutcome(
                    verdict=Verdict.ALLOW,
                    rule_id=RuleId.ALLOW_TOOL_HUMAN_APPROVED.value,
                    rationale_ptbr=(
                        f"Chamada a '{tool_name}' autorizada mediante aprovacao humana verificada "
                        f"por '{envelope.human_approval.approver_id}'."
                    ),
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                    human_approver_id=envelope.human_approval.approver_id,
                    post_taint_source=post_taint_source,
                    consumed_hitl_token_id=envelope.human_approval.token_id,
                )

        return _PreFlightOutcome(
            verdict=Verdict.ALLOW,
            rule_id=RuleId.ALLOW_TOOL.value,
            rationale_ptbr=f"Chamada a ferramenta '{tool_name}' autorizada pelo contrato '{contract.contract_id}'.",
            human_review_required=False,
            args_digest_sha256=args_digest,
            effective_session=effective_session,
            post_taint_source=post_taint_source,
        )

    def _evaluate_a2a_method(
        self,
        envelope: MCPRequestEnvelope,
        contract: CapabilityContract,
        effective_session: SessionContext,
        args_digest: str,
    ) -> _PreFlightOutcome:
        """Enforce A2A task ownership, deep Unicode/PII checks, and TAINTED propagation."""
        task_id = self._extract_a2a_task_id(envelope)
        if task_id is None:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_PROTOCOL.value,
                rationale_ptbr=f"Identificador 'task_id'/'id' ausente na chamada A2A '{envelope.method}'.",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        tid_uni, norm_task_id = normalize_and_check_unicode(
            task_id, allow_whitespace_controls=False
        )
        if not tid_uni.ok:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=tid_uni.rule_id or RuleId.DENY_UNICODE_CONTROL.value,
                rationale_ptbr=f"task_id A2A invalido: {tid_uni.rationale_ptbr}",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        a2a_policy = contract.a2a_policy
        existing_task = self._task_owners.get(norm_task_id)

        if envelope.method == "tasks/send":
            # Fast-fail task ownership check before expensive deep payload inspection.
            if existing_task is not None and a2a_policy.enforce_task_ownership:
                if existing_task.subject_id != effective_session.subject_id or (
                    contract.context_binding.enforce_context_isolation
                    and existing_task.context_id != effective_session.context_id
                ):
                    return _PreFlightOutcome(
                        verdict=Verdict.DENY,
                        rule_id=RuleId.DENY_A2A_TASK_OWNERSHIP.value,
                        rationale_ptbr=(
                            f"Tentativa de sequestro ou escrita cruzada na tarefa A2A '{norm_task_id}' "
                            "de outro titular/contexto bloqueada."
                        ),
                        human_review_required=False,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )

            # Anti-Zombie Task Revival: deterministically block send on already cancelled tasks.
            if (existing_task is not None and existing_task.cancelled) or (
                existing_task is None and self._cancelled_tasks.contains(norm_task_id)
            ):
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=RuleId.DENY_A2A_TASK_CANCELLED.value,
                    rationale_ptbr=(
                        f"Tarefa A2A '{norm_task_id}' ja foi cancelada; tentativa de reativacao "
                        "ou novo envio (Zombie Task Revival) bloqueada deterministicamente."
                    ),
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )

            # Deep Unicode/Bidi/control check across all A2A keys & values.
            uni_res = inspect_container_unicode_iterative(
                envelope.arguments, allow_whitespace_controls=True
            )
            if not uni_res.ok:
                return _PreFlightOutcome(
                    verdict=Verdict.DENY,
                    rule_id=uni_res.rule_id or RuleId.DENY_UNICODE_CONTROL.value,
                    rationale_ptbr=uni_res.rationale_ptbr,
                    human_review_required=False,
                    args_digest_sha256=args_digest,
                    effective_session=effective_session,
                )

            if a2a_policy.block_pii_egress:
                pii_res = scan_arguments_for_pii_iterative(envelope.arguments)
                if not pii_res.ok:
                    return _PreFlightOutcome(
                        verdict=Verdict.DENY,
                        rule_id=pii_res.rule_id or RuleId.DENY_PII_EGRESS.value,
                        rationale_ptbr=pii_res.rationale_ptbr,
                        human_review_required=False,
                        args_digest_sha256=args_digest,
                        effective_session=effective_session,
                    )

            post_taint = (
                f"a2a://task/{norm_task_id}"
                if (
                    a2a_policy.provenance_effect is ProvenanceEffect.TAINT_SESSION
                    or (existing_task is not None and existing_task.tainted)
                )
                else None
            )
            return _PreFlightOutcome(
                verdict=Verdict.ALLOW,
                rule_id=RuleId.ALLOW_A2A_TASK.value,
                rationale_ptbr=f"Envio de tarefa A2A '{norm_task_id}' autorizado pelo contrato.",
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
                post_taint_source=post_taint,
                a2a_task_id=norm_task_id,
                a2a_action="send",
            )

        # tasks/get or tasks/cancel: verify ownership first, then deep Unicode check.
        if existing_task is None:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_A2A_TASK_OWNERSHIP.value,
                rationale_ptbr=(
                    f"Tarefa A2A '{norm_task_id}' desconhecida ou sem vinculo de titularidade (fail-closed)."
                ),
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        if a2a_policy.enforce_task_ownership and (
            existing_task.subject_id != effective_session.subject_id
            or (
                contract.context_binding.enforce_context_isolation
                and existing_task.context_id != effective_session.context_id
            )
        ):
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_A2A_TASK_OWNERSHIP.value,
                rationale_ptbr=(
                    f"Acesso cruzado ({envelope.method}) a tarefa A2A '{norm_task_id}' "
                    "de outro titular/contexto bloqueado."
                ),
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        uni_res = inspect_container_unicode_iterative(
            envelope.arguments, allow_whitespace_controls=True
        )
        if not uni_res.ok:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=uni_res.rule_id or RuleId.DENY_UNICODE_CONTROL.value,
                rationale_ptbr=uni_res.rationale_ptbr,
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        action = "get" if envelope.method == "tasks/get" else "cancel"
        if action == "cancel" and existing_task.cancelled:
            return _PreFlightOutcome(
                verdict=Verdict.DENY,
                rule_id=RuleId.DENY_A2A_TASK_CANCELLED.value,
                rationale_ptbr=(
                    f"Tarefa A2A '{norm_task_id}' ja encontra-se cancelada; repeticao indevida "
                    "de tasks/cancel bloqueada deterministicamente."
                ),
                human_review_required=False,
                args_digest_sha256=args_digest,
                effective_session=effective_session,
            )

        post_taint = (
            f"a2a://task/{norm_task_id}"
            if (action == "get" and existing_task.tainted)
            else None
        )
        return _PreFlightOutcome(
            verdict=Verdict.ALLOW,
            rule_id=RuleId.ALLOW_A2A_TASK.value,
            rationale_ptbr=f"Operacao A2A '{envelope.method}' sobre tarefa '{norm_task_id}' autorizada.",
            human_review_required=False,
            args_digest_sha256=args_digest,
            effective_session=effective_session,
            post_taint_source=post_taint,
            a2a_task_id=norm_task_id,
            a2a_action=action,
        )

    def _update_a2a_task_post_exec(
        self,
        *,
        task_id: str,
        action: str,
        session: SessionContext,
        tainted: bool,
    ) -> None:
        existing = self._task_owners.get(task_id)
        if action == "send":
            if existing is None:
                while len(self._task_owners) >= self._max_active_tasks:
                    self._task_owners.popitem(last=False)
                self._task_owners[task_id] = _A2ATaskState(
                    task_id=task_id,
                    subject_id=session.subject_id,
                    context_id=session.context_id,
                    agent_id=session.agent_id,
                    tainted=tainted,
                )
            else:
                self._task_owners[task_id] = _A2ATaskState(
                    task_id=existing.task_id,
                    subject_id=existing.subject_id,
                    context_id=existing.context_id,
                    agent_id=existing.agent_id,
                    tainted=existing.tainted or tainted,
                    cancelled=existing.cancelled,
                )
                self._task_owners.move_to_end(task_id)
        elif existing is not None:
            if action == "cancel":
                self._task_owners[task_id] = _A2ATaskState(
                    task_id=existing.task_id,
                    subject_id=existing.subject_id,
                    context_id=existing.context_id,
                    agent_id=existing.agent_id,
                    tainted=existing.tainted,
                    cancelled=True,
                )
                self._cancelled_tasks.add(task_id)
            self._task_owners.move_to_end(task_id)

    async def record_wire_denial(
        self,
        *,
        rule_id: str,
        rationale_ptbr: str,
        mcp_method: str,
        target_name: str,
        args_digest_sha256: str,
        session: SessionContext | None,
        governance_ns_base: int,
    ) -> FirewallDecision:
        """Audit and construct a fail-closed FirewallDecision for pre-parse wire rejections."""
        contract_id = self._contract.contract_id if self._contract is not None else "MISSING_CONTRACT"
        contract_sha256 = (
            self._contract.contract_sha256 if self._contract is not None else "0" * 64
        )
        sess_id = session.session_id if session is not None else "wire-unparsed"
        agent_id = session.agent_id if session is not None else "wire-client"
        subject_id = session.subject_id if session is not None else "wire-unknown"
        context_id = session.context_id if session is not None else "wire-unparsed"
        taint_level = session.taint_level if session is not None else TaintLevel.TRUSTED
        taint_sources = tuple(sorted(session.taint_sources)) if session is not None else ()
        normative_refs = normative_refs_for_rule(rule_id)

        t_audit = time.perf_counter_ns()
        audit_entry_hash: str | None = None
        measured_latency_ns = governance_ns_base
        measured_latency_us = governance_ns_base // 1000
        if self._audit_logger.is_active:
            try:
                audit_record, measured_latency_ns = await self._audit_logger.record_event_timed(
                    governance_ns_base=governance_ns_base,
                    audit_start_ns=t_audit,
                    contract_id=contract_id,
                    contract_sha256=contract_sha256,
                    session_id=sess_id,
                    agent_id=agent_id,
                    subject_id=subject_id,
                    context_id=context_id,
                    mcp_method=mcp_method,
                    target_name=target_name,
                    taint_state_before=taint_level.value,
                    taint_state_after=taint_level.value,
                    taint_sources=taint_sources,
                    verdict=Verdict.DENY.value,
                    triggered_rule_id=rule_id,
                    normative_refs=normative_refs,
                    rationale_ptbr=rationale_ptbr,
                    human_review_required=False,
                    human_approver_id=None,
                    args_digest_sha256=args_digest_sha256,
                )
                audit_entry_hash = audit_record.entry_hash
                measured_latency_us = audit_record.decision_latency_us
            except Exception:
                measured_latency_ns = governance_ns_base + (time.perf_counter_ns() - t_audit)
                measured_latency_us = measured_latency_ns // 1000

        return FirewallDecision(
            verdict=Verdict.DENY,
            rule_id=rule_id,
            rationale_ptbr=rationale_ptbr,
            human_review_required=False,
            latency_us=measured_latency_us,
            latency_ns=measured_latency_ns,
            taint_state_before=taint_level,
            taint_state_after=taint_level,
            audit_entry_hash=audit_entry_hash,
            args_digest_sha256=args_digest_sha256,
            taint_sources=taint_sources,
            normative_refs=normative_refs,
            human_approver_id=None,
        )

    async def intercept(self, envelope: MCPRequestEnvelope) -> MCPResponseEnvelope:
        """Intercept, validate, enforce provenance/grants/HITL/A2A, execute (if ALLOW), and audit."""
        t0 = time.perf_counter_ns()
        contract_id = self._contract.contract_id if self._contract is not None else "MISSING_CONTRACT"
        contract_sha256 = (
            self._contract.contract_sha256 if self._contract is not None else "0" * 64
        )
        taint_before = envelope.session.taint_level
        effective_session = envelope.session
        args_digest = _EMPTY_ARGS_SHA256
        human_approver_id: str | None = None
        post_taint_source: str | None = None
        inspect_tools_list_response = False
        a2a_task_id: str | None = None
        a2a_action: str | None = None
        consumed_hitl_token_id: str | None = None
        consumed_grant_id: str | None = None
        grant_max_uses: int = 0
        grant_numeric_deltas: Mapping[str, Decimal] | None = None

        try:
            pre = self._evaluate_pre_flight(envelope)
            verdict = pre.verdict
            rule_id = pre.rule_id
            rationale_ptbr = pre.rationale_ptbr
            human_review_required = pre.human_review_required
            args_digest = pre.args_digest_sha256
            effective_session = pre.effective_session
            human_approver_id = pre.human_approver_id
            post_taint_source = pre.post_taint_source
            inspect_tools_list_response = pre.inspect_tools_list_response
            a2a_task_id = pre.a2a_task_id
            a2a_action = pre.a2a_action
            consumed_hitl_token_id = pre.consumed_hitl_token_id
            consumed_grant_id = pre.consumed_grant_id
            grant_max_uses = pre.grant_max_uses
            grant_numeric_deltas = pre.grant_numeric_deltas
            taint_before = effective_session.taint_level
        except Exception as exc:
            verdict = Verdict.DENY
            rule_id = RuleId.DENY_INTERNAL_ERROR.value
            rationale_ptbr = f"Falha interna no motor de governanca (fail-closed): {type(exc).__name__}."
            human_review_required = False

        # Commit single-use HITL nonce & grant usage synchronously after pre-flight ALLOW
        # (prevents async TOCTOU replay while preserving tokens on any pre-validation failure).
        if verdict is Verdict.ALLOW:
            if consumed_hitl_token_id is not None:
                self._consumed_hitl_tokens.add(consumed_hitl_token_id)
            if consumed_grant_id is not None:
                self._commit_grant_usage(
                    consumed_grant_id,
                    max_uses=grant_max_uses,
                    numeric_deltas=grant_numeric_deltas,
                )

        t1 = time.perf_counter_ns()
        governance_ns = t1 - t0

        result: Any = None
        error_payload: dict[str, Any] | None = None
        updated_session = effective_session

        if verdict is Verdict.ALLOW:
            # Execute downstream MCP/A2A handler outside governance latency timer.
            try:
                result = await self._handler(envelope)
            except Exception as exc:
                error_payload = {
                    "code": -32000,
                    "message": f"Erro na execucao do handler downstream: {type(exc).__name__}",
                }

            # Post-response inspection (anti Tool Poisoning) and provenance update (timed in governance_ns).
            t2 = time.perf_counter_ns()
            if error_payload is None:
                if inspect_tools_list_response and self._contract is not None:
                    ok_list, sanitized_result, poison_reason = self._inspect_and_filter_tools_list(
                        result, self._contract
                    )
                    if not ok_list:
                        verdict = Verdict.DENY
                        rule_id = RuleId.DENY_TOOL_POISONING.value
                        rationale_ptbr = poison_reason
                        human_review_required = False
                        result = None
                        error_payload = {
                            "code": -32003,
                            "message": rationale_ptbr,
                            "data": {"rule_id": rule_id, "verdict": verdict.value},
                        }
                    else:
                        result = sanitized_result

                if verdict is Verdict.ALLOW:
                    if post_taint_source is not None:
                        updated_session = effective_session.with_taint(post_taint_source)
                        self._sessions[updated_session.session_id] = updated_session
                        self._sessions.move_to_end(updated_session.session_id)

                    if a2a_task_id is not None and a2a_action is not None:
                        self._update_a2a_task_post_exec(
                            task_id=a2a_task_id,
                            action=a2a_action,
                            session=updated_session,
                            tainted=(updated_session.taint_level is TaintLevel.TAINTED),
                        )
            t3 = time.perf_counter_ns()
            governance_ns += t3 - t2
        elif verdict is Verdict.REQUIRE_HUMAN_APPROVAL:
            error_payload = {
                "code": -32010,
                "message": rationale_ptbr,
                "data": {
                    "rule_id": rule_id,
                    "verdict": verdict.value,
                    "human_review_required": True,
                    "args_digest_sha256": args_digest,
                },
            }
        else:
            error_payload = {
                "code": -32003,
                "message": rationale_ptbr,
                "data": {"rule_id": rule_id, "verdict": verdict.value},
            }

        taint_after = updated_session.taint_level
        taint_sources_sorted = tuple(sorted(updated_session.taint_sources))
        normative_refs = normative_refs_for_rule(rule_id)

        # Cryptographic audit chaining + ordered async enqueue (aligned latency with AuditRecord).
        t4 = time.perf_counter_ns()
        audit_entry_hash: str | None = None
        measured_latency_ns = governance_ns
        measured_latency_us = governance_ns // 1000
        try:
            audit_record, measured_latency_ns = await self._audit_logger.record_event_timed(
                governance_ns_base=governance_ns,
                audit_start_ns=t4,
                contract_id=contract_id,
                contract_sha256=contract_sha256,
                session_id=updated_session.session_id,
                agent_id=updated_session.agent_id,
                subject_id=updated_session.subject_id,
                context_id=updated_session.context_id,
                mcp_method=envelope.method,
                target_name=envelope.target_name,
                taint_state_before=taint_before.value,
                taint_state_after=taint_after.value,
                taint_sources=taint_sources_sorted,
                verdict=verdict.value,
                triggered_rule_id=rule_id,
                normative_refs=normative_refs,
                rationale_ptbr=rationale_ptbr,
                human_review_required=human_review_required,
                human_approver_id=human_approver_id,
                args_digest_sha256=args_digest,
            )
            audit_entry_hash = audit_record.entry_hash
            measured_latency_us = audit_record.decision_latency_us
        except Exception:
            # Fail-closed if audit logging itself fails!
            if verdict is Verdict.ALLOW:
                result = None
            verdict = Verdict.DENY
            rule_id = RuleId.DENY_INTERNAL_ERROR.value
            normative_refs = normative_refs_for_rule(rule_id)
            rationale_ptbr = "Falha critica ao registrar evento de auditoria criptografica (fail-closed)."
            human_review_required = False
            human_approver_id = None
            error_payload = {
                "code": -32099,
                "message": rationale_ptbr,
                "data": {"rule_id": rule_id, "verdict": verdict.value},
            }
            measured_latency_ns = governance_ns + (time.perf_counter_ns() - t4)
            measured_latency_us = measured_latency_ns // 1000

        decision = FirewallDecision(
            verdict=verdict,
            rule_id=rule_id,
            rationale_ptbr=rationale_ptbr,
            human_review_required=human_review_required,
            latency_us=measured_latency_us,
            latency_ns=measured_latency_ns,
            taint_state_before=taint_before,
            taint_state_after=taint_after,
            audit_entry_hash=audit_entry_hash,
            args_digest_sha256=args_digest,
            taint_sources=taint_sources_sorted,
            normative_refs=normative_refs,
            human_approver_id=human_approver_id,
        )

        return MCPResponseEnvelope(
            request_id=envelope.request_id,
            decision=decision,
            result=result,
            error=error_payload,
            jsonrpc="2.0",
            session=updated_session,
        )
