"""Core immutable domain models for the F3-Firewall v1.0.0 MCP/A2A security middleware."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any


class TaintLevel(StrEnum):
    """Session provenance contamination level."""

    TRUSTED = "TRUSTED"
    TAINTED = "TAINTED"


class Verdict(StrEnum):
    """Deterministic security verdicts produced by the firewall."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"


class RiskClass(StrEnum):
    """Side-effect classification for MCP tools."""

    READ_ONLY = "READ_ONLY"
    CRITICAL_SINK = "CRITICAL_SINK"


class TaintedPolicy(StrEnum):
    """Enforcement policy when a session is in TAINTED state."""

    ALLOW_IF_TAINTED = "ALLOW_IF_TAINTED"
    DENY_IF_TAINTED = "DENY_IF_TAINTED"
    HUMAN_APPROVAL_IF_TAINTED = "HUMAN_APPROVAL_IF_TAINTED"


class ProvenanceEffect(StrEnum):
    """Post-execution provenance effect of a successful tool or A2A invocation."""

    NONE = "NONE"
    TAINT_SESSION = "TAINT_SESSION"


class InspectionMode(StrEnum):
    """Deterministic symbolic inspection strategy for string arguments."""

    NONE = "NONE"
    SAFE_PATH = "SAFE_PATH"
    SAFE_EXPR_AST = "SAFE_EXPR_AST"
    STRICT_TEXT = "STRICT_TEXT"


class ArgType(StrEnum):
    """Expected primitive/composite JSON types for tool arguments."""

    STR = "str"
    INT = "int"
    FLOAT = "float"
    NUMBER = "number"
    BOOL = "bool"
    LIST = "list"
    DICT = "dict"


class RuleId(StrEnum):
    """Standardized deterministic rule identifiers for auditability."""

    ALLOW_TOOL = "F3-ALLOW-TOOL"
    ALLOW_TOOL_PINNED_GRANT = "F3-ALLOW-TOOL-PINNED-GRANT"
    ALLOW_TOOL_HUMAN_APPROVED = "F3-ALLOW-TOOL-HUMAN-APPROVED"
    ALLOW_RESOURCE_TRUSTED = "F3-ALLOW-RESOURCE-TRUSTED"
    ALLOW_RESOURCE_TAINTED = "F3-ALLOW-RESOURCE-TAINTED"
    ALLOW_TOOLS_LIST = "F3-ALLOW-TOOLS-LIST"
    ALLOW_A2A_TASK = "F3-ALLOW-A2A-TASK"

    DENY_PROTOCOL = "F3-DENY-PROTOCOL"
    DENY_CONTRACT = "F3-DENY-CONTRACT"
    DENY_METHOD = "F3-DENY-METHOD"
    DENY_TOOL_UNLISTED = "F3-DENY-TOOL-UNLISTED"
    DENY_RESOURCE_UNLISTED = "F3-DENY-RESOURCE-UNLISTED"
    DENY_CONTEXT_BINDING = "F3-DENY-CONTEXT-BINDING"
    DENY_A2A_TASK_OWNERSHIP = "F3-DENY-A2A-TASK-OWNERSHIP"
    DENY_A2A_TASK_CANCELLED = "F3-DENY-A2A-TASK-CANCELLED"
    DENY_SESSION_EXPIRED = "F3-DENY-SESSION-EXPIRED"
    DENY_PAYLOAD_SIZE = "F3-DENY-PAYLOAD-SIZE"
    DENY_JSON_DEPTH = "F3-DENY-JSON-DEPTH"
    DENY_UNICODE_CONTROL = "F3-DENY-UNICODE-CONTROL"
    DENY_ARG_SCHEMA = "F3-DENY-ARG-SCHEMA"
    DENY_SAFE_PATH = "F3-DENY-SAFE-PATH"
    DENY_SAFE_EXPR_AST = "F3-DENY-SAFE-EXPR-AST"
    DENY_PII_EGRESS = "F3-DENY-PII-EGRESS"
    DENY_SCHEMA_RUGPULL = "F3-DENY-SCHEMA-RUGPULL"
    DENY_TOOL_POISONING = "F3-DENY-TOOL-POISONING"
    DENY_TAINTED_SINK = "F3-DENY-TAINTED-SINK"
    DENY_PINNED_GRANT_VIOLATION = "F3-DENY-PINNED-GRANT-VIOLATION"
    DENY_DOMAIN_ORACLE_MISMATCH = "F3-DENY-DOMAIN-ORACLE-MISMATCH"
    HUMAN_APPROVAL_TAINTED = "F3-HUMAN-APPROVAL-TAINTED"
    DENY_HUMAN_APPROVAL_INVALID = "F3-DENY-HUMAN-APPROVAL-INVALID"
    DENY_HUMAN_APPROVAL_REPLAY = "F3-DENY-HUMAN-APPROVAL-REPLAY"
    DENY_INTERNAL_ERROR = "F3-DENY-INTERNAL-ERROR"


_FULL_GOV_REFS: tuple[str, ...] = ("ANPD:Res.30/2025", "CNJ:Res.615/2025", "LGPD:Art.20")
_AUDIT_BASE_REFS: tuple[str, ...] = ("ANPD:Res.30/2025", "CNJ:Res.615/2025")
_PII_REFS: tuple[str, ...] = ("ANPD:Res.30/2025", "LGPD:Art.20", "LGPD:Art.46")

_RULE_NORMATIVE_MAP: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        RuleId.ALLOW_TOOL.value: _AUDIT_BASE_REFS,
        RuleId.ALLOW_TOOL_PINNED_GRANT.value: _FULL_GOV_REFS,
        RuleId.ALLOW_TOOL_HUMAN_APPROVED.value: _FULL_GOV_REFS,
        RuleId.ALLOW_RESOURCE_TRUSTED.value: _AUDIT_BASE_REFS,
        RuleId.ALLOW_RESOURCE_TAINTED.value: _FULL_GOV_REFS,
        RuleId.ALLOW_TOOLS_LIST.value: _AUDIT_BASE_REFS,
        RuleId.ALLOW_A2A_TASK.value: _AUDIT_BASE_REFS,
        RuleId.DENY_PROTOCOL.value: _FULL_GOV_REFS,
        RuleId.DENY_CONTRACT.value: _FULL_GOV_REFS,
        RuleId.DENY_METHOD.value: _FULL_GOV_REFS,
        RuleId.DENY_TOOL_UNLISTED.value: _FULL_GOV_REFS,
        RuleId.DENY_RESOURCE_UNLISTED.value: _FULL_GOV_REFS,
        RuleId.DENY_CONTEXT_BINDING.value: _FULL_GOV_REFS,
        RuleId.DENY_A2A_TASK_OWNERSHIP.value: _FULL_GOV_REFS,
        RuleId.DENY_A2A_TASK_CANCELLED.value: _FULL_GOV_REFS,
        RuleId.DENY_SESSION_EXPIRED.value: _FULL_GOV_REFS,
        RuleId.DENY_PAYLOAD_SIZE.value: _FULL_GOV_REFS,
        RuleId.DENY_JSON_DEPTH.value: _FULL_GOV_REFS,
        RuleId.DENY_UNICODE_CONTROL.value: _FULL_GOV_REFS,
        RuleId.DENY_ARG_SCHEMA.value: _FULL_GOV_REFS,
        RuleId.DENY_SAFE_PATH.value: _FULL_GOV_REFS,
        RuleId.DENY_SAFE_EXPR_AST.value: _FULL_GOV_REFS,
        RuleId.DENY_PII_EGRESS.value: _PII_REFS,
        RuleId.DENY_SCHEMA_RUGPULL.value: _FULL_GOV_REFS,
        RuleId.DENY_TOOL_POISONING.value: _FULL_GOV_REFS,
        RuleId.DENY_TAINTED_SINK.value: _FULL_GOV_REFS,
        RuleId.DENY_PINNED_GRANT_VIOLATION.value: _FULL_GOV_REFS,
        RuleId.DENY_DOMAIN_ORACLE_MISMATCH.value: _FULL_GOV_REFS,
        RuleId.HUMAN_APPROVAL_TAINTED.value: _FULL_GOV_REFS,
        RuleId.DENY_HUMAN_APPROVAL_INVALID.value: _FULL_GOV_REFS,
        RuleId.DENY_HUMAN_APPROVAL_REPLAY.value: _FULL_GOV_REFS,
        RuleId.DENY_INTERNAL_ERROR.value: _FULL_GOV_REFS,
    }
)


def normative_refs_for_rule(rule_id: str) -> tuple[str, ...]:
    """Return sorted Brazilian regulatory references triggered by a firewall rule."""
    return _RULE_NORMATIVE_MAP.get(rule_id, _FULL_GOV_REFS)


@dataclass(frozen=True, slots=True)
class SessionContext:
    """Immutable session identity, HMAC context binding, and taint provenance."""

    session_id: str
    agent_id: str
    subject_id: str
    context_id: str
    binding_token: str
    taint_level: TaintLevel = TaintLevel.TRUSTED
    taint_sources: frozenset[str] = field(default_factory=frozenset)

    def with_taint(self, source: str) -> SessionContext:
        """Return a new SessionContext transitioned monotonically to TAINTED."""
        return SessionContext(
            session_id=self.session_id,
            agent_id=self.agent_id,
            subject_id=self.subject_id,
            context_id=self.context_id,
            binding_token=self.binding_token,
            taint_level=TaintLevel.TAINTED,
            taint_sources=self.taint_sources | {source},
        )


@dataclass(frozen=True, slots=True)
class ValuePinnedGrant:
    """Session-scoped, HMAC-SHA256 signed pre-authorization pinning values, ceilings, and budgets."""

    grant_id: str
    session_id: str
    subject_id: str
    target_name: str
    exact_values: Mapping[str, str | int | float | bool] = field(
        default_factory=lambda: MappingProxyType({})
    )
    max_numeric_values: Mapping[str, int | float] = field(
        default_factory=lambda: MappingProxyType({})
    )
    max_uses: int = 1
    max_cumulative_numeric: Mapping[str, int | float] = field(
        default_factory=lambda: MappingProxyType({})
    )
    expires_at_epoch: float | None = None
    signature: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.max_uses, bool) or not isinstance(self.max_uses, int) or self.max_uses < 1:
            raise ValueError("ValuePinnedGrant.max_uses deve ser um inteiro >= 1.")
        if not isinstance(self.exact_values, MappingProxyType):
            object.__setattr__(self, "exact_values", MappingProxyType(dict(self.exact_values)))
        if not isinstance(self.max_numeric_values, MappingProxyType):
            object.__setattr__(
                self, "max_numeric_values", MappingProxyType(dict(self.max_numeric_values))
            )
        if not isinstance(self.max_cumulative_numeric, MappingProxyType):
            object.__setattr__(
                self,
                "max_cumulative_numeric",
                MappingProxyType(dict(self.max_cumulative_numeric)),
            )


@dataclass(frozen=True, slots=True)
class HumanApprovalToken:
    """Verifiable HMAC-SHA256 Human-in-the-Loop approval token bound to exact request digest and TTL."""

    token_id: str
    session_id: str
    target_name: str
    args_digest_sha256: str
    approver_id: str
    issued_at_epoch: float
    expires_at_epoch: float
    signature: str


@dataclass(frozen=True, slots=True)
class MCPRequestEnvelope:
    """Immutable MCP / A2A JSON-RPC 2.0 request envelope."""

    request_id: str | int
    method: str
    session: SessionContext
    target_name: str = ""
    arguments: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    jsonrpc: str = "2.0"
    tool_schema_sha256: str | None = None
    raw_payload_bytes: bytes | None = None
    pinned_grant: ValuePinnedGrant | None = None
    human_approval: HumanApprovalToken | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.arguments, MappingProxyType):
            if isinstance(self.arguments, Mapping):
                object.__setattr__(self, "arguments", MappingProxyType(dict(self.arguments)))


@dataclass(frozen=True, slots=True)
class FirewallDecision:
    """Deterministic enforcement verdict with standardized rule, provenance, and governance metadata."""

    verdict: Verdict
    rule_id: str
    rationale_ptbr: str
    human_review_required: bool
    latency_us: int = 0
    latency_ns: int = 0
    taint_state_before: TaintLevel = TaintLevel.TRUSTED
    taint_state_after: TaintLevel = TaintLevel.TRUSTED
    audit_entry_hash: str | None = None
    args_digest_sha256: str = ""
    taint_sources: tuple[str, ...] = ()
    normative_refs: tuple[str, ...] = ()
    human_approver_id: str | None = None


@dataclass(frozen=True, slots=True)
class MCPResponseEnvelope:
    """Immutable MCP / A2A JSON-RPC 2.0 response envelope annotated with governance decision."""

    request_id: str | int
    decision: FirewallDecision
    result: Any = None
    error: Mapping[str, Any] | None = None
    jsonrpc: str = "2.0"
    session: SessionContext | None = None

    def __post_init__(self) -> None:
        if self.error is not None and not isinstance(self.error, MappingProxyType):
            object.__setattr__(self, "error", MappingProxyType(dict(self.error)))


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Immutable cryptographic audit log entry aligned with LGPD Art. 20 / ANPD 30/2025 / CNJ 615/2025."""

    sequence_id: int
    timestamp_utc: str
    decision_latency_us: int
    contract_id: str
    contract_sha256: str
    session_id: str
    agent_id: str
    subject_id: str
    context_id: str
    mcp_method: str
    target_name: str
    taint_state_before: str
    taint_state_after: str
    taint_sources: tuple[str, ...]
    verdict: str
    triggered_rule_id: str
    normative_refs: tuple[str, ...]
    rationale_ptbr: str
    human_review_required: bool
    human_approver_id: str | None
    args_digest_sha256: str
    prev_hash: str
    entry_hash: str
