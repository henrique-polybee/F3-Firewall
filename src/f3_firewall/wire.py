"""Wire-to-wire JSON-RPC 2.0 adapter (UTF-8 bytes -> UTF-8 bytes) for MCP and A2A (v0.3)."""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from f3_firewall.interceptor import F3FirewallInterceptor
from f3_firewall.models import (
    FirewallDecision,
    HumanApprovalToken,
    MCPRequestEnvelope,
    RuleId,
    SessionContext,
    TaintLevel,
    ValuePinnedGrant,
    Verdict,
)

_A2A_METHODS: frozenset[str] = frozenset({"tasks/send", "tasks/get", "tasks/cancel"})
_EMPTY_DIGEST: str = hashlib.sha256(b"").hexdigest()


@dataclass(frozen=True, slots=True)
class WireExchangeResult:
    """Immutable result of a single wire-to-wire JSON-RPC 2.0 frame exchange."""

    response_bytes: bytes
    decision: FirewallDecision
    wire_total_latency_ns: int
    request_bytes_len: int
    response_bytes_len: int
    request_id: str | int | None = None
    session: SessionContext | None = None


def _serialize_session(session: SessionContext) -> dict[str, Any]:
    return {
        "session_id": session.session_id,
        "agent_id": session.agent_id,
        "subject_id": session.subject_id,
        "context_id": session.context_id,
        "binding_token": session.binding_token,
        "taint_level": session.taint_level.value,
        "taint_sources": sorted(session.taint_sources),
    }


def _serialize_pinned_grant(grant: ValuePinnedGrant) -> dict[str, Any]:
    return {
        "grant_id": grant.grant_id,
        "session_id": grant.session_id,
        "subject_id": grant.subject_id,
        "target_name": grant.target_name,
        "exact_values": dict(grant.exact_values),
        "max_numeric_values": dict(grant.max_numeric_values),
        "max_uses": grant.max_uses,
        "max_cumulative_numeric": dict(grant.max_cumulative_numeric),
        "expires_at_epoch": grant.expires_at_epoch,
        "signature": grant.signature,
    }


def _serialize_human_approval(token: HumanApprovalToken) -> dict[str, Any]:
    return {
        "token_id": token.token_id,
        "session_id": token.session_id,
        "target_name": token.target_name,
        "args_digest_sha256": token.args_digest_sha256,
        "approver_id": token.approver_id,
        "issued_at_epoch": token.issued_at_epoch,
        "expires_at_epoch": token.expires_at_epoch,
        "signature": token.signature,
    }


def encode_jsonrpc_request_frame(envelope: MCPRequestEnvelope) -> bytes:
    """Serialize an MCPRequestEnvelope into canonical UTF-8 JSON-RPC 2.0 wire bytes."""
    meta: dict[str, Any] = {
        "f3_session": _serialize_session(envelope.session),
    }
    if envelope.tool_schema_sha256 is not None:
        meta["tool_schema_sha256"] = envelope.tool_schema_sha256
    if envelope.pinned_grant is not None:
        meta["pinned_grant"] = _serialize_pinned_grant(envelope.pinned_grant)
    if envelope.human_approval is not None:
        meta["human_approval"] = _serialize_human_approval(envelope.human_approval)

    params: dict[str, Any]
    if envelope.method == "tools/call":
        params = {
            "name": envelope.target_name,
            "arguments": dict(envelope.arguments),
            "_meta": meta,
        }
    elif envelope.method == "resources/read":
        params = {
            "uri": envelope.target_name or str(envelope.arguments.get("uri", "")),
            "_meta": meta,
        }
    elif envelope.method == "tools/list":
        params = {"_meta": meta}
    elif envelope.method in _A2A_METHODS:
        params = dict(envelope.arguments)
        if "id" not in params and envelope.target_name:
            params["id"] = envelope.target_name
        existing_metadata = params.get("metadata")
        if isinstance(existing_metadata, Mapping):
            merged_metadata = dict(existing_metadata)
            merged_metadata["_f3_meta"] = meta
            params["metadata"] = merged_metadata
        else:
            params["metadata"] = {"_f3_meta": meta}
    else:
        params = {
            "name": envelope.target_name,
            "arguments": dict(envelope.arguments),
            "_meta": meta,
        }

    frame: dict[str, Any] = {
        "jsonrpc": envelope.jsonrpc,
        "id": envelope.request_id,
        "method": envelope.method,
        "params": params,
    }
    return json.dumps(
        frame,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _parse_session_from_meta(
    meta: Mapping[str, Any] | None,
    fallback_session: SessionContext | None,
) -> tuple[SessionContext | None, str]:
    if meta is None:
        if fallback_session is not None:
            return fallback_session, ""
        return None, "Metadados de sessao F3 ausentes no frame JSON-RPC 2.0."

    raw_sess = meta.get("f3_session")
    if raw_sess is None:
        raw_sess = meta.get("session")
    if raw_sess is None and "session_id" in meta:
        raw_sess = meta
    if raw_sess is None:
        if fallback_session is not None:
            return fallback_session, ""
        return None, "Objeto 'f3_session' ausente em _meta/metadata."

    if not isinstance(raw_sess, Mapping):
        return None, "Objeto 'f3_session' malformado no frame JSON-RPC 2.0."

    session_id = raw_sess.get("session_id")
    agent_id = raw_sess.get("agent_id")
    subject_id = raw_sess.get("subject_id")
    context_id = raw_sess.get("context_id")
    binding_token = raw_sess.get("binding_token")

    if not (
        isinstance(session_id, str)
        and isinstance(agent_id, str)
        and isinstance(subject_id, str)
        and isinstance(context_id, str)
        and isinstance(binding_token, str)
    ):
        return None, "Campos obrigatorios de SessionContext ausentes ou com tipo invalido."

    raw_taint = raw_sess.get("taint_level", TaintLevel.TRUSTED.value)
    if not isinstance(raw_taint, str):
        return None, "Campo 'taint_level' invalido em f3_session."
    try:
        taint_level = TaintLevel(raw_taint)
    except ValueError:
        return None, f"Nivel de contaminacao desconhecido '{raw_taint}' em f3_session."

    raw_sources = raw_sess.get("taint_sources", [])
    if not isinstance(raw_sources, list) or not all(isinstance(s, str) for s in raw_sources):
        return None, "Campo 'taint_sources' deve ser lista de strings em f3_session."

    return (
        SessionContext(
            session_id=session_id,
            agent_id=agent_id,
            subject_id=subject_id,
            context_id=context_id,
            binding_token=binding_token,
            taint_level=taint_level,
            taint_sources=frozenset(raw_sources),
        ),
        "",
    )


def _is_finite_number(val: Any) -> bool:
    return (
        not isinstance(val, bool)
        and isinstance(val, (int, float))
        and not math.isnan(val)
        and not math.isinf(val)
    )


def _parse_pinned_grant(raw: Any) -> tuple[ValuePinnedGrant | None, str]:
    if raw is None:
        return None, ""
    if not isinstance(raw, Mapping):
        return None, "Campo 'pinned_grant' malformado em _meta."

    grant_id = raw.get("grant_id")
    session_id = raw.get("session_id")
    subject_id = raw.get("subject_id")
    target_name = raw.get("target_name")
    signature = raw.get("signature")
    if not (
        isinstance(grant_id, str)
        and isinstance(session_id, str)
        and isinstance(subject_id, str)
        and isinstance(target_name, str)
        and isinstance(signature, str)
    ):
        return None, "Campos obrigatorios de ValuePinnedGrant ausentes ou invalidos."

    exact_raw = raw.get("exact_values", {})
    max_num_raw = raw.get("max_numeric_values", {})
    max_cum_raw = raw.get("max_cumulative_numeric", {})
    max_uses_raw = raw.get("max_uses", 1)
    expires_raw = raw.get("expires_at_epoch")

    if not isinstance(exact_raw, Mapping) or not all(
        isinstance(k, str) and isinstance(v, (str, int, float, bool))
        for k, v in exact_raw.items()
    ):
        return None, "Campo 'exact_values' invalido em ValuePinnedGrant."
    if not isinstance(max_num_raw, Mapping) or not all(
        isinstance(k, str) and _is_finite_number(v) for k, v in max_num_raw.items()
    ):
        return None, "Campo 'max_numeric_values' invalido em ValuePinnedGrant."
    if not isinstance(max_cum_raw, Mapping) or not all(
        isinstance(k, str) and _is_finite_number(v) for k, v in max_cum_raw.items()
    ):
        return None, "Campo 'max_cumulative_numeric' invalido em ValuePinnedGrant."
    if isinstance(max_uses_raw, bool) or not isinstance(max_uses_raw, int) or max_uses_raw < 1:
        return None, "Campo 'max_uses' invalido em ValuePinnedGrant (exige inteiro >= 1)."
    if expires_raw is not None and not _is_finite_number(expires_raw):
        return None, "Campo 'expires_at_epoch' invalido em ValuePinnedGrant."

    return (
        ValuePinnedGrant(
            grant_id=grant_id,
            session_id=session_id,
            subject_id=subject_id,
            target_name=target_name,
            exact_values=dict(exact_raw),
            max_numeric_values=dict(max_num_raw),
            max_uses=max_uses_raw,
            max_cumulative_numeric=dict(max_cum_raw),
            expires_at_epoch=float(expires_raw) if expires_raw is not None else None,
            signature=signature,
        ),
        "",
    )


def _parse_human_approval(raw: Any) -> tuple[HumanApprovalToken | None, str]:
    if raw is None:
        return None, ""
    if not isinstance(raw, Mapping):
        return None, "Campo 'human_approval' malformado em _meta."

    token_id = raw.get("token_id")
    session_id = raw.get("session_id")
    target_name = raw.get("target_name")
    args_digest = raw.get("args_digest_sha256")
    approver_id = raw.get("approver_id")
    issued_at = raw.get("issued_at_epoch")
    expires_at = raw.get("expires_at_epoch")
    signature = raw.get("signature")

    if not (
        isinstance(token_id, str)
        and isinstance(session_id, str)
        and isinstance(target_name, str)
        and isinstance(args_digest, str)
        and isinstance(approver_id, str)
        and isinstance(signature, str)
        and _is_finite_number(issued_at)
        and _is_finite_number(expires_at)
    ):
        return None, "Campos obrigatorios de HumanApprovalToken ausentes ou invalidos."

    return (
        HumanApprovalToken(
            token_id=token_id,
            session_id=session_id,
            target_name=target_name,
            args_digest_sha256=args_digest,
            approver_id=approver_id,
            issued_at_epoch=float(issued_at),
            expires_at_epoch=float(expires_at),
            signature=signature,
        ),
        "",
    )


def _build_governance_meta(decision: FirewallDecision) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "verdict": decision.verdict.value,
        "rule_id": decision.rule_id,
        "audit_entry_hash": decision.audit_entry_hash,
        "latency_us": decision.latency_us,
        "taint_state_after": decision.taint_state_after.value,
        "human_review_required": decision.human_review_required,
        "normative_refs": list(decision.normative_refs),
    }
    if decision.human_approver_id is not None:
        meta["human_approver_id"] = decision.human_approver_id
    return meta


def _serialize_jsonrpc_response(
    *,
    request_id: str | int | None,
    decision: FirewallDecision,
    result: Any = None,
    error: Mapping[str, Any] | None = None,
) -> bytes:
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "_f3_governance": _build_governance_meta(decision),
    }
    if error is not None or decision.verdict is not Verdict.ALLOW:
        payload["error"] = (
            dict(error)
            if error is not None
            else {
                "code": -32003,
                "message": decision.rationale_ptbr,
                "data": {"rule_id": decision.rule_id, "verdict": decision.verdict.value},
            }
        )
    else:
        payload["result"] = result
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


class F3WireProxy:
    """Wire-to-wire UTF-8 JSON-RPC 2.0 security proxy wrapping F3FirewallInterceptor (MCP & A2A)."""

    __slots__ = ("_interceptor",)

    def __init__(self, interceptor: F3FirewallInterceptor) -> None:
        self._interceptor: F3FirewallInterceptor = interceptor

    @property
    def interceptor(self) -> F3FirewallInterceptor:
        """Return the underlying F3FirewallInterceptor instance."""
        return self._interceptor

    async def _wire_deny(
        self,
        *,
        t_start_ns: int,
        raw_len: int,
        raw_digest: str,
        request_id: str | int | None,
        rule_id: RuleId,
        error_code: int,
        rationale_ptbr: str,
        mcp_method: str = "wire/frame",
        target_name: str = "",
        session: SessionContext | None = None,
    ) -> WireExchangeResult:
        gov_ns = time.perf_counter_ns() - t_start_ns
        decision = await self._interceptor.record_wire_denial(
            rule_id=rule_id.value,
            rationale_ptbr=rationale_ptbr,
            mcp_method=mcp_method,
            target_name=target_name,
            args_digest_sha256=raw_digest,
            session=session,
            governance_ns_base=gov_ns,
        )
        error_obj: dict[str, Any] = {
            "code": error_code,
            "message": rationale_ptbr,
            "data": {"rule_id": decision.rule_id, "verdict": decision.verdict.value},
        }
        response_bytes = _serialize_jsonrpc_response(
            request_id=request_id,
            decision=decision,
            error=error_obj,
        )
        wire_total_ns = time.perf_counter_ns() - t_start_ns
        return WireExchangeResult(
            response_bytes=response_bytes,
            decision=decision,
            wire_total_latency_ns=wire_total_ns,
            request_bytes_len=raw_len,
            response_bytes_len=len(response_bytes),
            request_id=request_id,
            session=session,
        )

    async def handle_frame_with_metrics(
        self,
        raw_frame_bytes: bytes,
        *,
        fallback_session: SessionContext | None = None,
    ) -> WireExchangeResult:
        """Process raw UTF-8 JSON-RPC 2.0 bytes -> canonical UTF-8 JSON-RPC 2.0 response bytes."""
        t_wire_start = time.perf_counter_ns()

        if not isinstance(raw_frame_bytes, (bytes, bytearray, memoryview)):
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=0,
                raw_digest=_EMPTY_DIGEST,
                request_id=None,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32700,
                rationale_ptbr="Frame wire invalido: esperado bytes UTF-8.",
                session=fallback_session,
            )

        raw_bytes = bytes(raw_frame_bytes)
        raw_len = len(raw_bytes)

        contract = self._interceptor.contract
        if contract is None:
            raw_digest = hashlib.sha256(raw_bytes).hexdigest()
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=raw_digest,
                request_id=None,
                rule_id=RuleId.DENY_CONTRACT,
                error_code=-32003,
                rationale_ptbr="Contrato de capacidade ausente no proxy wire (fail-closed).",
                session=fallback_session,
            )

        # 1. Pre-parse max_payload_bytes guard BEFORE json.loads (prevents parser allocation DoS).
        if raw_len > contract.max_payload_bytes:
            raw_digest = hashlib.sha256(raw_bytes).hexdigest()
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=raw_digest,
                request_id=None,
                rule_id=RuleId.DENY_PAYLOAD_SIZE,
                error_code=-32003,
                rationale_ptbr=(
                    f"Frame JSON-RPC bruto ({raw_len} bytes) excede o limite pre-parse "
                    f"de {contract.max_payload_bytes} bytes (bloqueio anti-DoS antes de json.loads)."
                ),
                session=fallback_session,
            )

        if raw_len == 0:
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=0,
                raw_digest=_EMPTY_DIGEST,
                request_id=None,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32700,
                rationale_ptbr="Frame JSON-RPC 2.0 vazio rejeitado (fail-closed).",
                session=fallback_session,
            )

        # 2. Decode UTF-8 and parse JSON safely (catching RecursionError on depth bombs).
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=None,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32700,
                rationale_ptbr="Frame wire nao e UTF-8 valido (fail-closed).",
                session=fallback_session,
            )

        try:
            parsed = json.loads(raw_text)
        except RecursionError:
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=None,
                rule_id=RuleId.DENY_JSON_DEPTH,
                error_code=-32003,
                rationale_ptbr="Profundidade de aninhamento JSON excedeu o limite do parser (fail-closed).",
                session=fallback_session,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=None,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32700,
                rationale_ptbr=f"JSON-RPC malformado: {exc.msg if hasattr(exc, 'msg') else type(exc).__name__}.",
                session=fallback_session,
            )

        if not isinstance(parsed, dict):
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=None,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32600,
                rationale_ptbr="Requisicao JSON-RPC 2.0 deve ser um objeto JSON.",
                session=fallback_session,
            )

        raw_id = parsed.get("id")
        if raw_id is None:
            request_id: str | int | None = None
        elif isinstance(raw_id, bool) or not isinstance(raw_id, (str, int)):
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=None,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32600,
                rationale_ptbr="Campo 'id' do frame JSON-RPC 2.0 possui tipo invalido.",
                session=fallback_session,
            )
        else:
            request_id = raw_id

        jsonrpc_ver = parsed.get("jsonrpc")
        if not isinstance(jsonrpc_ver, str):
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=request_id,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32600,
                rationale_ptbr="Campo 'jsonrpc' ausente ou invalido.",
                session=fallback_session,
            )

        method = parsed.get("method")
        if not isinstance(method, str) or not method.strip():
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=request_id,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32600,
                rationale_ptbr="Campo 'method' ausente ou invalido no frame JSON-RPC 2.0.",
                session=fallback_session,
            )

        raw_params = parsed.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif not isinstance(raw_params, dict):
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=request_id,
                rule_id=RuleId.DENY_PROTOCOL,
                error_code=-32602,
                rationale_ptbr="Campo 'params' do frame JSON-RPC 2.0 deve ser um objeto.",
                mcp_method=method,
                session=fallback_session,
            )
        else:
            params = raw_params

        # 3. Extract governance metadata (_meta for MCP; _meta or metadata._f3_meta / metadata for A2A).
        meta: Mapping[str, Any] | None = None
        if isinstance(params.get("_meta"), Mapping):
            meta = params["_meta"]
        elif isinstance(params.get("metadata"), Mapping):
            md = params["metadata"]
            if isinstance(md.get("_f3_meta"), Mapping):
                meta = md["_f3_meta"]
            elif "f3_session" in md or "session" in md or "session_id" in md:
                meta = md

        session, sess_err = _parse_session_from_meta(meta, fallback_session)
        if session is None:
            return await self._wire_deny(
                t_start_ns=t_wire_start,
                raw_len=raw_len,
                raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                request_id=request_id,
                rule_id=RuleId.DENY_CONTEXT_BINDING,
                error_code=-32003,
                rationale_ptbr=sess_err,
                mcp_method=method,
                session=fallback_session,
            )

        tool_schema_sha256: str | None = None
        pinned_grant: ValuePinnedGrant | None = None
        human_approval: HumanApprovalToken | None = None
        if meta is not None:
            raw_schema_hash = meta.get("tool_schema_sha256")
            if raw_schema_hash is not None:
                if not isinstance(raw_schema_hash, str):
                    return await self._wire_deny(
                        t_start_ns=t_wire_start,
                        raw_len=raw_len,
                        raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                        request_id=request_id,
                        rule_id=RuleId.DENY_SCHEMA_RUGPULL,
                        error_code=-32003,
                        rationale_ptbr="Campo 'tool_schema_sha256' invalido em _meta.",
                        mcp_method=method,
                        session=session,
                    )
                tool_schema_sha256 = raw_schema_hash

            if "pinned_grant" in meta and meta["pinned_grant"] is not None:
                pinned_grant, grant_err = _parse_pinned_grant(meta["pinned_grant"])
                if grant_err:
                    return await self._wire_deny(
                        t_start_ns=t_wire_start,
                        raw_len=raw_len,
                        raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                        request_id=request_id,
                        rule_id=RuleId.DENY_PINNED_GRANT_VIOLATION,
                        error_code=-32003,
                        rationale_ptbr=grant_err,
                        mcp_method=method,
                        session=session,
                    )

            if "human_approval" in meta and meta["human_approval"] is not None:
                human_approval, hitl_err = _parse_human_approval(meta["human_approval"])
                if hitl_err:
                    return await self._wire_deny(
                        t_start_ns=t_wire_start,
                        raw_len=raw_len,
                        raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                        request_id=request_id,
                        rule_id=RuleId.DENY_HUMAN_APPROVAL_INVALID,
                        error_code=-32003,
                        rationale_ptbr=hitl_err,
                        mcp_method=method,
                        session=session,
                    )

        # 4. Official MCP & A2A method-specific params mapping.
        target_name = ""
        arguments: dict[str, Any] = {}

        if method == "tools/call":
            raw_name = params.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                return await self._wire_deny(
                    t_start_ns=t_wire_start,
                    raw_len=raw_len,
                    raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                    request_id=request_id,
                    rule_id=RuleId.DENY_PROTOCOL,
                    error_code=-32602,
                    rationale_ptbr="Campo 'params.name' ausente ou invalido em tools/call.",
                    mcp_method=method,
                    session=session,
                )
            raw_args = params.get("arguments", {})
            if not isinstance(raw_args, dict):
                return await self._wire_deny(
                    t_start_ns=t_wire_start,
                    raw_len=raw_len,
                    raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                    request_id=request_id,
                    rule_id=RuleId.DENY_PROTOCOL,
                    error_code=-32602,
                    rationale_ptbr="Campo 'params.arguments' deve ser um objeto JSON em tools/call.",
                    mcp_method=method,
                    target_name=raw_name,
                    session=session,
                )
            target_name = raw_name
            arguments = raw_args
        elif method == "resources/read":
            raw_uri = params.get("uri")
            if raw_uri is not None and not isinstance(raw_uri, str):
                return await self._wire_deny(
                    t_start_ns=t_wire_start,
                    raw_len=raw_len,
                    raw_digest=hashlib.sha256(raw_bytes).hexdigest(),
                    request_id=request_id,
                    rule_id=RuleId.DENY_PROTOCOL,
                    error_code=-32602,
                    rationale_ptbr="Campo 'params.uri' deve ser string em resources/read.",
                    mcp_method=method,
                    session=session,
                )
            target_name = raw_uri or ""
            arguments = {k: v for k, v in params.items() if k != "_meta"}
        elif method == "tools/list":
            target_name = ""
            arguments = {k: v for k, v in params.items() if k != "_meta"}
        elif method in _A2A_METHODS:
            raw_tid = params.get("id")
            if raw_tid is None:
                raw_tid = params.get("task_id")
            target_name = raw_tid if isinstance(raw_tid, str) else ""
            # Preserve all A2A fields (id, message, artifacts, user metadata) while removing transport _f3_meta.
            arguments = {}
            for key, val in params.items():
                if key == "_meta":
                    continue
                if key == "metadata" and isinstance(val, dict):
                    cleaned_md = {
                        mk: mv
                        for mk, mv in val.items()
                        if mk not in ("_f3_meta", "f3_session")
                    }
                    if cleaned_md:
                        arguments["metadata"] = cleaned_md
                else:
                    arguments[key] = val
        else:
            raw_name = params.get("name", "")
            target_name = raw_name if isinstance(raw_name, str) else ""
            raw_args = params.get("arguments")
            arguments = raw_args if isinstance(raw_args, dict) else {
                k: v for k, v in params.items() if k != "_meta"
            }

        envelope = MCPRequestEnvelope(
            request_id=request_id if request_id is not None else "wire-no-id",
            method=method,
            session=session,
            target_name=target_name,
            arguments=arguments,
            jsonrpc=jsonrpc_ver,
            tool_schema_sha256=tool_schema_sha256,
            raw_payload_bytes=raw_bytes,
            pinned_grant=pinned_grant,
            human_approval=human_approval,
        )

        # 5. Execute deterministic governance interceptor & serialize canonical response bytes.
        resp_envelope = await self._interceptor.intercept(envelope)
        response_bytes = _serialize_jsonrpc_response(
            request_id=request_id,
            decision=resp_envelope.decision,
            result=resp_envelope.result,
            error=resp_envelope.error,
        )
        wire_total_ns = time.perf_counter_ns() - t_wire_start

        return WireExchangeResult(
            response_bytes=response_bytes,
            decision=resp_envelope.decision,
            wire_total_latency_ns=wire_total_ns,
            request_bytes_len=raw_len,
            response_bytes_len=len(response_bytes),
            request_id=request_id,
            session=resp_envelope.session,
        )

    async def handle_frame(
        self,
        raw_frame_bytes: bytes,
        *,
        fallback_session: SessionContext | None = None,
    ) -> bytes:
        """Process raw UTF-8 JSON-RPC 2.0 request bytes and return canonical UTF-8 response bytes."""
        exchange = await self.handle_frame_with_metrics(
            raw_frame_bytes,
            fallback_session=fallback_session,
        )
        return exchange.response_bytes
