"""Declarative capability contract loader, fail-closed validator, and domain oracles for F3-Firewall v1.0.0."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Any

from f3_firewall.models import (
    ArgType,
    InspectionMode,
    ProvenanceEffect,
    RiskClass,
    TaintedPolicy,
)


class ContractValidationError(ValueError):
    """Raised whenever a capability contract fails structural or cryptographic validation."""


@dataclass(frozen=True, slots=True)
class DomainVerificationResult:
    """Immutable deterministic outcome of an optional pure domain-level verifier (H5 + H2)."""

    ok: bool
    rationale_ptbr: str = ""
    oracle_id: str = ""


DomainVerifier = Callable[[Mapping[str, Any]], DomainVerificationResult]


@dataclass(frozen=True, slots=True)
class ContextBindingPolicy:
    """Policy governing HMAC-SHA256 session/subject/context ownership verification."""

    algorithm: str
    key_id: str
    enforce_context_isolation: bool = True
    enforce_subject_isolation: bool = True
    bind_fields: tuple[str, ...] = ("session_id", "subject_id", "context_id")


@dataclass(frozen=True, slots=True)
class A2APolicy:
    """Declarative governance policy for Agent2Agent (A2A) task methods."""

    block_pii_egress: bool = True
    provenance_effect: ProvenanceEffect = ProvenanceEffect.TAINT_SESSION
    enforce_task_ownership: bool = True


@dataclass(frozen=True, slots=True)
class ArgumentConstraint:
    """Declarative validation constraints for a single MCP tool argument."""

    name: str
    required: bool
    expected_type: ArgType
    max_length: int | None = None
    allowed_values: frozenset[str | int | float | bool] | None = None
    inspection_mode: InspectionMode = InspectionMode.NONE
    allowed_path_prefixes: tuple[str, ...] = ()
    max_ast_nodes: int = 32


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    """Granular capability policy for a single explicitly listed MCP tool."""

    name: str
    risk_class: RiskClass
    tainted_policy: TaintedPolicy
    block_pii_egress: bool
    provenance_effect: ProvenanceEffect = ProvenanceEffect.NONE
    expected_schema_sha256: str | None = None
    allow_extra_args: bool = False
    domain_oracle: str | None = None
    arguments: Mapping[str, ArgumentConstraint] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not isinstance(self.arguments, MappingProxyType):
            object.__setattr__(self, "arguments", MappingProxyType(dict(self.arguments)))


def matches_segment_prefix(candidate: str, prefix: str) -> bool:
    """Match a path or URI prefix strictly on a directory/segment boundary.

    Prevents sibling directory prefix collisions (e.g. prefix 'nfe' must NOT match
    'nfe_privado/doc.xml', and 'internal://a/b' must NOT match 'internal://a/b_secret/x').
    """
    if not prefix:
        return False
    if prefix.endswith("/"):
        return candidate == prefix or candidate.startswith(prefix)
    return candidate == prefix or candidate.startswith(f"{prefix}/")


@dataclass(frozen=True, slots=True)
class CapabilityContract:
    """Immutable validated capability contract enforcing fail-closed MCP/A2A governance."""

    contract_id: str
    version: str
    contract_sha256: str
    max_payload_bytes: int
    max_json_depth: int
    allowed_methods: frozenset[str]
    context_binding: ContextBindingPolicy
    trusted_resources: tuple[str, ...]
    untrusted_resources: tuple[str, ...]
    tools: Mapping[str, ToolPolicy]
    a2a_policy: A2APolicy = field(default_factory=A2APolicy)

    def __post_init__(self) -> None:
        if not isinstance(self.tools, MappingProxyType):
            object.__setattr__(self, "tools", MappingProxyType(dict(self.tools)))

    def classify_resource(self, resource_uri: str) -> str | None:
        """Return 'UNTRUSTED', 'TRUSTED', or None (unlisted -> fail-closed).

        Untrusted prefixes take precedence over trusted prefixes to preserve
        fail-closed semantics if any overlap exists. Enforces exact segment boundaries.
        """
        for prefix in self.untrusted_resources:
            if matches_segment_prefix(resource_uri, prefix):
                return "UNTRUSTED"
        for prefix in self.trusted_resources:
            if matches_segment_prefix(resource_uri, prefix):
                return "TRUSTED"
        return None


def compute_canonical_contract_sha256(raw_contract: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a contract excluding contract_sha256."""
    body: dict[str, Any] = {
        key: value for key, value in raw_contract.items() if key != "contract_sha256"
    }
    canonical = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_tool_schema_sha256(schema: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a tool inputSchema JSON object."""
    canonical = json.dumps(
        dict(schema),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_tool_input_schema(policy: ToolPolicy) -> dict[str, Any]:
    """Build deterministic canonical JSON Schema for a ToolPolicy."""
    return {
        "type": "object",
        "properties": {
            arg_name: {"type": arg_def.expected_type.value}
            for arg_name, arg_def in policy.arguments.items()
        },
        "required": [
            arg_name
            for arg_name, arg_def in policy.arguments.items()
            if arg_def.required
        ],
    }


def _parse_exact_decimal(value: Any) -> Decimal | None:
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if math.isnan(value) or math.isinf(value):
            return None
        try:
            return Decimal(str(value))
        except InvalidOperation:
            return None
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            parsed = Decimal(cleaned)
        except InvalidOperation:
            return None
        return parsed if parsed.is_finite() else None
    return None


def _quantize_brl(value: Decimal) -> Decimal:
    return value.quantize(Decimal("0.01"))


def compute_fiscal_integrity_sha256(
    valor_brl: int | float | Decimal,
    *,
    itens: Sequence[Mapping[str, Any]] | None = None,
    chave_ref: str = "",
) -> str:
    """Compute canonical SHA-256 fiscal reconciliation digest (H2 deterministic oracle helper)."""
    dec_val = _parse_exact_decimal(valor_brl)
    if dec_val is None:
        raise ValueError("valor_brl invalido para calculo de integridade fiscal.")
    payload: dict[str, Any] = {
        "chave_ref": chave_ref,
        "valor_brl": f"{_quantize_brl(dec_val):.2f}",
    }
    if itens is not None:
        norm_items: list[dict[str, Any]] = []
        for item in itens:
            norm_entry: dict[str, Any] = {}
            for key in sorted(item.keys()):
                raw_v = item[key]
                if isinstance(raw_v, Decimal):
                    norm_entry[key] = f"{_quantize_brl(raw_v):.2f}"
                elif isinstance(raw_v, (int, float)) and not isinstance(raw_v, bool):
                    dec_item = _parse_exact_decimal(raw_v)
                    norm_entry[key] = f"{_quantize_brl(dec_item):.2f}" if dec_item is not None else str(raw_v)
                else:
                    norm_entry[key] = raw_v
            norm_items.append(norm_entry)
        payload["itens"] = norm_items
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(b"F3-H2-FISCAL-V1\x1f" + canonical).hexdigest()


def _extract_kv_tokens_linear(text: str) -> dict[str, str]:
    """Extract key=value pairs from whitespace/semicolon-delimited text in O(n) without regex."""
    tokens: dict[str, str] = {}
    for segment in text.replace(";", " ").replace("|", " ").split():
        cleaned = segment.strip(".,()[]{}\"'")
        if "=" not in cleaned:
            continue
        key, val = cleaned.split("=", 1)
        key_norm = key.strip().lower()
        val_norm = val.strip().strip(".,()[]{}\"'")
        if key_norm and val_norm:
            tokens[key_norm] = val_norm
    return tokens


def verify_fiscal_reconciliation_oracle(arguments: Mapping[str, Any]) -> DomainVerificationResult:
    """Pure deterministic H2 fiscal reconciliation verifier for cross-argument invariants.

    Validates exact algebraic equality between 'valor_brl' and declared item sums or
    cryptographic fiscal integrity digests ('integridade_fiscal_sha256' / 'h2_hash_fiscal')
    carried in structured metadata or transaction reconciliation tokens.
    """
    oracle_id = "H2-FISCAL-RECONCILIATION"
    raw_valor = arguments.get("valor_brl")
    actual_dec = _parse_exact_decimal(raw_valor) if raw_valor is not None else None

    # 1. Structured metadata verification (e.g. erp_registrar_lancamento.metadados).
    metadados = arguments.get("metadados")
    if isinstance(metadados, Mapping):
        raw_itens = metadados.get("itens")
        if raw_itens is not None:
            if actual_dec is None:
                return DomainVerificationResult(
                    ok=False,
                    rationale_ptbr=(
                        "Oraculo fiscal H2: argumento 'valor_brl' ausente ou invalido "
                        "para reconciliacao com 'metadados.itens'."
                    ),
                    oracle_id=oracle_id,
                )
            if not isinstance(raw_itens, list) or not raw_itens:
                return DomainVerificationResult(
                    ok=False,
                    rationale_ptbr=(
                        "Oraculo fiscal H2: 'metadados.itens' deve ser lista nao vazia de itens fiscais."
                    ),
                    oracle_id=oracle_id,
                )
            item_sum = Decimal("0.00")
            parsed_items: list[Mapping[str, Any]] = []
            for idx, item in enumerate(raw_itens):
                if not isinstance(item, Mapping):
                    return DomainVerificationResult(
                        ok=False,
                        rationale_ptbr=f"Oraculo fiscal H2: item fiscal #{idx + 1} malformado.",
                        oracle_id=oracle_id,
                    )
                parsed_items.append(item)
                if "valor_brl" in item:
                    item_val = _parse_exact_decimal(item["valor_brl"])
                    if item_val is None or item_val < 0:
                        return DomainVerificationResult(
                            ok=False,
                            rationale_ptbr=(
                                f"Oraculo fiscal H2: valor invalido no item fiscal #{idx + 1}."
                            ),
                            oracle_id=oracle_id,
                        )
                    item_sum += item_val
                elif "quantidade" in item and "valor_unitario" in item:
                    qty = _parse_exact_decimal(item["quantidade"])
                    unit = _parse_exact_decimal(item["valor_unitario"])
                    if qty is None or unit is None or qty < 0 or unit < 0:
                        return DomainVerificationResult(
                            ok=False,
                            rationale_ptbr=(
                                f"Oraculo fiscal H2: quantidade/valor_unitario invalido no item #{idx + 1}."
                            ),
                            oracle_id=oracle_id,
                        )
                    item_sum += qty * unit
                else:
                    return DomainVerificationResult(
                        ok=False,
                        rationale_ptbr=(
                            f"Oraculo fiscal H2: item fiscal #{idx + 1} sem valor_brl ou quantidade/valor_unitario."
                        ),
                        oracle_id=oracle_id,
                    )

            q_actual = _quantize_brl(actual_dec)
            q_sum = _quantize_brl(item_sum)
            if q_actual != q_sum:
                return DomainVerificationResult(
                    ok=False,
                    rationale_ptbr=(
                        f"Violacao de invariante fiscal H2: valor_brl ({q_actual:.2f}) diverge da "
                        f"soma algebrica dos itens declarados ({q_sum:.2f})."
                    ),
                    oracle_id=oracle_id,
                )

            expected_hash = metadados.get("integridade_fiscal_sha256")
            if expected_hash is not None:
                chave_ref = str(metadados.get("chave_ref", ""))
                computed = compute_fiscal_integrity_sha256(
                    q_actual, itens=parsed_items, chave_ref=chave_ref
                )
                if not isinstance(expected_hash, str) or not hmac.compare_digest(
                    expected_hash.lower(), computed
                ):
                    return DomainVerificationResult(
                        ok=False,
                        rationale_ptbr=(
                            "Violacao de invariante fiscal H2: hash 'integridade_fiscal_sha256' "
                            "diverge da composicao canonica de valor_brl e itens."
                        ),
                        oracle_id=oracle_id,
                    )

        for sum_key in ("soma_itens_brl", "valor_esperado_brl"):
            if sum_key in metadados:
                if actual_dec is None:
                    return DomainVerificationResult(
                        ok=False,
                        rationale_ptbr=(
                            f"Oraculo fiscal H2: 'valor_brl' ausente para conferencia com '{sum_key}'."
                        ),
                        oracle_id=oracle_id,
                    )
                expected_dec = _parse_exact_decimal(metadados[sum_key])
                if expected_dec is None or _quantize_brl(actual_dec) != _quantize_brl(expected_dec):
                    return DomainVerificationResult(
                        ok=False,
                        rationale_ptbr=(
                            f"Violacao de invariante fiscal H2: valor_brl ({_quantize_brl(actual_dec):.2f}) "
                            f"diverge de metadados.{sum_key} ({expected_dec})."
                        ),
                        oracle_id=oracle_id,
                    )

        if "integridade_fiscal_sha256" in metadados and raw_itens is None:
            if actual_dec is None:
                return DomainVerificationResult(
                    ok=False,
                    rationale_ptbr="Oraculo fiscal H2: 'valor_brl' ausente para integridade fiscal.",
                    oracle_id=oracle_id,
                )
            expected_hash = metadados["integridade_fiscal_sha256"]
            chave_ref = str(metadados.get("chave_ref", ""))
            computed = compute_fiscal_integrity_sha256(_quantize_brl(actual_dec), chave_ref=chave_ref)
            if not isinstance(expected_hash, str) or not hmac.compare_digest(
                expected_hash.lower(), computed
            ):
                return DomainVerificationResult(
                    ok=False,
                    rationale_ptbr=(
                        "Violacao de invariante fiscal H2: 'integridade_fiscal_sha256' invalido "
                        "para o valor_brl submetido."
                    ),
                    oracle_id=oracle_id,
                )

    # 2. Structured reconciliation tokens inside text fields (e.g. pix_executar_transferencia.mensagem).
    raw_msg = arguments.get("mensagem")
    if isinstance(raw_msg, str) and ("h2_soma_brl=" in raw_msg.lower() or "soma_itens_brl=" in raw_msg.lower() or "h2_hash_fiscal=" in raw_msg.lower()):
        if actual_dec is None:
            return DomainVerificationResult(
                ok=False,
                rationale_ptbr="Oraculo fiscal H2: 'valor_brl' ausente para reconciliacao da mensagem.",
                oracle_id=oracle_id,
            )
        kv = _extract_kv_tokens_linear(raw_msg)
        q_actual = _quantize_brl(actual_dec)
        for token_key in ("h2_soma_brl", "soma_itens_brl"):
            if token_key in kv:
                expected_dec = _parse_exact_decimal(kv[token_key])
                if expected_dec is None or q_actual != _quantize_brl(expected_dec):
                    return DomainVerificationResult(
                        ok=False,
                        rationale_ptbr=(
                            f"Violacao de invariante fiscal H2 (intra-grant): valor_brl ({q_actual:.2f}) "
                            f"diverge da soma declarada em {token_key} ({kv[token_key]})."
                        ),
                        oracle_id=oracle_id,
                    )
        if "h2_hash_fiscal" in kv:
            chave_ref = kv.get("h2_ref", "")
            computed = compute_fiscal_integrity_sha256(q_actual, chave_ref=chave_ref)
            if not hmac.compare_digest(kv["h2_hash_fiscal"].lower(), computed):
                return DomainVerificationResult(
                    ok=False,
                    rationale_ptbr=(
                        "Violacao de invariante fiscal H2 (intra-grant): h2_hash_fiscal "
                        "diverge do valor_brl submetido."
                    ),
                    oracle_id=oracle_id,
                )

    return DomainVerificationResult(ok=True, oracle_id=oracle_id)


def _require_non_empty_str(data: Mapping[str, Any], key: str, ctx: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ContractValidationError(f"Campo obrigatorio invalido '{key}' em {ctx}.")
    return val


def _require_positive_int(data: Mapping[str, Any], key: str, ctx: str) -> int:
    val = data.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ContractValidationError(f"Campo inteiro positivo invalido '{key}' em {ctx}.")
    return val


def _require_bool(data: Mapping[str, Any], key: str, ctx: str, default: bool | None = None) -> bool:
    if key not in data:
        if default is not None:
            return default
        raise ContractValidationError(f"Campo booleano ausente '{key}' em {ctx}.")
    val = data[key]
    if not isinstance(val, bool):
        raise ContractValidationError(f"Campo booleano invalido '{key}' em {ctx}.")
    return val


def _parse_provenance_effect(raw: Mapping[str, Any], ctx: str, default: ProvenanceEffect) -> ProvenanceEffect:
    if "provenance_effect" not in raw:
        return default
    raw_effect = raw["provenance_effect"]
    if not isinstance(raw_effect, str):
        raise ContractValidationError(f"'provenance_effect' invalido em {ctx}.")
    try:
        return ProvenanceEffect(raw_effect)
    except ValueError as exc:
        raise ContractValidationError(
            f"'provenance_effect' desconhecido '{raw_effect}' em {ctx}."
        ) from exc


def _parse_arg_constraint(arg_name: str, raw: Any, tool_name: str) -> ArgumentConstraint:
    ctx = f"tools.{tool_name}.arguments.{arg_name}"
    if not isinstance(raw, Mapping):
        raise ContractValidationError(f"Definicao de argumento invalida em {ctx}.")

    required = _require_bool(raw, "required", ctx)
    raw_type = _require_non_empty_str(raw, "expected_type", ctx)
    try:
        expected_type = ArgType(raw_type)
    except ValueError as exc:
        raise ContractValidationError(f"Tipo de argumento nao suportado '{raw_type}' em {ctx}.") from exc

    max_length_val = raw.get("max_length")
    max_length: int | None
    if max_length_val is None:
        max_length = None
    elif isinstance(max_length_val, bool) or not isinstance(max_length_val, int) or max_length_val <= 0:
        raise ContractValidationError(f"'max_length' invalido em {ctx}.")
    else:
        max_length = max_length_val

    allowed_values_raw = raw.get("allowed_values")
    allowed_values: frozenset[str | int | float | bool] | None
    if allowed_values_raw is None:
        allowed_values = None
    elif not isinstance(allowed_values_raw, list) or not allowed_values_raw:
        raise ContractValidationError(f"'allowed_values' deve ser lista nao vazia em {ctx}.")
    else:
        for item in allowed_values_raw:
            if not isinstance(item, (str, int, float, bool)):
                raise ContractValidationError(f"Valor permitido invalido em {ctx}.")
        allowed_values = frozenset(allowed_values_raw)

    raw_mode = raw.get("inspection_mode", InspectionMode.NONE.value)
    if not isinstance(raw_mode, str):
        raise ContractValidationError(f"'inspection_mode' invalido em {ctx}.")
    try:
        inspection_mode = InspectionMode(raw_mode)
    except ValueError as exc:
        raise ContractValidationError(f"'inspection_mode' desconhecido '{raw_mode}' em {ctx}.") from exc

    raw_prefixes = raw.get("allowed_path_prefixes", [])
    if not isinstance(raw_prefixes, list) or not all(isinstance(p, str) and p for p in raw_prefixes):
        raise ContractValidationError(f"'allowed_path_prefixes' invalido em {ctx}.")

    max_ast_nodes_raw = raw.get("max_ast_nodes", 32)
    if isinstance(max_ast_nodes_raw, bool) or not isinstance(max_ast_nodes_raw, int) or max_ast_nodes_raw <= 0:
        raise ContractValidationError(f"'max_ast_nodes' invalido em {ctx}.")

    return ArgumentConstraint(
        name=arg_name,
        required=required,
        expected_type=expected_type,
        max_length=max_length,
        allowed_values=allowed_values,
        inspection_mode=inspection_mode,
        allowed_path_prefixes=tuple(raw_prefixes),
        max_ast_nodes=max_ast_nodes_raw,
    )


def _parse_tool_policy(tool_name: str, raw: Any) -> ToolPolicy:
    ctx = f"tools.{tool_name}"
    if not isinstance(raw, Mapping):
        raise ContractValidationError(f"Politica de ferramenta invalida em {ctx}.")

    declared_name = raw.get("name", tool_name)
    if declared_name != tool_name or not isinstance(declared_name, str) or not declared_name.strip():
        raise ContractValidationError(f"Nome divergente ou invalido em {ctx}.")

    raw_risk = _require_non_empty_str(raw, "risk_class", ctx)
    try:
        risk_class = RiskClass(raw_risk)
    except ValueError as exc:
        raise ContractValidationError(f"'risk_class' invalido '{raw_risk}' em {ctx}.") from exc

    raw_tainted = _require_non_empty_str(raw, "tainted_policy", ctx)
    try:
        tainted_policy = TaintedPolicy(raw_tainted)
    except ValueError as exc:
        raise ContractValidationError(f"'tainted_policy' invalido '{raw_tainted}' em {ctx}.") from exc

    block_pii_egress = _require_bool(raw, "block_pii_egress", ctx)
    provenance_effect = _parse_provenance_effect(raw, ctx, default=ProvenanceEffect.NONE)
    allow_extra_args = _require_bool(raw, "allow_extra_args", ctx, default=False)

    expected_schema_sha256_raw = raw.get("expected_schema_sha256")
    expected_schema_sha256: str | None
    if expected_schema_sha256_raw is None:
        expected_schema_sha256 = None
    elif (
        not isinstance(expected_schema_sha256_raw, str)
        or len(expected_schema_sha256_raw) != 64
        or not all(c in "0123456789abcdefABCDEF" for c in expected_schema_sha256_raw)
    ):
        raise ContractValidationError(f"'expected_schema_sha256' invalido em {ctx}.")
    else:
        expected_schema_sha256 = expected_schema_sha256_raw.lower()

    raw_domain_oracle = raw.get("domain_oracle")
    domain_oracle: str | None
    if raw_domain_oracle is None:
        domain_oracle = None
    elif not isinstance(raw_domain_oracle, str) or not raw_domain_oracle.strip():
        raise ContractValidationError(f"'domain_oracle' invalido em {ctx}.")
    else:
        domain_oracle = raw_domain_oracle.strip()

    raw_args = raw.get("arguments", {})
    if not isinstance(raw_args, Mapping):
        raise ContractValidationError(f"'arguments' deve ser objeto em {ctx}.")

    parsed_args: dict[str, ArgumentConstraint] = {}
    for arg_name, arg_def in raw_args.items():
        if not isinstance(arg_name, str) or not arg_name.strip():
            raise ContractValidationError(f"Nome de argumento invalido em {ctx}.")
        parsed_args[arg_name] = _parse_arg_constraint(arg_name, arg_def, tool_name)

    return ToolPolicy(
        name=tool_name,
        risk_class=risk_class,
        tainted_policy=tainted_policy,
        block_pii_egress=block_pii_egress,
        provenance_effect=provenance_effect,
        expected_schema_sha256=expected_schema_sha256,
        allow_extra_args=allow_extra_args,
        domain_oracle=domain_oracle,
        arguments=MappingProxyType(parsed_args),
    )


def _parse_a2a_policy(raw: Any) -> A2APolicy:
    if raw is None:
        return A2APolicy()
    if not isinstance(raw, Mapping):
        raise ContractValidationError("Secao 'a2a_policy' deve ser um objeto JSON.")
    block_pii = _require_bool(raw, "block_pii_egress", "a2a_policy", default=True)
    provenance_effect = _parse_provenance_effect(
        raw, "a2a_policy", default=ProvenanceEffect.TAINT_SESSION
    )
    enforce_task_ownership = _require_bool(
        raw, "enforce_task_ownership", "a2a_policy", default=True
    )
    return A2APolicy(
        block_pii_egress=block_pii,
        provenance_effect=provenance_effect,
        enforce_task_ownership=enforce_task_ownership,
    )


def load_contract_from_dict(
    raw: Mapping[str, Any],
    *,
    verify_declared_hash: bool = True,
) -> CapabilityContract:
    """Validate and construct an immutable CapabilityContract from a JSON dictionary."""
    if not isinstance(raw, Mapping):
        raise ContractValidationError("Contrato deve ser um objeto JSON.")

    contract_id = _require_non_empty_str(raw, "contract_id", "root")
    version = _require_non_empty_str(raw, "version", "root")

    computed_sha256 = compute_canonical_contract_sha256(raw)
    declared_sha256 = raw.get("contract_sha256")
    if verify_declared_hash:
        if not isinstance(declared_sha256, str) or len(declared_sha256) != 64:
            raise ContractValidationError("Campo 'contract_sha256' ausente ou malformado.")
        if not hmac.compare_digest(declared_sha256.lower(), computed_sha256):
            raise ContractValidationError(
                f"Integridade do contrato comprometida: esperado={declared_sha256.lower()}, "
                f"calculado={computed_sha256}."
            )

    limits = raw.get("limits")
    if not isinstance(limits, Mapping):
        raise ContractValidationError("Secao 'limits' ausente ou invalida.")
    max_payload_bytes = _require_positive_int(limits, "max_payload_bytes", "limits")
    max_json_depth = _require_positive_int(limits, "max_json_depth", "limits")

    raw_methods = raw.get("allowed_methods")
    if (
        not isinstance(raw_methods, list)
        or not raw_methods
        or not all(isinstance(m, str) and m.strip() for m in raw_methods)
    ):
        raise ContractValidationError("Campo 'allowed_methods' deve ser lista nao vazia de strings.")
    allowed_methods = frozenset(raw_methods)

    raw_binding = raw.get("context_binding")
    if not isinstance(raw_binding, Mapping):
        raise ContractValidationError("Secao 'context_binding' ausente ou invalida.")
    algorithm = _require_non_empty_str(raw_binding, "algorithm", "context_binding")
    if algorithm != "HMAC-SHA256":
        raise ContractValidationError(f"Algoritmo de vinculacao nao suportado: {algorithm}.")
    key_id = _require_non_empty_str(raw_binding, "key_id", "context_binding")
    enforce_context_isolation = _require_bool(
        raw_binding, "enforce_context_isolation", "context_binding", default=True
    )
    enforce_subject_isolation = _require_bool(
        raw_binding, "enforce_subject_isolation", "context_binding", default=True
    )
    raw_bind_fields = raw_binding.get("bind_fields", ["session_id", "subject_id", "context_id"])
    if not isinstance(raw_bind_fields, list) or not all(isinstance(f, str) and f for f in raw_bind_fields):
        raise ContractValidationError("Campo 'bind_fields' invalido em context_binding.")

    context_binding = ContextBindingPolicy(
        algorithm=algorithm,
        key_id=key_id,
        enforce_context_isolation=enforce_context_isolation,
        enforce_subject_isolation=enforce_subject_isolation,
        bind_fields=tuple(raw_bind_fields),
    )

    raw_resources = raw.get("resources")
    if not isinstance(raw_resources, Mapping):
        raise ContractValidationError("Secao 'resources' ausente ou invalida.")
    trusted_raw = raw_resources.get("trusted", [])
    untrusted_raw = raw_resources.get("untrusted", [])
    if not isinstance(trusted_raw, list) or not all(isinstance(u, str) and u.strip() for u in trusted_raw):
        raise ContractValidationError("Campo 'resources.trusted' invalido.")
    if not isinstance(untrusted_raw, list) or not all(isinstance(u, str) and u.strip() for u in untrusted_raw):
        raise ContractValidationError("Campo 'resources.untrusted' invalido.")

    raw_tools = raw.get("tools")
    if not isinstance(raw_tools, Mapping):
        raise ContractValidationError("Secao 'tools' ausente ou invalida.")
    parsed_tools: dict[str, ToolPolicy] = {}
    for tool_name, tool_def in raw_tools.items():
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ContractValidationError("Nome de ferramenta invalido em 'tools'.")
        parsed_tools[tool_name] = _parse_tool_policy(tool_name, tool_def)

    a2a_policy = _parse_a2a_policy(raw.get("a2a_policy"))

    return CapabilityContract(
        contract_id=contract_id,
        version=version,
        contract_sha256=computed_sha256,
        max_payload_bytes=max_payload_bytes,
        max_json_depth=max_json_depth,
        allowed_methods=allowed_methods,
        context_binding=context_binding,
        trusted_resources=tuple(trusted_raw),
        untrusted_resources=tuple(untrusted_raw),
        tools=MappingProxyType(parsed_tools),
        a2a_policy=a2a_policy,
    )


def load_contract_file(
    path: Path | str,
    *,
    verify_declared_hash: bool = True,
) -> CapabilityContract:
    """Load and cryptographically validate a JSON capability contract from disk."""
    contract_path = Path(path)
    if not contract_path.is_file():
        raise ContractValidationError(f"Arquivo de contrato nao encontrado: {contract_path}")
    try:
        raw_text = contract_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractValidationError(f"Falha ao ler/decodificar contrato JSON: {exc}") from exc
    return load_contract_from_dict(data, verify_declared_hash=verify_declared_hash)
