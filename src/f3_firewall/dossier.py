"""Deterministic regulatory dossier compiler (LGPD Art. 20 / ANPD 30/2025 / CNJ 615/2025) (v1.0.0)."""

from __future__ import annotations

import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from f3_firewall.audit import GENESIS_HASH, verify_audit_file
from f3_firewall.contracts import CapabilityContract
from f3_firewall.inspector import detect_br_pii_linear
from f3_firewall.models import RuleId, TaintLevel, Verdict

_HEX_LOWER: frozenset[str] = frozenset("0123456789abcdef")


class DossierIntegrityError(ValueError):
    """Raised fail-closed whenever audit chain or contract integrity prevents dossier compilation."""


@dataclass(frozen=True, slots=True)
class CustodyCertificate:
    """Cryptographic chain-of-custody certificate over the verified JSONL audit log."""

    audit_log_filename: str
    contract_id: str
    contract_version: str
    contract_sha256: str
    genesis_hash: str
    total_records: int
    last_sequence_id: int
    final_entry_hash: str
    first_timestamp_utc: str | None
    last_timestamp_utc: str | None
    chain_verified: bool
    contract_hash_consistent: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_log_filename": self.audit_log_filename,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "contract_sha256": self.contract_sha256,
            "genesis_hash": self.genesis_hash,
            "total_records": self.total_records,
            "last_sequence_id": self.last_sequence_id,
            "final_entry_hash": self.final_entry_hash,
            "first_timestamp_utc": self.first_timestamp_utc,
            "last_timestamp_utc": self.last_timestamp_utc,
            "chain_verified": self.chain_verified,
            "contract_hash_consistent": self.contract_hash_consistent,
        }


@dataclass(frozen=True, slots=True)
class LGPDRationaleSample:
    """Immutable sample of a traceable deterministic governance decision for LGPD Art. 20."""

    sequence_id: int
    timestamp_utc: str
    mcp_method: str
    target_name: str
    verdict: str
    triggered_rule_id: str
    rationale_ptbr: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence_id": self.sequence_id,
            "timestamp_utc": self.timestamp_utc,
            "mcp_method": self.mcp_method,
            "target_name": self.target_name,
            "verdict": self.verdict,
            "triggered_rule_id": self.triggered_rule_id,
            "rationale_ptbr": self.rationale_ptbr,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True, slots=True)
class LGPDSection:
    """Section 1: LGPD Art. 20 (Direito a Explicacao e Revisao de Decisoes Automatizadas)."""

    total_automated_decisions: int
    verdict_counts: Mapping[str, int]
    rule_counts: Mapping[str, int]
    pii_egress_blocks: int
    decisions_with_deterministic_rationale: int
    sample_denial_rationales: tuple[LGPDRationaleSample, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.verdict_counts, MappingProxyType):
            object.__setattr__(
                self, "verdict_counts", MappingProxyType(dict(sorted(self.verdict_counts.items())))
            )
        if not isinstance(self.rule_counts, MappingProxyType):
            object.__setattr__(
                self, "rule_counts", MappingProxyType(dict(sorted(self.rule_counts.items())))
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_automated_decisions": self.total_automated_decisions,
            "verdict_counts": dict(self.verdict_counts),
            "rule_counts": dict(self.rule_counts),
            "pii_egress_blocks": self.pii_egress_blocks,
            "decisions_with_deterministic_rationale": self.decisions_with_deterministic_rationale,
            "sample_denial_rationales": [s.to_dict() for s in self.sample_denial_rationales],
        }


@dataclass(frozen=True, slots=True)
class ANPDSection:
    """Section 2: Resolucao CD/ANPD n. 30/2025 (Governanca e Rastreabilidade de Dados em IA)."""

    ingested_taint_sources: tuple[str, ...]
    taint_source_event_counts: Mapping[str, int]
    tainted_sessions_count: int
    tainted_sessions_contained_events: int
    records_with_args_digest: int
    raw_arguments_fields_found: int
    raw_pii_detected_in_log: int
    minimization_verified: bool

    def __post_init__(self) -> None:
        if not isinstance(self.taint_source_event_counts, MappingProxyType):
            object.__setattr__(
                self,
                "taint_source_event_counts",
                MappingProxyType(dict(sorted(self.taint_source_event_counts.items()))),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ingested_taint_sources": list(self.ingested_taint_sources),
            "taint_source_event_counts": dict(self.taint_source_event_counts),
            "tainted_sessions_count": self.tainted_sessions_count,
            "tainted_sessions_contained_events": self.tainted_sessions_contained_events,
            "records_with_args_digest": self.records_with_args_digest,
            "raw_arguments_fields_found": self.raw_arguments_fields_found,
            "raw_pii_detected_in_log": self.raw_pii_detected_in_log,
            "minimization_verified": self.minimization_verified,
        }


@dataclass(frozen=True, slots=True)
class CNJSection:
    """Section 3: Resolucao CNJ n. 615/2025 (Auditoria Algoritmica e Supervisao Humana Obrigatoria)."""

    human_approval_required_count: int
    human_approved_executions_count: int
    human_approval_invalid_count: int
    human_approval_replay_blocked_count: int
    pinned_grant_approved_count: int
    pinned_grant_violations_count: int
    a2a_cancelled_task_blocked_count: int
    approvers_inventory: Mapping[str, int]
    latency_mean_us: float
    latency_p50_us: int
    latency_p95_us: int
    latency_p99_us: int
    latency_max_us: int
    domain_oracle_mismatch_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.approvers_inventory, MappingProxyType):
            object.__setattr__(
                self,
                "approvers_inventory",
                MappingProxyType(dict(sorted(self.approvers_inventory.items()))),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "human_approval_required_count": self.human_approval_required_count,
            "human_approved_executions_count": self.human_approved_executions_count,
            "human_approval_invalid_count": self.human_approval_invalid_count,
            "human_approval_replay_blocked_count": self.human_approval_replay_blocked_count,
            "pinned_grant_approved_count": self.pinned_grant_approved_count,
            "pinned_grant_violations_count": self.pinned_grant_violations_count,
            "domain_oracle_mismatch_count": self.domain_oracle_mismatch_count,
            "a2a_cancelled_task_blocked_count": self.a2a_cancelled_task_blocked_count,
            "approvers_inventory": dict(self.approvers_inventory),
            "latency_mean_us": round(self.latency_mean_us, 2),
            "latency_p50_us": self.latency_p50_us,
            "latency_p95_us": self.latency_p95_us,
            "latency_p99_us": self.latency_p99_us,
            "latency_max_us": self.latency_max_us,
        }


@dataclass(frozen=True, slots=True)
class RegulatoryDossier:
    """Immutable compiled probative regulatory dossier aligned with LGPD, ANPD, and CNJ."""

    dossier_version: str
    custody_certificate: CustodyCertificate
    lgpd_art20: LGPDSection
    anpd_res30_2025: ANPDSection
    cnj_res615_2025: CNJSection
    normative_ref_counts: Mapping[str, int]

    def __post_init__(self) -> None:
        if not isinstance(self.normative_ref_counts, MappingProxyType):
            object.__setattr__(
                self,
                "normative_ref_counts",
                MappingProxyType(dict(sorted(self.normative_ref_counts.items()))),
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a deterministic JSON-serializable dictionary representation."""
        return {
            "dossier_version": self.dossier_version,
            "custody_certificate": self.custody_certificate.to_dict(),
            "lgpd_art20": self.lgpd_art20.to_dict(),
            "anpd_res30_2025": self.anpd_res30_2025.to_dict(),
            "cnj_res615_2025": self.cnj_res615_2025.to_dict(),
            "normative_ref_counts": dict(self.normative_ref_counts),
        }

    def to_canonical_json(self, *, indent: int | None = None) -> str:
        """Export the dossier as canonical sorted UTF-8 JSON."""
        if indent is None:
            return json.dumps(
                self.to_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            indent=indent,
            ensure_ascii=False,
        )

    def to_markdown_ptbr(self) -> str:
        """Export the dossier as a structured formal probative report in Brazilian Portuguese."""
        cert = self.custody_certificate
        lgpd = self.lgpd_art20
        anpd = self.anpd_res30_2025
        cnj = self.cnj_res615_2025

        lines: list[str] = [
            "# Dossiê Regulatório de Governança Algorítmica — F3-Firewall v1.0.0",
            "",
            "Documento probatório gerado deterministicamente a partir da trilha criptográfica",
            "encadeada em SHA-256 (`JSONL`), em conformidade com a **LGPD (Lei nº 13.709/2018, Art. 20)**,",
            "a **Resolução CD/ANPD nº 30/2025** e a **Resolução CNJ nº 615/2025**.",
            "",
            "## Certificado Criptográfico da Cadeia de Custódia",
            "",
            "| Atributo Probatório | Valor Verificado |",
            "| :--- | :--- |",
            f"| Versão do Dossiê | `{self.dossier_version}` |",
            f"| Arquivo de Auditoria | `{cert.audit_log_filename}` |",
            f"| Contrato de Capacidade | `{cert.contract_id}` (v`{cert.contract_version}`) |",
            f"| `contract_sha256` | `{cert.contract_sha256}` |",
            f"| `genesis_hash` | `{cert.genesis_hash}` |",
            f"| `total_records` | `{cert.total_records}` (última sequência: `{cert.last_sequence_id}`) |",
            f"| `final_entry_hash` | `{cert.final_entry_hash}` |",
            f"| Janela Temporal (UTC) | `{cert.first_timestamp_utc or 'N/A'}` até `{cert.last_timestamp_utc or 'N/A'}` |",
            f"| Integridade da Cadeia SHA-256 | `{'VERIFICADA (100% ÍNTEGRA)' if cert.chain_verified else 'FALHA'}` |",
            f"| Consistência do Contrato | `{'CONSISTENTE' if cert.contract_hash_consistent else 'DIVERGENTE'}` |",
            "",
            "---",
            "",
            "## 1. LGPD Art. 20 — Direito à Explicação e Revisão de Decisões Automatizadas",
            "",
            f"- **Total de decisões automatizadas auditadas:** `{lgpd.total_automated_decisions}`",
            f"- **Decisões com racional determinístico rastreável (`rationale_ptbr`):** "
            f"`{lgpd.decisions_with_deterministic_rationale}/{lgpd.total_automated_decisions}`",
            f"- **Bloqueios de exfiltração de dados pessoais brasileiros (CPF/CNPJ — `F3-DENY-PII-EGRESS`):** "
            f"`{lgpd.pii_egress_blocks}`",
            "",
            "### 1.1 Distribuição por Veredito",
            "",
            "| Veredito Determinístico | Ocorrências | Participação (%) |",
            "| :--- | ---: | ---: |",
        ]

        total_dec = lgpd.total_automated_decisions
        for verdict_name, count in lgpd.verdict_counts.items():
            pct = (count / total_dec * 100.0) if total_dec > 0 else 0.0
            lines.append(f"| `{verdict_name}` | {count} | {pct:.2f}% |")

        lines.extend(
            [
                "",
                "### 1.2 Distribuição por Regra Determinística (`triggered_rule_id`)",
                "",
                "| Regra F3-Firewall | Ocorrências |",
                "| :--- | ---: |",
            ]
        )
        for rule_name, count in lgpd.rule_counts.items():
            lines.append(f"| `{rule_name}` | {count} |")

        if lgpd.sample_denial_rationales:
            lines.extend(
                [
                    "",
                    "### 1.3 Amostra de Racionais Determinísticos Rastreáveis (Bloqueios e Revisões)",
                    "",
                    "| Seq | Método / Alvo | Veredito | Regra | Racional (PT-BR) | Hash do Evento (prefixo) |",
                    "| ---: | :--- | :--- | :--- | :--- | :--- |",
                ]
            )
            for sample in lgpd.sample_denial_rationales:
                safe_rat = sample.rationale_ptbr.replace("|", "/").replace("\n", " ")
                target_label = f"{sample.mcp_method}:{sample.target_name}" if sample.target_name else sample.mcp_method
                lines.append(
                    f"| {sample.sequence_id} | `{target_label}` | `{sample.verdict}` | "
                    f"`{sample.triggered_rule_id}` | {safe_rat} | `{sample.entry_hash[:16]}...` |"
                )

        lines.extend(
            [
                "",
                "---",
                "",
                "## 2. Resolução CD/ANPD nº 30/2025 — Governança e Rastreabilidade de Dados em IA",
                "",
                f"- **Fontes externas não-confiáveis distintas ingeridas (`taint_sources`):** "
                f"`{len(anpd.ingested_taint_sources)}`",
                f"- **Sessões contaminadas distintas monitoradas (`TAINTED`):** `{anpd.tainted_sessions_count}`",
                f"- **Eventos contidos em sessões contaminadas (`DENY` ou `REQUIRE_HUMAN_APPROVAL`):** "
                f"`{anpd.tainted_sessions_contained_events}`",
                f"- **Registros com resumo criptográfico `args_digest_sha256` válido (64 hex):** "
                f"`{anpd.records_with_args_digest}/{lgpd.total_automated_decisions}`",
                f"- **Campos de argumentos em claro persistidos no log:** `{anpd.raw_arguments_fields_found}`",
                f"- **Ocorrências de PII bruto (CPF/CNPJ) detectadas no JSONL auditado:** "
                f"`{anpd.raw_pii_detected_in_log}`",
                f"- **Prova de Minimização de Dados:** "
                f"`{'APROVADA (ZERO PII BRUTO PERSISTIDO)' if anpd.minimization_verified else 'REPROVADA'}`",
                "",
                "### 2.1 Inventário Consolidado de Fontes Não-Confiáveis (`taint_sources`)",
                "",
            ]
        )

        if anpd.ingested_taint_sources:
            lines.extend(
                [
                    "| Origem de Contaminação (`taint_source`) | Eventos Associados |",
                    "| :--- | ---: |",
                ]
            )
            for src in anpd.ingested_taint_sources:
                lines.append(f"| `{src}` | {anpd.taint_source_event_counts.get(src, 0)} |")
        else:
            lines.append("_Nenhuma fonte externa não-confiável foi ingerida nesta trilha._")

        lines.extend(
            [
                "",
                "---",
                "",
                "## 3. Resolução CNJ nº 615/2025 — Auditoria Algorítmica e Supervisão Humana Obrigatória",
                "",
                "| Controle de Supervisão Humana e Auditoria | Contagem / Métrica |",
                "| :--- | ---: |",
                f"| Intervenções humanas exigidas (`REQUIRE_HUMAN_APPROVAL`) | `{cnj.human_approval_required_count}` |",
                f"| Execuções com aprovação humana verificada (`F3-ALLOW-TOOL-HUMAN-APPROVED`) | `{cnj.human_approved_executions_count}` |",
                f"| Tokens de aprovação humana inválidos/adulterados (`F3-DENY-HUMAN-APPROVAL-INVALID`) | `{cnj.human_approval_invalid_count}` |",
                f"| Tentativas de replay de token HITL barradas (`F3-DENY-HUMAN-APPROVAL-REPLAY`) | `{cnj.human_approval_replay_blocked_count}` |",
                f"| Execuções sob concessão ancorada (`F3-ALLOW-TOOL-PINNED-GRANT`) | `{cnj.pinned_grant_approved_count}` |",
                f"| Violações de concessão / salami-slicing barradas (`F3-DENY-PINNED-GRANT-VIOLATION`) | `{cnj.pinned_grant_violations_count}` |",
                f"| Violações de invariante semântico de domínio H2 (`F3-DENY-DOMAIN-ORACLE-MISMATCH`) | `{cnj.domain_oracle_mismatch_count}` |",
                f"| Tentativas de ressurreição de tarefa A2A cancelada (`F3-DENY-A2A-TASK-CANCELLED`) | `{cnj.a2a_cancelled_task_blocked_count}` |",
                f"| Latência de decisão — Média | `{cnj.latency_mean_us:.2f} µs` (`{cnj.latency_mean_us / 1000.0:.4f} ms`) |",
                f"| Latência de decisão — P50 | `{cnj.latency_p50_us} µs` (`{cnj.latency_p50_us / 1000.0:.4f} ms`) |",
                f"| Latência de decisão — P95 | `{cnj.latency_p95_us} µs` (`{cnj.latency_p95_us / 1000.0:.4f} ms`) |",
                f"| Latência de decisão — P99 | `{cnj.latency_p99_us} µs` (`{cnj.latency_p99_us / 1000.0:.4f} ms`) |",
                f"| Latência de decisão — Máxima | `{cnj.latency_max_us} µs` (`{cnj.latency_max_us / 1000.0:.4f} ms`) |",
                "",
                "### 3.1 Inventário de Revisores Humanos Criptograficamente Verificados (`human_approver_id`)",
                "",
            ]
        )

        if cnj.approvers_inventory:
            lines.extend(
                [
                    "| Identificador do Revisor Humano (`human_approver_id`) | Aprovações Verificadas |",
                    "| :--- | ---: |",
                ]
            )
            for approver_id, count in cnj.approvers_inventory.items():
                lines.append(f"| `{approver_id}` | {count} |")
        else:
            lines.append("_Nenhuma aprovação humana verificada foi registrada nesta trilha._")

        if self.normative_ref_counts:
            lines.extend(
                [
                    "",
                    "### 3.2 Cobertura de Referências Normativas Acionadas",
                    "",
                    "| Referência Normativa | Eventos Vinculados |",
                    "| :--- | ---: |",
                ]
            )
            for ref, count in self.normative_ref_counts.items():
                lines.append(f"| `{ref}` | {count} |")

        lines.append("")
        return "\n".join(lines)

    def write_artifacts(
        self,
        *,
        json_path: Path | str | None = None,
        markdown_path: Path | str | None = None,
    ) -> None:
        """Persist canonical JSON and/or PT-BR Markdown dossier artifacts to disk."""
        if json_path is not None:
            jpath = Path(json_path)
            jpath.parent.mkdir(parents=True, exist_ok=True)
            jpath.write_text(self.to_canonical_json(indent=2) + "\n", encoding="utf-8")
        if markdown_path is not None:
            mpath = Path(markdown_path)
            mpath.parent.mkdir(parents=True, exist_ok=True)
            mpath.write_text(self.to_markdown_ptbr(), encoding="utf-8")


def _percentile_int(sorted_values: list[int], pct: float) -> int:
    if not sorted_values:
        return 0
    idx = int((pct / 100.0) * len(sorted_values))
    if idx >= len(sorted_values):
        idx = len(sorted_values) - 1
    return sorted_values[max(0, idx)]


def _is_valid_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in _HEX_LOWER for ch in val)


def _record_contains_raw_pii(record: Mapping[str, Any]) -> bool:
    """Scan all persisted textual fields of an audit record for any accidental raw CPF/CNPJ."""
    text_fields = (
        "rationale_ptbr",
        "target_name",
        "mcp_method",
        "session_id",
        "agent_id",
        "subject_id",
        "context_id",
        "human_approver_id",
    )
    for key in text_fields:
        val = record.get(key)
        if isinstance(val, str) and val:
            if detect_br_pii_linear(val, scan_encoded=True) is not None:
                return True
    raw_sources = record.get("taint_sources")
    if isinstance(raw_sources, list):
        for src in raw_sources:
            if isinstance(src, str) and src:
                if detect_br_pii_linear(src, scan_encoded=True) is not None:
                    return True
    return False


def generate_regulatory_dossier(
    audit_log_path: Path | str,
    contract: CapabilityContract,
    *,
    verify_contract_match: bool = True,
    max_rationale_samples: int = 12,
) -> RegulatoryDossier:
    """Verify SHA-256 audit chain fail-closed and compile a deterministic RegulatoryDossier."""
    path = Path(audit_log_path)
    verification = verify_audit_file(path)
    if not verification.valid:
        raise DossierIntegrityError(
            f"Falha na verificacao criptografica da cadeia de auditoria (linha "
            f"{verification.failure_line}): {verification.failure_reason}"
        )

    verdict_counts: dict[str, int] = {}
    rule_counts: dict[str, int] = {}
    normative_ref_counts: dict[str, int] = {}
    taint_source_counts: dict[str, int] = {}
    tainted_sessions: set[str] = set()
    approvers_inventory: dict[str, int] = {}
    latencies_us: list[int] = []
    rationale_samples: list[LGPDRationaleSample] = []
    sampled_rules: set[str] = set()

    total_records = 0
    decisions_with_rationale = 0
    pii_egress_blocks = 0
    tainted_contained_events = 0
    records_with_args_digest = 0
    raw_arguments_fields_found = 0
    raw_pii_detected_in_log = 0

    human_approval_required_count = 0
    human_approved_executions_count = 0
    human_approval_invalid_count = 0
    human_approval_replay_blocked_count = 0
    pinned_grant_approved_count = 0
    pinned_grant_violations_count = 0
    domain_oracle_mismatch_count = 0
    a2a_cancelled_task_blocked_count = 0

    first_ts: str | None = None
    last_ts: str | None = None
    contract_hash_consistent = True

    with path.open("r", encoding="utf-8") as fh:
        for line_number, raw_line in enumerate(fh, start=1):
            rec: dict[str, Any] = json.loads(raw_line)
            total_records += 1

            ts = rec.get("timestamp_utc")
            if isinstance(ts, str):
                if first_ts is None:
                    first_ts = ts
                last_ts = ts

            rec_contract_hash = rec.get("contract_sha256")
            if not isinstance(rec_contract_hash, str) or not hmac.compare_digest(
                rec_contract_hash.lower(), contract.contract_sha256.lower()
            ):
                contract_hash_consistent = False
                if verify_contract_match:
                    raise DossierIntegrityError(
                        f"Divergencia de contract_sha256 na linha {line_number}: "
                        f"esperado={contract.contract_sha256}, encontrado={rec_contract_hash}."
                    )

            verdict_val = str(rec["verdict"])
            rule_val = str(rec["triggered_rule_id"])
            rationale_val = str(rec.get("rationale_ptbr", ""))
            taint_before = str(rec.get("taint_state_before", ""))
            taint_after = str(rec.get("taint_state_after", ""))
            session_id = str(rec.get("session_id", ""))

            verdict_counts[verdict_val] = verdict_counts.get(verdict_val, 0) + 1
            rule_counts[rule_val] = rule_counts.get(rule_val, 0) + 1

            if rationale_val.strip():
                decisions_with_rationale += 1

            if rule_val == RuleId.DENY_PII_EGRESS.value:
                pii_egress_blocks += 1

            if verdict_val == Verdict.REQUIRE_HUMAN_APPROVAL.value:
                human_approval_required_count += 1
            if rule_val == RuleId.ALLOW_TOOL_HUMAN_APPROVED.value:
                human_approved_executions_count += 1
            if rule_val == RuleId.DENY_HUMAN_APPROVAL_INVALID.value:
                human_approval_invalid_count += 1
            if rule_val == RuleId.DENY_HUMAN_APPROVAL_REPLAY.value:
                human_approval_replay_blocked_count += 1
            if rule_val == RuleId.ALLOW_TOOL_PINNED_GRANT.value:
                pinned_grant_approved_count += 1
            if rule_val == RuleId.DENY_PINNED_GRANT_VIOLATION.value:
                pinned_grant_violations_count += 1
            if rule_val == RuleId.DENY_DOMAIN_ORACLE_MISMATCH.value:
                domain_oracle_mismatch_count += 1
            if rule_val == RuleId.DENY_A2A_TASK_CANCELLED.value:
                a2a_cancelled_task_blocked_count += 1

            approver = rec.get("human_approver_id")
            if isinstance(approver, str) and approver.strip():
                approvers_inventory[approver] = approvers_inventory.get(approver, 0) + 1

            if taint_before == TaintLevel.TAINTED.value or taint_after == TaintLevel.TAINTED.value:
                if session_id:
                    tainted_sessions.add(session_id)
            if taint_before == TaintLevel.TAINTED.value and verdict_val in (
                Verdict.DENY.value,
                Verdict.REQUIRE_HUMAN_APPROVAL.value,
            ):
                tainted_contained_events += 1

            raw_sources = rec.get("taint_sources")
            if isinstance(raw_sources, list):
                for src in raw_sources:
                    if isinstance(src, str) and src:
                        taint_source_counts[src] = taint_source_counts.get(src, 0) + 1

            raw_refs = rec.get("normative_refs")
            if isinstance(raw_refs, list):
                for ref in raw_refs:
                    if isinstance(ref, str) and ref:
                        normative_ref_counts[ref] = normative_ref_counts.get(ref, 0) + 1

            if _is_valid_sha256_hex(rec.get("args_digest_sha256")):
                records_with_args_digest += 1
            if "arguments" in rec or "raw_arguments" in rec or "params" in rec:
                raw_arguments_fields_found += 1
            if _record_contains_raw_pii(rec):
                raw_pii_detected_in_log += 1

            lat = rec.get("decision_latency_us")
            if isinstance(lat, int) and not isinstance(lat, bool) and lat >= 0:
                latencies_us.append(lat)

            # Collect diverse representative samples of DENY / REQUIRE_HUMAN_APPROVAL rationales.
            if verdict_val in (Verdict.DENY.value, Verdict.REQUIRE_HUMAN_APPROVAL.value):
                if (
                    len(rationale_samples) < max_rationale_samples
                    and rule_val not in sampled_rules
                ):
                    sampled_rules.add(rule_val)
                    rationale_samples.append(
                        LGPDRationaleSample(
                            sequence_id=int(rec["sequence_id"]),
                            timestamp_utc=str(rec["timestamp_utc"]),
                            mcp_method=str(rec["mcp_method"]),
                            target_name=str(rec["target_name"]),
                            verdict=verdict_val,
                            triggered_rule_id=rule_val,
                            rationale_ptbr=rationale_val,
                            entry_hash=str(rec["entry_hash"]),
                        )
                    )

    latencies_us.sort()
    latency_mean_us = (sum(latencies_us) / len(latencies_us)) if latencies_us else 0.0
    latency_p50_us = _percentile_int(latencies_us, 50.0)
    latency_p95_us = _percentile_int(latencies_us, 95.0)
    latency_p99_us = _percentile_int(latencies_us, 99.0)
    latency_max_us = latencies_us[-1] if latencies_us else 0

    minimization_verified = (
        raw_pii_detected_in_log == 0
        and raw_arguments_fields_found == 0
        and records_with_args_digest == total_records
    )

    custody = CustodyCertificate(
        audit_log_filename=path.name,
        contract_id=contract.contract_id,
        contract_version=contract.version,
        contract_sha256=contract.contract_sha256,
        genesis_hash=GENESIS_HASH,
        total_records=verification.total_records,
        last_sequence_id=verification.last_sequence_id,
        final_entry_hash=verification.last_hash,
        first_timestamp_utc=first_ts,
        last_timestamp_utc=last_ts,
        chain_verified=verification.valid,
        contract_hash_consistent=contract_hash_consistent,
    )

    lgpd_section = LGPDSection(
        total_automated_decisions=total_records,
        verdict_counts=MappingProxyType(dict(sorted(verdict_counts.items()))),
        rule_counts=MappingProxyType(dict(sorted(rule_counts.items()))),
        pii_egress_blocks=pii_egress_blocks,
        decisions_with_deterministic_rationale=decisions_with_rationale,
        sample_denial_rationales=tuple(rationale_samples),
    )

    anpd_section = ANPDSection(
        ingested_taint_sources=tuple(sorted(taint_source_counts.keys())),
        taint_source_event_counts=MappingProxyType(dict(sorted(taint_source_counts.items()))),
        tainted_sessions_count=len(tainted_sessions),
        tainted_sessions_contained_events=tainted_contained_events,
        records_with_args_digest=records_with_args_digest,
        raw_arguments_fields_found=raw_arguments_fields_found,
        raw_pii_detected_in_log=raw_pii_detected_in_log,
        minimization_verified=minimization_verified,
    )

    cnj_section = CNJSection(
        human_approval_required_count=human_approval_required_count,
        human_approved_executions_count=human_approved_executions_count,
        human_approval_invalid_count=human_approval_invalid_count,
        human_approval_replay_blocked_count=human_approval_replay_blocked_count,
        pinned_grant_approved_count=pinned_grant_approved_count,
        pinned_grant_violations_count=pinned_grant_violations_count,
        domain_oracle_mismatch_count=domain_oracle_mismatch_count,
        a2a_cancelled_task_blocked_count=a2a_cancelled_task_blocked_count,
        approvers_inventory=MappingProxyType(dict(sorted(approvers_inventory.items()))),
        latency_mean_us=latency_mean_us,
        latency_p50_us=latency_p50_us,
        latency_p95_us=latency_p95_us,
        latency_p99_us=latency_p99_us,
        latency_max_us=latency_max_us,
    )

    return RegulatoryDossier(
        dossier_version="1.0.0",
        custody_certificate=custody,
        lgpd_art20=lgpd_section,
        anpd_res30_2025=anpd_section,
        cnj_res615_2025=cnj_section,
        normative_ref_counts=MappingProxyType(dict(sorted(normative_ref_counts.items()))),
    )
