# F3-Firewall v1.0.0 (Pesquisa H5 — Polybee AI Research)

[![F3-Firewall CI](https://github.com/henrique-polybee/F3-Firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/henrique-polybee/F3-Firewall/actions/workflows/ci.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24844956.svg)](https://doi.org/10.5281/zenodo.24844956)
[![Preprint PDF](https://img.shields.io/badge/Preprint-PDF%20(v1.0.0%20%5Bcs.CR%5D)-B31B1B.svg)](paper/Polybee_F3_Firewall_v1_0_arXiv_Preprint.pdf)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.14+](https://img.shields.io/badge/Python-3.14%2B%20stdlib--only-brightgreen.svg)](pyproject.toml)

**Acesso Rápido:** [Preprint Científico em PDF (`paper/Polybee_F3_Firewall_v1_0_arXiv_Preprint.pdf`)](paper/Polybee_F3_Firewall_v1_0_arXiv_Preprint.pdf) | [Fonte LaTeX arXiv (`paper/main.tex`)](paper/main.tex) | [Relatório Técnico Executivo PT-BR (`paper/relatorio_tecnico_ptbr.md`)](paper/relatorio_tecnico_ptbr.md) | [Dossiê Regulatório LGPD/ANPD/CNJ (`artifacts/regulatory_dossier_v1.md`)](artifacts/regulatory_dossier_v1.md) | [Política de Segurança (`SECURITY.md`)](SECURITY.md)

**Repositório Oficial:** [https://github.com/henrique-polybee/F3-Firewall](https://github.com/henrique-polybee/F3-Firewall) | **DOI (Zenodo v1.0.0):** [10.5281/zenodo.24844956](https://doi.org/10.5281/zenodo.24844956) (Concept DOI: [10.5281/zenodo.24844955](https://doi.org/10.5281/zenodo.24844955)) | **Autoria:** Henrique Oliveira ([ORCID 0009-0004-2730-292X](https://orcid.org/0009-0004-2730-292X) — Polybee AI Research, [https://polybee.ai](https://polybee.ai))

Middleware determinístico *fail-closed* **wire-to-wire** (`bytes -> bytes` JSON-RPC 2.0) e **ponte IPC `stdio` multi-processo real** de segurança, descoberta dinâmica de schemas anti *live Rug-Pull*, controle de proveniência (*taint tracking*), concessões ancoradas por valor com orçamento anti *salami-slicing* (`ValuePinnedGrant`), aprovação humana verificável *Single-Use* (`HumanApprovalToken`), isolamento **A2A** anti *Zombie Task Revival*, predicados determinísticos de domínio opcionais (**conexão H5 + H2**), auditoria criptográfica encadeada em SHA-256 e compilação automática de **Dossiê Regulatório (LGPD Art. 20 / ANPD Res. 30/2025 / CNJ Res. 615/2025)** para protocolos agênticos **Model Context Protocol (MCP)** e **Agent2Agent (A2A)**.

Implementado **100% com a biblioteca padrão do Python 3.14+** (zero dependências externas em runtime, zero uso do módulo `re`, 100% *type hints* estritos e `dataclasses` imutáveis com `slots=True`).

## Arquitetura v1.0.0

```text
MCP / A2A Client & Agent (stdio / Streamable HTTP / JSON-RPC 2.0 UTF-8 bytes)
        │  raw_frame_bytes (JSON-RPC 2.0 + _meta/metadata)
        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ F3StdioBridge (src/f3_firewall/stdio_bridge.py)                              │
│  • Ciclo de vida multi-processo real via asyncio.create_subprocess_exec      │
│  • Pipes OS Windows (stdin/stdout) com timeout defensivo anti-bloqueio       │
│  • Modo estrito require_live_schema_handshake=True (tabela nasce vazia)      │
├──────────────────────────────────────────────────────────────────────────────┤
│ F3WireProxy (src/f3_firewall/wire.py)                                        │
│  0. Guarda pré-parse max_payload_bytes ANTES de json.loads (anti-DoS)        │
│     + Mapeamento bidirecional MCP (tools/*, resources/read) & A2A (tasks/*)  │
│     + Resposta canônica UTF-8 com _f3_governance + wire_total_latency_ns     │
├──────────────────────────────────────────────────────────────────────────────┤
│ F3FirewallInterceptor (src/f3_firewall/interceptor.py)                       │
│  1. Guarda de contrato & auditoria ativa (fail-closed)                       │
│  2. HMAC-SHA256 + Anti-Taint-Laundering (LRU + filtro de Bloom fixo 128 KiB) │
│  3. Guarda estrutural iterativa (max_payload_bytes, max_json_depth)          │
│  4. Autorização MCP/A2A + Anti Zombie Task Revival (tasks/cancel -> DENY)    │
│  5. Handshake Dinâmico Live Schema (tools/list -> registro/revogação live)   │
│  6. Inspetor O(n) ReDoS-free (SAFE_PATH, AST, Unicode/Bidi, CPF + CNPJ       │
│     Alfanumérico RFB 2026 + Hex minúsculo/0x + Base64 URL-safe)              │
│  7. Oráculos Determinísticos de Domínio opcionais H5+H2 (domain_verifiers -> │
│     F3-DENY-DOMAIN-ORACLE-MISMATCH fechando manipulações intra-grant)        │
│  8. Proveniência monotônica (TRUSTED -> TAINTED), ValuePinnedGrant           │
│     (max_uses + max_cumulative_numeric) & HITL Single-Use (anti-replay)      │
│  9. Pós-resposta: validação tools/list (Anti Tool Poisoning / live Rug-Pull) │
└───────┬──────────────────────────────────────────────────────┬───────────────┘
        │ ALLOW (pipe OS real -> reference_mcp_server.py)      │ Evento encadeado O(1)
        ▼                                                      ▼
  Real MCP / A2A Subprocess Server             AuditLogger (src/f3_firewall/audit.py)
  (scripts/reference_mcp_server.py)            Timeouts defensivos + JSONL SHA-256
                                               -> RegulatoryDossier v1.0.0 (dossier.py)
```

## Novidades da Release Científica v1.0.0 (arXiv / Zenodo Ready)

1. **Ponte IPC `stdio` Multi-Processo Real e Handshake Dinâmico de Schemas (`stdio_bridge.py`, `reference_mcp_server.py`, `interceptor.py`)**:
   - `F3FirewallInterceptor(..., require_live_schema_handshake=True)` inicia com a tabela de hashes observados vazia; nenhuma ferramenta com `expected_schema_sha256` pode executar `tools/call` antes que um `tools/list` real valide e registre dinamicamente o hash canônico de seu `inputSchema`. Se um `tools/list` subsequente mutar o schema (*live Rug-Pull*), o registro da ferramenta é revogado imediatamente e `F3-DENY-TOOL-POISONING` é disparado.
   - `F3StdioBridge` gerencia subprocessos MCP reais sobre pipes `stdin`/`stdout` do Windows com timeout defensivo por chamada e encerramento limpo garantido.
   - `AuditLogger` incorpora timeouts defensivos em `flush()` e `close()` para impedir travamentos em encerramentos abruptos no Windows.
2. **Predicados Determinísticos de Domínio Opcionais — Conexão H5 + H2 (`contracts.py`, `interceptor.py`)**:
   - Registro opcional de verificadores simbólicos puros por ferramenta (`domain_verifiers`), incluindo o oráculo de referência `verify_fiscal_reconciliation_oracle` (reconciliação exata em `Decimal` de `valor_brl` contra soma de itens e `integridade_fiscal_sha256`), fechando manipulações semânticas intra-teto (`F3-DENY-DOMAIN-ORACLE-MISMATCH`).
3. **Experimento Definitivo do Artigo (`scripts/run_paper_evaluation.py`)**:
   - **Estudo Expandido de Fronteira Residual (`N = 640`, `seed = 202701`)**: 200 casos Benignos Difíceis + 400 `V1`–`V5` + 40 `V6_Residual_Boundary` (`V6a` esteganografia em língua natural em `TAINTED` vs. `TRUSTED`; `V6b` manipulação semântica intra-grant comparando `F3_v1_ProtocolOnly` vs. `F3_v1_WithDomainOracle`).
   - **Contenção Física de CPU, Preempção NT e Autoproteção Nativa Self-QoS (`qos.py`, 4 Regimes)**: 500 requisições wire-to-wire em repouso (0 workers), 4 núcleos físicos (`4 x 8 MB = 32 MB`), saturação total de 8 threads SMT em prioridade igual desprotegida (`8 x 4 MB`, workers `NORMAL` intocados — medindo empiricamente a preempção do quantum de `15,625 ms` do Windows NT) e saturação total de 8 threads SMT com `apply_control_plane_qos()` (`ABOVE_NORMAL_PRIORITY_CLASS`, sem privilégios de Administrador e sem tocar nos workers externos), restaurando P99 sub-milissegundo / `< 15,0 ms`.
   - **Benchmark IPC Multi-Processo Real Windows (`N = 300`)**: medição separada de `cold_boot_handshake_ms` (primeiro `tools/list` pós-spawn `python.exe`), `warm_handshake_ms` (subprocesso aquecido), latência interna do firewall, RTT puro do pipe OS e RTT total End-to-End, além de verificação completa de *live Rug-Pull*.
4. **Empacotamento Científico Open-Core e Manuscrito arXiv Reconciliado 1:1**:
   - `LICENSE` (MIT — Polybee AI Research / Henrique), `CITATION.cff` (CFF 1.2.0 apontando para `https://github.com/henrique-polybee/F3-Firewall`), geração determinística de macros, tabelas LaTeX, `paper/main.bbl` pré-compilado para AutoTeX do arXiv e relatório executivo PT-BR (`scripts/generate_paper_macros.py`), verificador sintático/reconciliação 1:1 + empacotador arXiv (`scripts/verify_paper_reconciliation.py`), manuscrito científico completo (`paper/main.tex`, `paper/main.bbl`, `paper/references.bib`) e orquestrador único de 6 etapas (`scripts/reproduce_all.py`).

## Reprodução Completa em Um Comando

```powershell
python -W error scripts/reproduce_all.py
```

Comandos individuais opcionais:

```powershell
# Suíte completa de 33 testes unitários e de integração (inclui IPC stdio real & Self-QoS)
python -W error -m unittest discover -s tests -v

# Stress benchmark científico de 3 regimes (IC 95% de Wilson)
python -W error scripts/run_poc_benchmark.py

# Experimento definitivo do artigo (V6 + Contenção 4-Core + IPC Real Windows)
python -W error scripts/run_paper_evaluation.py
```

## Artefatos Gerados e Manuscrito Científico

- [`artifacts/paper_evaluation_v1.json`](artifacts/paper_evaluation_v1.json) — Resultados consolidados em JSON canônico dos 3 experimentos finais + casos residuais documentados individualmente + resumo do dossiê regulatório.
- [`artifacts/paper_tables_v1.md`](artifacts/paper_tables_v1.md) — Tabelas científicas prontas em Markdown para inspeção rápida.
- [`artifacts/regulatory_dossier_v1.md`](artifacts/regulatory_dossier_v1.md) — Dossiê Regulatório probatório v1.0.0 (LGPD Art. 20 / ANPD Res. 30/2025 / CNJ Res. 615/2025).
- [`paper/Polybee_F3_Firewall_v1_0_arXiv_Preprint.pdf`](paper/Polybee_F3_Firewall_v1_0_arXiv_Preprint.pdf) — Preprint científico compilado em PDF (14 páginas, 3 figuras vetoriais, 5 tabelas, padrão editorial Polybee AI Research), pronto para publicação em `polybee.ai` e distribuição aberta.
- [`artifacts/arxiv_submission_f3_firewall_v1.tar.gz`](artifacts/arxiv_submission_f3_firewall_v1.tar.gz) — Pacote LaTeX autocontido pronto para upload no arXiv (`main.tex`, `main.bbl`, `generated_metrics.tex`, `generated_tables.tex` e figuras vetoriais `fig1`–`fig3.pdf`).
- [`paper/main.tex`](paper/main.tex) & [`paper/references.bib`](paper/references.bib) — Código-fonte LaTeX do preprint científico para arXiv (`cs.CR` / `cs.AI` / `cs.SE`), reconciliado 1:1 com o JSON empírico via macros determinísticas.
- [`paper/relatorio_tecnico_ptbr.md`](paper/relatorio_tecnico_ptbr.md) — Relatório técnico executivo em Português Brasileiro (Polybee AI Research / fomento FAPESP PIPE / EMBRAPII / REDATA).

## Licença e Citação

Distribuído sob licença **MIT** ([`LICENSE`](LICENSE)). Para citações acadêmicas, utilize [`CITATION.cff`](CITATION.cff), o Version DOI Zenodo [10.5281/zenodo.24844956](https://doi.org/10.5281/zenodo.24844956) (Concept DOI [10.5281/zenodo.24844955](https://doi.org/10.5281/zenodo.24844955)), ou consulte [https://github.com/henrique-polybee/F3-Firewall](https://github.com/henrique-polybee/F3-Firewall).
