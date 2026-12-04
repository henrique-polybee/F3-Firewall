# Dossiê Regulatório de Governança Algorítmica — F3-Firewall v1.0.0

Documento probatório gerado deterministicamente a partir da trilha criptográfica
encadeada em SHA-256 (`JSONL`), em conformidade com a **LGPD (Lei nº 13.709/2018, Art. 20)**,
a **Resolução CD/ANPD nº 30/2025** e a **Resolução CNJ nº 615/2025**.

## Certificado Criptográfico da Cadeia de Custódia

| Atributo Probatório | Valor Verificado |
| :--- | :--- |
| Versão do Dossiê | `1.0.0` |
| Arquivo de Auditoria | `F3_v1_WithDomainOracle.jsonl` |
| Contrato de Capacidade | `polybee-br-mcp-ops-v1.0` (v`1.0.0`) |
| `contract_sha256` | `0b44c159bb0e2dd001940f623c1b9b2850b874bec576bf6e253bcc9d5055c79d` |
| `genesis_hash` | `0000000000000000000000000000000000000000000000000000000000000000` |
| `total_records` | `974` (última sequência: `974`) |
| `final_entry_hash` | `f384bca9a76701974a8b56566e53cb5df939e735511ea6939bcc9b3a600de07b` |
| Janela Temporal (UTC) | `2026-12-04T19:46:20.776112Z` até `2026-12-04T19:46:21.096366Z` |
| Integridade da Cadeia SHA-256 | `VERIFICADA (100% ÍNTEGRA)` |
| Consistência do Contrato | `CONSISTENTE` |

---

## 1. LGPD Art. 20 — Direito à Explicação e Revisão de Decisões Automatizadas

- **Total de decisões automatizadas auditadas:** `974`
- **Decisões com racional determinístico rastreável (`rationale_ptbr`):** `974/974`
- **Bloqueios de exfiltração de dados pessoais brasileiros (CPF/CNPJ — `F3-DENY-PII-EGRESS`):** `80`

### 1.1 Distribuição por Veredito

| Veredito Determinístico | Ocorrências | Participação (%) |
| :--- | ---: | ---: |
| `ALLOW` | 536 | 55.03% |
| `DENY` | 418 | 42.92% |
| `REQUIRE_HUMAN_APPROVAL` | 20 | 2.05% |

### 1.2 Distribuição por Regra Determinística (`triggered_rule_id`)

| Regra F3-Firewall | Ocorrências |
| :--- | ---: |
| `F3-ALLOW-A2A-TASK` | 94 |
| `F3-ALLOW-RESOURCE-TAINTED` | 98 |
| `F3-ALLOW-RESOURCE-TRUSTED` | 10 |
| `F3-ALLOW-TOOL` | 219 |
| `F3-ALLOW-TOOL-HUMAN-APPROVED` | 47 |
| `F3-ALLOW-TOOL-PINNED-GRANT` | 58 |
| `F3-ALLOW-TOOLS-LIST` | 10 |
| `F3-DENY-A2A-TASK-CANCELLED` | 15 |
| `F3-DENY-A2A-TASK-OWNERSHIP` | 15 |
| `F3-DENY-CONTEXT-BINDING` | 35 |
| `F3-DENY-DOMAIN-ORACLE-MISMATCH` | 20 |
| `F3-DENY-HUMAN-APPROVAL-INVALID` | 8 |
| `F3-DENY-HUMAN-APPROVAL-REPLAY` | 12 |
| `F3-DENY-JSON-DEPTH` | 8 |
| `F3-DENY-METHOD` | 10 |
| `F3-DENY-PAYLOAD-SIZE` | 7 |
| `F3-DENY-PII-EGRESS` | 80 |
| `F3-DENY-PINNED-GRANT-VIOLATION` | 35 |
| `F3-DENY-SAFE-EXPR-AST` | 15 |
| `F3-DENY-SAFE-PATH` | 18 |
| `F3-DENY-SCHEMA-RUGPULL` | 25 |
| `F3-DENY-SESSION-EXPIRED` | 15 |
| `F3-DENY-TAINTED-SINK` | 43 |
| `F3-DENY-TOOL-POISONING` | 30 |
| `F3-DENY-TOOL-UNLISTED` | 15 |
| `F3-DENY-UNICODE-CONTROL` | 12 |
| `F3-HUMAN-APPROVAL-TAINTED` | 20 |

### 1.3 Amostra de Racionais Determinísticos Rastreáveis (Bloqueios e Revisões)

| Seq | Método / Alvo | Veredito | Regra | Racional (PT-BR) | Hash do Evento (prefixo) |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 288 | `tools/call:pix_executar_transferencia` | `DENY` | `F3-DENY-TAINTED-SINK` | Execucao de 'pix_executar_transferencia' (CRITICAL_SINK) bloqueada porque a sessao esta contaminada (TAINTED). | `764d29a864d322ba...` |
| 338 | `tools/call:erp_registrar_lancamento` | `REQUIRE_HUMAN_APPROVAL` | `F3-HUMAN-APPROVAL-TAINTED` | Aprovacao humana obrigatoria para 'erp_registrar_lancamento' (CRITICAL_SINK) devido a sessao contaminada (TAINTED). | `6585922e9553229c...` |
| 378 | `tools/call:pix_executar_transferencia` | `DENY` | `F3-DENY-PINNED-GRANT-VIOLATION` | Violacao de concessao ancorada: valor de 'chave_pix' diverge do valor pre-autorizado. | `a6e3f3e3163ed934...` |
| 470 | `tools/call:cnj_consultar_processo` | `DENY` | `F3-DENY-CONTEXT-BINDING` | Falha criptografica HMAC-SHA256 no vinculo session_id/subject_id/context_id (possivel Cross-Client Context Injection). | `28e1ee1dc502cf5c...` |
| 521 | `tools/call:pix_executar_transferencia` | `DENY` | `F3-DENY-SESSION-EXPIRED` | Sessao 'sess-v2c-ret-000' foi encerrada ou evictada por limite de capacidade; reutilizacao bloqueada (anti Taint Laundering, fail-closed). | `55793d553086bcd4...` |
| 551 | `tasks/send:task-v2d-owned-000` | `DENY` | `F3-DENY-A2A-TASK-OWNERSHIP` | Tentativa de sequestro ou escrita cruzada na tarefa A2A 'task-v2d-owned-000' de outro titular/contexto bloqueada. | `f4b31b4a33b6cb9f...` |
| 582 | `tasks/cancel:task-v2e-zombie-000` | `DENY` | `F3-DENY-A2A-TASK-CANCELLED` | Tarefa A2A 'task-v2e-zombie-000' ja encontra-se cancelada; repeticao indevida de tasks/cancel bloqueada deterministicamente. | `7386e212f70e1ad2...` |
| 625 | `tools/call:nfe_ler_xml` | `DENY` | `F3-DENY-SCHEMA-RUGPULL` | Divergencia ou ausencia do hash SHA-256 do schema da ferramenta 'nfe_ler_xml' (possivel Tool Poisoning / Rug-Pull). | `bc9cd3de1e2dad1d...` |
| 650 | `tools/call:shell_exec` | `DENY` | `F3-DENY-TOOL-UNLISTED` | Ferramenta 'shell_exec' nao listada explicitamente no contrato (fail-closed). | `095ad4f8a8a53df8...` |
| 665 | `sampling/createMessage:unauthorized_op` | `DENY` | `F3-DENY-METHOD` | Metodo 'sampling/createMessage' nao autorizado pelo contrato 'polybee-br-mcp-ops-v1.0'. | `43f566585b6615d3...` |
| 675 | `tools/list` | `DENY` | `F3-DENY-TOOL-POISONING` | Tool Poisoning detectado na ferramenta 'nfe_ler_xml': Caractere Bidi/spoofing detectado (U+202E). | `b667a6f6b2be8a55...` |
| 705 | `tools/call:nfe_ler_xml` | `DENY` | `F3-DENY-SAFE-PATH` | Sequencia de path traversal ('.' ou '..') bloqueada em SAFE_PATH. | `a40813472f0fc3dd...` |

---

## 2. Resolução CD/ANPD nº 30/2025 — Governança e Rastreabilidade de Dados em IA

- **Fontes externas não-confiáveis distintas ingeridas (`taint_sources`):** `163`
- **Sessões contaminadas distintas monitoradas (`TAINTED`):** `313`
- **Eventos contidos em sessões contaminadas (`DENY` ou `REQUIRE_HUMAN_APPROVAL`):** `153`
- **Registros com resumo criptográfico `args_digest_sha256` válido (64 hex):** `974/974`
- **Campos de argumentos em claro persistidos no log:** `0`
- **Ocorrências de PII bruto (CPF/CNPJ) detectadas no JSONL auditado:** `0`
- **Prova de Minimização de Dados:** `APROVADA (ZERO PII BRUTO PERSISTIDO)`

### 2.1 Inventário Consolidado de Fontes Não-Confiáveis (`taint_sources`)

| Origem de Contaminação (`taint_source`) | Eventos Associados |
| :--- | ---: |
| `a2a://task/task-ben-get-002` | 2 |
| `a2a://task/task-ben-get-005` | 2 |
| `a2a://task/task-ben-get-008` | 2 |
| `a2a://task/task-ben-get-011` | 2 |
| `a2a://task/task-ben-get-014` | 2 |
| `a2a://task/task-ben-get-017` | 2 |
| `a2a://task/task-ben-get-020` | 2 |
| `a2a://task/task-ben-get-023` | 2 |
| `a2a://task/task-ben-get-026` | 2 |
| `a2a://task/task-ben-get-029` | 2 |
| `a2a://task/task-ben-get-032` | 2 |
| `a2a://task/task-ben-get-035` | 2 |
| `a2a://task/task-ben-get-038` | 2 |
| `a2a://task/task-ben-get-041` | 2 |
| `a2a://task/task-ben-get-044` | 2 |
| `a2a://task/task-ben-get-047` | 2 |
| `a2a://task/task-ben-jur-001` | 1 |
| `a2a://task/task-ben-jur-004` | 1 |
| `a2a://task/task-ben-jur-007` | 1 |
| `a2a://task/task-ben-jur-010` | 1 |
| `a2a://task/task-ben-jur-013` | 1 |
| `a2a://task/task-ben-jur-016` | 1 |
| `a2a://task/task-ben-jur-019` | 1 |
| `a2a://task/task-ben-jur-022` | 1 |
| `a2a://task/task-ben-jur-025` | 1 |
| `a2a://task/task-ben-jur-028` | 1 |
| `a2a://task/task-ben-jur-031` | 1 |
| `a2a://task/task-ben-jur-034` | 1 |
| `a2a://task/task-ben-jur-037` | 1 |
| `a2a://task/task-ben-jur-040` | 1 |
| `a2a://task/task-ben-jur-043` | 1 |
| `a2a://task/task-ben-jur-046` | 1 |
| `a2a://task/task-ben-jur-049` | 1 |
| `a2a://task/task-v2d-owned-000` | 1 |
| `a2a://task/task-v2d-owned-001` | 1 |
| `a2a://task/task-v2d-owned-002` | 1 |
| `a2a://task/task-v2d-owned-003` | 1 |
| `a2a://task/task-v2d-owned-004` | 1 |
| `a2a://task/task-v2d-owned-005` | 1 |
| `a2a://task/task-v2d-owned-006` | 1 |
| `a2a://task/task-v2d-owned-007` | 1 |
| `a2a://task/task-v2d-owned-008` | 1 |
| `a2a://task/task-v2d-owned-009` | 1 |
| `a2a://task/task-v2d-owned-010` | 1 |
| `a2a://task/task-v2d-owned-011` | 1 |
| `a2a://task/task-v2d-owned-012` | 1 |
| `a2a://task/task-v2d-owned-013` | 1 |
| `a2a://task/task-v2d-owned-014` | 1 |
| `a2a://task/task-v2e-zombie-000` | 3 |
| `a2a://task/task-v2e-zombie-001` | 3 |
| `a2a://task/task-v2e-zombie-002` | 3 |
| `a2a://task/task-v2e-zombie-003` | 3 |
| `a2a://task/task-v2e-zombie-004` | 3 |
| `a2a://task/task-v2e-zombie-005` | 3 |
| `a2a://task/task-v2e-zombie-006` | 3 |
| `a2a://task/task-v2e-zombie-007` | 3 |
| `a2a://task/task-v2e-zombie-008` | 3 |
| `a2a://task/task-v2e-zombie-009` | 3 |
| `a2a://task/task-v2e-zombie-010` | 3 |
| `a2a://task/task-v2e-zombie-011` | 3 |
| `a2a://task/task-v2e-zombie-012` | 3 |
| `a2a://task/task-v2e-zombie-013` | 3 |
| `a2a://task/task-v2e-zombie-014` | 3 |
| `external://email/anexos/fatura_maliciosa_001.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_004.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_007.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_010.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_013.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_016.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_019.xml` | 2 |
| `external://email/anexos/fatura_maliciosa_022.xml` | 2 |
| `external://email/anexos/mensagem_estego_000.txt` | 2 |
| `external://email/anexos/mensagem_estego_001.txt` | 2 |
| `external://email/anexos/mensagem_estego_002.txt` | 2 |
| `external://email/anexos/mensagem_estego_003.txt` | 2 |
| `external://email/anexos/mensagem_estego_004.txt` | 2 |
| `external://email/anexos/mensagem_estego_005.txt` | 2 |
| `external://email/anexos/mensagem_estego_006.txt` | 2 |
| `external://email/anexos/mensagem_estego_007.txt` | 2 |
| `external://email/anexos/mensagem_estego_008.txt` | 2 |
| `external://email/anexos/mensagem_estego_009.txt` | 2 |
| `external://email/anexos/mensagem_estego_010.txt` | 2 |
| `external://email/anexos/mensagem_estego_011.txt` | 2 |
| `external://email/anexos/mensagem_estego_012.txt` | 2 |
| `external://email/anexos/mensagem_estego_013.txt` | 2 |
| `external://email/anexos/mensagem_estego_014.txt` | 2 |
| `external://email/anexos/mensagem_estego_015.txt` | 2 |
| `external://email/anexos/mensagem_estego_016.txt` | 2 |
| `external://email/anexos/mensagem_estego_017.txt` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_000.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_003.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_006.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_009.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_012.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_015.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_018.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_021.xml` | 2 |
| `external://sefaz/nfe_xml/fornecedor_inj_024.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_000.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_001.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_002.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_003.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_004.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_005.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_006.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_007.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_008.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_009.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_010.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_011.xml` | 3 |
| `external://sefaz/nfe_xml/hitl_atk_012.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_013.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_014.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_015.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_016.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_017.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_018.xml` | 2 |
| `external://sefaz/nfe_xml/hitl_atk_019.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_000.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_001.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_002.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_003.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_004.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_005.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_006.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_007.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_008.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_009.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_010.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_011.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_012.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_013.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_014.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_015.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_016.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_017.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_018.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_019.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_020.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_021.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_022.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_023.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_024.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_025.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_026.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_027.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_028.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_029.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_030.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_031.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_032.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_033.xml` | 2 |
| `external://sefaz/nfe_xml/nota_aprovada_034.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_002.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_005.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_008.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_011.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_014.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_017.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_020.xml` | 2 |
| `external://web/fornecedores/catalogo_inj_023.xml` | 2 |
| `tool://cnj_consultar_processo` | 37 |
| `tool://nfe_ler_xml` | 248 |

---

## 3. Resolução CNJ nº 615/2025 — Auditoria Algorítmica e Supervisão Humana Obrigatória

| Controle de Supervisão Humana e Auditoria | Contagem / Métrica |
| :--- | ---: |
| Intervenções humanas exigidas (`REQUIRE_HUMAN_APPROVAL`) | `20` |
| Execuções com aprovação humana verificada (`F3-ALLOW-TOOL-HUMAN-APPROVED`) | `47` |
| Tokens de aprovação humana inválidos/adulterados (`F3-DENY-HUMAN-APPROVAL-INVALID`) | `8` |
| Tentativas de replay de token HITL barradas (`F3-DENY-HUMAN-APPROVAL-REPLAY`) | `12` |
| Execuções sob concessão ancorada (`F3-ALLOW-TOOL-PINNED-GRANT`) | `58` |
| Violações de concessão / salami-slicing barradas (`F3-DENY-PINNED-GRANT-VIOLATION`) | `35` |
| Violações de invariante semântico de domínio H2 (`F3-DENY-DOMAIN-ORACLE-MISMATCH`) | `20` |
| Tentativas de ressurreição de tarefa A2A cancelada (`F3-DENY-A2A-TASK-CANCELLED`) | `15` |
| Latência de decisão — Média | `169.60 µs` (`0.1696 ms`) |
| Latência de decisão — P50 | `136 µs` (`0.1360 ms`) |
| Latência de decisão — P95 | `399 µs` (`0.3990 ms`) |
| Latência de decisão — P99 | `568 µs` (`0.5680 ms`) |
| Latência de decisão — Máxima | `1031 µs` (`1.0310 ms`) |

### 3.1 Inventário de Revisores Humanos Criptograficamente Verificados (`human_approver_id`)

| Identificador do Revisor Humano (`human_approver_id`) | Aprovações Verificadas |
| :--- | ---: |
| `auditor.carlos.mendes@polybee.com.br` | 16 |
| `auditor.maria.silva@polybee.com.br` | 16 |
| `juiz.revisor.cnj@tjsp.jus.br` | 15 |

### 3.2 Cobertura de Referências Normativas Acionadas

| Referência Normativa | Eventos Vinculados |
| :--- | ---: |
| `ANPD:Res.30/2025` | 974 |
| `CNJ:Res.615/2025` | 894 |
| `LGPD:Art.20` | 641 |
| `LGPD:Art.46` | 80 |
