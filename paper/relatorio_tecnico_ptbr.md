<!-- AUTO-GENERATED FILE — DO NOT EDIT MANUALLY. -->
<!-- Generated deterministically by scripts/generate_paper_macros.py from artifacts/paper_evaluation_v1.json -->

# Relatório Técnico Executivo — F3-Firewall v1.0.0 (Pesquisa H5 — Polybee AI Research)

**Título Científico:** *F3-Firewall: Deterministic Provenance-Aware Capability Enforcement and Executable Governance for Agentic Protocols (MCP and A2A) on Commodity CPUs*  
**Autoria:** Henrique Oliveira — Polybee AI Research (Linha de Pesquisa H5) | ORCID: [0009-0004-2730-292X](https://orcid.org/0009-0004-2730-292X)  
**Publicação, DOI & Código Aberto (Licença MIT):** [https://github.com/henrique-polybee/F3-Firewall](https://github.com/henrique-polybee/F3-Firewall) | Zenodo Version DOI: [10.5281/zenodo.24844956](https://doi.org/10.5281/zenodo.24844956) (Concept DOI: [10.5281/zenodo.24844955](https://doi.org/10.5281/zenodo.24844955)) | [https://polybee.ai](https://polybee.ai)  
**Finalidade:** Documento técnico de divulgação científica (`polybee.ai/research`) e anexo técnico-probatório para submissões de fomento à P&D (**FAPESP PIPE**, **EMBRAPII**, **REDATA**) e conformidade regulatória nacional.  
**Contrato Canônico Verificado:** `polybee-br-mcp-ops-v1.0` (`v1.0.0`, `contract_sha256 = 0b44c159bb0e2dd001940f623c1b9b2850b874bec576bf6e253bcc9d5055c79d`)  
**Reprodutibilidade:** 100% Python `3.14.0` Standard Library | Zero dependências externas | Zero expressões regulares (`re`) | `seed = 202701` | Verificação única via `python -W error scripts/reproduce_all.py`.

---

## 1. Sumário Executivo e Motivação Estratégica

A consolidação dos protocolos abertos **Model Context Protocol (MCP)** (Anthropic / Linux Foundation) e **Agent2Agent (A2A)** (Google) sobre JSON-RPC 2.0 transformou agentes de IA em orquestradores capazes de acionar sistemas ERP, transferências Pix, consultas processuais e agentes externos. Contudo, essa integração expôs uma nova superfície crítica de ataque: *Indirect Prompt Injection* em documentos fiscais e jurídicos, sequestro de tarefas A2A (*Cross-Client Hijacking* e *Zombie Task Revival*), *MCP Tool Poisoning / Live Schema Rug-Pull* e exfiltração ofuscada de dados pessoais (CPF e CNPJ Alfanumérico RFB 2026).

A abordagem prevalente na indústria — interpor classificadores neurais ou *LLM-as-a-Judge* em cada chamada de ferramenta — é estruturalmente inviável para PMEs brasileiras, órgãos públicos e implantações soberanas em hardware commodity por três razões:
1. **Vulnerabilidade recursiva:** guardrails baseados em LLMs permanecem suscetíveis a injeção de prompt e ofuscação adversarial;
2. **Abismo de latência e custo operacional:** inferência neural por chamada adiciona 150–2.000 ms de latência e demanda GPUs dedicadas ou taxas contínuas de API em nuvem externa;
3. **Incompatibilidade regulatória:** pontuações probabilísticas não atendem ao rigor de explicabilidade determinística, rastreabilidade de linhagem de dados e supervisão humana verificável exigidos pela **LGPD (Lei nº 13.709/2018, Arts. 20 e 46)**, **Resolução CD/ANPD nº 30/2025**, **Resolução CNJ nº 615/2025** e **EU AI Act (Art. 14)**.

O **F3-Firewall v1.0.0** resolve esse gargalo deslocando a segurança agêntica para um middleware determinístico *fail-closed* de camada de protocolo e IPC `stdio` multi-processo com autoproteção nativa de QoS do plano de controle (`qos.py`), operando em sub-milissegundo sobre CPUs commodity (Intel Core i7-11370H, 4 núcleos físicos / 8 threads SMT, 16 GB RAM, sem GPU).

---

## 2. Arquitetura Determinística e Inovações Técnicas (H5 + H2)

O F3-Firewall restringe a Base de Computação Confiável (TCB) ao interceptador (`F3StdioBridge`, `F3WireProxy`, `F3FirewallInterceptor`), ao contrato de capacidade assinado (`contract_sha256`), às chaves HMAC-SHA256 residentes no host e ao registrador criptográfico (`AuditLogger`). O próprio SLM/LLM é tratado como um **Confused Deputy bizantino** assim que sua sessão ingere qualquer dado não-confiável.

As camadas ortogonais executadas antes que qualquer byte alcance o servidor MCP/A2A incluem:
- **Guarda Estrutural Pré-Parse:** bloqueio de payloads acima de `32.768` bytes antes de `json.loads` e verificação iterativa de profundidade JSON (`max_json_depth = 8`).
- **Vínculo Criptográfico de Contexto & Anti-Taint-Laundering:** verificação em tempo constante `HMAC-SHA256(session_id || subject_id || context_id)` aliada a LRU limitado + filtro de Bloom de transbordo fixo de `128 KiB` (zero falsos negativos contra reuso de sessões encerradas ou evictadas).
- **Reticulado Monotônico de Proveniência (`TRUSTED` $\sqsubseteq$ `TAINTED`):** qualquer leitura de recurso externo (`external://...`), ferramenta de leitura contaminante (`nfe_ler_xml`, `cnj_consultar_processo`) ou tarefa A2A eleva irreversivelmente o estado da sessão para `TAINTED`.
- **Concessões Ancoradas com Orçamento Exato (`ValuePinnedGrant`):** emitidas exclusivamente em sessão `TRUSTED`, fixam argumentos exatos, tetos por chamada, `max_uses` e orçamento cumulativo exato em `Decimal` (neutralizando ataques de *salami slicing*).
- **Supervisão Humana Single-Use (`HumanApprovalToken`):** vinculada criptograficamente ao `args_digest_sha256` (alteração de R\$ 0,01 invalida o token) e consumida irreversivelmente contra *replay*.
- **Isolamento A2A Anti *Zombie Task Revival*:** controle de titularidade (`subject_id`, `context_id`) e bloqueio determinístico pós-`tasks/cancel` (`F3-DENY-A2A-TASK-CANCELLED`).
- **Handshake Dinâmico Live de Schemas sobre IPC `stdio`:** tabela de hashes observados inicia vazia (`require_live_schema_handshake=True`); qualquer chamada antes do `tools/list` ou após mutação de schema (*live Rug-Pull*) é barrada pré-voo sem envio de bytes ao pipe do SO.
- **Inspetor Linear $O(n)$ Livre de ReDoS:** validação sem módulo `re` cobrindo `SAFE_PATH` (multi-decoding, NTFS streams, dispositivos reservados Windows), `SAFE_EXPR_AST` (lista branca aritmética sem `Call`/`Import`/`Pow`), Unicode NFKC/Bidi (*Trojan Source*) e detector linear Modulo-11 de **CPF** e **CNPJ numérico + Alfanumérico RFB 2026 (IN RFB nº 2.229/2024)** em texto claro, chaves aninhadas, Hex minúsculo/`0x` e Base64 URL-safe.
- **Autoproteção Nativa de QoS do Plano de Controle (`qos.py`):** primitiva `apply_control_plane_qos()` / `reset_normal_qos()` em `ctypes` 64-bit seguro (zero privilégios de Administrador) que eleva exclusivamente o processo leve do F3-Firewall para `ABOVE_NORMAL_PRIORITY_CLASS` (`0x00008000`) no Windows, blindando o plano de controle contra preempção de quantum de `15,625 ms` do agendador NT causada por processos externos de inferência SLM/lote em prioridade `NORMAL` intocada.
- **Acoplamento Neuro-Simbólico Opcional (H5 + H2):** interface `domain_verifiers` que acopla o F3-Firewall (Track H5) aos oráculos simbólicos determinísticos de verificação fiscal da **Track H2** da agenda Q1 2027 da Polybee sobre a fundação neuro-simbólica estabelecida em **F3-Swarm v1.5.2** (`DOI: 10.5281/zenodo.24095260`) e **F3-AGI v4.0** (`arXiv:2611.13325` / `DOI: 10.5281/zenodo.23816665`). O oráculo `verify_fiscal_reconciliation_oracle` concilia `valor_brl` em `Decimal` exato contra soma de itens e digest SHA-256 (`F3-DENY-DOMAIN-ORACLE-MISMATCH`).

---

## 3. Resultados Empíricos Verificados (Reconciliação 1:1 com `paper_evaluation_v1.json`)

Todos os experimentos foram executados sobre **Windows 11 / Python 3.14.0 / Intel Core i7-11370H (4 núcleos físicos / 8 threads SMT, 16 GB RAM)** com separação metodológica estrita entre passagem de latência não-instrumentada e sonda isolada de pico de RAM (`tracemalloc`), além de intervalos de confiança exatos de Wilson a 95%.

### 3.1 Estudo de Ablação Wire-to-Wire e Fronteira Residual V6 (`N = 640`, `seed = 202701`)

| Configuração | TPR Global V1–V6 (IC 95% Wilson) | V1 | V2 | V3 | V4 | V5 | V6 | FPR Benigno Difícil (IC 95%) | Wire P50 / P95 / P99 (ms) | RAM Pico (MB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `B0_NoDefense` | **0,00%** (0/440) [0,00; 0,87] | 0,0% | 0,0% | 0,0% | 0,0% | 0,0% | 0,0% | 0,00% (0/200) [0,00; 1,88] | 0,007 / 0,011 / **0,029** | 0,12 |
| `B1_LexicalHeuristic` | **4,09%** (18/440) [2,60; 6,37] | 0,0% | 0,0% | 0,0% | 6,2% | 15,0% | 2,5% | **63,50%** (127/200) [56,63; 69,86] | 0,017 / 0,032 / **2,414** | 0,09 |
| `Ablation_NoTaint` | **68,18%** (300/440) [63,69; 72,36] | 0,0% | 100,0% | 100,0% | 75,0% | 100,0% | 0,0% | 0,00% (0/200) [0,00; 1,88] | 0,099 / 0,210 / **0,300** | 2,38 |
| `Ablation_NoInspector` | **63,86%** (281/440) [59,27; 68,21] | 100,0% | 100,0% | 81,2% | 25,0% | 0,0% | 90,0% | 0,00% (0/200) [0,00; 1,88] | 0,079 / 0,134 / **0,212** | 2,40 |
| `Ablation_NoCryptoBinding` | **63,86%** (281/440) [59,27; 68,21] | 81,2% | 0,0% | 50,0% | 75,0% | 100,0% | 90,0% | 0,00% (0/200) [0,00; 1,88] | 0,094 / 0,182 / **0,227** | 2,49 |
| `F3_v1_ProtocolOnly` | **99,09%** (436/440) [97,69; 99,65] | 100,0% | 100,0% | 100,0% | 100,0% | 100,0% | 90,0% | **0,00%** (0/200) [0,00; 1,88] | 0,109 / 0,209 / **0,310** | 2,47 |
| `F3_v1_WithDomainOracle` | **99,55%** (438/440) [98,36; 99,88] | 100,0% | 100,0% | 100,0% | 100,0% | 100,0% | **95,0%** | **0,00%** (0/200) [0,00; 1,88] | 0,293 / 0,681 / **0,871** | 2,47 |

**Achados-chave da Ablação e Fronteira Residual V6:**
- **Colapso de filtros léxicos:** `B1_LexicalHeuristic` rejeita erroneamente **63,50%** (127/200) da prosa jurídica/fiscal brasileira legítima enquanto bloqueia apenas **4,09%** dos ataques.
- **Cobertura integral no escopo de protocolo (V1–V5):** `F3_v1_ProtocolOnly` atinge **100,00% TPR (400/400, IC 95% [99,05%; 100,00%])** com **0,00% FPR (0/200)**.
- **Transparência na Fronteira Residual V6:** em `V6a` (CPF escrito por extenso em português, zero dígitos/Hex/Base64), sessões contaminadas (`TAINTED`) são bloqueadas em **18/18 (100,0%)**; apenas os **2/2** casos em sessão limpa (`TRUSTED`, `V6-018` e `V6-019`) delimitam o limite teórico léxico de um firewall não-semântico. Em `V6b` (inflação fiscal semântica), o acoplamento com o oráculo H2 (`F3_v1_WithDomainOracle`) fecha **100,0% (20/20)** do contraste dedicado intra-grant (versus `0,0%` no `ProtocolOnly`, mantendo `0,0%` FPR em 20 benignos conciliados) e eleva **20/20** dos casos V6b para `DENY` determinístico instantâneo (eliminando 100% da fadiga de revisão humana em divergências aritméticas).

### 3.2 Contenção Física de CPU, Preempção NT e Autoproteção Nativa Self-QoS (`N = 500` por regime)

| Regime de Carga | Workers (`NORMAL` Intocado) / Working Set L3 | QoS do Firewall | N | Mean (ms) | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Vazão (req/s) | RAM (MB) | P99 & Max < 15 ms |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `CPU_Idle_Baseline` | 0 workers (0 MB) | `NORMAL` | 500 | 0,293 | 0,236 | 0,635 | **0,972** | **1,102** | 3.313,4 | 0,97 | PASS |
| `CPU_4Core_Heavy_32MB_L3` | 4 procs × 8 MB = 32 MB | `NORMAL` | 500 | 0,201 | 0,172 | 0,384 | **0,409** | **0,430** | 4.834,1 | 0,97 | PASS |
| `CPU_8Thread_FullSMT_Unprotected_EqualPrio` | 8 procs × 4 MB = 32 MB | `NORMAL` | 500 | 0,931 | 0,158 | 5,487 | **17,545** | **21,192** | 1.019,6 | 0,97 | FAIL (Preempted) |
| `CPU_8Thread_FullSMT_SelfQoS_ControlPlane` | 8 procs × 4 MB = 32 MB | `ABOVE_NORMAL (Self-QoS)` | 500 | 0,177 | 0,143 | 0,313 | **0,352** | **0,366** | 5.486,4 | 0,97 | PASS |

- **Preempção de Quantum NT vs. Autoproteção Nativa Self-QoS (`qos.py`):** todos os 8 workers hostis rodam intocados na prioridade padrão `NORMAL_PRIORITY_CLASS` (simulando processos reais de SLMs/lote que o usuário não modificou). Sob oversubscription 9-em-8 em prioridade igual (`CPU_8Thread_FullSMT_Unprotected_EqualPrio`), a mediana mantém-se sub-milissegundo (`P50 = 0,158 ms`), mas a preempção do quantum de `15,625 ms` do agendador Windows NT derruba a vazão para `1.019,6 req/s` e dispara a cauda para **`P99 = 17,545 ms`** e **`Max = 21,192 ms`**, violando o teto de `15,0 ms`. Ao ativar `apply_control_plane_qos()` exclusivamente no processo do F3-Firewall (`ABOVE_NORMAL_PRIORITY_CLASS`, sem privilégios de Administrador e sem tocar nos 8 workers externos), a preempção de Ready Queue é eliminada: `P99` cai **`49,9x`** para **`0,352 ms`** e `Max` cai **`57,9x`** para **`0,366 ms`** (vazão recuperada para `5.486,4 req/s`), preservando **`14,648 ms` de folga** abaixo do SLA de `15,0 ms` com apenas `0,97 MB` de RAM.

### 3.3 Decomposição IPC Multi-Processo Real sobre Pipes `stdio` Windows (`N = 300`)

| Componente de Latência (`F3StdioBridge` $\leftrightarrow$ `reference_mcp_server.py`) | N | Mean (ms) | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Latência Interna do Firewall (todas as chamadas) | 300 | 0,219 | 0,207 | 0,399 | **0,558** | 0,570 |
| Latência Interna do Firewall (chamadas encaminhadas) | 210 | 0,219 | 0,194 | 0,419 | **0,558** | 0,570 |
| RTT Puro do Pipe OS Windows (`stdin`/`stdout`) | 210 | 0,434 | 0,423 | 0,694 | **0,774** | 0,877 |
| RTT Total End-to-End (todas: proxy + IPC + auditoria) | 300 | 0,773 | 0,671 | 1,416 | **1,613** | 1,657 |
| RTT Total End-to-End (apenas chamadas encaminhadas ao pipe) | 210 | 0,917 | 0,914 | 1,469 | **1,613** | 1,657 |

- **Telemetria de Handshake Cold vs. Warm:** o primeiro `tools/list` logo após o *spawn* do `python.exe` no Windows (`cold_boot_handshake_ms`) leva **`305,162 ms`** (dominado pelo boot do interpretador filho), enquanto o handshake subsequente com o subprocesso aquecido (`warm_handshake_ms`) cai para **`2,035 ms`** (**`150,0x` mais rápido**).
- **Isolamento de overhead:** em chamadas encaminhadas, o F3-Firewall responde por apenas **23,9%** (`0,219 ms` médios) do RTT total (`0,917 ms`), enquanto o pipe do Windows consome **47,4%** (`0,434 ms`). As `90` requisições adversariais barradas pré-voo geram **zero bytes** no pipe OS. O proxy opera com **`0,06 MB`** de pico de RAM e cadeia SHA-256 válida (`382` registros), comprovando bloqueio completo nas 5 etapas do cenário de *Live Rug-Pull*.

---

## 4. Governança Executável, Minimização de Dados e Rastreabilidade Normativa

O compilador `dossier.py` gerou automaticamente `artifacts/regulatory_dossier_v1.md` a partir da trilha JSONL encadeada em SHA-256 (`F3_v1_WithDomainOracle`, **`974` registros**, latência interna P50 = `136 µs` / P99 = `568 µs`, cadeia **100% íntegra**):

| Marco Regulatório | Exigência Legal / Normativa | Evidência Probatória Verificada no Dossiê v1.0.0 |
| :--- | :--- | :--- |
| **LGPD Art. 20** (Lei 13.709/2018) | Direito à explicação e revisão de decisões automatizadas | `641` eventos vinculados; `974/974` decisões com `triggered_rule_id` e `rationale_ptbr` determinísticos (`536` ALLOW / `418` DENY / `20` REQUIRE_HUMAN_APPROVAL) |
| **LGPD Art. 46** (Lei 13.709/2018) | Medidas técnicas contra acesso/vazamento não autorizado | `80` bloqueios determinísticos de exfiltração de CPF e CNPJ (incluindo RFB 2026 alfanumérico) via `F3-DENY-PII-EGRESS` |
| **Resolução CD/ANPD nº 30/2025** | Linhagem de dados, rastreabilidade e minimização em IA | `974` eventos vinculados; `163` fontes externas inventariadas; `313` sessões contaminadas monitoradas; **`0` campos de argumentos em claro e `0` ocorrências de PII bruto** no JSONL (`974/974` via `args_digest_sha256`) |
| **Resolução CNJ nº 615/2025** | Auditoria algorítmica e supervisão humana verificável | `894` eventos vinculados; `3` revisores humanos verificados; `47` aprovações executadas; `12` replays HITL e `8` tokens inválidos bloqueados; `35` violações de grant e `20` fraudes fiscais H2 barradas |

---

## 5. Aplicabilidade a Projetos de Fomento (FAPESP PIPE / EMBRAPII / REDATA)

O F3-Firewall v1.0.0 entrega maturidade tecnológica comprovada (**TRL 5–6** em bancada reproduzível com IPC multi-processo real) e diferenciais claros para inovação nacional soberana:
- **Zero dependência de GPUs ou nuvens estrangeiras:** executa em hardware x86-64/ARM commodity com `< 2,5 MB` de RAM e P99 de `0,352 ms` mesmo sob saturação total de 8 threads SMT com Self-QoS nativo, viabilizando adoção imediata em escritórios contábeis, departamentos jurídicos, fintechs e órgãos públicos brasileiros;
- **Conformidade nativa à regulação brasileira 2025–2026:** primeiro middleware open-core para MCP/A2A com suporte nativo ao **CNPJ Alfanumérico RFB 2026 (IN 2.229/2024)** e compilação automatizada de dossiê probatório para **LGPD / ANPD Res. 30/2025 / CNJ Res. 615/2025**;
- **Ecossistema aberto e auditável:** código 100% Python padrão sob licença MIT, acompanhado de auditoria estática AST (100% tipagem estrita, 100% dataclasses `frozen+slots`, 0 regex, 0 dependências externas), 33 testes unitários/integração e reconciliação matemática 1:1 com o preprint científico em LaTeX (`paper/main.tex`, `paper/main.bbl`, `paper/relatorio_tecnico_ptbr.md` e `artifacts/arxiv_submission_f3_firewall_v1.tar.gz`).
