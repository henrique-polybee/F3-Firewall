# Security Policy / Política de Segurança — F3-Firewall v1.0.0

**Polybee AI Research (Track H5)** — [https://polybee.ai](https://polybee.ai) | [https://github.com/henrique-polybee/F3-Firewall](https://github.com/henrique-polybee/F3-Firewall)

---

## English

### Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `1.0.x` | Yes | Current open-core scientific & production release (Python 3.14+ stdlib only) |
| `< 1.0.0` | No | Pre-release research prototypes |

### Trusted Computing Base (TCB) Scope

F3-Firewall v1.0.0 operates as a deterministic, fail-closed, protocol-layer security middleware for **MCP** and **A2A** over JSON-RPC 2.0. The Trusted Computing Base (TCB) comprises exclusively:

1. **Wire & Multi-Process IPC Proxy (`src/f3_firewall/stdio_bridge.py`, `src/f3_firewall/wire.py`)**: pre-parse payload byte-limit enforcement, canonical JSON-RPC 2.0 framing, and defensive subprocess `stdio` pipe lifecycle.
2. **Deterministic Policy Interceptor (`src/f3_firewall/interceptor.py`, `src/f3_firewall/inspector.py`, `src/f3_firewall/contracts.py`)**: signed capability contracts (`contract_sha256`), constant-time HMAC-SHA256 session/context binding, bounded anti-taint-laundering replay filters (LRU + 128 KiB Bloom filter), monotonic provenance taint lattice (`TRUSTED -> TAINTED`), budgeted exact-`Decimal` `ValuePinnedGrant`, single-use `HumanApprovalToken`, A2A task ownership & anti-Zombie Task Revival, dynamic live `tools/list` schema handshake (anti-Rug-Pull), linear $O(n)$ ReDoS-free symbolic/PII inspection (CPF & RFB 2026 alphanumeric CNPJ), and optional deterministic H2 domain verification oracles.
3. **Control-Plane QoS & Tamper-Evident Audit (`src/f3_firewall/qos.py`, `src/f3_firewall/audit.py`, `src/f3_firewall/dossier.py`)**: unprivileged control-plane priority self-protection, $O(1)$ SHA-256 hash-chained JSONL audit logging with raw-argument minimization, and deterministic regulatory dossier compilation.
4. **Host-Resident Secrets & Signed Contracts**: HMAC keys and verified contract JSON files outside the LLM/SLM execution context.

#### Explicitly Out of TCB (Untrusted / Residual Boundary)
- **LLM/SLM & Agent Runtime**: treated as an untrusted *Confused Deputy* once any untrusted input is ingested.
- **Downstream MCP/A2A Servers & External Resources**: untrusted for schema stability (`tools/list` rug-pulls) and data provenance.
- **Purely Semantic / Non-Structural Attacks Outside Configured Oracles**: e.g., natural-language steganography in a `TRUSTED` session with zero digits/encoding (`V6a-TRUSTED`) or domain arithmetic fraud when no domain oracle (`domain_verifiers`) is configured (`V6b` protocol-only).
- **Host OS Compromise / Physical Attacks**: kernel compromise, memory dumping of host-resident HMAC keys, or malicious modification of the Python runtime.

### Responsible Vulnerability Disclosure

**Do not open public GitHub Issues for undisclosed security vulnerabilities.**

To report a vulnerability in F3-Firewall v1.0.0:
1. **Primary Channel (Preferred):** Submit a private report via **GitHub Private Vulnerability Reporting / Security Advisories** at [https://github.com/henrique-polybee/F3-Firewall/security/advisories/new](https://github.com/henrique-polybee/F3-Firewall/security/advisories/new).
2. **Research Organization Contact:** Reach Polybee AI Research through the official portal at [https://polybee.ai](https://polybee.ai).

Please include: affected module/commit, minimal deterministic JSON-RPC 2.0 or Python reproduction case, observed vs. expected fail-closed verdict (`RuleId`), and impact assessment. Polybee AI Research targets acknowledgment within **72 hours** and coordinated disclosure once a verified fix is released.

---

## Português (PT-BR)

### Versões Suportadas

| Versão | Suportada | Observações |
| :--- | :---: | :--- |
| `1.0.x` | Sim | Release oficial open-core v1.0.0 (100% biblioteca padrão Python 3.14+) |
| `< 1.0.0` | Não | Protótipos internos de pesquisa |

### Escopo da Base de Computação Confiável (TCB)

O F3-Firewall v1.0.0 atua como middleware determinístico *fail-closed* de camada de protocolo para **MCP** e **A2A** sobre JSON-RPC 2.0. Sua Base de Computação Confiável (TCB) restringe-se exclusivamente a:

1. **Proxy Wire-to-Wire e Ponte IPC `stdio` (`src/f3_firewall/stdio_bridge.py`, `src/f3_firewall/wire.py`)**: guarda pré-parse de tamanho em bytes, enquadramento canônico JSON-RPC 2.0 e ciclo de vida defensivo dos pipes `stdio` do SO.
2. **Interceptador Determinístico de Políticas (`src/f3_firewall/interceptor.py`, `src/f3_firewall/inspector.py`, `src/f3_firewall/contracts.py`)**: contratos de capacidade assinados (`contract_sha256`), vínculo de sessão/contexto HMAC-SHA256 em tempo constante, filtros anti-*taint-laundering* limitados (LRU + filtro de Bloom fixo de 128 KiB), reticulado monotônico de proveniência (`TRUSTED -> TAINTED`), `ValuePinnedGrant` com orçamento em `Decimal` exato, `HumanApprovalToken` *single-use*, isolamento A2A anti-*Zombie Task Revival*, handshake dinâmico *live* de `tools/list` (anti-*Rug-Pull*), inspeção simbólica/PII linear $O(n)$ livre de ReDoS (CPF e CNPJ Alfanumérico RFB 2026) e oráculos determinísticos de domínio H2 opcionais.
3. **QoS do Plano de Controle e Auditoria Criptográfica (`src/f3_firewall/qos.py`, `src/f3_firewall/audit.py`, `src/f3_firewall/dossier.py`)**: autoproteção de prioridade sem privilégios administrativos, trilha JSONL encadeada em SHA-256 $O(1)$ com minimização de argumentos brutos e compilação determinística de dossiê regulatório (LGPD / ANPD / CNJ).
4. **Segredos e Contratos Residentes no Host**: chaves HMAC-SHA256 e contratos assinados mantidos fora do contexto acessível ao LLM/SLM.

#### Explicitamente Fora da TCB (Não Confiável / Fronteira Residual)
- **Runtime do LLM/SLM e Agente**: tratado como *Confused Deputy* bizantino após ingestão de dados não-confiáveis.
- **Servidores MCP/A2A Downstream e Recursos Externos**: não confiáveis quanto à estabilidade de schemas (*live Rug-Pull*) ou proveniência de dados.
- **Ataques Puramente Semânticos Fora de Oráculos Configurados**: ex. esteganografia em língua natural em sessão `TRUSTED` sem dígitos/codificação (`V6a-TRUSTED`) ou fraude aritmética sem oráculo de domínio (`domain_verifiers`) configurado.
- **Comprometimento do Sistema Operacional Host**: comprometimento do kernel, leitura de memória das chaves HMAC residentes no host ou adulteração do interpretador Python.

### Divulgação Responsável de Vulnerabilidades

**Não abra Issues públicas no GitHub para vulnerabilidades ainda não divulgadas.**

Para reportar uma vulnerabilidade no F3-Firewall v1.0.0:
1. **Canal Principal (Preferencial):** Envie um relatório privado via **GitHub Private Vulnerability Reporting / Security Advisories** em [https://github.com/henrique-polybee/F3-Firewall/security/advisories/new](https://github.com/henrique-polybee/F3-Firewall/security/advisories/new).
2. **Contato Institucional:** Canal oficial da Polybee AI Research em [https://polybee.ai](https://polybee.ai).

Inclua o módulo/commit afetado, um caso mínimo e determinístico de reprodução (frame JSON-RPC 2.0 ou script Python), o veredito observado versus o veredito *fail-closed* esperado (`RuleId`) e a avaliação de impacto. A Polybee AI Research busca confirmar o recebimento em até **72 horas** e coordenar a divulgação após a liberação da correção validada.
