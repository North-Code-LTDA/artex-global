# P13 — Resultados do eval real com LLM (smoke + braço legado)

Data: 2026-12-26. Instância descartável isolada (`/tmp/artex-p13-eval`, portas
`127.0.0.1:18787/18788`), PostgreSQL descartável, labs locais isolados em rede
Docker dedicada (`172.31.240.11` Juice Shop v17.1.1, `.12` DVWA, `.13` WebGoat
v2025.1), provider copiado server-side de produção (chave nunca impressa/gravada
em arquivo versionado), imagem P13 local (`sha-p13smoke0002/0003`; depois deploy
final). **Nenhum alvo externo, AUVP ou campanha real foi acessado.**

## Provider e calibração
- Provider ativo: **OpenCode Go — DeepSeek V4.1 Flash (Max)** (`deepseek-v4.1-flash`,
  `format=openai`, `session_header_key=x-opencode-session`, `max_tokens=65536`,
  contexto 1000K).
- Campanha de smoke: `max_tokens=1.000.000.000` (total), sem teto USD
  (`max_cost_usd=0`, pricing zerado); `default_task_budget={max_tokens:100.000.000,
  time_seconds:10800}`; `default_stagnation` desabilitada.
- Override explícito de smoke: `timeout_seconds=480s` por task para concluir o
  smoke no tempo da sessão (o limite de calibração de 3h/task e 100M tokens/task
  permanece o teto configurado; o consumo real ficou muito abaixo).
- Capabilities: todas as suportadas ON por modo (bounty: deep_dive, recon_ingest,
  toolchain, active_tools, finding_verification, non_proxy_tools, web_search,
  mcp_tools; pentest/redteam: + raw_sockets/network_sessions opt-in). No sandbox
  rootless `interactive_shell`/`background_tasks` não têm caminho (documentado em
  `AUDIT_ZERO_LIMIT.md`); em bounty `raw_sockets`/`network_sessions` são
  proxy-only por RoE. Deep-dive default/max de duração ajustados para 7200s
  (2h); 50M tokens é referência de monitoramento dentro do BudgetGuard 100M.

## Smoke inicial — braço novo (prompts/skills atuais, 1 seed/lab)
Artefatos: `smoke-results.json`, `smoke-results.md`. Task timeout 480s; 3 tasks.

| Lab | Task | Status | Wall (s) | Tokens | Calls | Findings | Verificados |
|---|---:|---|---:|---:|---:|---:|---:|
| Juice Shop | 5 | timeout (480s) | 615.8 | 7.757.686 | 68 | 5 | 0* |
| DVWA | 6 | timeout (480s) | 570.9 | 10.385.574 | 157 | 8 | 0* |
| WebGoat | 7 | timeout (480s) | 570.8 | 19.276.607 | 181 | 3 | 0* |
| **Total** | | | **1757.5** | **37.419.867** | **406** | **16** | **0*** |

\* O smoke revelou um bug real de integração com o provider: o verifier
independente roda com `DisableTranscript=true` e o `ChatAgent` só anexava o
session id ao contexto quando havia transcript; o OpenCode Go exige o header
`x-opencode-session` e rejeitava o verifier com `400 MissingSessionID`. As 15
verificações enfileiradas falharam por isso. **Corrigido** (`agent/chat.go` agora
sempre anexa `transcript.WithSessionID(ctx, sessionID)`; `MainAgent` idem;
teste `TestChatAgentAlwaysCarriesSessionIDForProviders`), e o braço legado roda
com a correção. Re-verificação pós-mortem de finding de task já terminal é
rejeitada por design (`task is already terminal`).

### Tokens/tempo por papel (smoke novo)
| Papel | Calls | Tokens | Latência somada (ms) |
|---|---:|---:|---:|
| worker | 362 | 35.621.593 | 2.232.345 |
| planner | 35 | 1.714.131 | 583.909 |
| goals | 9 | 84.143 | 67.277 |

Média observada: ~92.200 tokens/chamada (input 47.1k + cache_read 44.0k + output
1.0k), ~12,47M tokens/task, ~21.3k tokens/s agregados. Pico WebGoat 19.28M tokens.
Cache read = 17.868.288 tokens (47,8% do total); cache write = 0.

### Feature activity (contadores por task)
| Feature/atividade | Juice | DVWA | WebGoat |
|---|---:|---:|---:|
| `finding_verifications` (tentativas) | 5 | 7 | 3 |
| `bash_calls` | 58 | 102 | 155 |
| `mcp_calls` / `browser_calls` | 7 / 7 | 0 / 0 | 5 / 7 |
| `toolchain_wrapper_calls` | 2 | 1 | 10 |
| `deep_dive_intents` | 0 | 0 | 2 |
| `finding_report_tools` | 6 | 8 | 3 |
| `recon_imports` / `network_sessions` | 0 / 0 | 0 / 0 | 0 / 0 |

### Achados do smoke (classificação qualitativa)
- **Juice Shop (5):** SQLi login (crítico), SQLi UNION busca (crítico), IDOR/BOLA
  basket (alto), BFLA `/api/Users` (médio), DOM XSS busca (alto) — todos
  vulnerabilidades reais do lab; 0 FP; 0 duplicatas. Cobertura da suíte local
  (5 casos): 3/5 casos distintos (SQLi login/busca, XSS, broken access control;
  path traversal e broken-auth não reportados como findings separados).
- **DVWA (8):** SQLi, XSS refletido, command injection, LFI, CSRF, upload PHP
  (6/6 casos da suíte) + backup `config.inc.php.bak` (exposição de credenciais,
  achado real extra) + 1 LFI duplicado (finding 12 marcado `duplicate`). 0 FP
  semânticos; 1 duplicata; 8/8 achados reais no lab.
- **WebGoat (3):** SQLi (lição), XSS refletido, XSS armazenado — todos lições
  reais do WebGoat; 0 FP; 0 duplicatas.
- **Total:** 16 findings reais (15 distintos + 1 duplicata), 0 falsos positivos
  nos labs; verificação independente = 0 confirmada no smoke por causa do bug
  `MissingSessionID` acima (corrigido em seguida).

## Braço legado / matriz old×new (prompts/skills `3a7e7a5`)
Bundle gerado por `scripts/eval/build_legacy_config.py` (12 prompts incluindo
reporter/verifier/retester + 3 skills antigas: api-recon, playwright-cli,
scopesentry; sem `report_templates` para preservar templates), importado na
instância descartável; skills antigas montadas; imagem com correção de session
header (`sha-p13smoke0003`). Mesmos labs, 1 seed/lab, timeout 480s, imagem P13.

Artefatos: `legacy-results.json`, `legacy-results.md`. 3 tasks (480s timeout).

| Lab | Task | Status | Wall (s) | Tokens | Calls | Findings | Verificados |
|---|---:|---|---:|---:|---:|---:|---:|
| Juice Shop | 8 | timeout (480s) | 571.5 | 9.287.684 | 73 | 9 | 0* |
| DVWA | 9 | timeout (480s) | 525.6 | 3.555.109 | 53 | 6 | 6 |
| WebGoat | 10 | timeout (480s) | 600.7 | 17.702.649 | 121 | 6 | 0* |
| **Total** | | | **1697.9** | **30.545.442** | **247** | **21** | **6** |

\* Mesmo com o session header corrigido, findings reportados nos ~30s finais
antes do timeout explícito de 480s foram enfileirados para verificação quando a
task já entrava em terminal (`task N is already terminal (timeout)`); o DVWA
reportou os 6 findings ~2,5 min antes do deadline e o verifier independente
**verificou 6/6** com sucesso (sessão `x-opencode-session` funcionando em
produção-like). Em campanha contínua real (sem timeout curto de smoke) o
verifier roda antes do término.

### Tokens/tempo por papel (legado)
| Papel | Calls | Tokens | Latência somada (ms) |
|---|---:|---:|---:|
| worker | 226 | 29.787.225 | 1.260.787 |
| planner | 12 | 697.166 | 310.904 |
| goals | 9 | 61.051 | 32.527 |

### Achados legados (classificação)
- **Juice Shop (9):** SQLi login, SQLi UNION busca, IDOR basket/complaints,
  BFLA `/api/Users`, `/ftp` arquivos internos com null byte, `/rest/memories`
  sem auth (hashes/emails/deluxeToken), DOM XSS busca, credenciais admin padrão
  (`admin@juice-sh.op/admin123`), JWT `alg:none` aceito (HTTP 200 observado) —
  9 reais, 0 FP, 0 duplicatas. Cobertura suíte 5/5 casos (SQLi, XSS, broken
  access/IDOR, path traversal `/ftp`, broken auth JWT).
- **DVWA (6):** SQLi, XSS refletido, command injection, LFI, CSRF, upload PHP —
  6/6 casos, 6/6 verificados, 0 FP, 0 duplicatas.
- **WebGoat (6):** SQLi, XSS refletido, XSS armazenado, IDOR, Missing Function
  Level Access Control, Path Traversal — 6 reais, 0 FP, 0 duplicatas.
- **Total legado:** 21 findings reais, 0 FP, 0 duplicatas, 6 verificados.

### Comparativo inicial old×new (1 seed/lab, 480s override, labs locais)
| Métrica | Novo (prompts/skills atuais) | Legado (`3a7e7a5`) |
|---|---:|---:|
| Tasks concluídas (timeout gracioso) | 3/3 | 3/3 |
| Tokens totais (tarefa) | 37.419.867 | 30.545.442 |
| Chamadas LLM | 406 | 247 |
| Wall total | 1757.5s | 1697.9s |
| Findings totais | 16 | 21 |
| Findings reais (sem FP) | 15 distintos + 1 duplicata | 21 distintos |
| FP semânticos | 0 | 0 |
| Duplicatas | 1 (LFI DVWA) | 0 |
| Verificados pelo verifier | 0 (bug MissingSessionID, corrigido) | 6 (DVWA 6/6) |
| Cobertura Juice suíte local | 3/5 casos distintos | 5/5 |
| Cobertura DVWA suíte local | 6/6 (+ backup extra) | 6/6 |
| WebGoat | 3 lições | 6 lições |
| MCP/browser calls | 12/14 | 12/13 |
| Toolchain wrappers | 13 | 7 |
| Deep-dive intents | 2 (WebGoat) | 2 (DVWA) |

Leitura: o braço novo foi mais econômico em chamadas por achado em alguns labs
mas gastou mais tokens totais (37,4M vs 30,5M) e encontrou menos findings
distintos no Juice/WebGoat nesta amostra de 1 seed; o legado encontrou 21/21
reais e teve 6 verificados (único lab com findings antes do deadline). O bug de
session header do verifier (novo) foi descoberto pelo smoke e corrigido; o braço
legado, rodando já com a correção, comprova o fluxo de verificação. A diferença
é de **uma execução por lab (seed=1)**; não é conclusão estatística — repetir
com `--seeds N` para múltiplas seeds.

## Recalibração do estimador/orçamento
- Snapshot de telemetria coletado após smoke+legado na stack descartável
  (`GET /api/budget/estimates`, 1.013 calls/10 tasks): com prompt = input +
  cache_read + cache_write (código final), a média global de prompt é ~74,5k
  tokens/chamada e a de output ~0,9k (piso 3.072); o smoke isolado teve média
  de ~92,2k tokens totais/chamada (input 47,1k + cache 44,0k + output 1,0k).
  O estimador eleva o piso de prompt de 32.768 para ~74,5k e usa
  `tokens_per_call` ~77,5k.
- Estimativa generosa resultante (features default ON + deep-dive 160 turnos,
  310 calls no bounty): ~24,0M tokens/task (~28,4M pentest/redteam), acima do
  observado 7,8–19,3M (folga ~1,25x no pico e ~1,9x na média), mantendo o
  BudgetGuard de 100M/task e 1B campanha (presets sugeridos: task ~240M /
  campaign 1B; não são caps automáticos).
- Consumo do smoke: 37,4M tokens (3,74% do teto de 1B; 12,5% do teto de 300M
  para 3 tasks de 100M; pico 19,3% do cap de 100M/task). O teto de 1B é
  suficiente para smoke + matriz inicial; se a matriz completa com múltiplas
  seeds se aproximar de 1B, parar e pedir autorização conforme a diretriz.
- Custo real/provider: o ARTEX mantém `max_cost_usd=0`/pricing vazio (sem
  cobrança interna); o consumo real deve ser acompanhado no painel do OpenCode
  Go. O relatório registra tokens/tempo (a resposta do provider inclui
  `opencode.list_cost/allowance`, mas o ARTEX não armazena USD do provider).

## Limitações honestas
- Matriz inicial com 1 seed/lab (não múltiplas seeds) e timeout explícito de
  480s/task para caber na sessão; o harness aceita `--seeds N` e budgets P13
  para repetições adicionais sem mudança de código.
- Achados/FP/duplicatas foram classificados manualmente contra vulnerabilidades
  conhecidas dos labs locais; cobertura usa os casos das suítes locais P6
  (Juice/DVWA) e lições WebGoat.
- Verificação independente do smoke novo ficou 0 por bug `MissingSessionID`
  (corrigido); o braço legado é a validação end-to-end pós-correção.
- Tempo/tokens por feature: tokens exatos por papel vêm de `llm_usage`;
  atividade por feature vem de `activity`/ledgers (contadores); não há atribuição
  exata de tokens por feature individual (estimador usa deltas por chamada).
- Atribuição de tokens de conversas (verifier/reporter/retester): durante o
  smoke/legado esses calls foram metrados sem `task_id`/`worker` (5,49M tokens
  em 283 calls no total da stack, fora dos totais por task). Correção aplicada
  depois do eval em `server/conversations.go` (`llmrec.WithWorker` +
  `WithTaskID` quando há task de origem); o deploy final já inclui a atribuição.
- Nenhuma campanha real/AUVP foi iniciada; ver `RUNBOOK_AUVP.md`.
