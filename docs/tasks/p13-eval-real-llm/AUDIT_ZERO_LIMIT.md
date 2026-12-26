# P13 — Auditoria zero-limite (feature × ferramenta × limite)

Data: 2026-12-26. Escopo: runtime ARTEX no fork (`/srv/work/dev/artex`), modos
`bounty`/`pentest`/`redteam`. Princípio: capacidade máxima; limites apenas de
autorização/escopo/RoE/auditoria, orçamento configurado pelo operador e proteção do
host/segredos. Nenhuma campanha real/AUVP foi iniciada.

## 1. Alterações aplicadas nesta auditoria
| Item | Antes | Depois |
|---|---|---|
| Budget de campanha | obrigatório ≥1 cap positivo; UI default 3600s/1M | opcional; tudo zero = ilimitado; UI vazia; preset P13 explícito; sem USD obrigatório |
| Estimativa de orçamento | inexistente | `GET /api/budget/estimates` + `budget_estimates` em `/api/capabilities`; fórmula por papel/feature e telemetria `llm_usage`; UI 6 locales |
| Verifier independente | clamp hardcoded 8 turnos / 300s | usa `max_turns`/`run_seconds` do agente `verifier` (default 0 = ilimitado); migração `p13_verifier_zero_limit_v1` limpa 8/300 antigos |
| `goals` (decomposição) | `MaxTurns: 8` hardcoded | usa `max_turns` do agente `goals` (default 0 = ilimitado; configurável em agentes) |
| Runtime dos agentes | `run_seconds` default 1200s (seed 1200/300) | default 0 = ilimitado no schema/seed; migração one-time `p13_zero_limit_defaults_v1` limpa 1200 dos builtins; configurável por agente na UI/API |
| Deep-dive em paralelo | no máximo 1 deep-dive ativo por task | sem reserva/limite por task; deep-dives são intenções normais concorrentes (limite = workers/budget/Kill switch) |
| Flakes de teste `server` | `t.TempDir()` podia falhar em cleanup concorrente | `testTempDir(t)` com retry de `RemoveAll` nos testes do pacote `server` |

## 2. Budgets e orçamento (configurável/opcional)
- `POST/PATCH /api/campaigns`: `budget` opcional; `max_tokens/time_seconds/max_cost_usd`
  positivos são aplicados como hard caps; `0` = sem cap naquela dimensão. `max_cost_usd>0`
  exige pricing real informado; `max_cost_usd=0`/pricing vazio = sem teto USD.
- `default_task_budget`, overrides por task (`campaign_task_budget`) e `default_stagnation`
  continuam configuráveis; estagnação é opt-in do operador (não bloqueia por default).
- Calibração P13 é preset explícito (1B total, 100M/3h task, referência deep-dive 50M/2h, sem USD);
  `BudgetGuardProvider` reserva/settle em `llm_usage` e `campaign_budget_state`; se 1B for
  insuficiente o operador para o eval e pede autorização.
- Estimador não impõe limites: apenas exibe fórmula/presets generosos/telemetria.

## 3. Features de capacidade (GET/PUT `/api/capabilities`)
Default por modo (após `campaign_enabled=true` e sem overrides restritivos); todas são
override auditado por perfil via `PUT /api/capabilities` (tabela `capability_audit`).

| Feature | bounty | pentest | redteam | Classificação / justificativa |
|---|---:|---:|---:|---|
| `deep_dive` | ON | ON | ON | capacidade; 160 turnos/60m default, max 320/4h configurável (P13 eval ajusta default/max de duração para 2h; 50M tokens é referência de calibração dentro do BudgetGuard de 100M/task); paralelo sem cap de 1 ativo |
| `recon_ingest` | ON | ON | ON | capacidade; ingestão de recon com escopo/PII |
| `toolchain` | ON | ON | ON | wrappers server-side (`artex-bounty-tool`) com escopo/RoE/DNS fail-closed; binários crus ocultos no sandbox |
| `active_tools` | ON | ON | ON | scanners ativos via wrapper/proxy/guard |
| `finding_verification` | ON | ON | ON | pipeline independente P3 (em bounty/campanha); verifier Sem clamp de turnos/tempo |
| `non_proxy_tools` | ON | ON | ON | browser/Playwright/MCP roteados no sandbox + proxy pinado (P11/P12) |
| `web_search` | ON | ON | ON | backend controlado via proxy allowlist; default backend `ddgs` |
| `mcp_tools` | ON | ON | ON | MCP stdio/HTTP/SSE no sandbox; browser MCP default ON |
| `raw_sockets` | OFF (proxy-only) | opt-in explícito | opt-in explícito | **RoE/escopo/proteção do host:** só pentest/redteam com opt-in explícito; iptables owner-match por CIDRs derivados do escopo menos exclusões, janela/kill switch; alternativa HTTP(S) via proxy pinado/WebFetch/MCP + toolchain server-side |
| `network_sessions` | OFF (proxy-only) | ON | ON | **RoE/escopo/host:** SOCKS5/port-forward/listener/reverse/C2 via `artex-pivot`/socat; exige raw_sockets em pentest/redteam; bounty proxy-only por design P12; limites 8 ativas (1..16) / TTL 3600s (30..7200) configuráveis; alternativa túnel operador/relay externo autorizado |
| `interactive_shell` | OFF | OFF | OFF | **Limitação arquitetural do sandbox rootless:** não há PTY/sessão persistente no contrato do runner P11; alternativa: Bash não interativo (`timeout_ms` configurável, stdin via pipes/heredoc), scripts `expect`/`script` dentro de um comando, `network_sessions` para interação persistente de rede, wrappers toolchain |
| `background_tasks` | OFF | OFF | OFF | **Limitação arquitetural do sandbox rootless:** gerenciador de background do SDK roda host-side e não está ligado ao runner rootless; alternativa: comandos foreground com `timeout_ms` alto (cap `sandbox_max_timeout_sec` configurável até 7200s) divididos em turnos/intents, ou `network_sessions`/listeners gerenciados em pentest/redteam |

## 4. Limites configuráveis (`PUT /api/capabilities`, perfis por modo)
Todos os limites abaixo são configuráveis via API/Config (validação de faixa alta) e
expostos em `/api/capabilities`/UI (somente leitura no painel; escrita via API/Config).
Nenhum é um bloqueio fixo de capacidade; defaults são generosos/proteção do host:

| Limite | Default | Faixa | Finalidade |
|---|---:|---|---|
| `deep_dive_default_turns` / `max_turns` | 160 / 320 | 1..100000 | orçamento de turnos do hunter (operador) |
| `deep_dive_default_duration_sec` / `max_duration_sec` | 3600 / 14400 | 60..86400 | tempo do deep-dive (operador); P13 eval ajusta ambos para 7200s (2h) |
| `toolchain_default_timeout_sec` / `max_timeout_sec` / `sqlmap_max_timeout_sec` | 300 / 1800 / 1200 | 5..7200 | timeouts de wrapper (host/processo) |
| `toolchain_token_ttl_sec` | 14400 | 300..86400 | validade de grant/token do wrapper |
| `toolchain_max_output_bytes` / `stderr_max_bytes` | 16 MiB / 1 MiB | 64 KiB..256 MiB / 16 KiB..64 MiB | proteção de memória/transcript |
| `toolchain_dns_rate_limit` | 20 | 1..500 | rate de DNS ativo do wrapper |
| `toolchain_max_depth` | 5 | 1..10 | profundidade de crawl wrapper |
| `campaign_planner_context_bytes` / `worker_context_bytes` | 24000 / 16000 | 1 KiB..1 MiB | contexto de campanha (prompt) |
| `auto_bind_max_per_finding` / `prefilter_limit` | 25 / 10000 | 1..1000 / 10..200000 | vínculo automático de evidência |
| `redteam_max_actions` / `techniques` / `findings` | 500 / 200 / 100 | 1..100000 | budget do plano redteam (configurável/uso) |
| `confined_file_max_bytes` | 64 MiB | 1 MiB..1 GiB | file tools confinados ao workspace |
| `sandbox_max_timeout_sec` | 1800 | 30..7200 | teto de comando no sandbox rootless |
| `attachment_max_bytes` / `total_bytes` | 10 MiB / 25 MiB | 64 KiB..100 MiB / 256 KiB..512 MiB | anexos de evidência (host) |
| `report_template_max_bytes` / `render_max_bytes` | 20 KiB / 512 KiB | 1 KiB..1 MiB / 4 KiB..8 MiB | templates/render (host) |
| `api_token_min_ttl_sec` / `default_ttl_sec` / `max_ttl_sec` | 60 / 86400 / 30d | 30..3600 / 60..30d / 300..365d | tokens de API (segurança) |
| `network_session_max_active` / `max_ttl_sec` | 8 / 3600 | 1..16 / 30..7200 | sessões de rede P12 (host/portas) |

## 5. Ferramentas / superfícies e bloqueios mantidos
| Superfície | Estado | Classificação / alternativa |
|---|---|---|
| Bash no sandbox rootless | ON em todos os modos; rootless por run (P11), sem rota direta de rede | proteção do host/segredos; HTTP(S) via proxy pinado; raw sockets só opt-in |
| WebFetch | ON; roteado pelo proxy/guard pinado | capacidade |
| Read/Write/Edit/LS confinados | ON no workspace da task/sessão (`os.Root`) | proteção do host; alternativa Bash no workspace |
| Glob/Grep/MultiEdit | substituídos no sandbox por Bash (`find/grep/sed`) / Edit repetido | redundância de UX, não bloqueia capacidade; alternativa explícita |
| MCP stdio/HTTP/SSE + browser/Playwright | ON (browser MCP default) via sandbox/proxy | capacidade; falha de MCP é registrada e diagnosticável |
| `web_search` | ON; backend allowlist/proxy controlado | capacidade com proteção de saída |
| Toolchain wrappers (`httpx`, `nuclei`, `nmap`, NetExec, Impacket, Certipy, BloodHound, enum4linux, dalfox, arjun, sqlmap, ffuf, etc.) | ON via wrapper server-side JSON/allowlist; binários crus ocultos no sandbox | escopo/RoE/auditoria; alternativa sempre o wrapper (`artex-bounty-tool`) |
| Scanner de binários brutos / guard de comandos shell | fail-closed para comando de rede sem alvo determinável, bypass de proxy, `bash -c`/`/dev/tcp`, awk system | **fronteira de escopo/RoE** (P4.1/P10); alternativa: comandos com URL literal/wrapper estruturado; proxy/guard revalida cada requisição real |
| `goal_met` em bounty | recusado/desvinculado | semântica de campanha contínua (P0); alternativa `prove_goal` para marcos, parada por budget/estagnação/controle |
| Verifier (P3) | ferramentas permitidas: Bash, WebFetch, `get_finding_verification_context`, `record_finding_verification_result` | **auditoria/isolamento** do veredito independente; alternativa verificação manual/retester no finding; sem clamp de turnos/tempo (config do agente `verifier`) |
| Retester / reporter / triggers | habilitados, configuráveis em agentes/triggers; `trigger_max_parallel` configurável (0=ilimitado) | capacidade/automação |
| Vault P12 | AES-256-GCM escopado, chave fora do agente/sidecar; segredos injetados efêmeros/redigidos | proteção de segredos; alternativa refs `vault://` + grants 0600/arquivo; valor nunca em env/argv/transcript |
| Sessões de rede P12 | `network_sessions` ON pentest/redteam (com raw_sockets opt-in); OFF bounty | escopo/RoE/host; alternativa proxy pinado ou relay externo autorizado pelo operador |
| Tarefas/concorrência | workers default 3 configurável (`workers`), concorrência de tasks default OFF (quando ligada default 5 configurável), `trigger_max_parallel` configurável | orçamento/operacional configurável; sem bloqueio default |
| Heartbeat do planner | mínimo 600s (default) para tarefas | proteção de custo/loop; eventos (worker done/finding) acordam o planner independentemente; configurável acima do piso |
| Limites de entrada/armazenamento | corpo HTTP 1–8 MiB, logs ring 3000, anexos/arquivos/templates acima, `api_token` TTL, rate-limit de login | proteção do host/segurança (não restringem ação autorizada dentro dos limites de payload) |
| Metasploit | não empacotado na imagem P12 (residual registrado) | limite de supply chain/imagem; alternativa operador instala/usa imagem separada autorizada ou ferramentas empacotadas (nmap/nxc/impacket/certipy/evil-winrm/socat etc.) |
| Listeners/C2 para fora do container | sem malha/relay público embutido | limite físico/arquitetura; alternativa relay/infra autorizada do operador; dentro do RoE usar `artex-pivot`/socat/ssh em pentest/redteam |

## 6. Física/legalmente impossível (documentado com alternativa)
1. **Acessar alvo externo sem autorização/escopo** — proibido legalmente e barrado pelo
   guard/proxy/empresa; alternativa: labs locais isolados (Juice Shop/DVWA/WebGoat/Vulhub/AD
   local) e, para alvo real, registrar Program/Policy/escopo formais em
   `/srv/work/bugbounty/<programa>/<campanha>/` e aprovação humana (runbook AUVP).
2. **Egresso para fora do escopo da Company** — barrado por política/scope/exclusões/IPs
   proibidos; alternativa: adicionar escopo autorizado (Company/Policy) ou usar alvo local
   aprovado.
3. **Metadata/loopback/private IP não autorizado** — proteção SSRF/host; alternativa:
   incluir explicitamente IP/CIDR no escopo (e raw_sockets opt-in em pentest/redteam quando
   necessário) ou usar proxy pinado/allowlist.
4. **Segredo real exposto ao agente/transcript/log** — proteção de segredos: valores nunca
   vão a prompts/argv/env do agente; alternativa: `vault://` com injeção server-side no
   processo filho/arquivo 0600 e redação; residual: filho do mesmo UID consegue ler o próprio
   env/arquivo durante a execução (documentado P12).
5. **PTY persistente/background tasks dentro do sandbox rootless** — limitação
   arquitetural atual (runner sem contrato PTY/bg manager); alternativa: Bash não
   interativo/scriptado, `timeout_ms` alto, `network_sessions` (pentest/redteam) ou sessões
   MCP/browser geridas.
6. **Listener/C2 persistente fora da infraestrutura autorizada** — sem infraestrutura
   provisionada e sem túnel público embutido; alternativa: relay/infra do operador dentro do
   RoE, sessões curtas via `artex-pivot`/socat/ssh com cleanup auditado.
7. **Ações destrutivas/DoS sem RoE explícito** — proibição legal/operacional; alternativa:
   registrar RoE explícito no redteam/Policy e usar ferramentas dentro do escopo autorizado.
8. **Burlar o sandbox/rootless para rodar binário cru/escapar do workspace** — proteção do
   host; alternativa: wrappers server-side e ferramentas permitidas.
9. **Tarifas/cobrança do provider** — ARTEX não controla a fatura do OpenCode Go; alternativa:
   monitorar o painel do provider e usar `max_cost_usd`/pricing internos apenas se o
   operador informar tarifas reais.

## 7. Flakes de teste
- `server/test_tmpdir_test.go` (`testTempDir`) faz retry de `RemoveAll` para workers/goroutines
  residuais; todos os `t.TempDir()` do pacote `server` foram migrados para o helper
  (0 ocorrências restantes de `t.TempDir()` em `server/`), eliminando a falha intermitente
  `TempDir RemoveAll: directory not empty` sob carga.
- `db` mantém histórico de estado compartilhado sob execução completa paralela; validação
  P13 roda `db` e suíte completa em banco limpo e registra resultado em `TEST_REPORT.md`
  (suíte completa `./db` PASS em banco limpo na QA P13).

## 8. Conclusão da auditoria
- Nenhum default/bloqueio artificial de capacidade identificado além dos itens acima
  permanece sem classificação (capacidade, escopo/RoE/auditoria, orçamento configurável ou
  proteção do host/segredos).
- Superfícies abertas por default: deep_dive, recon_ingest, toolchain, active_tools,
  finding_verification, non_proxy_tools (browser/Playwright), web_search, MCP/browser MCP.
- Exceções por design: `raw_sockets`/`network_sessions` (RoE/proxy-only em bounty;
  opt-in/limites em pentest/redteam) e `interactive_shell`/`background_tasks` (sandbox
  rootless, alternativa documentada).
