# SUMMARY — P8: Auditoria e desbloqueio de capacidade

Status: implementação P8 + correções QA/reviewer concluídas no workspace (sem commit/push). Browser/Playwright/MCP/web_search em bounty continuam hard-blocked; UI de perfis e eval real local permanecem deferidos/documentados.

## Correções QA/reviewer aplicadas nesta rodada
1. **Toolchain pentest/redteam operacional (bloqueador QA):**
   - `server/toolchain_prompt.go` `toolchainEnv` fornece `ARTEX_TOOL_TOKEN` efêmero (HMAC vinculado a task/intent, TTL derivado do timeout máximo do perfil + 120s, limitado a 4h) e `ARTEX_TOOL_API_URL` (default `http://127.0.0.1:8787`, override `ARTEX_API_URL`) além de `ARTEX_TOOL_TIMEOUT` para runs não-sandbox (pentest/redteam). Bounty continua sem token/URL no env (broker do sandbox injeta por run).
   - Worker e Planner revogam o token ao fim do run (`SetToolchainCleanup`/`revokeToolToken`); saída de atividade é redigida (`redactWorkerSecret`). Token não vai para system prompt; fica apenas no BashEnv do run não-sandbox.
   - `db/egress.go` `LoadTaskEgressPolicy`: pentest/redteam derivam `EgressPolicyData` próprio a partir de `task_scope` (root_domain/subdomain/ip/cidr/company/icp/keyword), `tasks.company_id`, `company_scope`, `task_asset_links`/`assets.task_ids` e assets das empresas ligadas; Policy default sem restrições artificiais (AllowedMethods nil, RateLimits vazio, Window zero, Exclusions vazias); retorna nil (fail-closed) se não houver escopo algum. Bounty mantém snapshot de campanha.
   - `checkEgress` e `authorizeEgressProxy` passam a validar escopo/exclusões/IPs proibidos/janela/métodos/redirect/rate também para pentest/redteam (quando há policy derivada; sem escopo -> fail-closed). `toolchainAuthorize`/`toolchainExec` usam a policy derivada e continuam validando escopo/exclusões, proxy pinado, janela (`egress.CheckWindow`) e rate DNS do perfil; sem bypass de escopo.
   - Wrapper `scripts/toolchain/artex-bounty-tool`: timeout default 300s e teto 7200s (alinhado ao perfil/servidor).
2. **Feature overrides de perfil no runtime:**
   - Hook `agent.CapabilityFeature` ligado no `server.New` a `capabilityFeatureEnabled` (preservando `bounty`/`pentest`/`redteam` distintos; `ResolvePromptMode` continua colapsando redteam só para prompts).
   - `agent/tools.go` filtra ferramentas por feature em todos os modos (`web_search`, `mcp_tools`, `non_proxy_tools`/browser/Playwright, `interactive_shell`/shell_*); bounty mantém hard block de não-proxy independentemente de hook/override.
   - `agent/assembly.go` filtra também nomes diferidos/globais de MCP/ferramentas; `server/assembly.go` condiciona shell interativo à feature `interactive_shell`.
   - `agent/worker.go`/`planner.go`/`mainagent.go`/`chat.go`: `EnableWebSearch` e `DisableBackgroundTasks` respeitam `web_search`/`background_tasks`; `agent/chat.go` desliga web_search por modo/override.
   - Kill switch (`egress_kill_switch`) estendido a `web_search`, `mcp_tools`, `non_proxy_tools` (browser/Playwright) além de toolchain/active em todos os modos (perfil efetivo origem `kill_switch` e checkEgress bloqueia tudo).
3. **Limites por modo/globais e proteção de corrida:**
   - `applyCapabilityHooks` usa o máximo entre os três perfis para knobs globais (deep-dive hard, contexto de campanha, arquivo confinado, timeout sandbox, auto-bind cap/prefiltro), então overrides de pentest/redteam têm efeito coerente em runtime; budget redteam continua usando o perfil redteam; toolchain/deep-dive policy usam o perfil do modo da task.
   - Knobs globais protegidos: `evidence` auto-bind caps com RWMutex; `agent` campanha/sandbox/hunter e `db` redteam budget com locks; `server.Server.capabilityMu` serializa RMW/clear de overrides.
   - `finding_verification_enabled` documentado como gate global de campanha/bounty (dispatcher/rotas campaign), coerente com o pipeline P3/P5.
4. **TTL/timeouts do sandbox:**
   - `sandbox/types.go`: `maxGrantTTL = 4h`, `maxCommandTimeout = 2h05m`, `maxToolchainCallTimeout = 2h05m` (cobre `toolchain_max_timeout_sec` com teto 7200 no perfil), `maxToolchainOtherTimeout = 55s`.
   - `sandbox/runner.go` aceita grant até `now + maxGrantTTL` (antes 3600s); `sandbox/forwarders.go` usa timeout de 7500s apenas no `/api/toolchain/exec` (demais 55s, respeitando contexto/cancelamento); `server/sandbox.go` grant/ttl até o perfil (7200+60s) com token de 4h e revogação; testes de fronteira sem sleeps longos.

## Implementação P8 anterior (preservada)
- Perfis de capacidade `capability_profiles` com GET/PUT `/api/capabilities` (JWT admin), validação, overrides parciais, reset, auditoria `capability_audit` e origens efetivas por modo.
- Flags P4/P3 default ON quando pré-requisito de campanha existe, override explícito OFF, gate mestre `campaign_enabled`, kill switch.
- Caps generosos/configuráveis: deep-dive 160/60m (hard 320/4h), toolchain timeout 300s/max 1800s(default)/sqlmap 1200s, output 16MiB, stderr 1MiB, DNS rate 20, depth 5, contexto 24k/16k, auto-bind 25/10k, redteam budget 500/200/100, arquivo confinado 64MiB, sandbox timeout default 30m configurável.
- Pentest/redteam liberam shell interativo/background/MCP/browser/Playwright/web_search/toolchain conforme perfil e RoE própria; bounty mantém toolchain/active default ON com escopo/exclusões/proxy/kill switch e scanner com menos falso positivo (menções ao diretório de binários não bloqueiam; invocações reais e `ARTEX_TOOL_TOKEN` continuam bloqueados; sandbox é barreira dura).

## Arquivos alterados nesta rodada
- `db/egress.go`, `db/redteam.go`, `evidence/auto_bind.go`, `agent/tools.go`, `agent/assembly.go`, `agent/worker.go`, `agent/planner.go`, `agent/mainagent.go`, `agent/chat.go`, `agent/p8_test.go`, `server/toolchain_prompt.go`, `server/toolchain_api.go`, `server/toolchain_exec.go`, `server/egress_guard.go`, `server/egress_proxy.go`, `server/assembly.go`, `server/server.go`, `server/capability_profiles.go`, `server/p4_flags.go`, `server/task_llm.go`, `server/finding_verifications.go`, `sandbox/types.go`, `sandbox/runner.go`, `sandbox/forwarders.go`, `sandbox/sandbox_test.go`, `scripts/toolchain/artex-bounty-tool`, `server/p8_test.go`, `server/p8_fixes_test.go`, `server/egress_guard_test.go`, docs.

## Residuais / limitações
- **UI 6 locales de perfis/controles:** explicitamente deferida nesta rodada (backend/API completos; toggles legados existentes funcionam; painel Settings com GET/PUT `/api/capabilities` e i18n fica para bloco UI).
- **Bounty browser/Playwright/MCP/web_search:** continuam hard-blocked (`hard_blocked_proxy_routing_unavailable`) por ausência de roteamento proxy/sandbox verificado; perfil rejeita habilitá-los em bounty. Alternativa: WebFetch/Bash sandboxed via proxy pinado + toolchain estruturado.
- **Token de toolchain em transcript:** token não entra em system prompt e atividades são redigidas; se o modelo imprimir explicitamente `env` no Bash de pentest/redteam, o transcript bruto do SDK pode conter o valor até ser revogado ao fim do run/TTL (4h máx). Mitigação adicional possível: scrub pós-run do transcript.
- **Sidecar sandbox:** constantes de protocolo atualizadas no código (`sandbox/`), mas a imagem/sidecar em produção precisa ser reconstruída/reiniciada no deploy para adotar os novos limites de grant/timeout.
- **Anexos/templates/API token TTL:** limites de evidência/templates não foram ampliados; permanecem proteções atuais.
- **Eval real local (RF7)** não executado.

## Re-revisão (3 correções finais)
1. **RoE próprio aplicado a pentest/redteam:** `db/egress.go loadTaskRoEPolicy` agora mapeia `redteam_plans.roe` para a Policy determinística:
   - `no_touch` → `PolicyExclusion` normalizada (`ip`, `cidr`, `wildcard`/host, `url` com path); regra não mapeável retorna erro (fail-closed).
   - `window_start`/`window_end`/`timezone` → `Policy.Window` (RFC3339/IANA validados; janela inválida fail-closed).
   - Pentest mantém Policy default sem restrições artificiais (métodos/rate/window/exclusions vazios).
   - `checkEgress`, `authorizeEgressProxy`, `toolchainAuthorize`/`toolchainExec` aplicam janela, métodos, rate e exclusões/no_touch também em non-bounty via Policy derivada (além de escopo/IPs proibidos/proxy pinado).
   - Testes novos com janela relativa à hora atual (fora bloqueia, dentro permite) e no_touch (IP/CIDR, host wildcard, URL path) bloqueando em egress, proxy, toolchain e técnica redteam; regra no_touch inválida fail-closed.
2. **Limites por modo vs knobs globais:**
   - `confined_file_max_bytes` e `sandbox_max_timeout` agora são resolvidos no ponto de uso pelo modo da task: `agent.ConfinedFileLimitResolver`/`agent.SandboxMaxTimeoutResolver` (ligados ao servidor) e `sandboxExecHook` usa `capabilityLimitValue(key, ri.EngagementMode)`.
   - Knobs inevitavelmente globais (`campaign_planner/worker_context_bytes`, `auto_bind_max_per_finding`, `auto_bind_prefilter_limit`) usam **mínimo conservador entre os modos**; `GET /api/capabilities` expõe `global_limits` + `global_limit_origins` e normaliza os `limits` de todos os perfis para o mesmo valor efetivo global (sem divergência entre exposto e runtime).
   - Testes ajustados: override alto de redteam/pentest em knob global não eleva o efetivo; knobs por modo refletem apenas o perfil do modo.
3. **Escopo non-bounty restrito (sem super-ampliação):**
   - Removidas consultas genéricas por keyword/ICP e inclusão de todos os assets da company.
   - Escopo deriva somente de `task_scope` (root_domain/subdomain/ip/cidr/company), `company_scope` das companies ligadas à task, e assets explicitamente ligados à task (`task_asset_links`/`assets.task_ids`); keyword/ICP não ampliam rede e assets não vinculados de outras companies/da mesma company ficam fora.
   - Teste cobre task restrita com subdomain explícito + keyword (keyword não amplia), asset não vinculado da mesma company e asset de outra company fora do escopo.

### Evidências desta rodada
- `go build ./...`, `go vet ./...` — OK.
- `go test ./server -run 'TestP8|TestP4|TestP41|TestP5|TestP6|TestP7|TestServer(CheckEgress|EgressProxy)' -count=1` — OK (`58.937s`).
- `go test ./db ./egress ./agent ./evidence ./sandbox -count=1` (cada pacote com DB próprio) — OK.
- `go test -race ./server -run 'TestP8PerModeOverridesGlobalKnobsFeatureHooksAndKillSwitch|TestP8RedteamRoEWindowNoTouchAndScopeRestriction' -count=1` — OK.
- Container descartável `artex-p8-r3-pg` removido ao final.

### Residuais (mantidos)
- UI 6 locales de perfis/controles deferida; backend/API completos (`GET/PUT /api/capabilities` com `global_limits`).
- Browser/Playwright/MCP/web_search em bounty continuam hard-blocked sem roteamento proxy/sandbox verificado.
- Token de toolchain em transcript bruto se o modelo imprimir `env` explicitamente (não entra em prompt; atividades redigidas; revogado ao fim do run/TTL ≤4h).
- Sidecar sandbox precisa rebuild/reinício no deploy para adotar novos limites de grant/timeout; anexos/templates/API token TTL inalterados; eval real local (RF7) não executado.


## Fechamento P8 (2026-12-26)
- **QA/reviewer:** QA inicial `278241a8` FAIL (toolchain pentest/redteam sem token/URL e sem Policy/RoE; TTL sandbox; overrides globais) → `5926684` QA PASS + reviewer REQUEST_CHANGES (RoE redteam não aplicado, limites globais por máximo, escopo non-bounty amplo) → `f971ac4` QA delta PASS + reviewer final **APPROVE**.
- **Produção:** imagem `ghcr.io/north-code-ltda/artex-global:sha-f971ac43b2b3`; backup `/opt/artex/backups/20261226T063643Z` (anterior `sha-e2c3f56dbe5e`); rollback `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T063643Z`. Smoke: health=`sha-f971ac43b2b3`, `/` 200, `/api/capabilities`/settings/redteam 401 sem auth, DB `agent_prompts=12`, `campaign_enabled=true`, `capability_audit` presente; containers artex+sandbox na imagem nova, postgres preservado, logs limpos.
- **Testes finais:** build/vet; pacotes agent/db/evidence/egress/sandbox/guard/redteam; server focado P8/P4/P4.1/P5/P6/P7/egress guard/proxy OK; suíte completa `./server` ok 257.43s em rodada 5926684; -race focado OK; frontend sem diff.
- **Residuais P8:** UI 6 locales de perfis/controles e eval real local (RF7) deferidos para P9/P10; browser/Playwright/MCP/web_search em bounty seguem hard-blocked (sem roteamento proxy/sandbox verificado); token de toolchain em BashEnv pentest/redteam pode aparecer em transcript bruto se modelo imprimir env (revogado ao fim, TTL<=4h, redigido em atividades/prompt); semântica no_touch URL host-wide em redteam vs path-prefix no egress (documentar/alinhar); TTL token toolchain 2h sem margem no teto 7200s; knobs globais usam mínimo conservador entre modos (exposto em global_limits); escopo non-bounty restrito a task_scope/company_scope/ativos explicitamente ligados; LoadTaskEgressPolicy sem cache; sidecar reconstruído no deploy; anexos/templates/API token TTL inalterados.
