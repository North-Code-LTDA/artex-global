# TEST REPORT — P8 + correções QA/reviewer

Ambiente: PostgreSQL descartável `artex-p8-fix-pg` em `127.0.0.1:55445` (removido ao final). Nenhuma campanha/tarefa real; `/opt/artex` não acessado.

## Comandos e resultados
- `go build ./...` — OK
- `go vet ./...` — OK
- `python3 scripts/toolchain/test_artex_bounty_tool.py` e `bash scripts/check-toolchain.sh` — OK (14 testes + pins/wrapper)
- `go test ./agent -count=1` — OK (inclui `TestP8CapabilityFeatureOverridesRuntimeToolsAndSearch`, `TestP8PentestAndRedteamToolsUnlocked`, deep-dive/campanha/sandbox)
- `go test ./db -count=1` — OK (nova derivação RoE `LoadTaskEgressPolicy` para pentest/redteam)
- `go test ./evidence -count=1` — OK (auto-bind caps com mutex + `TestP8AutoBindCapsConfigurable`)
- `go test ./egress -count=1` — OK
- `go test ./sandbox -count=1` — OK (inclui `TestSandboxGrantTTLAndTimeoutBoundsAligned`: grant 7260s aceito, >maxGrantTTL rejeitado, forwarder exec >=7200s)
- `go test ./guard -count=1` — OK
- `go test ./redteam -count=1` — OK
- `go test ./server -run 'TestP8|TestP4|TestP41|TestP5|TestP6|TestP7|TestCampaignFlag|TestFinding.*Verif|TestServerCheckEgress|TestServerEgressProxy' -count=1` — OK (`101.706s`)
- `go test ./server -count=1` — OK (suíte completa, `ok github.com/Autumn-27/artex/server 257.430s`)
- `go test -race ./agent -run 'TestP8|TestBountyNonProxy' -count=1` — OK
- `go test -race ./evidence -run 'TestP8' -count=1` — OK
- `go test -race ./sandbox -run 'TestSandboxGrantTTLAndTimeoutBoundsAligned|TestConsumeGrant' -count=1` — OK
- `go test -race ./server -run 'TestP8PerModeOverridesGlobalKnobsFeatureHooksAndKillSwitch|TestP8CapabilitiesProfilesAdminAPIOverridesAuditAndLimits|TestP8FeatureHookFilteringKillSwitchViaAgent' -count=1` — OK

## Cobertura adicionada para as correções
- `server/p8_fixes_test.go`:
  - `TestP8PerModeOverridesGlobalKnobsFeatureHooksAndKillSwitch`: override pentest/redteam aplicado a features e knobs globais (max entre perfis), hook agent, kill switch em todos os modos para web_search/mcp/non_proxy/toolchain/active.
  - `TestP8PentestRedteamRoEPolicyToolchainEnvAndEndToEnd`: bounty env sem token/API URL; pentest/redteam com escopo derivado (Policy sem restrições), env com token/API URL/timeout, token válido e revogável; authorize/exec ponta-a-ponta in-scope vs out-of-scope; proxy pinado com redirect fora do escopo bloqueado (403) e requisição in-scope 200; task sem escopo fail-closed; override `ARTEX_API_URL`.
  - `TestP8FeatureHookFilteringKillSwitchViaAgent`: hook do servidor refletindo override por modo e kill switch.
  - `TestP8SandboxGrantTTLWithLongTimeoutProfile`: perfil `sandbox_max_timeout_sec=7200` gera grant TTL >3600s, runner timeout 7200000ms, token revogado ao fim.
- `server/egress_guard_test.go`: pentest com escopo explícito permite in-scope e bloqueia out-of-scope; task sem escopo fail-closed.
- `agent/p8_test.go`: feature overrides filtram ferramentas (web_search/mcp/browser/playwright/shell) em pentest e redteam, filtram nomes diferidos/globais, desligam web_search/background, mantêm hard block bounty e defaults com hook nil; chat pentest sem web_search/MCP sob override.
- `sandbox/sandbox_test.go`: limites de grant/timeout alinhados a 7200s; grant 7260s aceito, além do teto rejeitado.
- Testes P8 anteriores ajustados para semântica de máximo entre perfis (knobs globais) e kill switch estendido.

## Residuais confirmados
- UI 6 locales de perfis/controles explicitamente deferida nesta rodada (backend/API completos; toggles legados funcionais).
- Browser/Playwright/MCP/web_search em bounty continuam hard-blocked (roteamento proxy/sandbox não verificado); eval real local (RF7) não executado.

## Re-revisão (rodada 3)
- `go build ./...` — OK
- `go vet ./...` — OK
- `go test ./server -run 'TestP8|TestP4|TestP41|TestP5|TestP6|TestP7|TestServer(CheckEgress|EgressProxy)' -count=1` — OK (`58.937s`)
- `go test ./db`, `./egress`, `./agent`, `./evidence`, `./sandbox` com DB descartável próprio (`artex-r3_*`) — OK
- `go test -race ./server -run 'TestP8PerModeOverridesGlobalKnobsFeatureHooksAndKillSwitch|TestP8RedteamRoEWindowNoTouchAndScopeRestriction' -count=1` — OK
- Cobertura nova: `TestP8RedteamRoEWindowNoTouchAndScopeRestriction` (janela relativa dentro/fora em egress/proxy/toolchain, no_touch IP/host/URL em egress/proxy/toolchain/técnica, no_touch inválido fail-closed, escopo restrito sem keyword/company asset amplo); asserções de limites por modo e `global_limits` em `TestP8PerModeOverridesGlobalKnobsFeatureHooksAndKillSwitch`/`TestP8CapabilitiesProfilesAdminAPIOverridesAuditAndLimits`.


## Rodadas finais
- `5926684` (toolchain pentest/redteam com token/URL + RoE derivada, overrides runtime, limites por modo, TTL sandbox): QA PASS; reviewer REQUEST_CHANGES.
- `f971ac4` (RoE redteam no egresso/proxy/toolchain; limites por modo/global_limits; escopo non-bounty restrito): QA delta PASS; reviewer APPROVE. Testes: `server -run 'TestP8|TestP4|TestP41|TestP5|TestP6|TestP7|TestServer(CheckEgress|EgressProxy)'` ok 64.1s (QA) / 58.9s (autor); db/egress/agent/evidence/sandbox ok; -race focado ok.
- Deploy: tag `sha-f971ac43b2b3`, backup `20261226T063643Z`, smoke verde (health, 401 capabilities/settings/redteam, capability_audit=1, prompts=12, campaign_enabled=true, sandbox listening, logs limpos).
