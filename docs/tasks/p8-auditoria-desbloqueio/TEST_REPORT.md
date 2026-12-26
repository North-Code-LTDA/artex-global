# TEST REPORT — P8

Ambiente: PostgreSQL descartável `artex-p8-pg` em `127.0.0.1:55444` (removido ao final). Nenhuma campanha/tarefa real; `/opt/artex` não acessado.

## Comandos executados
- `go build ./...` — OK
- `go vet ./...` — OK
- `go test ./agent -count=1` — OK (inclui `TestP8PentestAndRedteamToolsUnlocked`, `TestDeepDivePolicyBounds`, `TestWorkerDeepDivePromptToolsAndFlagOffBehavior`, `TestCampaignContext*`, `TestRequiresSandbox*`, `TestBountyNonProxy*`)
- `go test ./db ./evidence ./redteam ./sandbox -count=1` — OK (inclui `TestP8AutoBindCapsConfigurable`; testes legados de auto-bind atualizados para o novo default generoso)
- `go test ./server -run 'TestP8|TestP2APIMemorySubmissionsAndDownloads' -count=1` — OK
- `go test ./server -run 'TestP4|TestP41|TestP5|TestP7|TestCampaignFlag|TestFinding.*Verif|TestP8|TestSettings' -count=1` — OK
- `go test ./server -run 'TestP2APIMemorySubmissionsAndDownloads' -count=1` — OK após ajuste explícito do teste legado para desligar a verificação default-on
- `go test ./server -count=1` (suíte completa, PostgreSQL descartável) — OK (`ok github.com/Autumn-27/artex/server 262.903s`); a única falha intermediária foi o teste P2 legado, corrigido com opt-out explícito da verificação default-on.
- Após os últimos ajustes (resolver de deep-dive no engine por modo, validação de features hard-blocked no PUT, `egress.CheckWindow` no toolchain): `go build ./...`, `go vet ./...`, `go test ./server -run 'TestP8|TestP4Toolchain|TestP41Toolchain'` e `go test ./agent -run 'TestDeepDive|TestHunter|TestP8|TestCampaignContext'` — OK.

## Cobertura adicionada (P8)
- `server/p8_test.go`:
  - `TestP8CapabilitiesProfilesAdminAPIOverridesAuditAndLimits`: GET/PUT sem auth 401; defaults/origens por modo; validação (feature desconhecida, limite fora de faixa, hard-block de não-proxy em bounty); override parcial; auditoria persistida e exposta; hooks de runtime (deep-dive, contexto, auto-bind, arquivo confinado, budget redteam); reset.
  - `TestP8ToolchainProfileCapsAndModeScopeBoundary`: DNS rate default 20 → override 7; timeout default/max/sqlmap default e override; args dnsx/katana; escopo continua bloqueando fora de escopo; overrides legados de bounty não afetam pentest/redteam; toolchain em pentest sem policy falha fechado.
  - `TestP8FlagsDefaultOnExplicitOffPrerequisitesKillSwitch`: default ON com campanha; `false` explícito via settings; pré-requisito `campaign_enabled=false`; kill switch desliga toolchain/active sem afetar deep-dive.
  - `TestP8ScannerAllowsBenignMentionsAndWrappers`: menções/comandos benignos e wrapper liberados; invocações reais e token env bloqueados.
- `agent/p8_test.go`: `TestP8PentestAndRedteamToolsUnlocked` (pentest/redteam mantêm shell interativo/background/MCP/browser/Playwright/web_search sem sandbox/filtro de bounty; bounty continua hard-blocked; chat redteam mantém web_search).
- `evidence/p8_test.go`: `TestP8AutoBindCapsConfigurable` (cap configurável 3 aplicado em auto-bind real).
- Regressões atualizadas: `server/p4_test.go` (flags default true + override false), `server/p7_test.go` (budget redteam default 500), `agent/hunter_test.go` (novos defaults de deep-dive), `agent/campaign_context_test.go` (defaults generosos + teste de omissão com limite explícito), `agent/sandbox_test.go`/`evidence/p5_test.go` (novos defaults de arquivo/auto-bind), `server/p2_api_test.go` (opt-out explícito da verificação para fluxo legado P2).

## Resultados
- Build/vet verdes.
- Novos testes P8 e pacotes focados verdes (agent, evidence, db, redteam, sandbox).
- Nenhuma alteração em autorização/escopo/RoE/auditoria/segredos além dos acréscimos de perfil/auditoria; nenhum commit/push realizado.
- Container temporário `artex-p8-pg` removido ao final.
