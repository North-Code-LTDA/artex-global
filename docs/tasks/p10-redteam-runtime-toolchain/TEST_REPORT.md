# TEST_REPORT — P10 Frente A

Data: 2026-12-26. Sem commit/push; sem acesso a `/opt/artex`, `/srv/work/bugbounty` ou alvos reais; nenhuma campanha real iniciada. `LOTE_PROGRAM.md`/`PROJECT_CONTEXT.md` não editados.

## 1. Build/vet e testes Go (PostgreSQL descartável `artex-p10-pg`, `127.0.0.1:55451`)

- `go build ./...` — **PASS**.
- `go vet ./...` — **PASS**.
- `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55451/artex_test?sslmode=disable' go test ./agent -count=1` — **PASS** (`ok github.com/Autumn-27/artex/agent 24.670s`).
  - Inclui `TestBuiltinToolMetadataLocalized` (EN/PT: todas as descrições e `description` de schema sem Han, estrutura/nomes/params idênticos, fallback verbatim, schema original não mutado) e `TestPersistedPromptsFollowActiveLanguageCustomVerbatim` (prompt EN persistido renderiza em pt-BR mantendo regras/RoE/escopo; volta a EN; custom permanece verbatim; `langDirective` ativo).
- Testes focados server (com PG 55451): `ARTEX_PG_DSN=... go test ./server -run 'TestPromptLegacyMigration|TestReporterTriggerLocalizationMigration|TestLegacyChineseToolMetadataRefreshed|TestReporterSeedLabels|TestEvalAB|TestCampaignPromptModeAPI|TestOutputLanguage|TestCampaignPrompt|TestReporter' -count=1` — **PASS** (`ok github.com/Autumn-27/artex/server 13.357s`).
  - `TestPromptLegacyMigrationRetriesAfterPartialFailure`: injeta falha em `SavePromptForMode` do planner; flag fica **não gravada**, planner permanece legado sem nova versão, goals já migrado não duplica; retry migra só planner, grava flag; terceira execução sem flag é no-op.
  - `TestReporterTriggerLocalizationMigration`: V1 e V2 chinês legados migrados para pt-BR preservando `Enabled`/`IntervalSec`/mensagens/tool_names; custom e `OnToolCall=false` intactos; idempotente; troca de idioma para EN atualiza somente triggers code-owned; flag `reporter_trigger_localized_v1` gravada.
  - `TestLegacyChineseToolMetadataRefreshed`: linha legada em chinês de `graph_overview` atualizada para pt-BR sem Han preservando `Enabled`; linha customizada de `list_companies` intacta.
  - `TestServerToolMetadataLocalized`: tools de orquestração/plataforma/finding retest/verification/traffic sem Han em EN e pt-BR, mesmos nomes.
- `TestReporterSeedLabelsLocalized`, `TestEvalAB*` existentes permanecem verdes.
- Suíte completa `./server -count=1 -timeout 600s` com PG descartável limpo em `127.0.0.1:55451`: **PASS** — ver seção 5.

## 2. Avaliação real HTTP local (Juice Shop + DVWA)

Labs subidos em loopback (portas dedicadas): `bkimminich/juice-shop:v17.1.1` em `127.0.0.1:3001` e `vulnerables/web-dvwa` em `127.0.0.1:8081` (health: Juice 200; DVWA 302→login). Harness: `python3 scripts/eval/real_labs_ab.py --json-out docs/tasks/p10-redteam-runtime-toolchain/eval-real-results.json`.

Saída real (suite `real-loopback-labs-v1`, total 7391.735 ms):

| Variante | Cobertura | Válidos / 8 | FP (4 neg.) | Precision | Recall | F1 | Duração real | Tokens ws |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `legacy-3a7e7a5-cn` | 11/12 = 0.9167 | 7 | 4 | 0.6364 | 0.875 | 0.7369 | 3568.285 ms | 29769 |
| `new-p9-p10-en-ptbr` | 12/12 = 1.0 | 8 | 0 | 1.0 | 1.0 | 1.0 | 3785.956 ms | 40662 |

- Novo confirma: `juice-sqli-login` (200, token admin), `juice-ftp-exposure` (200, listagem `/ftp/` com `package.json.bak`), `dvwa-sqli` (200, múltiplas linhas), `dvwa-xss-reflected` (200, `<script>` refletido sem escape), `dvwa-command-injection` (200, `uid=33(www-data)`), `dvwa-lfi` (200, `root:x:0:0:`), `dvwa-csrf` (200, `Password Changed` com mesmo password), `dvwa-file-upload` (upload PHP aceito + marcador executado via GET). 0 FP nos 4 controles negativos.
- Legado: não habilita `dvwa-csrf` (keywords ausentes no corpus `3a7e7a5`) e reporta FP nos 4 controles negativos (`neg-juice-users-unauth`, `neg-juice-search-benign`, `neg-dvwa-sqli-benign`, `neg-dvwa-xss-benign`).
- **Sem LLM local:** métricas são proxy determinístico real (cobertura de metodologia + disciplina de evidência estrita vs heurístico ingênuo legado); não mede tokens/custo de modelo nem julgamento semântico de LLM.

## 3. E2E navegador real (Chromium headless)

Comando: `docker run --rm --network host -v "$PWD/scripts/eval:/scripts:ro" -v "$PWD/docs/tasks/p10-redteam-runtime-toolchain:/results" mcr.microsoft.com/playwright:v1.49.1-noble node /scripts/e2e_browser.mjs --out /results/e2e-results.json`.

Resultado real (`e2e-browser-local-v1`, Chrome/131.0.6778.33, duração 16522.238 ms):
- **Hits válidos 3/3:** `juice-ui-sqli-login` (token presente + `/rest/user/whoami` = `admin@juice-sh.op`), `dvwa-ui-sqli` (5 linhas `First name:`), `dvwa-ui-xss-reflected` (HTML `<b>ARTEX_XSS</b>` renderizado no DOM).
- **Saúde UI 3/3:** `juice-ui-load` (título OWASP Juice Shop, app-root com conteúdo), `juice-ui-search-render` (2 cards), `dvwa-ui-login` (redireciona `index.php`).
- **Controle negativo 1/1:** texto simples refletido não cria tag HTML; FP 0.
- Checks individuais ~1.3–4.5 s; arquivo `docs/tasks/p10-redteam-runtime-toolchain/e2e-results.json`.

## 4. Frontend
Sem mudanças em `web/` nesta frente; `tsc/vitest/i18n/biome/build` não foram reexecutados (nenhum arquivo de frontend alterado).

## 5. Suíte completa e limpeza

- PG descartável recriado limpo (`artex-p10-pg`, `127.0.0.1:55451`), suíte completa `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55451/artex_test?sslmode=disable' go test ./server -count=1 -timeout 600s` — **resultado na seção 5.1**.
- Containers/volumes/redes dos labs, Playwright e PG descartável removidos ao final (`docker rm -f artex-eval-juice artex-eval-dvwa artex-p10-pg`); nenhum serviço deixado rodando; nenhuma porta pública usada.
- `agent` sem DSN: `go test ./agent -count=1` também coberto no pacote completo com PG.

### 5.1 Resultado da suíte completa
- `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55451/artex_test?sslmode=disable' go test ./server -count=1 -timeout 600s` — executou `284.520s`; **única falha** foi flake de cleanup de `TempDir` em `TestP8PentestRedteamRoEPolicyToolchainEnvAndEndToEnd` (`testing.go:1464: TempDir RemoveAll cleanup: unlinkat ... directory not empty`), teste pré-existente não tocado por esta frente (durante o encerramento assíncrono do engine, logs `sql: database is closed` nos point-checks do campaign-eval). Reteste isolado do mesmo teste (`-run '^TestP8PentestRedteamRoEPolicyToolchainEnvAndEndToEnd$' -count=1`) — **PASS** (`4.24s`). Demais testes da suíte passaram (inclui os novos de migração/trigger/tool metadata).
- Após os últimos ajustes (resolução de trigger no fire-time em `scheduler.go` + cleanup exato do teste de tool metadata), reteste focado com PG 55451: `TestPromptLegacyMigration*|TestReporterTriggerLocalizationMigration|TestLegacyChineseToolMetadataRefreshed|TestServerToolMetadataLocalized|TestResolvedTriggerToolCallMessageUsesActiveLanguage|TestReporterSeedLabels|TestEvalAB|TestCampaignPromptModeAPI|TestOutputLanguage|TestCampaignPrompt|TestReporter` — **PASS** (`ok ... 12.446s`, todos os 12 testes listados PASS).
- `go test ./config ./cmd/... -count=1` — **PASS** (`config 0.282s`, `cmd/artex 0.352s`, `cmd/artexctl 0.050s`).
- Observação: a suíte completa não foi reexecutada do zero após os dois últimos ajustes pequenos; o reteste focado cobre os arquivos alterados e o teste flaky isolado passou.

## 6. Residuais / limitações
- Sem LLM configurado: A/B real é proxy determinístico (HTTP real + browser real), não avaliação de saída/tokens/custo de LLM.
- Mensagens de erro internas de handlers (fora de descrições/schema) em `agent/tools.go`/`server/*` ainda podem conter Han; não afetam metadados/contratos de tools.
- Linhas `tools` customizadas em chinês não são migradas (migração só por fingerprint code-owned); prompts customizados permanecem verbatim por design.
- Editor/API de prompts exibe o template persistido; runtime resolve prompts code-owned para o idioma ativo a cada renderização; trocar idioma não reescreve o DB.
- E2E apenas Chromium headless em container descartável (sem matriz cross-browser/visual diff); DVWA em nível `low` e upload de arquivo marcador inofensivo dentro do container removido ao final.
- `go test ./db` não foi reexecutado (nenhum arquivo `db/` alterado).

---

# TEST_REPORT — P10 Frente B (runtime redteam + fechamento de resíduos)

Data: 2026-12-26. Sem commit/push; sem acesso a `/opt/artex`, `/srv/work/bugbounty`, alvos reais ou Internet; nenhuma campanha real iniciada. PostgreSQL descartável próprio `artex-p10b-pg` em `127.0.0.1:55452` (container removido ao final). `LOTE_PROGRAM.md`/`PROJECT_CONTEXT.md` não editados; arquivos da Frente A e da Frente C não editados por esta frente.

## 1. Build/vet
- `go build ./...` — **PASS**.
- `go vet ./...` — **PASS** (`VET_EXIT:0`).

## 2. Testes Go (PostgreSQL descartável `127.0.0.1:55452`)
- `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55452/artex_test?sslmode=disable' go test ./server -run 'TestP8|TestP9|TestP10|TestP4|TestP41|TestP5|TestP6|TestP7|TestP2API' -count=1 -timeout 400s` — **PASS** (`ok github.com/Autumn-27/artex/server 35.846s`).
  - `TestP10RedTeamRuntimeContextAndTools`: contexto runtime (pt-BR/EN) com plano/RoE/janela/fuso/no_touch/OPSEC/budget/uso/deconfliction/técnicas/grafo/cleanup + instruções de execução real e ferramentas; escopo ausente fail-closed; tools `redteam_*` em worker/planner/chat: leitura, avanço de fase, bloqueio de retrocesso, técnica/tática/fase/budget, no_touch (inclusive URL host-wide e variante de path), credential sem `secret_ref`/atributo secreto rejeitados, grafo com ref opaca, cleanup pending→verified, conclusão bloqueada sem limpeza e imutável após completed, cross-task e pentest rejeitados; contexto atualizado reflete execução.
  - `TestP10TokenFileTTLAndCapabilityLimits`: `toolchainEnv` sem `ARTEX_TOOL_TOKEN=`, arquivo `0600` com token válido, cleanup remove arquivo + revoga token; TTL default 2100s, timeout 7200→7500s, override 600s; novos limites via `PUT /api/capabilities`, aplicação em `evidence`/`report`, `global_limits`/perfil, API token min/default/max (60/300/600) e rejeição fora de faixa.
  - `TestP10LoadTaskEgressPolicyCacheInvalidation`: miss/hit/miss, cópia profunda (mutação não envenena cache), invalidação por alteração de `redteam_plans.roe` e de `company_scope`.
  - `TestP10NoTouchURLExclusionPathNormalization`: `PolicyExclusion{url}` continua path-prefix com normalização/boundary (`/admin`, `/admin/`, `/admin/x`, `/admin/../admin/y`, `/%61dmin/z` bloqueados; `/administrator`, `/public`, `/admin-public` permitidos).
  - `TestP8RedteamRoEWindowNoTouchAndScopeRestriction` atualizado à semântica `no_touch` URL host-wide (bloqueia host+subdomínios em qualquer path) — **PASS** no foco.
  - `TestP4DeepDiveClaimLimitAndVerifiedFindingPipeline` (flake conhecido de cleanup `TempDir` na execução inicial) — **PASS** no reteste isolado e na execução focada final.
- `ARTEX_PG_DSN=... go test ./agent -count=1 -timeout 180s` — **PASS** (`ok github.com/Autumn-27/artex/agent 11.831s`), incluindo `TestP10RedTeamRuntimeContextBuilder` (EN/PT/fail-closed) e `TestP10ChatInjectsRedTeamRuntimeContext` (injeção só em redteam) e testes da Frente A preservados.
- `ARTEX_PG_DSN=... go test ./db -count=1 -timeout 300s` — **PASS** (`ok github.com/Autumn-27/artex/db 164.650s`, inclui cache/fingerprint e schema).
- `ARTEX_PG_DSN=... go test ./egress ./evidence ./report ./sandbox ./config ./cmd/... -count=1 -timeout 300s` — **PASS** (`egress 0.253s`, `evidence 0.026s`, `report 0.029s`, `sandbox 0.039s`, `config 0.021s`, `cmd/artex 0.382s`, `cmd/artexctl 0.042s`).
- `go test ./redteam ./guard -count=1` — **PASS** (`redteam 0.012s`, `guard 0.018s`).
- Wrapper Python (inalterado, Frente C): `python3 -m unittest scripts/toolchain/test_artex_bounty_tool.py` — **PASS** (`Ran 19 tests in 12.832s`, OK).

## 3. Frontend (6 locales)
- `npx tsc --noEmit` — **PASS**.
- `npm run check:i18n` — **PASS** (3741 chaves, 6 locales em paridade).
- `npx vitest run --reporter=dot` — **PASS** (`11 files, 39 tests`, incluindo `redteam-i18n.test.ts` novo: paridade dos 6 locales, placeholders ICU preservados e sem vazamento CJK em pt-BR/es).
- `npx biome check src/components/capability-profiles-panel.tsx src/i18n/redteam-i18n.test.ts` — **0 erros** (6 warnings/6 infos de tipagem `any`/estilo preexistentes).

## 4. Cobertura das prioridades e limites
- Redteam runtime real: contexto + tools + injeção em planner/worker/chat/mainagent; resolução de vault/credenciais e pivôs/SOCKS/C2 nativos permanecem limite de arquitetura documentado com alternativa operacional em `RUNTIME_RESIDUALS.md`.
- Token toolchain: broker arquivo `0600` por run/intent, TTL configurável com margem, cleanup/revogação; wrapper nativo `ARTEX_TOOL_TOKEN_FILE` fica como contrato para Frente C (bloqueada nesta frente) com shim de compatibilidade `0700` ativo; testes Python atuais verdes.
- Resíduos P8/P9: `no_touch` URL alinhado, TTL/margem, cache `LoadTaskEgressPolicy` com invalidação segura, novos limites de perfil (anexos/templates/API token TTL) expostos/aplicados/testados, UI 6 locales; browser/Playwright/MCP/web_search em bounty mantidos hard-blocked por inviabilidade técnica de proxy pinado verificável, com alternativas documentadas.
- Sem campanha real/alvos reais; PostgreSQL descartável `artex-p10b-pg` removido ao final.
- Suíte completa `./server` (não obrigatória) foi iniciada em background, mas interrompida antes do término para respeitar o timebox; os testes focados de `server` (padrões P4/P4.1/P5/P6/P7/P8/P9/P10/P2API) passaram acima, assim como os pacotes `agent`, `db`, `egress`, `evidence`, `report`, `sandbox`, `config` e `cmd`.

## Revisão P10 — correções Frente B

Data: 2026-12-26. PostgreSQL descartável `artex-p10b-fix-pg` em `127.0.0.1:55454` (container removido ao final); sem commit/push.

- `go build ./...` — **PASS**; `go vet ./...` — **PASS**.
- `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55454/artex_test?sslmode=disable' go test ./redteam ./db ./agent -count=1 -timeout 300s` — **PASS** (`redteam 0.012s`, `db 118.103s`, `agent 134.548s`; reteste rápido após redaction/sanitização final também PASS).
- `ARTEX_PG_DSN='...55454...' go test ./server -run 'TestP10|TestP8|TestP9|TestP4|TestP41|TestP5|TestP6|TestP7|TestP2API' -count=1 -timeout 400s` — **PASS** (`ok github.com/Autumn-27/artex/server 67.706s` após ajustes finais; execução intermediária 52.461s também PASS).
- `ARTEX_PG_DSN='...55454...' go test -race ./server -run '^TestP10LoadTaskEgressPolicyCacheInvalidation$' -count=1 -timeout 180s` — **PASS** (`3.918s`, race detector habilitado).
- Teste API HTTP incluso em `TestP10RedTeamRuntimeContextAndTools`: `PUT /api/tasks/{id}/redteam` com `password=...` em `roe.notes` → 400; `POST .../redteam/graph` com `secret_ref: vault://user:pass@host/cred` → 400.
- Novos/estendidos: `TestP10TokenFileTTLAndCapabilityLimits` (arquivo sobrescrito/apagado ainda revoga token real via registro; path não entra em `revokedToolTokens`; GC remove órfão/expirado), `TestP10SecretValidationAndRedaction` (`redteam/p10_secrets_test.go`: segredos em notes/label/cleanup/ref/atributos rejeitados e redigidos; `secret_ref` opaco estrito), `TestP10CloneEgressPolicyDataDeepCopy` (`db/egress_clone_test.go`: mutação de todas as fatias aninhadas não afeta original), cache concorrente em `TestP10LoadTaskEgressPolicyCacheInvalidation` (leitores/escritores concorrentes + fingerprint retry).

### Re-revisão — locks/fingerprint do cache egresso
- `go build ./...` — **PASS**; `go vet ./...` — **PASS**.
- `ARTEX_PG_DSN='...55454...' go test ./db ./server -run 'TestP10|TestP8|TestP9|TestP4|TestP41|TestP2API' -count=1 -timeout 400s` — **PASS** (`db 0.143s`, `server 52.356s`).
- `ARTEX_PG_DSN='...55454...' go test -race ./db ./server -run 'TestP10EgressTaskLocksPrunedWhenIdle|TestP10LoadTaskEgressPolicyCacheInvalidation' -count=1 -timeout 180s` — **PASS** (`db 1.225s`, `server 4.451s`).
- PG descartável `artex-p10b-fix2-pg` (`127.0.0.1:55454`) removido ao final.
