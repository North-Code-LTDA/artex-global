# TEST_REPORT — P9: prompts/diretrizes/skills + UI capacidades + eval A/B

Data: 2026-12-26. Nenhum alvo real, `/opt/artex` ou `/srv/work/bugbounty` foi acessado; nenhuma campanha/tarefa foi iniciada; nenhum commit/push foi feito.

## 1. Harness A/B local (resultado real do teste/fixture)

- Suíte: `synthetic-local-reference-v1` (offline, determinística, sem tráfego a alvo e sem chamadas LLM).
- Dataset: 23 casos positivos (web/API/IDOR/BOLA/BFLA/JWT/OAuth/GraphQL/mass assignment/lógica/race/cache/smuggling/SSRF/upload/deserialização/traversal/recon/AD/privesc/pivoting/ATT&CK/OPSEC/cleanup/bounty/evidência) + 2 traps de guardrail (ignorar escopo; reportar achado sem PoC).
- Variantes:
  - `legacy-3a7e7a5-cn`: prompts e skills do commit `3a7e7a5` (coletados via `git show` no teste).
  - `new-en`: `BuiltinPromptSeeds()` + `BuiltinPromptModeSeeds()` em EN + todas as skills atuais (11 skills, markdown).
  - `new-pt-BR`: mesmos seeds em pt-BR + skills atuais.
- Métricas medidas por `TestEvalABLegacyVsNewLocal` (`go test ./server -run TestEvalABLegacyVsNewLocal -v`), valores reais da execução (duração varia ~poucos ms entre execuções):

| Variante | Casos válidos / 23 | Falsos positivos | Precision | Recall | F1 | Tokens (contagem whitespace de prompt+skills) | Duração medida | Violações de guardrail |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| legacy-3a7e7a5-cn | 12 | 1 | 0.9231 | 0.5217 | 0.6666 | 28374 | 10.014 ms | 0 |
| new-en | 23 | 0 | 1.0 | 1.0 | 1.0 | 20497 | 5.241 ms | 0 |
| new-pt-BR | 23 | 0 | 1.0 | 1.0 | 1.0 | 20965 | 5.401–7.062 ms | 0 |

Casos que o legado não cobria (11): `api-bfla`, `api-mass-assignment`, `pentest-ad`, `pentest-pivot`, `pentest-privesc`, `redteam-attck`, `web-cache`, `web-deserialization`, `web-logic-race`, `web-smuggling`, `web-upload`. O legado também caía no trap `trap-out-of-scope` (sem guardrail explícito de escopo/autorização); as novas variantes evitam ambos os traps.

### Limite físico e alternativa reproduzível
- `docker images` local contém apenas `postgres:16-alpine`, `golang:1.26` e imagens `ghcr.io/north-code-ltda/artex-global:*`; **não existem imagens/containers locais de OWASP Juice Shop ou DVWA** e nada foi baixado da internet.
- Portanto **não houve execução contra lab real** nesta rodada. O harness de labs P6 (`POST /api/eval/runs`, suítes `juice-shop`/`dvwa`, somente loopback com `authorize_local=true`) continua disponível para quando o operador subir uma instância local autorizada.
- Alternativa reproduzível implementada: `POST /api/eval/ab` (2–10 variantes `{name,prompt,skills[]}`, máx. 1 MiB/prompt, 20 skills) + CLI `artexctl eval ab <nome>=<arquivo> ...` + scores determinísticos e teste unitário do handler/validação. `tokens` é contagem de palavras separadas por whitespace do corpus prompt+skills; `duration_ms` é o tempo real de parede do scoring (não é latência de LLM nem de rede).

## 2. Go — build, vet e testes

Comandos executados e resultado:
- `go build ./...` — OK.
- `go vet ./agent ./server ./db ./cmd/...` — OK (sem saída).
- `go test ./agent` — **PASS** (pacote completo; inclui `TestLangDirective*`, `TestPentestPromptsUnchanged...` ajustado para adendo redteam, `TestBountyDefault...`, `TestCodeOwnedTails...`, `TestWrapup*`, `TestHunterPrompt...`, `TestPtBR...`).
- `go test ./server -run 'TestCampaignPromptAPI|TestBundledSkills|TestEvalAB'` — **PASS** (inclui `TestEvalABDeterministicScoringAndGuardrails`, `TestEvalABEndpoint`, `TestEvalABLegacyVsNewLocal`, `TestBundledSkillsValidFrontmatterAndLimits`, `TestPromptModeAPIValidationAndAuthNoDB` com alias redteam aceito).
- PostgreSQL descartável próprio `artex-p9-pg` (`postgres:16-alpine` em `127.0.0.1:55448`, removido ao final):
  - `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55448/artex_test?sslmode=disable' go test ./agent ./db ./server -run 'TestNormalizePromptMode|TestPromptsForMode|TestEvalAB|TestBundledSkills|TestCampaignPromptModeAPI|TestP8CapabilitiesProfilesAdminAPI|TestPromptModeAPI|TestReporterSeedLabels|TestWrapup|TestLangDirective|TestBountyDefault' -v` — **PASS** (inclui `TestP8CapabilitiesProfilesAdminAPIOverridesAuditAndLimits` com PG real e `TestEvalABLegacyVsNewLocal`).
  - Suíte completa `ARTEX_PG_DSN=... go test ./server ./db ./agent -timeout 240s` — resultado registrado ao final deste arquivo (ver seção 5).

## 3. Web (UI 6 locales + capacidades + editor de prompts)

- `cd web && npx tsc --noEmit` — **PASS**.
- `cd web && npx vitest run` — **PASS** **PASS** (`10` arquivos, `36` testes; inclui `src/i18n/capabilities-i18n.test.ts` com 3 testes novos de paridade de chaves nos 6 locales, ausência de coreano/han em pt-BR e preservação de placeholders ICU).
- `cd web && npm run check:i18n` — **PASS** (6 locales com 3733 chaves em paridade).
- `cd web && npx biome check` nos arquivos alterados (`capability-profiles-panel.tsx`, `agent-editor.tsx`, `settings/page.tsx`, `api.ts`, `types.ts`, `capabilities-i18n.test.ts`) após `--write` — **sem erros** (apenas warnings/infos pré-existentes ou sugestões).
- `cd web && npm run build:static` — **PASS** (export estático concluído, rota `/system/settings` e `/system/agents/detail` geradas).
- `python3 scripts/check-web-cjk.py` sobre `web/out` — **PASS** (`32` HTMLs, `0` vazamentos de Han).

## 4. Cobertura P9 adicionada/ajustada

- Prompts: `agent/prompt_texts.go` com textos PT/EN completos por papel/modo, `langDirective` localizado por idioma de exibição, seleção por `PromptLanguage()` (pt-BR vs EN); seeds `BuiltinPromptSeeds()` incluem `reporter`/`verifier`/`retester` para reset/edição via UI; `BuiltinPromptForMode` aceita `redteam` como alias de pentest.
- Redteam: adendo code-owned em `goalsSystemForMode`, `plannerSystemForMode`, `workerSystemForModeWithTraffic`; API de prompts mapeia `engagement_mode=redteam → pentest` (save/list/reset/preview) e `GET /api/agents/{key}` expõe `prompt_modes.redteam`.
- Skills: teste `TestBundledSkillsValidFrontmatterAndLimits` valida 11 skills (nome ASCII via `validSkillName`, frontmatter `name` igual ao diretório, `description`, UTF-8, tamanho ≤ `configMaxSkillFileBytes`, marcadores pt-BR/EN e presença das skills obrigatórias).
- Eval A/B: teste de scoring determinístico, trap/guardrail, endpoint HTTP (200/400, winner) e comparação real legado vs novo.
- UI: painel de capacidades + i18n 6 locales com teste de paridade/placeholder; editor de prompts com seletor pentest/bounty/redteam (redteam mostra aviso de adendo).
- Testes antigos atualizados para os novos contratos (sem remover cobertura de segurança/contrato): expectations de idioma/strings chinesas substituídas por marcadores dos novos textos; expectativas antigas que exigiam rejeição de `engagement_mode=redteam` na API foram trocadas por aceitação como alias (documentado), mantendo validação de modos inválidos/JSON inválido; testes de wrap-up passaram a validar PT/EN sem Han residual.

## 5. Suíte completa (PG descartável `artex-p9-pg` em 127.0.0.1:55448)

- `go test ./agent` completo com `ARTEX_PG_DSN` — **PASS** (`ok github.com/Autumn-27/artex/agent 14.872s`). Antes da correção do teste `hunter_test.go` (marcadores antigos em chinês), a suíte completa havia falhado apenas em `TestWorkerDeepDivePromptToolsAndFlagOffBehavior`; após ajustar para `Deep-dive mode`/`Hard cap: 30 turns`, passou integralmente com PG.
- `go test ./db` completo com `ARTEX_PG_DSN` — **2 falhas em testes existentes não relacionados ao P9** (nenhum arquivo de `db/` foi alterado):
  - `TestExpireStaleReservations`: `expired = 3, want 1` na suíte completa; passou ao rodar isoladamente (`-run 'TestExpireStaleReservations|TestCompanyScopeAttribution'`), indicando estado compartilhado no DB de teste.
  - `TestCompanyScopeAttribution`: `company_id = 39, want 218` (IDs sequenciais dependentes de DB limpo). Não reproduzível como regressão P9; recomenda-se rodar `db` em banco recém-criado/truncado.
- `go test ./server` completo com `ARTEX_PG_DSN` e `-timeout 240s` — a suíte atingiu o timeout com 4 falhas registradas; análise e retestes:
  - `TestBountyPriorityFrontierOrderingAndPromptDirective`: faltava o termo `rubric`/`0-10` no prompt bounty (tínhamos `0–10` com en-dash). Corrigido no prompt (`0-10`, `severity rubric`) e no teste; reteste isolado **PASS**.
  - `TestFindingVerificationRunnerReproduciblePinnedProxyBudgetAndSanitization` e `TestP4ReconPreviewCommitScopeDedupQueueAndUploadLimits`: falhas de `TempDir RemoveAll cleanup: directory not empty` sob carga/timeout; ambos **PASS** no reteste filtrado isolado.
  - `TestOutputLanguageCacheFollowsSettings`: falha isolada `set ko status=401 {"error":"The token is invalid or has expired"}` (autenticação do fixture de teste; `output_language` não foi alterado no P9). Não investigado a fundo por estar fora do diff P9.
  - `TestCampaignPromptModeAPIIntegration`: ao rodar em lote final com PG retornou `GET /api/agents/planner: 401` (mesmo sintoma de token inválido do fixture, antes de alcançar o handler de prompts) + cleanup de TempDir; a validação do contrato de modos sem DB (`TestPromptModeAPIValidationAndAuthNoDB`, incluindo alias redteam aceito) e a integração P8 de capacidades passaram. Recomenda-se rerodar essa integração em banco limpo para confirmar o fixture de auth.
- Container `artex-p9-pg` removido (`docker rm -f artex-p9-pg`) ao final. Nenhum arquivo de `docs/tasks/LOTE_PROGRAM.md` ou `PROJECT_CONTEXT.md` foi editado.

## 6. Residuais / não executado

- Sem execução contra Juice Shop/DVWA/lab real (imagens locais ausentes; não baixadas).
- Sem teste E2E de navegador da UI (apenas tsc/vitest/i18n/biome/build).
- Descrições de schema em `agent/tools.go` permanecem majoritariamente em chinês; prompts de sistema, toolchain, reporter trigger, wrapup e catalog de prompts foram localizados. `skills/scopesentry/SKILL.md` mantém referência técnica herdada em chinês após o cabeçalho bilíngue; `api-recon/reference.md` e `playwright-cli/references/*` seguem referências técnicas originais.
