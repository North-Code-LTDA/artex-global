# P3 — Relatório de testes/QA

## Execução do autor
- `go build ./...`, `go vet ./...` — OK.
- DBs PostgreSQL 16 locais temporários (`127.0.0.1:55432`, descartáveis; nenhum alvo real/AUVP):
  - `go test ./db -count=1` em DB fresco no commit `0ef2521` — **PASS** (77s).
  - `go test ./server -count=1` em DB fresco no commit `0ef2521` — **PASS** (110s).
  - Pós-`5dd77df`: focados `db` (`TestFindingVerification|TestFindingReportFinal|TestFinishVerification|TestCampaignSchema`) e `server` (`TestFindingVerification|TestSchedulerDefersReporter|TestVerifierWebFetch|TestBountyTriggerQueue`) — PASS.
  - `go test ./agent ./egress ./guard ./traffic ./evidence ./intercept ./llmrec -count=1` — PASS; `agent` inclui `TestBountyNonProxyToolsDisabledByDefault` e `TestBountyChatAgentOmitsWebSearchTool`.
- Frontend (`web/`): `vitest run` 27 testes PASS; `check:i18n` 5 locales/3318 chaves OK; `biome check` 0 erros; `tsc --noEmit` OK; `build:static` OK (31 rotas; reexecutado no build do deploy).
- Cobertura de critérios: reproduzível Bash/curl e WebFetch via proxy pinado (1 request, Host preservado, tool_usage/observed requests); não reproduzível/intermitente/fora de escopo (guard bloqueia, hits=0)/duplicata (vínculo sem apagar); PII/segredos redigidos em snapshot/atividades/result/histórico/decisão manual e `pii_secrets` (cartões 15–19, e-mail, CPF, chave/token); budget tokens/custo task+campaign e usage (incl. `llm_calls=4` exatos); falhas LLM/provider/veredito ausente/cancelamento/timeout/flag-off mid-run/delete/recovery/finish com flag off — sempre `error`/falha sem confirmar; flags default off; idempotência/dedup/claim; APIs, gate de submission-ready, 403 system-owned; reporter adiado e acionado pós-verified; runtime triggered bounty com proxy/guard/budget/RunInfo e sem `web_search`/MCP; fila de triggers bounty não mescla tarefas.

## QA independente
- **Rodada 1 (`d5cf1e4`) — FAIL** (timebox ~35 min): build/vet, DB focado, server focado, frontend e reproduções PASS, mas 6 achados: (1) `report_final` sem gate para legado/pentest/flag-off; (2) duplicata manual inválida retornava 400 em vez de 409; (3) delete de conversa com veredito staged mantinha `verdict=verified`; (4) decisão manual não preenchia `pii_secrets`; (5) runtime não fail-closed em erro de campaign state; (6) decisão manual não validava vínculo bounty/campanha.
- Correções em `b188f4a`.
- **Rodada 2 (follow-up `d5cf1e4..b188f4a`) — PASS** (timebox ~10 min): DB 5 testes PASS, server focado PASS (retests/merge inclusos), frontend PASS, reproduções independentes confirmaram D1–D6 corrigidos.
- **Rodada 3 (follow-up `b188f4a..0ef2521`) — FAIL** (timebox ~12 min): todo o delta (UI default-off, web_search bounty, verifying/masking, LLM calls, scheduler determinístico, finish fail-safe, testes novos) PASS; único achado: regressão da regex de cartão deixava Amex de 15 dígitos sem detecção/redação.
- Correção em `5dd77df` (regex 15–19 dígitos + teste + baixos do reviewer).
- **Rodada 4 (confirmação final `5dd77df`) — PASS** (timebox ~5–8 min): build/vet, DB 6 testes PASS, server focado PASS, frontend vitest/biome/tsc PASS, reprodução independente cartões 15/16 dígitos `[REDACTED_CARD]`, recovery limpo, sync boot, teste direto do Finish com flag off, UI sem badge duplicado. Sem achados bloqueantes.

## Observações
- QA/reviewer não acessaram produção/`/opt/artex` nem alvos reais; usaram apenas DBs descartáveis e servidores `httptest` locais.
- Timebox e escopo focados; suítes completas DB/server foram executadas pelo autor em DBs frescos e complementadas pelos testes focados da QA.
