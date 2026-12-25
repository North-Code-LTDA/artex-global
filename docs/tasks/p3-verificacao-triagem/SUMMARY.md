# P3 — Verificação/triagem independente + carry-over P1.2 (SUMMARY)

Data: 2026-12-25
Status: **concluído, validado (QA PASS + reviewer APPROVE) e deployado em `/opt/artex`**.
Commits: `d5cf1e4` (implementação), `b188f4a` (correções QA), `0ef2521` (correções reviewer),
`5dd77df` (PII cartão 15 dígitos + baixos do reviewer).
Imagem ativa: `ghcr.io/north-code-ltda/artex-global:sha-5dd77df38efa`
(anterior `sha-211169ceb0c1`; backup `/opt/artex/backups/20261225T205147Z`).
Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261225T205147Z`.

## Implementado
- **Verificador independente em contexto limpo (`verifier`):** agente/prompt seedados,
  conversa nova system-owned (criar conversa/mensagem manual → 403; stop/delete selam),
  snapshot sanitizado do finding/ativos/constraints/policy (sem `submission_template`/
  `test_accounts`), allowlist estrita (`Bash`, `WebFetch`, `get_finding_verification_context`,
  `record_finding_verification_result`), sem transcript cru, sem ferramentas extras do SDK
  (Todo/background) e com `web_search` desligado.
- **Egresso/guard/budget:** proxy pinado por token + CA + guard da tarefa aplicados ao
  verificador e aos runs triggered de bounty (reporter/retester/custom); `BudgetGuardProvider`
  compartilhado debita tokens/custo de tarefa/campanha; chamadas LLM contadas por decorator;
  timeout de execução (mínimo entre 5 min e saldo temporal restante) e teto de 8 turnos;
  `tool_usage` de Bash/WebFetch do verificador entra em `observed_requests_approx`; usage da
  verificação registra tokens, `llm_calls`, tool/network calls, duração e `budget_accounted`.
- **Triagem/verificação:** checks de escopo, reprodução, evidência, impacto, severidade por
  rubrica, duplicata (fingerprint P2 / mesmo programa) e PII/segredos. Redação/detecção de
  PII/segredos em snapshot, resultado, decisão manual, atividade da conversa e candidatos a
  duplicata (e-mails, CPF, cartão 15–19 dígitos, telefone, chaves/tokens/headers comuns).
- **Ciclo de vida/auditoria:** `unverified → queued → verifying → verified / needs_evidence /
  rejected / duplicate / error`; claim atômico transacional (`verifying` no finding), índice
  único de ativa, deduplicação de solicitações, conclusão terminal imutável; falha/stop/
  timeout/cancelamento/flag desligada/recovery/delete de conversa limpam veredito staged e
  deixam o finding em `error` (nunca confirmam); decisão manual auditada (`kind=decision`,
  `agent_key=human`, `usage.manual_decision=true`), bloqueada com run ativo, exige vínculo
  bounty/campanha e grava PII detectada/sanitizada.
- **Relatório/submissão:** quando a verificação está ativa em finding de campanha bounty, o
  relatório só vira final após `verified`; rascunho anterior é marcado como rascunho na UI/API
  (`report_final=false`); o reporter é adiado no scheduler até `verified` e então acionado
  com contexto; legado/pentest/flag-off preservam `report_final=true` (backfill one-time +
  sync no boot/PUT settings); ledger de submissões continua manual e `ready/submitted` exige
  `verified` com a flag ativa; nenhuma submissão externa automática.
- **APIs/settings/UI:** rotas `GET/POST /api/exploration/findings/{id}/verifications` e
  `POST .../verifications/decision` (campanha obrigatória; ações exigem flag); flags
  `finding_verification_enabled` (default false, efetiva só com `campaign_enabled`) e
  `bounty_nonproxy_tools_enabled` (default false, diagnóstico). Painel de verificação no
  detalhe (status, checks/evidência/justificativa, duplicata, PII/segredos, uso/histórico,
  sessão, solicitar/retentar, decisão manual), badges rascunho/final e card/toggle em
  Settings; i18n nas 5 locales (en/es/ja/ko/zh).
- **P1.2 (default deny não-proxiado em bounty):** MCP/browser/Playwright/`web_search`
  removidos por default das listas efetivas e deferred/globais; `web_search` forçado off em
  ChatAgent/worker/planner/mainagent em bounty sem opt-in; runs triggered de bounty recebem
  proxy/guard/RunInfo/budget e fila de triggers não mistura tarefas bounty; browser/Playwright
  do P4 deverão usar o proxy pinado antes de habilitação em bounty.

## Testes e validação
- Autor: `go build ./...`, `go vet ./...`; suítes completas `go test ./db` (77s) e
  `go test ./server` (110s) em DBs frescos no commit `0ef2521`; após `5dd77df`, focados DB/server
  verdes; `agent/egress/guard/traffic/evidence/intercept/llmrec` verdes; frontend vitest 27
  testes, check:i18n 3318 chaves/5 locales, biome 0 erros, `tsc --noEmit`, `build:static`
  (31 rotas, também reexecutado no build do deploy).
- QA independente: rodada 1 **FAIL** (6 achados: `report_final` legado/pentest, 409 duplicata
  manual, veredito staged no delete, PII em decisão manual, fail-closed de estado, vínculo
  bounty) → corrigido `b188f4a` → QA follow-up **PASS**; rodada pós-reviewer (`0ef2521`) **FAIL**
  só por regressão de cartão 15 dígitos → corrigido `5dd77df` → QA final **PASS** (ver
  `TEST_REPORT.md`).
- Reviewer independente: rodada 1 **REQUEST_CHANGES** (UI default-off, `web_search` exposto
  via `EnableWebSearch`, estado `verifying` não aplicado, veredito staged visível, `llm_calls`
  subcontado, teste de scheduler frágil, lacunas de testes) → corrigido em `0ef2521` →
  re-review **APPROVE**; baixos posteriores (backfill/sync no boot, recovery limpo, regex
  cartão 15–19, badge duplicado) aplicados em `5dd77df` (ver `REVIEW.md`).
- Testes adicionados: `db/finding_verifications_test.go` (lifecycle/sanitização/PII/duplicata/
  decisão manual/recovery/delete/report_final legado+sync/finish com flag off/PII cartões),
  `agent/p1_2_nonproxy_test.go` (filtro default/opt-in/deferred + ChatAgent sem `web_search`),
  `server/finding_verifications_test.go` (Bash/WebFetch via proxy pinado, reproduzível/
  não reproduzível/intermitente/fora de escopo/duplicata, budget/usage/observed requests,
  falhas LLM/veredito/cancelamento/timeout/flag-off/delete/recovery, APIs/gate/reporter
  adiado+pós-verified, runtime triggered bounty com proxy/guard/budget/sem web_search,
  fila de triggers, PII mascarada, 403 system-owned), `web/src/lib/p3-ui.test.ts`.

## Deploy e smoke (produção `/opt/artex`)
- Backup: `/opt/artex/backups/20261225T205147Z` (pg_dump, data/skills/config/env/tag anterior
  `sha-211169ceb0c1`; permissões restritas; `previous-image.txt` presente).
- Imagem: `ghcr.io/north-code-ltda/artex-global:sha-5dd77df38efa` (`./scripts/deploy-prod.sh
  build --tag sha-5dd77df38efa` → deploy); compose recriou apenas `artex`; postgres preservado.
- Smoke: `/api/health` → `{"ok":true,"service":"artex","version":"sha-5dd77df38efa"}`;
  `/` 200; `/api/settings` sem auth 401; `ARTEX_SELFUPDATE_DISABLED=1`; CA do proxy
  `/app/data/egress-proxy-ca.pem` modo 600; logs sem panic/fatal/migration failed;
  schema/tabela/coluna P3 presentes; agente `verifier` e 2 ferramentas ativas; flags de
  verificação e nonproxy default off (sem linha em settings; efetivo false), `campaign_enabled=true`.

## Como testar na UI
1. Em **System → Settings**, com `campaign_enabled` já ligado, ative **Independent Finding
   Verification** (default off) e salve; o toggle de nonproxy diagnóstico permanece desligado
   (não usar em campanha real). 
2. Crie/abra um finding de campanha bounty; o detalhe passa a mostrar o painel de verificação,
   o status no painel lateral e badges de rascunho/final no relatório.
3. Use **Request verification** / **Retry verification**; acompanhe a sessão pelo link
   “Open verification session” (somente leitura/manual; 403 para mensagens manuais).
4. Veja checks (7), severidade, vínculo de duplicata, PII/segredos, evidência/justificativa,
   uso/histórico; em **Manual audited decision** registre decisão humana (verdict/severidade/
   duplicata/summary/rationale).
5. Com a flag ativa, o reporter só roda após `verified`; no ledger de submissions, `ready`/
   `submitted` retornam 409 se o finding não estiver verificado; o envio externo continua manual.
6. Para desligar o P3 sem perder histórico/auditoria, desative a flag em Settings (relatórios
   de campanha não verificados voltam a ser finais legados pelo sync; histórico permanece).

## Limitações/riscos residuais
- **Sockets diretos/scripts em Bash que ignoram `HTTP(S)_PROXY` permanecem sob parser
  pré-tool; é gate obrigatório antes da primeira campanha real** (registrado em
  `LOTE_PROGRAM.md`). MCP/browser/Playwright/`web_search` ficam desabilitados em bounty por
  default; o opt-in `bounty_nonproxy_tools_enabled` é apenas diagnóstico e não deve ser usado
  em campanha real. O browser/Playwright do P4 deverá ser implementado sobre o proxy pinado.
- Redação por regex pode ter falsos positivos (ex.: cartão com espaços também casa telefone)
  e não substitui revisão humana antes de compartilhar relatórios/evidências.
- Auditoria de interceptação existente pode reter contexto cru quando regras de interceptação
  disparam, como nos demais agentes; o verificador roda na mesma conta de SO do container
  (residual de filesystem/shell já conhecido).
- Tarefa terminal/parada faz o `BudgetGuardProvider` negar novas chamadas LLM (verificação
  falha segura); decisão manual auditada permanece como caminho humano. Runs triggered
  não-verifier não clampam a duração pelo saldo temporal restante (apenas rejeitam início
  sem saldo/parada).
- `parseReportFindingID` adia o reporter via output de `report_finding`; `report_final` e o
  gate de submissão continuam protegidos mesmo se o adiamento não ocorrer.
