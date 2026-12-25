# P3 — Revisão de código/segurança

## Rodada 1 (`08a7a0d..d5cf1e4`) — REQUEST_CHANGES
Revisor independente (timebox ~15–20 min) avaliou como bem construído o núcleo de segurança/contabilidade (conversa limpa system-owned, transcript off, allowlist estrita, proxy/CA/guard pinados, budget compartilhado, snapshot sanitizado, atividades redigidas, claim atômico, terminal imutável, trigger delete, gate de submissão, ledger manual). Achados:
- **Alto:** painel de verificação renderizado sempre (erro/404 com flag default-off e em finding sem campanha).
- **Alto:** badges/aviso de rascunho para qualquer report legado/pentest/flag-off (`report_final` nasce false).
- **Alto:** P1.2 `web_search` ainda exposto pela opção `EnableWebSearch` em runs triggered/worker/planner/main em bounty (guard bloqueava execução, mas lista de ferramentas não).
- **Médio:** estado `verifying` nunca aplicado (finding ficava `queued` durante running/recovery).
- **Médio:** veredito staged aparecia como confirmado na UI/API durante running.
- **Médio:** `usage.llm_calls` subcontado (só 1 por turno).
- **Médio:** teste de scheduler com sleep frágil; lacunas de testes (timeout, flag off mid-run, 403 create conversation, runtime triggered bounty/web_search efetivo).
- **Baixos:** `launchFindingVerification` ocupado deixava `running` preso; candidatos de duplicata sem sanitização; `checks.notes` fora da detecção; regex de cartão ampla demais (13 dígitos).

## Correções
- `b188f4a` (QA): `report_final` legado/flag-off com backfill one-time + `SyncFindingReportFinal` + `findingVerificationRequiredTx`; 409 em duplicata manual inválida/outro programa; trigger delete limpa veredito/detalhes; decisão manual detecta/registra PII e exige vínculo bounty/campanha; runtime fail-closed em campaign state; testes correspondentes.
- `0ef2521` (revisor): UI/API gated por `shouldShowVerificationPanel`/flag efetiva; `web_search` desligado em bounty em ChatAgent/worker/planner/mainagent + testes efetivos; `verifying` transacional + testes; mascaramento/limpeza de staged em API/UI/Finish/trigger; decorator de contagem `llm_calls` (teste =4); scheduler determinístico (watermark + fila síncrona, sem sleep); launch ocupado sela failed; duplicatas sanitizadas; `checks.notes` na detecção; regex cartão inicial 16–19 (depois ajustada); Finish rejeita verified se flag desligar na transação; testes timeout/flag-off-mid-run/POST conversation 403/reporter triggered com Bash no proxy pinado/budget/sem web_search.
- `5dd77df`: regex cartão corrigida para 15–19 dígitos (`{14,18}\d`) + teste 15/16; recovery limpa detalhes staged; sync de `report_final` no boot; UI sem badge duplicado; teste DB direto do Finish com flag off.

## Rodada 2 (re-revisão `d5cf1e4..0ef2521`) — **APPROVE**
Todos os achados altos/médios e a maioria dos baixos confirmados resolvidos sem regressões relevantes. Ressalvas baixas remanescentes (backfill em DB com flag já ligada, recovery sem limpar detalhes staged, regex cartão 15, badge duplicado) foram endereçadas em `5dd77df`; QA final confirmou `PASS`. Risco residual documentado: sockets diretos em Bash, limite temporal de runs triggered não-verifier, `parseReportFindingID` como ponto de adiamento do reporter (com `report_final`/gate de submissão protegidos) e auditoria de interceptação.
