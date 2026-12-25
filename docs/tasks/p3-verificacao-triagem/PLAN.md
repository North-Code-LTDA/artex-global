# P3 — Plano de implementação (verificação independente + P1.2)

1. **Schema/DB (`db/schema.sql`, `db/finding_verifications.go`, `db/findings.go`, `db/p2.go`, `db/finding_traffic.go`)**
   - colunas aditivas em findings; tabela `finding_verifications`, índice ativo único, trigger de delete de conversa;
   - snapshot sanitizado + detecção/redação de PII/segredos; criação auto/manual/retry idempotente; claim atômico; histórico; decisão manual auditada; recovery; finalização terminal imutável; gate `report_final`; enqueue automático best-effort (savepoint) no registro do finding; helpers de rubrica/duplicata/PII.
2. **Agente verificador (`agent/verifier_prompt.go`, `agent/chat.go`, `agent/assembly.go`, `agent/tools.go`)**
   - prompt seedado `verifier`; `ChatRunOptions` com allowlist estrita, proxy/CA/guard por execução, sem transcript cru; SDK sem ferramentas extras/background/Todo/WebSearch; filtro P1.2 por modo bounty e listas deferred/globais; opt-in diagnóstico.
3. **Runtime/runner (`server/finding_verifications.go`, `server/conversations.go`, `server/server.go`, `server/orchestration.go`, `server/assembly.go`, `server/egress_guard.go`)**
   - seed do agente/ferramentas; dispatcher com fila persistente e wake; runtime fail-closed (task bounty, policy, proxy pinado, guard, kill switch, orçamento temporal/parado); budget guard/usage; timeout de execução e teto de turnos; metering `tool_usage` por tool_use de rede; sanitização de atividades; selagem segura em erro/cancelamento/timeout/flag off; trigger de reporter apenas após verified; runs triggered de bounty (reporter/retester/custom) com proxy/guard/RunInfo/budget; fila de triggers não mescla bounty entre tarefas.
4. **Ciclo de vida/relatório/submissão (`server/scheduler.go`, `server/p2_api.go`, `server/finding_verifications.go`)**
   - reporter adiado em `report_finding` até verificação quando flag ativa; relatório rascunho até verified; gate `ready`/`submitted` exige verified com flag ativa; decisão manual auditada; sem submissão automática.
5. **APIs/UI/Settings (`server/server.go`, `web/src/lib/{types,api,p3-ui}.ts`, `web/src/components/finding-verification-panel.tsx`, detail/settings pages, `web/messages/*.json`)**
   - rotas GET/POST/decision; settings flags; painel completo de verificação; badges de rascunho/final; formulário manual; i18n 5 locales; testes vitest.
6. **Testes**
   - DB: ciclo completo, sanitização/PII, duplicata/decisão manual, recovery, delete de conversa, schema legado;
   - Agente: P1.2 nonproxy default/opt-in/deferred;
   - Servidor: integração com httptest local (Bash/curl e WebFetch via proxy pinado), reproduzível/não reproduzível/intermitente/fora de escopo/duplicata, budget/usage/observed requests, falhas (LLM/provider/veredito/cancelamento), APIs/gate de submissão/reporter, merge de triggers bounty;
   - Frontend: helpers + i18n/tsc/biome/build:static; suítes completas `db` e `server` em DBs frescos.
7. **QA independente + reviewer + deploy incremental**
   - timebox focado; backup pg_dump/data/tag em `/opt/artex/backups/<ts>`; build/tag `sha-<12>`; migração aditiva na subida; smoke `/api/health`, `/`, auth gate, settings flags default off, agente/ferramentas seedados, logs; rollback documentado; atualizar `LOTE_PROGRAM.md`/`PROJECT_CONTEXT.md`/SUMMARY.
