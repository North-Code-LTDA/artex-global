# P13 — SUMMARY

Estado: **concluído, validado (QA PASS + reviewer APPROVE) e em produção** em
2026-12-26. Imagem ativa `ghcr.io/north-code-ltda/artex-global:sha-d2daa1dec9de`
(4,46 GB, SBOM CycloneDX `version=sha-d2daa1dec9de`, 694 componentes), anterior
`sha-0d05de9217e9` (P12). Backup/rollback do deploy incremental:
`/opt/artex/backups/20261226T225428Z` (`./scripts/deploy-prod.sh rollback
/opt/artex/backups/20261226T225428Z`). Produção: containers artex+sandbox na
imagem nova, postgres/`artex_pgdata` preservados, health=`sha-d2daa1dec9de`,
`/` 200, rotas protegidas 401, AppArmor `artex-p11-sandbox (enforce)`, sockets
0600; DB com migrações P13 aplicadas, `campaign_enabled=true`, provider OpenCode
Go/DeepSeek V4.1 Flash (Max) intacto, `tasks=0/findings=0` (1 campanha
pré-existente id=1 "AUVP BugPay — Campanha 2026-12" de 2026-12-24, sem tarefas;
P13 não criou campanha/tarefa), nenhuma campanha real/AUVP iniciada.

## Commits (branch `feat/p0-fundacao-campanha`)
- `332c6b5` — feat P13: orçamento opcional/dinâmico + estimador/telemetria +
  UI/6 locales + auditoria zero-limite + harness `real_llm_eval.py` + runbook
  AUVP + remoção de clamps (verifier/goals/run_seconds/deep-dive 1-active) +
  `testTempDir` nos testes server.
- `50f0b4c` — correções QA/reviewer: fórmula/estimador 32768/3072 &
  multiplicador só em tokens, provider dinâmico, snapshot de capabilities,
  telemetria com erro propagado, migração verifier por eixo/fresh flag,
  `goals` run_seconds/UI, estagnação default off/preset, remoção
  `budgetRequired`, `testLLM` profile_id completo, `build_legacy_config.py`.
- `cf9cc10` — correções: session id obrigatório no `ChatAgent` (verifier
  transcriptless) e `MainAgent` (bug real `MissingSessionID` encontrado no
  smoke), run_seconds em planner/mainagent/chat, hardening do harness
  (metadata IPv6/link-local/ULA, ensure_scope localhost+::1, max_wait abort/
  pause confirmado, timeout 0 baseado em budget, fallback API-only sem
  shadowing, `llm_used` derivado), telemetria com cache no piso de prompt,
  hardening `build_legacy_config` (commit restrito, env mínimo, symlink/limites,
  reporter incluído, sem `report_templates`), docs/escopos artexctl.
- `43e6838` — achados finais: `clampMaxDuration(deadline, planner.runTimeout)`
  + teste; `build_legacy_config` HOME/caches temp e ancestral de `3a7e7a5`;
  harness `--confirm-disposable` + restauração settings/capabilities;
  atribuição `llmrec.WithWorker/WithTaskID` nas conversas; testes isolados
  (telemetria, db erro, agentes, profile único); resultados smoke/legado e
  `EVAL_RESULTS.md` versionados.
- `d2daa1d` — docs QA/review finais e `TEST_REPORT.md`; tag deploy
  `sha-d2daa1dec9de`.

## Entregas
1. **Orçamento opcional/dinâmico:** `db.ValidateCampaignBudget` aceita tudo zero
   = ilimitado; `POST /api/campaigns` sem budget obrigatório; `max_cost_usd>0`
   ainda exige pricing; UI de campanhas sem defaults 3600/1M, preset de
   calibração P13 explícito, resumo “ilimitado”; `GET /api/budget/estimates`
   (API token scope `read`) + `budget_estimates` em `/api/capabilities`;
   `db.BudgetTelemetry` agrega `llm_usage` (erros propagados, P50/P90, por
   worker); estimador com fórmula por papel/feature + piso generoso incluindo
   cache no prompt (`32768`/`3072`, média real ~74,5k prompt/call no eval) +
   presets por modo + calibração explícita (1B total, 100M/3h task, referência
   deep-dive 50M/2h, sem USD). UI `CapabilityProfilesPanel` + 6 locales.
2. **Auditoria zero-limite (`AUDIT_ZERO_LIMIT.md`):** checklist de features/
   ferramentas/limites; removidos clamps 8/300 do verifier (migração por eixo),
   8 turnos hardcoded do goals, `run_seconds=1200` default dos builtins
   (migração one-time) e limite de 1 deep-dive ativo/task (paralelo); limites
   restantes classificados em escopo/RoE/auditoria/orçamento configurável ou
   proteção do host/segredos; impossíveis documentados com alternativa;
   `interactive_shell`/`background_tasks` sem caminho no sandbox rootless
   (alternativas Bash scriptado/network_sessions/wrappers); flakes de cleanup
   `server` mitigados (`testTempDir`, 0 `t.TempDir` em `server/`).
3. **Eval real com LLM + matriz inicial:** harness `scripts/eval/real_llm_eval.py`
   (labs locais/privados apenas; recusa metadata/link-local/público; exige
   `--confirm-disposable`; restaura settings/capabilities; coleta tokens/tempo
   por papel, tools/feature activity, findings/verificação; aborta/exit não-zero
   em max-wait/budget) e `build_legacy_config.py` (bundle legado `3a7e7a5`
   seguro). Smoke 3 labs (novo): 37.419.867 tokens, 406 calls, 16 findings
   reais (15 distintos + 1 duplicata), 0 FP; legado: 30.545.442 tokens, 21
   findings reais, 0 FP/0 duplicatas, DVWA 6/6 verificados pós-fix. Bug
   `MissingSessionID` do verifier descoberto e corrigido. Detalhes em
   `EVAL_RESULTS.md`, `BUDGET_CALIBRATION.md`, `smoke-results.*`,
   `legacy-results.*`.
4. **Runbook AUVP (`RUNBOOK_AUVP.md`):** pré-voo completo (autorização/escopo
   externo, saúde, flags, capabilities, provider/`profile_id`, kill switch,
   Program/Policy/Campaign, monitoramento de budget, exportação CLI `artexctl`
   com escopos, rollback), sem iniciar campanha real.
5. **Correções reais adicionais:** session header obrigatório em
   chat/verifier/mainagent (OpenCode Go), `testLLM` preenche endpoint completo
   do perfil e falha explicitamente para profile inexistente, `run_seconds`
   honrado em goals/planner/mainagent/chat, atribuição de tokens de
   verifier/reporter/retester no `llm_usage`.

## Validação
- QA independente: rodadas 1/2/3/4; **PASS final em `43e6838`** (build/vet,
  focados, `./agent` 20.5s, `./db` 88.1s, `./server` 236.6s em bancos limpos,
  isolado flake `-count=3` PASS, frontend tsc/i18n/vitest/build, harness mock/
  hosts/restore, `build_legacy_config` segurança/limites).
- Reviewer independente: rodadas 1–3 REQUEST_CHANGES (fechados), **APPROVE
  final em `43e6838`** (ressalvas baixas registradas em `REVIEW.md`).
- Deploy incremental: build determinístico com versão/SBOM, backup
  `20261226T225428Z`, recreate artex+sandbox, smoke deploy OK; verificação
  produção: health/SBOM/migrações/agentes/flags/containers/AppArmor/sockets/
  postgres/zero campanhas.

## Limitações
- Matriz inicial com **1 seed/lab** e timeout explícito de **480s/task** (vs
  teto 3h) para caber na sessão; harness suporta `--seeds N` e budgets P13 para
  repetições adicionais. Sem conclusão estatística old×new; ver `EVAL_RESULTS.md`.
- Verificação do smoke novo ficou 0 por bug `MissingSessionID` (corrigido e
  validado no legado DVWA 6/6); findings reportados nos ~30s finais antes do
  timeout explícito podem falhar verificação por task já terminal (em campanha
  contínua real o verifier roda antes do término).
- `deep_dive 50M tokens` é referência de monitoramento (não contador/guarda
  separado); o teto efetivo é o BudgetGuard 100M/task/1B campanha; tempo 2h é
  configurável via capabilities (ajustado no eval).
- Tokens de conversas (verifier/reporter/retester) no eval não tiveram
  atribuição por task (5,49M tokens/283 calls sem `task_id` na stack);
  atribuição corrigida após o eval (deploy final inclui; não reexecutado LLM
  real por custo/tempo).
- Custo USD real não é controlado pelo ARTEX (`max_cost_usd=0`, pricing vazio);
  monitorar painel OpenCode Go. Nenhuma campanha/tarefa real AUVP/terceiros
  iniciada; escopo/autorização formal e aprovação humana continuam gate.
