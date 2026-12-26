# P13 — Eval real com LLM + orçamento dinâmico + auditoria zero-limite + fechamento

## Entregáveis
1. **Orçamento opcional e dinâmico**
   - `Budget`/`TaskBudget` aceitam tudo zerado = ilimitado (sem cap USD/pricing obrigatórios;
     `max_cost_usd>0` continua exigindo pricing quando o operador definir).
   - UI de campanhas sem defaults `3600s/1M`; campos vazios/0 = ilimitado; preset de
     calibração P13 aplicável (1B total, 100M/3h por task; referência deep-dive 50M/2h com
     teto de tempo configurável, sem USD cap).
   - Estimador `GET /api/budget/estimates` + `budget_estimates` em `GET /api/capabilities`:
     fórmula por papel/feature + telemetria `llm_usage` + presets generosos por modo +
     preset de calibração explícito; UI (`CapabilityProfilesPanel`) e 6 locales.
2. **Auditoria zero-limite**
   - Checklist de feature/ferramenta/limite em `AUDIT_ZERO_LIMIT.md`.
   - Removidos: budget obrigatório/default, clamps 8 turnos/5min do verifier, 8 turnos
     hardcoded do `goals`, default `run_seconds=1200` dos agentes (migração one-time),
     limite de 1 deep-dive ativo por tarefa (agora paralelo, limitado por workers/budget).
   - Flakes de cleanup `TempDir` mitigados nos testes `server` (`testTempDir` com retry).
3. **Eval real com LLM**
   - Harness `scripts/eval/real_llm_eval.py`: labs locais/privados apenas, login API,
     configuração de capabilities/flags, criação de Company/Program/Policy/Campaign com
     calibração P13 (sem USD), tasks bounty com `seed_first_intent`, coleta por papel
     (`llm_usage`), ferramentas/feature activity, findings/verificação, tokens/tempo.
   - Smoke inicial: 3 tasks (Juice Shop, DVWA, WebGoat — 1 seed cada) em stack temporária
     isolada com provider copiado server-side de produção (sem expor segredo); resultados
     e recalibração em `EVAL_RESULTS.md`/`BUDGET_CALIBRATION.md` (resultados
     versionados em `smoke-results.*`, `legacy-results.*`, `EVAL_RESULTS.md`).
4. **Runbook AUVP**
   - `RUNBOOK_AUVP.md` de pré-voo (Program/Policy/Campaign/escopo, flags, capabilities,
     kill switch, orçamento, monitoramento, exportação CLI e rollback), sem iniciar
     campanha real.
5. **Validação/entrega**
   - Testes unitários/Go/Web/i18n/build, QA independente + reviewer, deploy incremental
     em `/opt/artex` (backup/smoke/rollback), docs e push do Lote 5.

## Fora de escopo
- Iniciar campanha real/AUVP ou teste contra alvo externo.
- Trocar o provider ativo (OpenCode Go — DeepSeek V4.1 Flash (Max)).
- Definir tarifas USD (`max_cost_usd`/pricing ficam vazios; guard interno é tokens).
