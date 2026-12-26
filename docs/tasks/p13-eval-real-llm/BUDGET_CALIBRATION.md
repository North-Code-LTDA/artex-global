# P13 — Orçamento dinâmico (implementação e fórmula)

## Política
- **Default seguro para capacidade:** budgets são opcionais. `budget`/`default_task_budget`
  omitidos ou todos os campos `0` = **ilimitado**; nenhum cap USD/pricing é exigido.
  `max_cost_usd > 0` (se o operador quiser teto interno em USD) continua exigindo pricing
  finito > 0.
- **Sem metas USD do provider:** `max_cost_usd` do ARTEX é apenas guard interno calculado
  pelo pricing informado; não é a cobrança do OpenCode Go. O operador monitora o painel do
  provider. Por isso o preset/avaliação P13 mantém `max_cost_usd=0` e pricing zerado.
- **Guard operacional interno:** tokens (`BudgetGuardProvider` reserva/settle em
  `llm_usage` + `campaign_budget_state`/`task_campaign_state`) e tempo (campanha/tarefa)
  configuráveis; avisos/soft/hard só existem quando o operador define valores positivos.
- **Calibração inicial P13 (preset explícito, não é limite final):**
  - campanha: **1.000.000.000 tokens** totais (sem teto USD/pricing);
  - task/run: **100.000.000 tokens** e **3h (10.800s)** aplicados pelo BudgetGuard/campaign evaluator;
  - deep-dive: envelope de calibração **50.000.000 tokens / 2h** (referência de monitoramento;
    o teto de tokens efetivamente aplicado é o BudgetGuard da task/campanha de 100M e o
    tempo é configurável via `deep_dive_default_duration_sec`/`deep_dive_max_duration_sec`,
    ajustados para 2h no harness de eval; não há um contador separado de 50M por deep-dive);
  - se 1B não bastar: **parar e solicitar autorização** ao usuário (registrar consumo).

## Fórmula do estimador (`GET /api/budget/estimates`)
```
tokens_por_chamada = max(32768, (input+cache_read+cache_write)_por_call)
                     + max(3072, output_por_call)
base_chamadas_task = planner 18 (6 rodadas x 3) + worker 64 (8 intents x 8)
                   + verification 8 + reporter 2 + outros 4
chamadas_task(mode) = base + Σ deltas das features habilitadas no perfil do modo
                      + deep_dive_default_turns        (sem multiplicador de modo)
tokens_task(mode)   = chamadas_task x tokens_por_chamada x multiplicador_modo
deltas chamadas/task (por feature habilitada):
  recon_ingest +4 worker; toolchain +16 worker; active_tools +8 worker;
  finding_verification +8 verification; non_proxy_tools +4 worker;
  web_search +6 worker; mcp_tools +8 worker; raw_sockets +4 worker;
  network_sessions +4 worker; deep_dive = deep_dive_default_turns do perfil.
multiplicadores de modo: bounty 1.00, pentest 1.15, redteam 1.25.
```
- Telemetria: `db.BudgetTelemetry` agrega `llm_usage` (calls, input/output/cache, tarefas
  distintas, P50/P90 tokens por task e por worker); com telemetria vazia usa pisos
  conservadores 32768 prompt + 3072 output por chamada. Tokens de cache (`cache_read` +
  `cache_write`) entram no numerador de prompt tokens por chamada (o BudgetGuard settle
  todos os quatro buckets). Os pisos nunca encolhem abaixo dos defaults (presets generosos).
- Preset por modo: `campaign_max_tokens >= max(1B, 30x tokens_task(mode) arredondado
  para 100M)`; `task_max_tokens >= max(100M, 10x tokens_task(mode) arredondado para 10M)`;
  time task 10800s; deep-dive 50M/7200s (referência); `max_cost_usd=0`.
- O campo `estimated_calls_per_task` é o número de chamadas antes do multiplicador de
  tokens; o multiplicador de modo (bounty 1.00/pentest 1.15/redteam 1.25) incide somente
  na conversão para tokens, como no código (`server/budget_estimates.go`).
- Exposição: `GET /api/budget/estimates` (API token scope `read`), campo
  `budget_estimates` em `GET /api/capabilities`, e painel `CapabilityProfilesPanel`
  (estimativa por modo/papel, presets e telemetria) nos 6 locales. UI de campanhas permite
  aplicar o preset de calibração explicitamente.

## Implementação
- `server/budget_estimates.go` — cálculo/presets/endpoint.
- `db/budget_telemetry.go` — agregação somente leitura de `llm_usage`.
- `db/campaign.go` — `ValidateCampaignBudget`: tudo zero permitido.
- `server/campaign_api.go` — `budget` opcional no `POST /api/campaigns`.
- `web/src/app/(main)/function/campaigns/page.tsx` — defaults vazios, aviso de ilimitado,
  preset P13, resumo "ilimitado" quando zero.
- `web/src/components/capability-profiles-panel.tsx` — seção de estimativas dinâmicas.
- Locales: `en`, `es`, `ja`, `ko`, `pt-BR`, `zh` (`check:i18n` verde).

## Recalibração (após smoke real)
Preenchida em `EVAL_RESULTS.md` e na seção de resultados abaixo após a execução do smoke
(3 tasks completas Juice Shop/DVWA/WebGoat, 1 seed cada) na stack temporária isolada.
