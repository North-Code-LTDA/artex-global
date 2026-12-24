# Plano técnico — p0-fundacao-campanha (v2)

> Revisão v2 — 2026-12-24 — alinhada à SPEC v2 e aos ajustes do gate.
> Status: **aprovada e P0 concluído** em 2026-12-24 (T1–T13 executados; deploy em
> `/opt/artex` tag `sha-754124a488a4`; ver `SUMMARY.md`). Lote 1 segue para P1 → P2
> (`docs/tasks/LOTE_PROGRAM.md`).
> Objetivo de conclusão: P0a (backend/API/engine/prompts) + P0b (UI mínima) + deploy
> incremental validado em `/opt/artex`, com selfupdate/upstream neutralizados.

## 1. Resumo da abordagem

Implementação **aditiva, incremental e retrocompatível**, com `pentest` intocado e
`bounty` governado por serviços novos:

1. **Schema aditivo/idempotente** (`db/schema.sql`): `programs` (FK obrigatória para
   `companies`), `policies` (sem escopo positivo; só exclusões/RoE), `campaigns`
   (`budget` pool compartilhado + `default_task_budget` + `default_stagnation`),
   `campaign_budget_state` (contadores/locks), `llm_budget_reservations` (reserva atômica
   por chamada LLM), `task_campaign_state`, `task_campaign_stops` (histórico), e
   `agent_prompts.engagement_mode` + `agent_prompt_current` (prompts versionados por modo).
   `tasks.engagement_mode`/`campaign_id` aditivos.
2. **Feature flag `campaign_enabled`** (settings + `atomic.Bool` no `Server`, fail-closed).
   Desligada: rotas novas/resume/campaign-state 404, `POST /api/tasks` rejeita campos não-
   `pentest`, UI de campanha oculta/desabilitada; tarefas `bounty` já existentes continuam.
3. **Programa ↔ Company:** `programs.company_id NOT NULL REFERENCES companies(id) ON
   DELETE RESTRICT`; escopo positivo é sempre derivado de `company_scope`/ativos da
   Company (nenhuma cópia em Program/Policy). Exclusão de Company com Programa → 409
   tratado no handler de companies; exclusão/arquivamento de Program com dependências →
   409.
4. **Orçamento compartilhado com hard cap + reserva atômica:** campanha tem pool
   `{time_seconds, max_tokens, max_cost_usd, pricing}` com ≥1 hard cap e
   `default_task_budget`; tarefa tem caps efetivos (merge). Tempo = relógio de calendário
   compartilhado (campanha desde o primeiro run `bounty`) + tempo por tarefa. Tokens/custo
   = reserva antes de cada chamada LLM (transação com lock em `campaign_budget_state` e
   `task_campaign_state`), limite superior conservador, settle pelo uso real/liberação em
   erro; esgotar pool para todas as tarefas ativas (`campaign_budget_*`), esgotar cap da
   tarefa só ela (`budget_*`). **Requisições NÃO são hard budget:** apenas métrica
   aproximada/soft exibida com aviso, sem stop nem bloqueio (P1 fará medição real HTTP).
5. **Objetivo contínuo + estagnação estrita:** em `bounty`, `prove_goal`/`goal_met` não
   encerram; `goal_met` não é ofertado; ramo goalless ignorado. Estagnação só para sem
   intenções open/running e sem worker/LLM ativo e sem progresso relevante na janela
   (finding, fact, ativo/cobertura, meta `met`); estado/histórico persistidos; retomada
   com orçamento adicional/hint.
6. **Prompts por modo editáveis/versionados:** defaults `bounty` de goals/planner/worker
   seedados no DB; `agent_prompts` ganha `engagement_mode`, `agent_prompt_current` guarda
   o ponteiro por modo (pentest continua sincronizado com `agents.current_prompt_id`);
   API/UI com edição, histórico, reset ao default do modo e preview. Resolver lê DB do
   modo com fallback para o prompt `pentest`/defaults; tails code-owned (idioma,
   artefatos, tráfego, escopo de goals, constraints) sempre anexados. `redteam` mapeia
   para `pentest`.
7. **Contexto de campanha com prioridade/truncamento determinísticos:** planner (input da
   rodada, limite 6.000 bytes) e worker (system, limite 4.000 bytes), somente `bounty`;
   ordem fixa de seções, corte por lista e marcador explícito; sem segredos; template de
   submissão fora do contexto de execução.
8. **UI mínima P0b atrás da flag:** toggle em Settings; página `/function/campaigns`
   (CRUD de Programas com Company picker, Políticas e Campanhas com budget/defaults);
   drawer de criação de tarefas (modo com Red Team desabilitado/experimental, campanha,
   caps de budget, estagnação); lista/detalhe com uso/saldo/stop reason/Retomar; editor de
   prompts por modo. Textos i18n nos 5 locales existentes; P0 só fecha com UI usável.
9. **Deploy seguro:** neutralizar selfupdate/upstream no binário do fork antes do
   primeiro deploy; origin de `/opt/artex` e compose/override para o fork com tag imutável
   `sha-<12>`; backup, smoke e rollback; nunca `latest` do upstream (detalhe em
   `docs/ops/deploy-pipeline.md`).

Premissas P-01..P-09 da SPEC v2 assumidas. P1–P7 fora do escopo.

## 2. Schema e contratos de dados

### 2.1 Tabelas/colunas novas (aditivas, `schema.sql`)

```sql
CREATE TABLE IF NOT EXISTS programs (
  id BIGSERIAL PRIMARY KEY,
  company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE RESTRICT,
  name TEXT NOT NULL CHECK (btrim(name) <> ''),
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_programs_company ON programs(company_id);
-- trigger set_updated_at padrão

CREATE TABLE IF NOT EXISTS policies (
  id BIGSERIAL PRIMARY KEY,
  program_id BIGINT NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
  name TEXT NOT NULL DEFAULT '',
  exclusions JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(exclusions) = 'array'),
  rate_limits JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(rate_limits) = 'array'),
  window JSONB NOT NULL DEFAULT '{"timezone":"UTC"}'::jsonb CHECK (jsonb_typeof(window) = 'object'),
  allowed_methods JSONB CHECK (allowed_methods IS NULL OR jsonb_typeof(allowed_methods) = 'array'),
  test_accounts JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(test_accounts) = 'array'),
  severity_rubric JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(severity_rubric) = 'object'),
  known_issues JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(known_issues) = 'array'),
  submission_template JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(submission_template) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (id, program_id)
);
CREATE INDEX IF NOT EXISTS idx_policies_program ON policies(program_id);

CREATE TABLE IF NOT EXISTS campaigns (
  id BIGSERIAL PRIMARY KEY,
  program_id BIGINT NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
  policy_id BIGINT NOT NULL,
  name TEXT NOT NULL CHECK (btrim(name) <> ''),
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
  budget JSONB NOT NULL CHECK (jsonb_typeof(budget) = 'object'),
  default_task_budget JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(default_task_budget) = 'object'),
  default_stagnation JSONB NOT NULL DEFAULT '{"enabled":false,"window_seconds":0}'::jsonb
    CHECK (jsonb_typeof(default_stagnation) = 'object'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT fk_campaign_policy_program FOREIGN KEY (policy_id, program_id)
    REFERENCES policies(id, program_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_campaigns_program ON campaigns(program_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_policy ON campaigns(policy_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_status ON campaigns(status, id);

CREATE TABLE IF NOT EXISTS campaign_budget_state (
  campaign_id BIGINT PRIMARY KEY REFERENCES campaigns(id) ON DELETE CASCADE,
  clock_started_at TIMESTAMPTZ,
  tokens_reserved BIGINT NOT NULL DEFAULT 0 CHECK (tokens_reserved >= 0),
  tokens_consumed BIGINT NOT NULL DEFAULT 0 CHECK (tokens_consumed >= 0),
  cost_reserved NUMERIC(18,8) NOT NULL DEFAULT 0 CHECK (cost_reserved >= 0),
  cost_consumed NUMERIC(18,8) NOT NULL DEFAULT 0 CHECK (cost_consumed >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_budget_reservations (
  id BIGSERIAL PRIMARY KEY,
  campaign_id BIGINT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
  task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  agent TEXT NOT NULL DEFAULT '',
  reserved_tokens BIGINT NOT NULL CHECK (reserved_tokens >= 0),
  reserved_cost NUMERIC(18,8) NOT NULL CHECK (reserved_cost >= 0),
  actual_tokens BIGINT,
  actual_cost NUMERIC(18,8),
  status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved','settled','released')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  settled_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_budget_res_task_status ON llm_budget_reservations(task_id, status);
CREATE INDEX IF NOT EXISTS idx_budget_res_campaign_status ON llm_budget_reservations(campaign_id, status);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS engagement_mode TEXT NOT NULL DEFAULT 'pentest';
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_engagement_mode_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_engagement_mode_check
  CHECK (engagement_mode IN ('pentest','bounty','redteam'));
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS campaign_id BIGINT;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_tasks_campaign') THEN
    ALTER TABLE tasks ADD CONSTRAINT fk_tasks_campaign
      FOREIGN KEY (campaign_id) REFERENCES campaigns(id) ON DELETE RESTRICT;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_tasks_campaign_id ON tasks(campaign_id) WHERE campaign_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_bounty_active ON tasks(engagement_mode)
  WHERE engagement_mode = 'bounty' AND deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS task_campaign_state (
  task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
  program_id BIGINT NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
  campaign_id BIGINT NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  policy_id BIGINT NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
  policy_snapshot JSONB NOT NULL CHECK (jsonb_typeof(policy_snapshot) = 'object'),
  effective_budget JSONB NOT NULL CHECK (jsonb_typeof(effective_budget) = 'object'), -- caps da tarefa
  effective_stagnation JSONB NOT NULL CHECK (jsonb_typeof(effective_stagnation) = 'object'),
  budget_override JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(budget_override) = 'object'),
  stagnation_override JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(stagnation_override) = 'object'),
  tokens_reserved BIGINT NOT NULL DEFAULT 0 CHECK (tokens_reserved >= 0),
  tokens_consumed BIGINT NOT NULL DEFAULT 0 CHECK (tokens_consumed >= 0),
  cost_reserved NUMERIC(18,8) NOT NULL DEFAULT 0 CHECK (cost_reserved >= 0),
  cost_consumed NUMERIC(18,8) NOT NULL DEFAULT 0 CHECK (cost_consumed >= 0),
  last_progress_at TIMESTAMPTZ,
  stop_reason TEXT NOT NULL DEFAULT '' CHECK (stop_reason IN ('',
    'budget_time_exhausted','budget_tokens_exhausted','budget_cost_exhausted','stagnated',
    'campaign_budget_time_exhausted','campaign_budget_tokens_exhausted','campaign_budget_cost_exhausted')),
  stopped_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT ck_task_campaign_stopped CHECK (
    (stop_reason = '' AND stopped_at IS NULL) OR (stop_reason <> '' AND stopped_at IS NOT NULL)
  )
);
-- trigger set_updated_at padrão

CREATE TABLE IF NOT EXISTS task_campaign_stops (
  id BIGSERIAL PRIMARY KEY,
  task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  stop_reason TEXT NOT NULL,
  stopped_at TIMESTAMPTZ NOT NULL,
  resumed_at TIMESTAMPTZ,
  resume_note JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(resume_note) = 'object'),
  detail JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail) = 'object')
);
CREATE INDEX IF NOT EXISTS idx_task_campaign_stops_task ON task_campaign_stops(task_id, id DESC);

ALTER TABLE agent_prompts ADD COLUMN IF NOT EXISTS engagement_mode TEXT NOT NULL DEFAULT 'pentest';
ALTER TABLE agent_prompts DROP CONSTRAINT IF EXISTS agent_prompts_engagement_mode_check;
ALTER TABLE agent_prompts ADD CONSTRAINT agent_prompts_engagement_mode_check
  CHECK (engagement_mode IN ('pentest','bounty'));
ALTER TABLE agent_prompts DROP CONSTRAINT IF EXISTS agent_prompts_agent_id_version_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_prompts_mode_version
  ON agent_prompts(agent_id, engagement_mode, version);

CREATE TABLE IF NOT EXISTS agent_prompt_current (
  agent_id BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  engagement_mode TEXT NOT NULL CHECK (engagement_mode IN ('pentest','bounty')),
  current_prompt_id BIGINT NOT NULL REFERENCES agent_prompts(id) ON DELETE CASCADE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (agent_id, engagement_mode)
);
-- backfill aditivo do ponteiro pentest existente (nova tabela; não altera agent_prompts)
INSERT INTO agent_prompt_current(agent_id, engagement_mode, current_prompt_id)
SELECT a.id, 'pentest', a.current_prompt_id FROM agents a
WHERE a.current_prompt_id IS NOT NULL
ON CONFLICT (agent_id, engagement_mode) DO NOTHING;
```

- **Integridade/relações:** `programs.company_id` obrigatório; `campaigns` usa FK composta
  `(policy_id, program_id)` garantindo política do mesmo programa; `task_campaign_state` e
  `llm_budget_reservations` referenciam task/campaign/program/policy com `RESTRICT`/`CASCADE`
  apropriado. Exclusão de Company com Programa deve ser bloqueada com 409 no handler de
  Companies (tratar FK violation), sem alterar o schema de Companies; exclusão de Program
  ou Campaign com dependências vivas → 409 na API; Campaign com tarefa viva → 409.
- **Budget config (validado em Go, JSONB):**
  - `budget` da campanha: `{time_seconds:int64>=0, max_tokens:int64>=0,
    max_cost_usd:float64>=0, pricing:{input_usd_per_million, output_usd_per_million,
    cache_read_usd_per_million, cache_write_usd_per_million}>=0}`; exige ≥1 de
    `time_seconds|max_tokens|max_cost_usd > 0`; `max_cost_usd>0` exige pricing>0.
  - `default_task_budget`: `{time_seconds?, max_tokens?, max_cost_usd?}`, valores >=0
    (0/ausente = sem cap da tarefa; pool da campanha continua valendo). Sem pricing.
  - `task_campaign_state.effective_budget`: merge `default_task_budget` + override da
    tarefa com ponteiros (0 explícito sobrescreve para "sem cap").
  - `pricing` é sempre o da campanha (não há pricing por tarefa).
- **Guardar/migrar:** todas as DDL idempotentes; nenhum UPDATE em tasks/prompts/settings
  existentes; `engagement_mode` default cobre linhas legadas; backfill só da nova tabela
  `agent_prompt_current` para `pentest`.
- **Archive/restore:** snapshot v3 inclui `task_campaign_state` e `task_campaign_stops`
  (chaves opcionais; arquivos antigos sem elas restauram como `pentest`). Compactação
  apaga estado/histórico e zera `engagement_mode='pentest', campaign_id=NULL` no stub;
  restauração de `bounty` valida campanha/programa/company/estado e falha com erro claro
  se removidos, sem converter para `pentest`; restaura `pentest`/`redteam` com campanha
  inexistente limpando o vínculo com warning.

### 2.2 Domínio/父子关系
- **Program** (`company_id`, `status`) reutiliza `company_scope`/ativos via Company; a API
  devolve `company_id`/resumo de escopo (contagem/top itens) apenas como leitura; não cria
  `program_scope`. Exclusão/arquivamento de Program: arquivado só reativa status; bloqueia
  novas Policies/Campaigns/vínculos; exclusão 409 se houver Policy/Campaign/Task.
- **Policy** sem `scope`; apenas `exclusions` + RoE. Alterações são apenas para tarefas
  novas (snapshot).
- **Campaign** `budget` live (top-up/ajuste) com validação `>= consumido+reservado`;
  `default_task_budget`/`default_stagnation` apenas para novas tarefas; arquivada somente
  leitura (exceto reativação de status) e bloqueia novas tarefas/vínculos; tarefas
  existentes continuam com pool/snapshot.
- **Task** `bounty` exige campanha ativa/programa ativo/company existente; `pentest`/
  `redteam` aceitam `campaign_id` metadado (campanha ativa/programa ativo) sem
  orçamento/estado. `redteam` nunca é opção funcional na UI.

## 3. Orçamento compartilhado, reservas e avaliador

### 3.1 Tempo (hard, compartilhado + por tarefa)
- `campaign_budget_state.clock_started_at`: definido atomicamente no primeiro início
  (`stampFirstRun`) de qualquer tarefa `bounty` vinculada à campanha (se nulo).
- Deadline da campanha = `clock_started_at + budget.time_seconds` (quando >0); deadline da
  tarefa = `first_run_at + effective_budget.time_seconds` (quando >0).
- Ticker único de 5 s (`campaignEvalInterval`, injetável em testes) + checagens pontuais
  (pré-planner, pré-claim/novo worker, retomada, boot). Ao atingir deadline da campanha:
  parar **todas** as tarefas `bounty` ativas vinculadas com
  `campaign_budget_time_exhausted`; ao atingir o da tarefa: só ela com
  `budget_time_exhausted`. Precedência: timeout legado vence empate; o que disparar
  primeiro vence. Pausa não congela relógios; checagens suspensas enquanto pausada.

### 3.2 Tokens/custo (hard, reserva atômica)
- **Onde interceptar:** wrapper de `llm.Provider` injetado pelo engine/`task_llm.go` para
  runs de tarefa `bounty` (planner, worker, goals decomposer, reporter/wrapup attached ao
  task ID) via `agent.WithBudgetGuard`/contexto de execução. `pentest`/`redteam` recebem
  provider original sem overhead. O wrapper:
  1. calcula limite superior da chamada: `reservedTokens` = bytes do prompt/request +
     `max_tokens` de saída (limite superior conservador; tokens ≤ bytes UTF-8) e
     `reservedCost` = `reservedTokens` ponderado pelas maiores taxas aplicáveis
     (input/cache) + `max_tokens × output_rate` do `pricing` da campanha (usa `max_tokens`
     efetivo do perfil/provider; se desconhecido, default do provider/config);
  2. chama `db.ReserveLLMBudget(ctx, taskID, agent, reservedTokens, reservedCost)`:
     transação com `SELECT ... FOR UPDATE` em `campaign_budget_state` e
     `task_campaign_state`; valida `campaign remaining >= reserva` e `task cap remaining
     >= reserva` (cap 0/ausente = sem cap local); insere `llm_budget_reservations`
     `reserved`, incrementa `tokens_reserved`/`cost_reserved` em ambas as tabelas;
  3. se reserva falhar por campanha: retorna erro tipado `ErrCampaignBudget*` (tokens/custo)
     e agenda parada de todas as tarefas ativas da campanha; se falhar por tarefa: erro
     tipado `ErrTaskBudget*` (para só ela);
  4. executa a chamada LLM; em sucesso chama `db.SettleLLMBudget(reservationID,
     actualTokens, actualCost)` (transação: decrementa reserved, incrementa consumed real;
     `actualCost` pela fórmula com pricing; se o real exceder o reservado — não esperado
     com limite superior — contabiliza a diferença e retorna flag de esgotamento); em
     erro/cancelamento antes de uso chama `db.ReleaseLLMBudget(reservationID)`.
- **Recuperação:** no boot (e periodicamente no ticker), reservas `reserved` mais antigas
  que o limite máximo de uma execução (ex.: `max(run_seconds)+margem` ou 15 min
  configurável) são liberadas (`released`) para evitar saldo preso; logs sem segredos.
  Em crash após a resposta e antes do settle, a reserva expirada é liberada (custo real
  não contabilizado é perdido; tolerância documentada, mitigada pelo settle síncrono).
- **Fórmula de custo:** `(Σinput×input_rate + Σoutput×output_rate +
  Σcache_read×cache_read_rate + Σcache_write×cache_write_rate)/1_000_000` usando
  `campaigns.budget.pricing`; `actualTokens = input+output+cache_read+cache_write`.
- **Uso/limites efetivos:** `campaign_budget_state` e `task_campaign_state` são a fonte do
  hard cap; `llm_usage` continua analítico/consultas de UI. `GET .../campaign-state` e
  `GET /api/campaigns/{id}/usage` devolvem consumido/reservado/restante (campanha e por
  tarefa), tempo decorrido, estagnação e histórico.
- **Sem quota de requisições:** não existe `max_requests` em `Budget`/`default_task_budget`/
  stop reason. A API/UI pode exibir `observed_requests_approx` apenas como métrica
  informativa derivada de `tool_usage` existente (quando houver), com disclaimer "não é
  limite nem controle; 1 Bash pode gerar N requisições"; nunca bloqueia/para. P1
  substituirá por contador real de HTTP no proxy.

### 3.3 Orçamento: endpoints e regras
- `POST /api/campaigns`/`PATCH /api/campaigns/{id}` validam budget/defaults conforme
  acima; PATCH de budget rejeita redução abaixo de consumido+reservado (409/400).
- `POST /api/tasks` `campaign_task_budget` (override parcial) e `campaign_stagnation`;
  merge com defaults; `bounty` exige campanha ativa/programa ativo/company existente.
- `POST /api/tasks/{id}/campaign/resume` (flag ligada, tarefa `bounty` terminal `done` com
  stop reason de orçamento/estagnação): body
  `{additional_task_budget?: {time_seconds?, max_tokens?, max_cost_usd?},
    additional_campaign_budget?: {time_seconds?, max_tokens?, max_cost_usd?},
    hint?: string, reset_stagnation?: bool}`.
  - Incrementos somam aos caps efetivos/pool (tempo estende deadline; tokens/custo somam
    aos limites); serem `>=0`; se o motivo for orçamento, exige incremento suficiente no
    eixo esgotado (tarefa e/ou campanha) para saldo > 0; se `stagnated`, exige `hint`
    não vazio ou `reset_stagnation=true`; campanha/programa precisam estar ativos.
  - Transação: valida/lock tarefa+estado+budget state, atualiza caps/budget/histórico
    (`task_campaign_stops.resumed_at`/`resume_note`), limpa `stop_reason`/`stopped_at`,
    ajusta `last_progress_at=now` se reset/hint, insere hint via armazenamento existente
    de hints, muda `tasks.status` `done→running`, acorda engine/avaliador. Idempotência
    concorrente por CAS/estado terminal; resposta = TaskDTO/campaign-state.
- **Parada controlada:** CAS transacional em `task_campaign_state` (`stop_reason=''` →
  motivo vencedor) + `tasks.status='done'` + `stopped_at`; bloquear novas rodadas/claims
  (`campaignStopping`), cancelar/drenar execuções (`agent.AbortCampaignStopped`), marcar
  intenções `running` como `stopped`, inserir linha em `task_campaign_stops`. Para parada
  de campanha, iterar tarefas `bounty` ativas vinculadas. Recuperação no boot normaliza
  intenções `running` de tarefas terminais e marca `stopped`; tarefa `done` não revive.
- **Estagnação:** `TouchTaskCampaignProgress(taskID)` chamado transacionalmente em novo
  finding (`RecordFindingTx`), novo fact (escrita de fact em `agent/tools.go`/store),
  novo ativo/endpoint/cobertura ligado à tarefa (`db/assets.go`/`task_assets*`/anexos) e
  meta `met` (`SetNodeState`/`prove_goal`). No avaliador: só dispara se
  `enabled && now-last_progress_at >= window_seconds && !HasOpenIntent && !HasActiveIntent
  && !taskHasActiveWorkerOrLLMCall && !paused`; recheca imediatamente antes do CAS; nunca
  durante worker ativo; `last_progress_at` inicial = `first_run_at`; pausa suspende
  checagem, não o relógio; motivo persistido `stagnated`.

## 4. Prompts, contexto e modos

### 4.1 Prompts editáveis/versionados por modo
- **DB:** `agent_prompts.engagement_mode` + `agent_prompt_current` (seção 2.1). Funções em
  `db/config.go` (ou novo `db/prompts.go`):
  `CurrentPromptForMode(agentID, mode)`, `SavePromptForMode(agentID, mode, tmpl, note, by)`
  (pentest também atualiza `agents.current_prompt_id`; bounty só binding),
  `ListPromptVersionsForMode`, `SeedPromptForModeIfEmpty`, `ResetPromptForModeToDefault`.
- **Defaults code-owned:** `agent.BuiltinPromptSeeds()` mantém `pentest` atual idêntico;
  novo `agent.BuiltinPromptModeSeeds()` fornece variantes `bounty` de `goals`, `planner`,
  `worker` (com diretrizes: objetivo contínuo; metas como marcos; orçamento/estagnação;
  priorização por valor; RoE como orientação; `goal_met` proibido no planner; continuar
  propondo direções de alto valor). Seed no boot insere `bounty` apenas se ausente, sem
  tocar `pentest`/overrides. `redteam` resolve para `pentest` (sem linha própria).
- **Resolver:** `renderSystemForMode(agentKey, mode, def, vars)` lê DB do modo via
  `PromptOverrideForMode` (wired pelo servidor); fallback para default do modo → prompt
  `pentest`/default; `langDirective` e tails code-owned (`artifactSpec`,
  `workerTrafficBlock`/`artifactSpec`, `goalsScopeTail`, `constraintBlock`) sempre
  anexados depois. `pentest` continua exatamente no caminho atual.
- **API (JWT existente, retrocompatível):**
  - `GET /api/agents/{key}/prompts?engagement_mode=pentest|bounty` (default pentest;
    lista versões do modo);
  - `PUT /api/agents/{key}/prompt` body `{template, note?, engagement_mode?}` (default
    pentest);
  - `POST /api/agents/{key}/prompt/reset` body `{engagement_mode?}` (default pentest;
    para bounty restaura default bounty; sem default → 400);
  - `POST /api/agents/{key}/prompt/preview` body `{template?, sample?, engagement_mode?}`
    (renderiza com vars do modo + globais; sem salvar);
  - `GET /api/agents/{key}`/detalhe inclui prompts/versões por modo (ou o editor consulta
    os endpoints acima) sem quebrar campos atuais.
- **UI (`web/src/components/agent-editor.tsx`):** abas de modo (Pentest / Bug Bounty) para
  agentes que tenham variante bounty (goals/planner/worker); editor, histórico de versões,
  reset ao default do modo, preview, salvar com nota; i18n nos 5 locales; `pentest`
  continua abrindo por default.

### 4.2 Contexto de campanha (somente `bounty`)
- **Builder** `agent/campaign_context.go` (puro, testável) recebe snapshot da política,
  resumo da Company (escopo derivado `company_scope`/ativos), budget/uso/estagnação e
  gera texto delimitado com prioridade fixa e truncamento determinístico:
  - **Planner** (input da rodada, limite 6.000 bytes):
    1. `[CAMPANHA]` status crítico: programa/campanha, budget pool restante/consumido/
       reservado, cap da tarefa, deadline/estagnação (nunca cortado; valores compactos);
    2. `[ESCOPO]` resumo read-only do escopo da Company (contagem + amostra limitada de
       regras/ativos) e exclusões da Policy;
    3. `[METODOS/JANELA]` allowed_methods + janela;
    4. `[KNOWN ISSUES]` títulos/disposição;
    5. `[RATE LIMITS]` regras resumidas;
    6. `[RUBRICA]` severidade (textos resumidos);
    7. `[CONTAS DE TESTE]` somente label/identifier/role/notes (whitelist).
    Template de submissão não entra no contexto de execução.
  - **Worker** (system, limite 4.000 bytes): 1. escopo/exclusões (orientação), 2.
    métodos/janela, 3. rate limits, 4. known issues, 5. contas de teste (whitelist), 6.
    rubrica.
  - **Algoritmo:** percorre seções na ordem; cada seção tem orçamento e lista limitada;
    se não couber no restante, para de incluir seções seguintes e escreve
    `[seção omitida: limite de contexto]`; itens excedentes geram
    `[truncado: N itens omitidos]`; strings cortadas em rune boundary UTF-8 e nunca no
    meio de caracteres; mesma entrada → mesma saída; nunca inclui campos fora da
    whitelist/segredos. `pentest`/`redteam` não recebem o bloco.
- **Wiring:** `server/campaign_context.go` consulta DB e fornece dados ao planner/worker
  por tarefa (`task_llm.go`); `planner` injeta no input da rodada; `worker` injeta no
  system prompt.

## 5. API — resumo de rotas novas/estendidas (JWT existente, flag exigida)

- **Settings:** `GET/PUT /api/settings` inclui `campaign_enabled` (bool; default false;
  `PUT` persiste e atualiza cache atômico).
- **Programs:** `GET/POST /api/programs`, `GET/PATCH/DELETE /api/programs/{id}`
  (`company_id` obrigatório no POST; PATCH com status/reabertura; delete 409 se
  políticas/campanhas/tarefas).
- **Policies:** `GET/POST /api/programs/{id}/policies`, `GET/PATCH/DELETE
  /api/policies/{id}` (sem `scope`; validações estritas; 409 se referenciada).
- **Campaigns:** `GET/POST /api/campaigns`, `GET/PATCH/DELETE /api/campaigns/{id}`,
  `GET /api/campaigns/{id}/usage` (pool, reservado, consumido, restante, tempo, histórico
  por tarefa, métrica soft de requisições com disclaimer).
- **Tasks:** `POST /api/tasks` estendido (`engagement_mode`, `campaign_id`,
  `campaign_task_budget`, `campaign_stagnation`, e, na edição pré-início,
  `engagement_mode`); `GET /api/tasks?campaign_id=`; `GET /api/tasks/{id}/campaign-state`;
  `POST /api/tasks/{id}/campaign/resume`. DTO de tarefa aditivo (`engagement_mode`,
  `campaign_id`) e `campaign-state` com budget/uso/estagnação/stop/histórico.
- **Prompts:** rotas de agents existentes estendidas com `engagement_mode` (seção 4.1).
- **Erros/limites:** `{"error":"..."}`; corpo das rotas novas 256 KiB (tasks 1 MiB), 413;
  validação de enums/tipos/limites; flag off → 404 nas rotas novas e 400 em `POST
  /api/tasks` com campos não-pentest; `409` para conflitos/exclusões/redução de budget;
  `400` para validação; `404` para inexistentes.
- **Empresa:** handler de exclusão de Company (`db/companies.go`/`server`) mapeia FK de
  Programs para 409 com mensagem clara, sem alterar comportamento sem Program.

## 6. UI mínima (P0b) atrás da flag

- **Settings** (`web/src/app/(main)/system/settings/page.tsx`): toggle
  "Campanhas / Bug bounty" (`campaign_enabled`) via `api.updateSettings`, com descrição
  e estado desabilitado quando sem permissão; reflete no store/estado global.
- **Nova página** `web/src/app/(main)/function/campaigns/page.tsx` (+ componentes em
  `web/src/components/campaigns/`):
  - abas/sections **Programas** (criar/editar/arquivar/excluir; seletor de Company
    existente + resumo de escopo derivado read-only), **Políticas** (exclusões, métodos,
    janela, rate limits, known issues, rubrica, contas de teste, template), **Campanhas**
    (programa/política, budget pool com pricing, default task budget, estagnação, status,
    uso/saldo via `/usage`, pausar/arquivar/excluir);
  - item de navegação em `sidebar-items.ts`/componente de sidebar (seção 功能) oculto
    quando `campaign_enabled=false`; página mostra estado desabilitado/explicação se
    acessada direto com flag off.
  - formulários com validação/erros do backend (400/409), loading, empty states,
    confirmação de exclusão.
- **Tarefas** (`web/src/app/(main)/function/tasks/page.tsx` + componentes):
  - `CreateTaskSheet`: seletor de modo (Pentest default; Bug Bounty exige campanha;
    Red Team desabilitado com badge "Experimental/em breve"), seletor de campanha
    (quando bounty), campos de `campaign_task_budget` (tempo, tokens, custo) e
    `campaign_stagnation` (enabled, janela) quando bounty;
  - lista: badge de modo/campanha;
  - detalhe (`detail/_tabs/...`): painel de campanha com uso da tarefa, saldo/uso da
    campanha, estagnação, stop reason/stopped_at, histórico e botão **Retomar** (modal com
    orçamento adicional tarefa/campanha, hint, reset de estagnação) para tarefas `bounty`
    `done`; atualiza estado após resume.
- **Prompts** (`web/src/components/agent-editor.tsx`): abas de modo para goals/planner/
  worker, editor/versões/reset/preview/salvar com nota, usando as rotas com
  `engagement_mode`.
- **API client/types:** `web/src/lib/api.ts` e `web/src/lib/types.ts` com novos tipos
  opcionais e métodos; nenhum campo existente quebrado.
- **i18n:** novas chaves em `web/messages/{en,ko,zh,es,ja}.json` com paridade
  (`npm run check:i18n`); textos sem CJK indevido no build (`check-web-cjk.py`); pt-BR
  fica para P5.

## 7. Arquivos afetados (visão por módulo)

| Módulo | Arquivos (criar/editar) | Conteúdo |
|---|---|---|
| Schema/DB | `db/schema.sql`; novos `db/campaign.go`, `db/task_campaign.go`, `db/budget.go`, `db/prompts.go` (ou `db/config.go` estendido) | tabelas/DDL, validações, CRUD, reservas, estado/histórico, prompts por modo |
| DB existentes | `db/tasks.go`, `db/finding_traffic.go`, `db/exploration.go`, `db/assets.go`/`db/task_assets*.go`, `db/task_archives*.go`, `db/companies.go` (erro FK), `db/config.go` | modo/campanha em Task, touch de progresso, archive/restore, prompts compat, company delete FK |
| Engine/Server | `server/campaign_flag.go`, `server/campaign_api.go`, `server/campaign_tasks_api.go`, `server/campaign_context.go`, `server/campaign_eval.go`, `server/budget_guard.go`; editar `server/server.go`, `server/engine.go`, `server/engine_timeout.go`, `server/manager.go`, `server/dto.go`, `server/goals.go`, `server/task_control.go`, `server/task_llm.go`, `server/task_archives.go`, `server/assembly.go`, `server/server_mgmt.go` (prompts API) | flag/rotas, criação/vínculo/estado/resume, avaliação/parada, contexto, wrapper de budget, prompts API, archive |
| Agent | novos `agent/campaign_prompts.go`, `agent/campaign_context.go`, `agent/budget_guard.go`; editar `agent/prompt.go`, `agent/promptcatalog.go`, `agent/goals.go`, `agent/planner.go`, `agent/worker.go`, `agent/tools.go`, `agent/provider.go`, `agent/assembly.go`, `agent/cancelcause.go`, `agent/finding_recorder.go`/`tools*` | prompts bounty/editáveis, contexto, modo, budget wrapper, goal_met/prove_goal, cancel cause |
| Web | `web/src/lib/types.ts`, `web/src/lib/api.ts`, `web/src/navigation/sidebar/sidebar-items.ts` (+ componente sidebar), `web/src/app/(main)/system/settings/page.tsx`, `web/src/app/(main)/function/campaigns/page.tsx`, `web/src/app/(main)/function/tasks/page.tsx` (+ detail tabs), `web/src/components/task-*`, `web/src/components/agent-editor.tsx`, novos `web/src/components/campaigns/*`, `web/messages/{en,ko,zh,es,ja}.json` | UI P0b |
| Testes | `db/campaign_test.go`, `db/task_campaign_test.go`, `db/budget_test.go`, `db/prompts_test.go`, `db/task_archives_test.go` (extensões); `agent/campaign_*_test.go`, `agent/budget_guard_test.go`; `server/campaign_*_test.go`, `server/budget_guard_test.go`, `server/server*_test.go`; `web/src/**/*.test.*` | unitários/integração/concorrência/UI |
| Deploy/CI | `.github/workflows/fork-image.yml`, `scripts/deploy-prod.sh`, `selfupdate/*` + `server/update.go` (flag de desabilitação), `docker-compose.yml`/override | pipeline fork, neutralização selfupdate, deploy/rollback |

## 8. Estratégia de testes e verificação

- **Go sem DB (CI `go`):** `go build ./...`, `go vet ./...`, `go test ./... -count=1`
  em `golang:1.26` via Docker (ambiente sem Go no host).
- **Go com PostgreSQL 16 (matrix CI):** um banco limpo por pacote (`agent`, `config`,
  `db`, `evidence`, `llmrec`, `server`) com `ARTEX_PG_DSN`:
  - `db`: schema 2× em banco legado (CA-01/19), CRUD Program/Policy/Campaign/company FK,
    budget/validações/merge, reserva/settle/release/expiração concorrente (`-race`),
    estado/histórico/resume CAS, touch de progresso, archive/restore (CA-19), prompts por
    modo (seed/versão/reset/backfill `pentest`).
  - `server`: flag off/on (CA-02), APIs CRUD/erros 400/404/409/413 (CA-03/04/05/06),
    criação/vínculo/estado/usage (CA-07/08), prompts API (CA-16), engine contínuo e
    regressão pentest (CA-09), timeouts/parada/idempotência/restart/pausa (CA-14),
    orçamento compartilhado/tempo/reserva concorrente/parada de campanha (CA-10/11/22),
    métrica soft sem stop (CA-12), estagnação estrita (CA-13), resume (CA-15), contexto
    (CA-17), prioridade (CA-18), logs (CA-21).
  - `agent`: prompts por modo/fallback/tails (CA-16), contexto ordem/truncamento
    determinístico/sem segredos (CA-17), budget guard (limite superior, settle, release,
    erros tipados), regressão `TestLangDirective*`.
- **Frontend:** `npm ci`, `npm run test -- --run` (incluir testes de helpers/componentes
  novos: modos/flag/budget/resume/prompts), `npm run check:i18n`, `npm run build:static`,
  `npm run check` (biome 0 erros), `python3 -I scripts/check-web-cjk.py` (0 CJK).
- **Build embutido:** copiar `web/out/.` para `server/webui/dist/` em área de build e
  `CGO_ENABLED=0 go build -tags embedui -ldflags "-s -w -X main.version=sha-<12>" -o
  dist/amd64/artex ./cmd/artex`; validar `/api/health` da imagem local.
- **Comandos de referência:** os mesmos de `BASELINE.md` (Docker `golang:1.26`,
  `postgres:16-alpine` isolado, comandos web) + `-race` nos testes de concorrência.
- **Critos de saída:** todos os CAs verdes; sem SKIP indevido com DSN; tempos de
  parada verificados < 10 s em testes com intervalo curto (garantia ≤30 s em produção
  com ticker 5 s); build web/Go/embedui/biome/i18n/CJK verdes.

## 9. Tarefas (incrementais, commits por bloco)

Branch: `feat/p0-fundacao-campanha`. Implementação via `agy-run`, commits locais após QA;
push/deploy somente com aprovação. Limite 1 implementação + 3 correções por bloco.

| # | Tarefa | Arquivos principais | Depende | Critérios/verificação |
|---|---|---|---|---|
| T1 | **Schema aditivo completo + tipos**: tabelas/colunas/índices/constraints (Program/Policy/Campaign/budget state/reservas/estado/stops/prompt mode/current), `Task`/DTO com modo/campaign_id, migração de prompts `pentest`. | `db/schema.sql`, `db/tasks.go`, `db/config.go` (tipos), `server/manager.go`, `server/dto.go`, `web/src/lib/types.ts` | — | Schema 2× em banco legado; CA-01; build/vet/test sem DB; `db` com DB. |
| T2 | **Flag `campaign_enabled` + settings/guard**: settings API, cache atômico, fail-closed, guardas 404/400. | `server/campaign_flag.go`, `server/server.go`, testes | T1 | CA-02 (parte API); testes settings existentes verdes. |
| T3 | **Domínio DB Program/Policy/Campaign/Company**: CRUD/validações, company_id, policy sem scope, budget default/validação, uso agregado, company delete FK 409. | `db/campaign.go`, `db/companies.go` (erro FK), testes `db/campaign_test.go` | T1 | CA-03/04/05/06 (DB); round-trip; validações; 409; suíte `db`. |
| T4 | **API REST Program/Policy/Campaign + usage**: handlers, paginação/filtros, limites de body, erros; `/api/campaigns/{id}/usage`. | `server/campaign_api.go`, `server/server.go`, testes `server/campaign_api_test.go` | T2, T3 | CA-02/03/04/05/06 via HTTP; flag off 404; suíte `server` sem DB + direcionados DB. |
| T5 | **Tasks: modo/campanha/criação/edição pré-início/leitura/estado**: `POST/GET /api/tasks`, `PUT /{id}/campaign` (inclui `engagement_mode`, caps, estagnação antes de `first_run_at`), `campaign-state`, filtro, snapshot/merge, usage por tarefa, soft requests metric. | `db/tasks.go`, `db/task_campaign.go`, `server/campaign_tasks_api.go`, `server/server.go`, `server/manager.go`, `server/dto.go`, testes | T2,T3,T4 | CA-07/08/12 (métrica soft) e validações; `pentest` normal inalterado; testes DB. |
| T6 | **Prompts por modo (DB/API + seeds)**: `agent_prompts.engagement_mode`, `agent_prompt_current`, seeds bounty, CRUD/version/reset/preview API, `agent` resolver por modo com fallback/tails; UI API pronta. | `db/prompts.go`/`db/config.go`, `agent/campaign_prompts.go`, `agent/prompt.go`, `agent/promptcatalog.go`, `server/server_mgmt.go`, `server/assembly.go`, testes | T1 | CA-16 (backend/API): pentest idêntico, bounty default/edição/versão/reset/fallback, langDirective; suítes agent/server. |
| T7 | **Engine contínuo + contexto + prioridade**: ignora `met`/goalless em bounty, `goal_met` filtrado/recusado, `prove_goal` sem GoalMet, context builder planner/worker + wiring, instrução priority. | `server/engine.go`, `server/engine_timeout.go`, `server/campaign_context.go`, `server/task_llm.go`, `agent/campaign_context.go`, `agent/planner.go`, `agent/worker.go`, `agent/tools.go`, `server/goals.go`, testes | T5,T6 | CA-09/17/18; pentest regression; prompts/contexto testados. |
| T8 | **Orçamento compartilhado hard (tempo+tokens/custo), reservas e parada**: `campaign_budget_state`, wrapper provider com reserva/settle/release, cap tarefa+campanha, expiração de reservas, util; **sem hard request**; tempo compartilhado/por tarefa; parada de campanha propaga a todas as tarefas. | `db/budget.go`, `server/campaign_eval.go`, `server/campaign_flag.go` (config), `server/manager.go`, `server/engine.go`, `server/engine_timeout.go`, `agent/budget_guard.go`, `agent/provider.go`, `server/task_llm.go`, `agent/cancelcause.go`, testes | T7,T5 | CA-10/11/12/14/22; concorrência `-race`; budgets/timeouts/restart; reservas expiradas; suíte completa afetada. |
| T9 | **Estagnação estrita + retomada/histórico + lifecycle**: progress hooks (finding/fact/ativo/coverage/goal), checagem sem intents/workers ativos, pausa, `task_campaign_stops`, endpoint `POST /api/tasks/{id}/campaign/resume` com incrementos/hint/reset, idempotência/CAS, recuperação boot. | `db/budget.go`/`db/task_campaign.go`, `db/finding_traffic.go`, `db/exploration.go`, `db/assets.go`/`task_assets*`, `server/campaign_eval.go`, `server/campaign_tasks_api.go`, `server/engine.go`, `server/task_control.go`, `server/server.go`, testes | T8 | CA-13/14/15; estagnação não para com worker ativo; progresso adia; resume por orçamento/hint; restart; `-race`. |
| T10 | **Archive/restore + integração final backend**: snapshot/restauração de estado/histórico, validação campanha/programa/company/estado, legado pentest, erros claros; fechamento CAs. | `db/task_archives.go`, `db/task_archives_restore.go`, `server/task_archives.go`, `server/server.go`, testes | T8,T9 | CA-19; suítes completas Go sem DB e DB dos 6 pacotes; `git diff --check`. |
| T11 | **UI P0b**: settings toggle, página Campanhas (CRUD Programs/Policy/Campaigns + usage), task sheet/detail (modo/campanha/budget/estagnação na criação e edição pré-início, stop/resume), agent editor abas por modo/histórico/reset/preview, sidebar/flag, api/types, i18n 5 locales. | `web/src/**` conforme seção 7, `web/messages/*` | T4,T5,T6,T9 (APIs) | CA-20 + CA-21 (web): Vitest, typecheck/build, i18n, biome, CJK; revisão visual/UX. |
| T12 | **Fechamento P0a+P0b e build embutido**: testes faltantes/regressão, build `-tags embedui`, smoke local (subir binário/imagem em porta loopback? sem staging; usar testes/health local), SUMMARY/QA/review. | testes/ajustes; `SUMMARY.md` | T1–T11 | CA-01..CA-22 verdes; build embutido; `git diff --check`; QA/reviewer. |
| T13 | **Pipeline fork + neutralize selfupdate + deploy incremental `/opt/artex`**: workflow imagem `sha-<12>`/fallback; flag `ARTEX_SELFUPDATE_DISABLED` + `Repo` do fork; `scripts/deploy-prod.sh`; origin/compose/override de produção para fork; backup, deploy, smoke, rollback; SUMMARY. | `.github/workflows/fork-image.yml`, `scripts/deploy-prod.sh`, `selfupdate/*`, `server/update.go`, `docker-compose.yml`/override, `docs/ops/deploy-pipeline.md`, `SUMMARY.md` | T12 + aprovação final | Gate de deploy: imagem `sha-<12>`, backup completo, selfupdate desabilitado/testado, origin/compose do fork, tag imutável, smoke produção, flag off default e UI/API validadas pelo usuário; rollback documentado/testado. |

## 10. Rollout/deploy incremental em produção (`/opt/artex`)

Referência: `docs/ops/deploy-pipeline.md` (v2).

- **Antes do primeiro deploy do fork (T13, obrigatório):**
  1. código do fork com `ARTEX_SELFUPDATE_DISABLED=1` efetivo no build/binário de
     produção e `selfupdate.Repo = "North-Code-LTDA/artex-global"` (defense in depth);
     rotas de update/UI retornam "desabilitado" e não consultam o GitHub do upstream.
  2. imagem do fork com tag imutável `sha-<12>` publicada (GHCR
     `ghcr.io/north-code-ltda/artex-global:sha-<12>` ou build local com a mesma tag);
     nunca `latest` do upstream.
  3. preparar `/opt/artex`: backup; `git remote set-url origin
     https://github.com/North-Code-LTDA/artex-global.git`; checkout commit validado;
     compose/override com `image: ghcr.io/north-code-ltda/artex-global:${ARTEX_TAG}` e
     `ARTEX_TAG=sha-<12>`; `ARTEX_SELFUPDATE_DISABLED=1` no `.env` (sem imprimir
     segredos). `postgres`, `artex_pgdata`, `data/`, `skills/` preservados.
- **Backup (sempre, `umask 077`):** `pg_dump -Fc` via `docker exec artex-postgres-1 sh -c
  'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc'` para
  `/opt/artex/backups/<ts>/artex.dump`; tar de `data/` e `skills/`; cópia de `.env`/
  compose/override (600); registro de imagem/tag anterior; `SHA256SUMS`.
- **Deploy:** `docker compose up -d --no-deps artex` (só o artex); migrations aditivas no
  boot; `docker compose ps`; smoke:
  `GET /api/health` (versão `sha-<12>`), logs de migração sem erro, contagens
  preservadas; UI: login, `campaign_enabled=false` default, rotas novas 404, criação
  `pentest` normal, botão de update desabilitado/ausente (selfupdate neutralizado).
- **Ativação:** `PUT /api/settings {"campaign_enabled":true}` ou toggle na UI; validar
  criação de Company/Program/Policy/Campaign, task bounty, budget compartilhado, estado,
  estagnação/resume e prompts por modo na UI; validação funcional final é manual na
  produção.
- **Rollback:** restaurar `ARTEX_TAG` anterior (registrada) e `docker compose up -d
  --no-deps artex`; schema aditivo permite binário anterior; pausar tarefas `bounty`
  ativas antes; dump/backup completo só em último caso com aprovação explícita; nunca
  remover `artex_pgdata`; não alterar Tailscale `:8443 -> 127.0.0.1:49374`.

## 11. Riscos e mitigação

- **Reserva conservadora pode reduzir throughput:** limite superior por bytes+`max_tokens`
  pode reter saldo temporariamente; settle rápido libera; monitorar uso; configurar cap
  coerente. Aceitável para hard cap seguro.
- **Crash entre resposta e settle:** reserva expira e é liberada (pequena perda de
  contabilização de custo real); settle síncrono minimiza; logs/uso analítico em
  `llm_usage` permitem auditoria.
- **Estimativa de tokens:** bytes é limite superior para tokens BPE; validar com testes e
  usar margem; nunca subestimar para não furar hard cap.
- **Concorrência:** locks em `campaign_budget_state` e `task_campaign_state` na ordem
  fixa (campanha → tarefa) evitam deadlock; testes `-race` multi-tarefa.
- **Estagnação falsa:** só para sem intenções/workers ativos e exige janela configurável;
  progresso por fact/ativo/coverage evita parar durante recon produtivo; retomada com
  hint/orçamento.
- **Tempo compartilhado:** calendário compartilhado pode consumir durante paralelismo;
  documentado; retomada/top-up estende deadline; pausa não congela (consistente com
  timeout).
- **UI/P0b:** escopo maior; dividir em commits T11/T12; testes web/i18n/biome/CJK gates;
  Red Team desabilitado/experimental; textos nos 5 locales.
- **Prompts/editabilidade:** migração de unicidade preservando versões; `pentest` atual
  continua em `agents.current_prompt_id`; `bounty` isolado em modo; fallback seguro.
- **Company ↔ Program:** FK `RESTRICT`; handler de delete de Company mapeia 409;
  arquivamento não apaga dados; archive/restore valida dependências.
- **Selfupdate/upstream:** neutralização obrigatória antes do primeiro deploy + origin e
  compose do fork; smoke testa update desabilitado; rollback documentado.
- **Deploy/backup:** backup antes de cada deploy; tag imutável; nunca `latest`; não
  remover volumes; segredos nunca impressos; rollback de imagem preferido.

## 12. Decisões/ADRs (atualizados)

- **ADR-01:** Program normalizado com FK obrigatória para Company; escopo positivo
  derivado de `company_scope`/ativos, sem duplicação; Policy guarda exclusions/RoE.
- **ADR-02:** Budget de campanha é pool compartilhado live (`campaign_budget_state`) +
  caps por tarefa (`default_task_budget` + override em `task_campaign_state`); tokens/custo
  com reserva atômica (`llm_budget_reservations`) e settle/liberação; pricing sempre da
  campanha; sem hard request.
- **ADR-03:** Tempo de campanha = relógio de calendário compartilhado desde o primeiro run
  bounty; tempo de tarefa por `first_run_at`; pausa não congela; timeout legado vence
  empate.
- **ADR-04:** Estagnação exige zero intenções abertas/rodando e zero worker/LLM ativo e
  progresso por finding/fact/ativo-coverage/meta met; estado/histórico persistidos;
  retomada com orçamento/hint.
- **ADR-05:** Prompts por modo em `agent_prompts(engagement_mode)` + ponteiro
  `agent_prompt_current`; defaults bounty seedados no DB; `agents.current_prompt_id`
  preservado para pentest; `redteam→pentest`; tails code-owned.
- **ADR-06:** Contexto determinístico por prioridade/limite (6k planner/4k worker) com
  marcadores explícitos; template fora do contexto de execução.
- **ADR-07:** Avaliador único: ticker 5 s + checagens pontuais + wake/resume/boot; CAS
  transacional; parada de campanha propaga; reservas órfãs expiradas; logs.
- **ADR-08:** UI mínima obrigatória no P0 (P0a backend + P0b UI), atrás da flag; Red Team
  não funcional; i18n nos 5 locales existentes.
- **ADR-09:** Archive v3 aditivo com `task_campaign_state`/`task_campaign_stops`;
  restauração valida campanha/programa/company; legado pentest; falha clara.
- **ADR-10:** Selfupdate neutralizado no fork (flag + Repo fork); deploy incremental
  com backup/tag imutável/smoke/rollback; origin/compose de produção no fork.
