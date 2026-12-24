# P0 — Fundação de campanha + UI mínima + deploy (SUMMARY)

Data: 2026-12-24
Branch: `feat/p0-fundacao-campanha` (push no fork `North-Code-LTDA/artex-global`)
Commits: `5f284d1` (docs), `59efa42` (T1), `98c6e0b` (T2–T4), `6ff043f` (T5),
`5abe1ef` (T6), `238b9c7` (T7), `66447a6` (T8), `4a7e181` (T9–T10), `754124a` (UI/selfupdate/deploy).

## O que foi entregue

- **Modo de engajamento** (`pentest` default, `bounty`, `redteam` reservado/experimental),
  com edição pré-início e `campaign_id` obrigatório em `bounty`.
- **Programa ↔ Company**: `programs.company_id` obrigatório, escopo/ativos derivados da
  Company (sem duplicação); Política sem `scope` positivo (exclusões/RoE).
- **Política e Campanha** com CRUD/API, validação estrita (sem segredos em
  `test_accounts`), orçamento compartilhado hard (`time_seconds`, `max_tokens`,
  `max_cost_usd`, `pricing`), `default_task_budget` e `default_stagnation`.
- **Orçamento hard com reserva atômica**: `campaign_budget_state`,
  `llm_budget_reservations`, wrapper de provider (`agent/budget_guard.go`), settle/liberação,
  expiração de reservas órfãs, deadline compartilhado de tempo + cap por tarefa, parada
  idempotente com CAS e propagação para todas as tarefas da campanha.
- **Sem hard budget de requisições**: `observed_requests_approx` é apenas métrica soft
  aproximada (tool_usage), sem stop/bloqueio; P1 fará medição real HTTP.
- **Objetivo contínuo em bounty**: metas não encerram; `goal_met` indisponível; `prove_goal`
  registra marco sem `GoalMet`; regressão pentest preservada.
- **Estagnação estrita**: progresso por finding/fact/ativo-cobertura/meta `met`; só para
  sem intenções open/running e sem worker/LLM ativo; histórico persistido; retomada com
  orçamento adicional/hint/reset via API/UI.
- **Prompts `bounty` editáveis/versionados** no DB (`agent_prompts.engagement_mode`,
  `agent_prompt_current`), seeds, edição/histórico/reset/preview, fallback para pentest;
  tails code-owned preservados.
- **Contexto de campanha determinístico** (planner 6 KB / worker 4 KB) com ordem de
  prioridade, truncamento explícito e sem segredos.
- **UI mínima P0b** atrás de `campaign_enabled`: toggle em Settings, página
  `/function/campaigns` (Programas/Políticas/Campanhas + uso), criação de tarefa com
  modo/campanha/orçamento/estagnação, painel de estado/retomada no detalhe da tarefa,
  abas de modo no editor de prompts; i18n nos 5 locales existentes.
- **Archive/restore** incluindo `task_campaign_state`/`task_campaign_stops`, validação de
  campanha/programa/company no restore bounty e legado como `pentest`.
- **Selfupdate neutralizado**: `ARTEX_SELFUPDATE_DISABLED=1`, `Repo` apontando para
  `North-Code-LTDA/artex-global`; rotas de update bloqueadas quando desabilitado.
- **Pipeline do fork**: `.github/workflows/fork-image.yml` (tag imutável `sha-<12>`) e
  `scripts/deploy-prod.sh` (build local, backup, deploy só do `artex`, smoke, rollback).

## Arquivos principais

- Backend: `db/schema.sql`, `db/campaign.go`, `db/task_campaign.go`, `db/task_campaign_progress.go`,
  `db/budget.go`, `db/budget_resume.go`, `db/prompt.go`/`db/prompts.go`, `db/task_archives*.go`,
  `db/tasks.go`, `db/exploration.go`, `db/finding_traffic.go`, `db/task_assets.go`, `db/companies.go`.
- Agent: `agent/campaign_prompts.go`, `agent/campaign_context.go`, `agent/budget_guard.go`,
  `agent/prompt.go`, `agent/goals.go`, `agent/planner.go`, `agent/worker.go`, `agent/tools.go`.
- Server: `server/campaign_flag.go`, `server/campaign_api.go`, `server/campaign_tasks_api.go`,
  `server/campaign_context.go`, `server/campaign_eval.go`, `server/server.go`, `server/manager.go`,
  `server/engine.go`, `server/engine_timeout.go`, `server/task_llm.go`, `server/goals.go`,
  `server/server_mgmt.go`, `server/update.go`.
- Web: `web/src/app/(main)/function/campaigns/page.tsx`, `web/src/app/(main)/function/tasks/page.tsx`,
  `web/src/app/(main)/function/tasks/detail/_tabs/overview-tab.tsx`,
  `web/src/app/(main)/system/settings/page.tsx`, `web/src/components/agent-editor.tsx`,
  `web/src/lib/api.ts`, `web/src/lib/types.ts`, `web/src/navigation/sidebar/sidebar-items.ts`,
  `web/messages/{en,ko,zh,es,ja}.json`.
- Deploy/docs: `.github/workflows/fork-image.yml`, `scripts/deploy-prod.sh`,
  `docker-compose.yml`, `.env.example`, `selfupdate/github.go`, docs desta task.

## Testes e validações executados

- `go build ./... && go vet ./...` — OK.
- `go test ./... -count=1` (sem DB) — todos os pacotes OK.
- PostgreSQL 16 temporário: `go test ./db/ -run 'Campaign|Budget|TaskArchive'` e
  `go test ./server/ -run 'Campaign|Budget|TaskArchive|SelfUpdate'` — OK.
- Frontend: `npm run test -- --run` (6 arquivos / 19 testes), `npm run check:i18n`,
  `npm run build:static` (31 páginas), `npm run check` (0 erros biome), guarda CJK (0).
- Build da imagem local `ghcr.io/north-code-ltda/artex-global:sha-754124a488a4` — OK.

## Deploy em produção (`/opt/artex`)

- Backup pré-deploy: `/opt/artex/backups/pre-p0-20261224T184315Z` (HEAD/remote/imagem
  anteriores, `.env`, compose) e backup do deploy:
  `/opt/artex/backups/20261224T184318Z` (`artex.dump`, `data.tar.gz`, `skills.tar.gz`,
  `.env`, `docker-compose.yml`, `previous-image.txt`, `SHA256SUMS`).
- `/opt/artex` remoto `origin` = `https://github.com/North-Code-LTDA/artex-global.git`,
  checkout detachado em `754124a`; `docker-compose.override.yml` aponta
  `ghcr.io/north-code-ltda/artex-global:${ARTEX_TAG}`; `.env` com
  `ARTEX_TAG=sha-754124a488a4` e `ARTEX_SELFUPDATE_DISABLED=1`.
- Container `artex-artex-1` recriado com `ghcr.io/north-code-ltda/artex-global:sha-754124a488a4`;
  `artex-postgres-1` e volume `artex_pgdata` preservados.
- Smoke: `GET /api/health` → `{"ok":true,"service":"artex","version":"sha-754124a488a4"}`;
  `/function/campaigns`, `/function/tasks` e `/system/settings` retornam 200; logs sem
  panic/fatal/migration error.

### Como testar na UI
1. Acessar `http://127.0.0.1:8787` (ou Tailscale `https://vps-01.tail50bfbd.ts.net/`).
2. System → Settings → ativar **Campaigns / Bug bounty** (`campaign_enabled`).
3. Menu **Campaigns**: criar Programa vinculado a uma Company existente, Política e
   Campanha (budget hard + defaults + estagnação); conferir uso por campanha.
4. Em Tasks → New task: escolher **Bug Bounty**, campanha, caps de orçamento da tarefa e
   estagnação; Red Team aparece desabilitado/experimental.
5. No detalhe da tarefa: acompanhar painel de campanha (uso/saldo/stop reason) e usar
   **Resume** (orçamento adicional/hint/reset) quando parada.
6. System → Agents → goals/planner/worker: alternar modo **Bug Bounty** no editor de
   prompts, editar/salvar versão/resetar/preview.

### Limitações/riscos conhecidos
- Hard budgets P0: tempo e tokens/custo. Requisições são apenas métrica aproximada
  (1 Bash pode gerar N requisições); P1 implementará medição real de egresso e rate limits.
- Política/exclusões/métodos/janela são orientação no prompt; enforcement determinístico é P1.
- A reserva de tokens usa limite superior conservador (bytes + max_tokens), podendo reduzir
  throughput; settles normais liberam a sobra.
- UI P0b é mínima (CRUD básico/edição pré-início/resume/prompt modes); refinamentos visuais
  ficam para P1+/P5.
- P1 (guard determinístico) e P2 (memória/fingerprint/ledger) ainda **não** foram iniciados.

### Rollback
```bash
cd /srv/work/dev/artex
./scripts/deploy-prod.sh rollback /opt/artex/backups/20261224T184318Z
# fallback manual: restaurar ARTEX_TAG anterior em /opt/artex/.env e
# docker compose -f /opt/artex/docker-compose.yml -f /opt/artex/docker-compose.override.yml up -d --no-deps artex
```
Em rollback para binário antigo, pausar tarefas `bounty` ativas (o binário anterior não
aplica o avaliador de orçamento). Dump/backup completo só em último caso com aprovação.
