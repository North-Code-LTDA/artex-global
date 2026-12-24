# P1 — Guard determinístico de RoE/escopo/rate limit (SUMMARY)

Data: 2026-12-24
Commits: `d1a5dc2` (SPEC/PLAN), `a73f5c3` (implementação inicial), `7c88e16`
(correções P0/QA), `5be30a3` (correções P1: hooks planner/mainagent, parser
fail-closed, rate/concurrency, archive).
Imagem/deploy: `ghcr.io/north-code-ltda/artex-global:sha-5be30a35e852`.

## Entregue
- **Pacote `egress/`:** policy determinística com escopo positivo da Company
  (`company_scope` domínios com subdomínios + ativos exatos), exclusões da Policy,
  bloqueio de IPs privados/loopback/link-local/metadata/CGNAT/reservados, resolução DNS
  com timeout (todos os IPs validados), allowlist de métodos HTTP, janela (IANA/dias/
  horário/start-end, fail-closed em parse inválido), rate limit por host com token bucket
  inclusive taxas fracionárias, `max_concurrent` com lease, extração de alvos/bypass em
  Bash/shell/WebFetch/MCP/JSON (inclui método JSON, `-X/--request/--method`, inferência
  POST/HEAD/PUT, bloqueio de `--noproxy`/unset proxy/`-x`/`--proxy` vazio, `/dev/tcp`,
  `bash -c`/`eval`, fail-closed para comando de rede sem alvo, MCP sem alvo e WebSearch).
- **Guard hook:** `guard.Guard.SetEgressCheck` com auditoria block/allow; release de
  concorrência via `PostToolUse` (fallback 10 min).
- **Wiring:** `planner`, `worker` e `mainagent` recebem o Guard da tarefa; `chatGuard`
  também; `RunInfo.EngagementMode` preenchido no mainagent; callback do server em
  `server/egress_guard.go` aplica somente a tarefas `bounty`, carrega snapshot da Policy
  + escopo da Company, bloqueia WebSearch em bounty, trata erro de lookup como
  fail-closed.
- **Settings:** `egress_guard_enabled` (default true) e `egress_kill_switch` (default
  false) em `GET/PUT /api/settings`.
- **P0 fixes correlatos:** ordem de locks do resume (campaigns→programs→budget_state→
  task_campaign_state→tasks), auto-revive de bounty parada bloqueado, limpeza de
  `campaignStopping`, precedência de timeout legado, logs de resume/reserve/settle,
  sanitização de `tokens_reserved/cost_reserved` no restore e liberação de reservas no
  archive fora da transação de compactação, selfupdate desabilitado também por env no
  container (`docker-compose.yml`), UI resume com orçamento de campanha, sidebar de
  campanhas oculta com flag off.

## Testes executados
- `go build ./... && go vet ./...` — OK.
- `go test ./... -count=1` sem DB — OK (inclui `egress`, `guard`).
- PostgreSQL 16 temporário: `db` (`Campaign|Budget|TaskArchive|TaskCampaign|Resume`) e
  `server` (`ServerCheckEgress|Campaign|Budget|TaskArchive|Stag`) — OK.
- QA/reviewer do P0 e P1 executados; achados críticos/altos de hooks em planner/mainagent,
  parser/bypass, método encadeado, janela inválida, lease de concorrência, fail-closed de
  lookup, restore com reservas e ordem de locks do archive foram corrigidos nesta rodada.
- Frontend: `vitest` 19 testes, `check:i18n`, `biome check` (0 erros), `build:static`
  (31 páginas), guarda CJK — OK (build antes desta rodada; mudanças web posteriores
  passaram tsc/biome; revalidar build no próximo deploy de UI).

## Deploy incremental
- Backup: `/opt/artex/backups/20261224T203926Z`.
- `/opt/artex` checkout `5be30a3`; compose/override com
  `ghcr.io/north-code-ltda/artex-global:sha-5be30a35e852`; `ARTEX_SELFUPDATE_DISABLED=1`
  verificado dentro do container (`docker exec ... printenv` → `1`).
- Smoke: `/api/health` → `{"ok":true,"service":"artex","version":"sha-5be30a35e852"}`;
  containers `artex` recriado e `postgres` preservado; logs sem panic/migração com erro.

## Riscos/limitações registrados (P1)
- **DNS rebinding TOCTOU:** o guard valida os IPs resolvidos antes da ferramenta abrir
  sua própria conexão; um DNS malicioso pode mudar a resposta entre a validação e o
  connect. Mitigação completa exige gateway/proxy com IP pinado/egress controlado (P1.1).
- **Redirects HTTP** não são revalidados pelo guard (o alvo inicial/comandos são; o
  cliente pode seguir redirect fora do escopo). Mitigação completa no proxy/gateway.
- **Bash/interpreters:** parser cobre os padrões e bypasses conhecidos, mas não é um
  sandbox de sistema operacional; `python/node` só são tratados quando padrões de rede
  aparecem no comando, e comandos de rede sem alvo são negados. Gateway/rede isolada é a
  evolução recomendada para garantia forte.
- **UI:** toggles de `egress_guard_enabled`/`egress_kill_switch` estão disponíveis via API
  de settings; não foi adicionada tela dedicada nesta rodada.
- **`-race`:** a suíte `server -race` ainda pode falhar por timing do teste de orçamento
  de 1s sob instrumentação (não é data race de produção; o race de buffer de log foi
  corrigido).
