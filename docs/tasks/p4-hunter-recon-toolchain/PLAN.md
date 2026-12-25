# P4 — Deep-dive hunter + recon + toolchain (PLAN)

Data: 2026-12-25. Ordem: P4A → P4B → P4C → P4D, num único épico/branch atual
(`feat/p0-fundacao-campanha`), commits incrementais no fork, QA/reviewer independentes e
deploy incremental em `/opt/artex`.

## Tarefas
- **T1 (schema/db):** adicionar tabelas P4 a `db/schema.sql` (aditivas/idempotentes);
  `db/hunter.go` (estado persistido + sanitização/limites); `db/recon.go` (lotes, fila,
  dedup transacional, contagem por status, provenance, vínculo de campanha); atualizar
  `db/campaign_schema_test.go` para derrubar/recriar também as tabelas P4 no teste de
  migração legada.
- **T2 (deep-dive agente/engine):** `agent/hunter.go` (política limitada, prompt,
  `hunter_state`), `agent/worker.go` (budget estendido só com flag+intent, prompt/ferramenta
  apenas em deep-dive, contexto de toolchain), `agent/planner.go`/`agent/tools.go`
  (`deep_dive` em `add_intent`, gating por flag, bloco de prompt), `server/engine.go`
  (reserva de no máximo 1 deep-dive ativo por tarefa, liberação garantida), wiring em
  `server/task_llm.go`.
- **T3 (recon):** pacote `recon` puro (parsing text/urls/subdomains/params/js/openapi/
  graphql/csv, normalização URL/host/IP, redação de credenciais/segredos/emails em query/
  path, dedup, limites, rejeição de binário/zip/UTF-8 inválido/filename traversal);
  `egress.Policy.CheckTargetScope/Resolved/HasIPExclusions`; `server/recon_api.go`
  (preview/commit/queue/imports/update, multipart/JSON, classificação de escopo com
  resolução best-effort de exclusões IP/CIDR limitada a 128 hosts, sanitização de
  metadados/amostras, upsert de ativos com proveniência); rotas em `server/server.go`.
- **T4 (toolchain):** `scripts/toolchain/install-toolchain.sh` (versões+sha256 por arch,
  sqlmap tarball), Dockerfile multi-stage (`bounty-tools`, `wayback-builder`, runtime com
  binários/wrapper/wordlist), `scripts/toolchain/artex-bounty-tool` (autorização, proxy
  obrigatório, env limpo para passivo/DNS, parsing JSON, ingest, timeouts, limites),
  `scripts/toolchain/test_artex_bounty_tool.py` (mock API + CLIs falsos),
  `scripts/check-toolchain.sh`, job `toolchain` no CI; `server/p4_flags.go` (flags, token
  interno, datasources), `server/toolchain_prompt.go`, `server/toolchain_api.go`
  (authorize/ingest com token, escopo/opt-in/allowlist/kill switch, revalidação, sanitização,
  fatos sem findings), bloqueio de binários brutos no parser pré-tool em
  `server/egress_guard.go`; settings em `server/server.go` + auth exemption restrita ao
  prefixo `/api/toolchain/` com token obrigatório nos handlers.
- **T5 (UI/i18n):** `web/src/lib/types.ts`/`api.ts` (tipos e clientes P4); página
  `/function/recon` (importar/preview/fila/histórico); sidebar condicionada às flags;
  card P4 em Settings; chaves i18n nas 5 locales (`reconPage`, `settingsPage.p4Features`).
- **T6 (testes):** `recon/recon_test.go`, `db/p4_test.go`, `agent/hunter_test.go`,
  `egress/scope_test.go`, `server/p4_test.go`; wrapper unittest; rodar build/vet, suítes
  focadas e completas (`db`, `agent`, `server`) em DBs frescos; frontend biome/tsc/vitest/
  i18n/build:static; build das stages Docker da toolchain.
- **T7 (QA/reviewer):** QA independente com timebox 20–30 min (somente DB/CLIs/servidores
  locais isolados, nunca alvos AUVP) cobrindo P4A–D; reviewer independente do diff; corrigir
  achados; revalidar.
- **T8 (docs/deploy):** atualizar `LOTE_PROGRAM.md` (P4 + dívidas), `PROJECT_CONTEXT.md`,
  SUMMARY/TEST_REPORT/REVIEW; commit/push no fork; build/deploy incremental em `/opt/artex`
  com backup/smoke/rollback; flags P4 permanecem default off em produção; smoke e resumo
  final.

## Matriz de testes (resumo)
| Área | Casos |
|---|---|
| recon puro | text/urls/subdomains/params/js/openapi(YAML+JSON)/graphql(SDL+JSON); dedup query order; credenciais/segredos/email; zip/gzip/ELF/NUL/UTF-8 inválido/oversize/too-many/linha longa/bidi; filename traversal; NormalizeAsset |
| db | hunter state persist/sanitize/cap/merge nil/steps/resume; recon commit new/dup/within-dup/out_of_scope/invalid, seen_count, fila priorizada, status, histórico, ExistingKeys |
| agent | política bounds; prompt persistido; hunter_state tool grava/emite trace/sanitiza; add_intent deep_dive gating; worker prompt/tools/budget com flag on/off |
| egress | CheckTargetScope/Resolved exclusões domínio/url/ip/cidr/IP proibido/IP literal; nil policy fail-closed |
| server | settings default off/normalização datasources/token não exposto; recon preview/commit/dedup/escopo/exclusões/UI-less APIs/upload inválido/path traversal/zip/UTF-8/oversize/too-many/flag off/sem política fail-closed; toolchain token/authorize/passive/active/kill switch/exclusão; ingest revalida/redige/proveniência/fato vinculado/sem findings; binário bruto bloqueado; deep-dive claim exclusivo/liberação + P3 verificação enfileirada sem auto-confirmar |
| wrapper (offline) | subfinder passivo limpa proxy + ingest; httpx exige proxy + flag; autorização negada não executa; dnsx stdin/rate; ffuf wordlist traversal; nuclei leads como fato sem finding |
| frontend | biome, tsc, vitest 27, i18n 5 locales, build:static com rota /function/recon |
| Docker/CI | build stage bounty-tools (checksums/downloads) e wayback-builder; check-toolchain.sh; job CI |

## Riscos/mitigações
- **Re-redação PII sobre domínios/URLs:** regex de cartão/CPF pode confundir labels numéricos
  longos (ex.: timestamps em host de teste); mitigação: nunca aplicar sanitização genérica de
  PII a host/URL já validados/normalizados pelo `recon`; aplicar somente a metadados/amostras
  livres e invalidar/redigir query/path no parser.
- **Escopo:** sem política → tudo `out_of_scope` (fail-closed); não chamar `AddAutoScope`;
  exclusões IP/CIDR avaliadas com resolução best-effort (cap 128 hosts/lote) e revalidadas
  pelo proxy pinado no egress real.
- **Bypass de binários brutos:** bloqueio no parser Bash em bounty + wrapper obrigatório;
  residual de scripts/sockets permanece documentado como gate pré-campanha real.
- **Build multiarch:** checksums por arch para PD/ffuf/gau; `waybackurls` via `go install`
  pinado (sem release arm64); sqlmap via tarball GitHub com sha256.
- **Nuclei templates:** não embutidos (repo grande); wrapper exige
  `/opt/nuclei-templates` montado e falha claramente sem ele.
- **Orçamento deep-dive:** caps duros (turns ≤64, duração ≤30m; default 48/20m), nunca
  aumentam além do cap nem reduzem budget finito existente; base ilimitada (0) passa a ser
  limitada pelos caps default do deep-dive; deadline da tarefa continua clampando.
