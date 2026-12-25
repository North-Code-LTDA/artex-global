# Contexto do projeto — ARTEX (`artex-global`)

## Tipo
- [ ] NOVO (iniciado com a estrutura padrão)
- [x] EXISTENTE_PRONTO (já existe código; ainda não roda em produção nesta VPS)
- [ ] EXISTENTE_PRODUCAO

> **Diretriz atual (prevalece sobre o handoff inicial):** o usuário autorizou
> **deploy incremental direto em produção (`/opt/artex`)**, sem staging/laboratório
> separado. A produção é o ambiente onde cada bloco validado é atualizado e testado
> pelo usuário na prática. A instrução anterior de "não alterar `/opt/artex`" está
> **revogada**. Alterações em `/opt/artex` só ocorrem após o bloco passar por
> testes/QA/revisão, com backup, tag imutável e rollback documentado.

## Visão geral e objetivo
- **Repositório:** fork público `https://github.com/North-Code-LTDA/artex-global`
  (origin), derivado de `jiwoochris/artex-global` (upstream), licença **AGPL-3.0**.
- **Clone local:** `/srv/work/dev/artex` (`origin` = fork, `upstream` = upstream).
- **O que é:** ARTEX é um sistema autônomo de pentest multiagente (Go backend + frontend
  Next.js embutido em binário único + PostgreSQL). Agentes decompõem objetivos, executam
  ferramentas reais (Bash, WebFetch, MCP, skills, proxy de captura) e acumulam ativos e
  vulnerabilidades em grafo duplo (ativos global + exploração por tarefa).
- **Objetivo do usuário:** transformar o ARTEX em uma ferramenta extraordinariamente
  eficiente para **bug bounty e red team**, alinhada 100% ao objetivo antes de iniciar
  campanhas reais. Uso somente em alvos com autorização/escopo registrados.
- **Versão de base:** `v0.3.15-global.1` (commit `06b36d7`, branch `main`).

## Stack e plataformas
- **Linguagens/frameworks:** Go 1.26.3 (módulo `github.com/Autumn-27/artex`, SDK
  `github.com/Autumn-27/norma v0.4.4`), Next.js 16 / React 19 / TypeScript (export
  estático), Tailwind/shadcn, Vitest.
- **Banco/dependências:** PostgreSQL 16 via `pgx/v5` (schema versionado em
  `db/schema.sql` com migrações inline); SQLite (`modernc.org/sqlite`) apenas para o
  índice do tráfego (`traffic/`); proxy MITM de captura (`go-mitmproxy`).
- **Plataformas:** backend Linux (binário único com `go:embed` do frontend), frontend web;
  Docker Compose e scripts de build Linux/macOS/Windows. Produção em `linux/amd64`.
- **Portas (produção):** UI/API `127.0.0.1:8787`; proxy de captura `127.0.0.1:8788`.

## Estrutura atual (mapa resumido)
- `cmd/artex/` — entrypoint do binário; flags `-addr`, `-data`, `-proxy`.
- `server/` — API REST/SSE, auth JWT, engine de tarefas (planner loop + workers),
  scheduler, manager, DTOs, seed de prompts/agentes, integração de tools/skills/MCP,
  exportação de evidências. Rotas principais em `server/server.go` (tasks, assets,
  findings, settings, audit, mcp, chat etc.). Hoje **não há API token dedicada nem MCP
  server do ARTEX** para controle externo (apenas JWT de sessão da UI).
- `agent/` — agentes norma: `goals` (decomposição + extração de escopo), `planner`
  (único produtor de intenções), `worker` (executor), `mainagent` (chat humano),
  `reporter`, `retester`, `chat`, `sidequestion`, `wrapup`; prompts default e catálogos
  (`promptcatalog.go`, `toolcatalog.go`), `provider.go` (perfis LLM/rate limit),
  `tools.go`/`tools_insert.go` (ferramentas de grafo), `terminalreason.go`.
- `db/` — camada PostgreSQL: `schema.sql`, tasks, assets/companies, escopo
  (`task_scope`, `company_scope`), exploração (`exploration.go`), findings, retests,
  intercept rules, settings, LLM usage, archives, triggers etc.
- `intercept/` + `guard/` — regras de interceptação configuráveis no DB (allow/deny/ask
  + juiz LLM) e hooks `PreToolUse`/`PostToolUse` com auditoria. O guard registra que o
  mecanismo de RoE/escopo autorizado foi removido; o bloqueio atual é por regras/LLM,
  sem allowlist determinística de escopo/rate limit no egresso de Bash/curl/WebFetch/MCP.
- `evidence/` + `traffic/` — evidências imutáveis (blobs com SHA-256), proxy de captura,
  vínculo tráfego↔finding, snapshots e arquivamento.
- `report/` — relatórios Markdown/CSV agregados; strings fixas em coreano em
  `report/report.go` e `report/findings.go`.
- `config/` — configuração e idiomas suportados: `en`, `ko`, `zh`, `es`, `ja`; não há
  `pt-BR`.
- `mcphttp/` — cliente MCP HTTP/SSE para servidores remotos configurados no DB.
- `skills/` — skills embutidas (`api-recon`, `playwright-cli`, `scopesentry`).
- `web/` — frontend Next.js (rotas em `web/src/app`, componentes, stores, mensagens em
  `web/messages/{en,ko,zh,es,ja}.json`, checagem i18n em `web/src/scripts`).
- `detections/`, `enrich/`, `llmrec/`, `llmpool/`, `notify/`, `sidequestion/`,
  `selfupdate/`, `scripts/`, `docs/` — detecção/defesa, enriquecimento, registro de LLM,
  pool de perfis, notificações, perguntas laterais, auto-update, scripts e docs.
- Testes: 214 arquivos `*_test.go` no backend; 8 testes no frontend; CI em
  `.github/workflows/ci.yml` (Go build/vet/test sem DB + testes por pacote com PostgreSQL
  16) e `web.yml` (vitest, i18n, build estático, guarda de CJK, biome).

### Particularidades e pontos de atenção (verificados no código)
- **Ciclo de vida orientado a metas:** o planner encerra a tarefa quando todas as metas
  são provadas/atingidas (`server/engine.go`, `agent/goals.go`), adequado a CTF/pentest
  mas inadequado a bug bounty contínuo (orçamento, estagnação, retomada).
- **Escopo/allow-block** é checado sobretudo em `insert_assets` (`db.EvaluateAssetGate`)
  e em âncoras de intenção; Bash/curl/WebFetch/MCP não têm allowlist determinística de
  escopo nem rate limit de egresso.
- **Sem entidades de Programa/Campanha** com política, memória persistente entre tarefas
  (além do grafo de ativos), fingerprint/dedup de findings, ledger de submissões ou
  verificação independente antes do relatório.
- **Relatórios** (`report/`) têm texto fixo em coreano; não há pt-BR.
- **Sem exportação automática** para `/srv/work/bugbounty/<programa>/<campanha>/`.
- **Build/imagem:** `Dockerfile` espera binário pré-compilado em `dist/${TARGETARCH}/artex`
  com frontend em `server/webui/dist` (`-tags embedui`); o release atual publica em
  `ghcr.io/jiwoochris/artex-global` (namespace do upstream). O fork precisará do próprio
  pipeline/imagem (`ghcr.io/north-code-ltda/artex-global` ou build local) com tags
  imutáveis.
- Comentários antigos em `cmd/artex/main.go` falam em "dual SQLite graph stores"; o
  armazenamento principal atual é PostgreSQL (SQLite remanescente é índice de tráfego).

## Contexto e leitura do código
- **Contexto fornecido:** handoff estratégico v2 (2026-12-24) e resumo do chat anterior
  em `docs/context/2026-12-24-handoff-bugbounty.md`.
- **Leitura dinâmica realizada:** README, go.mod, `docker-compose.yml`, `Dockerfile`,
  `.env.example`, workflows CI/web/release, árvore de diretórios, `cmd/artex/main.go`,
  `guard/guard.go`, `intercept/`, `report/report.go` e `report/findings.go`,
  `db/schema.sql` (tabelas principais), `db/task_scope.go`, `db/company_scope.go`,
  `agent/goals.go`, `agent/terminalreason.go`, `agent/tools.go`/`tools_insert.go`,
  `server/engine.go` (ciclo de vida), `server/server.go` (rotas), `evidence/store.go`,
  `mcphttp/`, `config/config.go`, `traffic/` e estrutura de `web/`.
- **Ainda não lido em profundidade:** fluxos completos de reporting/retest, prompts
  default completos, todo o frontend e todos os testes; aprofundar conforme o
  SPEC/PLAN do bloco exigir.

## Como rodar, testar e buildar
- **Ambiente dev da VPS:** Node `v22.24.0`, npm `10.9.9`, Docker `29.10.2` (daemon
  ativo, host `linux/x86_64`, ~185 GB livres). **Go e `psql` não estão no PATH**; o
  baseline usa contêiner `golang:1.26` via Docker e PostgreSQL em contêiner temporário.
- **Rodar local (Docker Compose):** `cp .env.example .env`, definir
  `POSTGRES_PASSWORD` e chaves LLM opcionais; `docker compose up -d`; UI em
  `http://localhost:8787`; primeiro acesso em `/setup`.
- **Build binário único (README):**
  `cd web && npm ci && npm run build:static && cd ..`; copiar `web/out/.` para
  `server/webui/dist/`; `CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex`.
- **Testar backend (CI):** `go build ./...`, `go vet ./...`, `go test ./... -count=1`;
  testes com DB por pacote (`agent`, `config`, `db`, `evidence`, `llmrec`, `server`) com
  `ARTEX_PG_DSN=postgres://artex:artex@localhost:5432/artex?sslmode=disable`.
- **Testar frontend (CI):** em `web/`: `npm ci`, `npm run test -- --run`,
  `npm run check:i18n`, `npm run build:static`, `npm run check` (biome) e
  `python3 -I ../scripts/check-web-cjk.py`.

## Produção (`/opt/artex`) — autorizada para deploy incremental
- **Host:** VPS de produção, `linux/amd64`, Docker Compose no projeto `artex`.
- **Containers atuais:**
  - `artex-artex-1` — imagem `ghcr.io/jiwoochris/artex-global:v0.3.15-global.1`,
    portas `127.0.0.1:8787-8788->8787-8788/tcp`, bind mounts
    `/opt/artex/data -> /app/data` e `/opt/artex/skills -> /app/skills`.
  - `artex-postgres-1` — `postgres:16-alpine`, volume nomeado `artex_pgdata -> /var/lib/postgresql/data`.
- **Acesso:** UI `http://127.0.0.1:8787` / Tailscale `https://vps-01.tail50bfbd.ts.net/`.
  Não tocar em Tailscale `:8443 -> 127.0.0.1:49374` (outro serviço).
- **Estado atual (2026-12-26 UTC):** P0/P1/P1.1/P2/P3/P1.2/P4 concluídos e em produção
  (`ghcr.io/north-code-ltda/artex-global:sha-65e44dc9266c`; backup
  `/opt/artex/backups/20261225T232619Z`; anterior `sha-5dd77df38efa`); health OK
  (`{"ok":true,"service":"artex","version":"sha-65e44dc9266c"}`); `campaign_enabled=true`;
  flags P3/P4 default off (sem linha em settings; efetivo false); `verifier` + ferramentas
  P3 presentes; tabelas P4 (`hunter_intent_state`, `recon_imports`, `recon_targets`,
  `recon_import_items`) presentes; imagem inclui toolchain de bug bounty em
  `/opt/artex-tools/bin` (fora do PATH) + wrapper `/usr/local/bin/artex-bounty-tool` +
  wordlist `/usr/share/artex/wordlists`; `data/` contém CA do proxy (600) e dados de
  runtime. `.env` contém chaves de configuração/segredos — nunca expor valores. Rollback P4:
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261225T232619Z`.
- **Pipeline de deploy proposto:** gerar imagens do fork com tag imutável por commit
  (`sha-<curto>`), backup lógico (`pg_dump`) + backup de `/opt/artex/data` + tag anterior,
  migrations aditivas/idempotentes, feature flags, `docker compose up -d` do serviço
  `artex`, smoke tests (`/api/health`, login/UI, funcionalidade afetada), rollback por
  tag anterior + dump/backup. Detalhar em `docs/tasks/p0-fundacao-campanha/PLAN.md`.

## Convenções e restrições
- Responder em português do Brasil; código/paths conforme o repositório.
- Trabalhar em `/srv/work/dev/artex`; produção `/opt/artex` só é alterada conforme
  protocolo de deploy incremental validado.
- Preservar arquitetura e convenções existentes; mudanças pequenas e focadas; mudanças
  modulares para facilitar rebase do upstream; sem reescritas gigantes.
- Prompts internos de raciocínio dos agentes permanecem no idioma original (chinês) para
  não degradar comportamento; localização atua na saída visível ao usuário e na UI.
- Nunca versionar ou expor segredos (`.env`, chaves, `jwt.key`, dados de execução).
- Fluxo dev: `/iniciar` → SPEC/PLAN (pm/architect) com gates → branch → implementação via
  `agy-run` → QA/reviewer → SUMMARY/commit local → aprovação humana → push no fork e
  deploy incremental em `/opt/artex`. Sem PR ao upstream sem pedido.
- Autorizações do usuário: branches, commits e push no fork; alterar/atualizar `/opt/artex`
  com o resultado de cada bloco validado; sem PR para o upstream sem pedido.

## Roadmap priorizado (alto nível)
- **P0 — Fundação de campanha (SPEC/PLAN v2 pós-gate):** modo de engajamento (`pentest`
  default, `bounty`, `redteam` reservado/experimental); Programa vinculado a Company
  existente (escopo/ativos reutilizados), Política (exclusões/RoE) e Campanha com
  orçamento compartilhado hard (tempo/tokens/custo + reserva atômica contra saldo) e caps
  por tarefa; objetivo contínuo em bounty com estagnação estrita e retomada por
  orçamento/hint; requisições apenas métrica soft aproximada (sem hard budget/controle);
  prompts bounty editáveis/versionados no DB (defaults seedados, histórico/reset/preview);
  UI mínima obrigatória atrás da flag `campaign_enabled` (P0a backend + P0b UI);
  compatibilidade total com `pentest`/API/UI atuais; selfupdate neutralizado antes do
  deploy no fork.
- **P1 — Guard determinístico de RoE/escopo/rate limit:** allowlist de hosts/IPs/CIDRs no
  egresso; DNS rebinding/redirect fora do escopo; bloqueio de IPs privados/metadata/
  link-local não autorizados; rate limit por host e concorrência; janela de horário;
  métodos permitidos; auditoria; kill switch; deconfliction red team; impedir bypass via
  Bash/curl/WebFetch/MCP (proxy + wrappers; gateway de rede se necessário).
- **P2 — Memória de programa + dedup + submissões:** blackboard persistente por
  programa/campanha injetado como digest; fingerprint de finding e dedup
  intra/intertarefas/known issues; ledger de submissões (status, ID/URL, payout,
  feedback); exportação para pasta da campanha.
- **P3 — Verificação/triagem independente + P1.2 (concluído em 2026-12-25, em produção):**
  verificador independente em contexto limpo via proxy/guard pinados, lifecycle
  `unverified→queued→verifying→verified/needs_evidence/rejected/duplicate/error`, dedup/
  duplicata, PII/segredos, budget/usage, relatório final e submission-ready só após
  `verified`, reporter adiado/pós-verified, decisão manual auditada, UI/APIs/i18n; P1.2
  default-deny de MCP/browser/Playwright/`web_search` em bounty + runtime pinado para runs
  triggered. Tag `sha-5dd77df38efa`, backup `/opt/artex/backups/20261225T205147Z`, QA PASS +
  reviewer APPROVE; ver `docs/tasks/p3-verificacao-triagem/SUMMARY.md`. Residual/gates:
  sockets diretos em Bash/scripts e browser/Playwright do P4 via proxy pinado.
- **P4 — Deep-dive hunter + recon + toolchain:** modo/worker de caça com orçamento maior,
  scratchpad e sub-todo; ingestão em lote de recon com normalização/diff/fila; imagem com
  toolchain de bug bounty e wrappers JSON; reduzir tokens desperdiçados.
- **P5 — Evidência, relatório, submissão e pt-BR:** bundle automático de evidência
  (request/response, curl, identidade, redaction, hash); templates por plataforma;
  relatório agregado localizado; suporte pt-BR (UI, prompts de saída, `report.go`);
  exportação para campanha; aprovação humana antes de submissão.
- **P6 — Ponte OpenCode + avaliação + config-as-code:** API com token e/ou MCP server do
  ARTEX; export/import de prompts/skills/templates no Git; benchmark local autorizado e
  métricas; A/B de prompts/skills; CI.
- **P7 — Camada red team:** ATT&CK, fases, grafo de credenciais/pivôs, deconfliction,
  time window, OPSEC, limpeza, relatório. Reaproveita P0–P3.

## Primeira tarefa
- **Lote 1 concluído (2026-12-24/25):** P0 (`sha-754124a488a4`), P1
  (`sha-5be30a35e852`) e P2 (`sha-d033df133615`) validados e deployados em `/opt/artex`
  (resumo em `docs/tasks/LOTE1_SUMMARY.md`). **P1.1 concluído e deployado em
  2026-12-25** (`ghcr.io/north-code-ltda/artex-global:sha-211169ceb0c1`, backup
  `/opt/artex/backups/20261225T172114Z`, QA PASS + reviewer APPROVE; ver
  `docs/tasks/p1-1-fechamento-guard/SUMMARY.md`). O proxy pinado é a barreira para
  HTTP(S) via proxy; sockets diretos/MCP/browser fora do proxy seguem sob parser
  pré-tool. Próximo épico do Lote 2: P3 (verificação/triagem independente).
  Programação/estado em `docs/tasks/LOTE_PROGRAM.md`.
  - Intake e mapa em `PROJECT_CONTEXT.md`; contexto em
    `docs/context/2026-12-24-handoff-bugbounty.md`.
  - Baseline em `docs/tasks/p0-fundacao-campanha/BASELINE.md`: Go build/vet/test sem DB
    OK; integração PostgreSQL nos 6 pacotes do CI OK; frontend (vitest 19 testes, i18n,
    build estático, biome 0 erros, guarda CJK) OK.
  - SPEC do P0 **v2** em `docs/tasks/p0-fundacao-campanha/SPEC.md` (ajustes do gate:
    budget compartilhado com reserva atômica, sem hard budget de requisições, UI mínima
    P0a+P0b, prompts bounty editáveis/versionados, Program↔Company reutilizando escopo,
    estagnação estrita com retomada, selfupdate/upstream neutralizados).
  - PLAN do P0 **v2** em `docs/tasks/p0-fundacao-campanha/PLAN.md` (T1–T13).
  - Proposta de pipeline de build/deploy do fork (v2) em
    `docs/ops/deploy-pipeline.md`.
- **Estado atual (2026-12-25):** Lote 1 (P0/P1/P2), P1.1 e P3/P1.2 concluídos, validados e
  deployados em `/opt/artex`; imagem ativa
  `ghcr.io/north-code-ltda/artex-global:sha-5dd77df38efa` (backup
  `/opt/artex/backups/20261225T205147Z`, anterior `sha-211169ceb0c1`). Flags P3
  `finding_verification_enabled`/`bounty_nonproxy_tools_enabled` default false;
  `campaign_enabled=true`. Próximo épico do Lote 2: P4 (deep-dive hunter + recon +
  toolchain; browser/Playwright deve usar proxy pinado em bounty). Nenhuma campanha/tarefa
  real contra alvos AUVP até escopo/autorização em `/srv/work/bugbounty/` e gates
  (sockets diretos em Bash/scripts e browser/Playwright do P4). Programação/estado em
  `docs/tasks/LOTE_PROGRAM.md`.
- **Histórico do intake inicial:** o texto abaixo registra o estado da aprovação do gate do
  P0 (mantido como histórico); a execução seguiu com fallback manual autorizado e deploy
  incremental em produção.
