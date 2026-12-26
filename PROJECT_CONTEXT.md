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
- `report/` — relatórios Markdown/CSV agregados e templates por plataforma
  (`generic/bugpay/hackerone/bugcrowd/intigriti/yeswehack`); strings localizadas para
  `en/ko/zh/es/ja/pt-BR` em `report/lang.go`/`report/templates.go`.
- `config/` — configuração e idiomas suportados: `en`, `ko`, `zh`, `es`, `ja`, `pt-BR`
  (aliases `pt/pt-br/pt_BR` normalizados; legados/desconhecidos caem em fallback seguro).
- `mcphttp/` — cliente MCP HTTP/SSE para servidores remotos configurados no DB.
- `skills/` — skills embutidas (`api-recon`, `playwright-cli`, `scopesentry`).
- `web/` — frontend Next.js (rotas em `web/src/app`, componentes, stores, mensagens em
  `web/messages/{en,ko,zh,es,ja,pt-BR}.json`, checagem i18n em `web/src/scripts`).
- `detections/`, `enrich/`, `llmrec/`, `llmpool/`, `notify/`, `sidequestion/`,
  `selfupdate/`, `scripts/`, `docs/` — detecção/defesa, enriquecimento, registro de LLM,
  pool de perfis, notificações, perguntas laterais, auto-update, scripts e docs.
- Testes: 214+ arquivos `*_test.go` no backend; 32 testes no frontend (9 arquivos); CI em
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


## Estado atual (2026-12-26 — P5 em produção; Lote 2 concluído)
- **Produção `/opt/artex`:** imagem ativa
  `ghcr.io/north-code-ltda/artex-global:sha-07313e57c30e` (anterior
  `sha-65e44dc9266c`), backup `/opt/artex/backups/20261226T005756Z`, rollback
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T005756Z`.
  `campaign_enabled=true`; flags P3/P4 default off (sem linha em settings);
  `output_language` default en (pt-BR disponível no seletor/API); `agent_prompts=12`
  preservado; tabelas novas `finding_attachments`, `finding_evidence_bundles`,
  `submission_audit`; `/api/health` = `sha-07313e57c30e`; `/` 200; `/api/settings` e rotas
  P5 sem auth 401; logs limpos; `ARTEX_SELFUPDATE_DISABLED=1`; `artex_pgdata` preservado.
- **P5 entregue (fecha o Lote 2):** evidência/PoC por finding (preview redigido +
  confirmação humana; bundle ZIP versionado com request/response ordenados, curl, anexos,
  manifesto+SHA-256, limites, anti traversal/slip, download autenticado; redação de
  headers/cookies/auth/PII/segredos e anexos texto; auto-bind determinístico de tráfego de
  descoberta/verificação P3 com host+path exatos/janela/cap 5/editável e hook
  `AutoBindEnabled` por campanha); templates configuráveis por plataforma com BugPay
  (descrição/etapas/evidências/impacto/conclusão/vídeo privado opcional sem upload),
  relatórios por finding e agregados task/campanha no idioma ativo, final só para
  `verified` (rascunho sempre marcado; gate recalculado na transação), `report.go`/
  `FindingsMarkdown` localizados; ledger P2 com auditoria transacional, gate `verified`
  servidor+DB, edição manual de ID/URL/feedback/payout com limpeza explícita
  (`SubmissionPatch`/`clear_amount`); pt-BR/pt real em config/output language/langDirective/
  chat/findings/relatórios/notificações/erros backend e UI principal (6 locales, 3510
  chaves), fallback seguro de locales legados, prompts internos intactos; UI de
  evidência/relatório/anexos, submissões+auditoria no detalhe/campanha, templates em
  Settings, relatório por template na tarefa, Markdown sem imagens remotas.
- **Validação:** QA independente r1 FAIL em `f43b36b` → correções `07313e5` → r2 PASS;
  reviewer r1 REQUEST_CHANGES → r2 APPROVE; suítes completas finais em DBs frescos
  (`db` 113s, `evidence` 14s, `agent` 18s, `server` 178s, demais pacotes ok); frontend
  `tsc`, biome 0 erros, vitest 32, `check:i18n` 3510/6, `build:static` 32 rotas,
  `check-web-cjk` 0 Han; deploy/smoke/rollback documentados em
  `docs/tasks/p5-evidencia-relatorios-ptbr/SUMMARY.md` e `docs/tasks/LOTE_PROGRAM.md`.
- **Dívidas/gates para campanha real (P4.1 + P1.3; abertos):** eliminar bypass de egresso
  por código/sockets/symlinks no mesmo container (sandbox/jail de rede ou isolamento
  equivalente); retirar token do proxy do env/BashEnv do worker (broker arquivo/socket 0600
  por run com revogação); revisar falsos positivos do scanner de binários brutos; embutir/
  montar templates nuclei; corrigir traceback ffuf em URL malformada; manter
  browser/Playwright/MCP desabilitados até roteamento proxy pinado testado; `wayback`/
  passivos só via allowlist explícita; nenhuma campanha real contra AUVP/terceiros sem
  escopo/autorização em `/srv/work/bugbounty/<programa>/<campanha>/` e gates atendidos.
  **Residual P5/dívidas:** redação regex (falsos positivos/negativos residuais; anexos
  imagem/PDF sem redação de conteúdo); bundles sem GC próprio por versão; auto-bind com
  limite de recall em volume extremo >2000 URLs/host-janela e sem atribuição por tarefa;
  identificador de conta de teste mantido em metadado; tradução pt-BR parcial em telas
  secundárias; `{{.DraftNotice}}` deprecated/no-op; `PATCH /api/submissions` com limpeza
  explícita por string vazia presente/`clear_amount`; ReportTab sujeito a corrida visual
  mínima em trocas muito rápidas de plataforma.
- **Próximo passo:** Lote 3 (P6 — ponte OpenCode/export-import/benchmark e P7 — camada red
  team) somente quando autorizado; nenhuma campanha real foi iniciada.

## Estado atual (2026-12-26 — P4.1/P1.3 em produção; gates técnicos de egresso/tokens atendidos)
- **Produção `/opt/artex`:** imagem ativa
  `ghcr.io/north-code-ltda/artex-global:sha-65b2621dfa58` (anterior
  `sha-07313e57c30e`), backup `/opt/artex/backups/20261226T030914Z`, rollback
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T030914Z`.
  Containers: `artex-artex-1` e `artex-sandbox-1` (nova rede `artex_sandbox_net`
  `internal=true`; `artex` também em `artex_default`); `artex-postgres-1` preservado
  (healthy, sem recreate; `artex_pgdata` intacto). Sidecar com `cap_drop=ALL`, caps
  `CHOWN/DAC_OVERRIDE/FOWNER/KILL/NET_ADMIN/SETGID/SETUID`, `no-new-privileges`,
  `pids_limit=512`, tmpfs `noexec,nosuid,nodev` em `/opt/artex-tools/bin` e
  `/opt/sqlmap`, mounts só `run/sandbox` + `data/tasks` + `data/sessions` (+ volume
  anônimo `/app/data` vazio). Sockets `run/sandbox/{runner,egress-proxy}.sock` 600 root;
  `run/sandbox`/`grants` 700; `data/tasks`/`data/sessions` 711 root no boot (filhos 0700).
  `/api/health` = `sha-65b2621dfa58`; `/` 200; rotas protegidas sem auth 401; logs limpos;
  `agent_prompts=12`; `campaign_enabled=true`; `findings=0`; `ARTEX_SELFUPDATE_DISABLED=1`.
- **P4.1/P1.3 entregue (fecha os gates técnicos obrigatórios do Lote 2):** sidecar
  isolado/proxy-only com iptables por UID; broker de tokens por run (grant 0600 one-shot,
  TTL, revogação/ForgetTask), tokens fora de env/BashEnv/prompt/transcript; wrapper
  Python via API exec server-side (argv fixo, env mínimo, scrub, proxy efêmero), validação
  estrita de host RFC1123/IP/FQDN, templates nuclei v10.5.4 pinados (14633 YAML), scanner
  de binários revisado, ffuf URL malformada sem traceback; file tools `Read/Write/Edit/LS`
  confinados via `os.Root` no anchor task/sessão, limite 8 MiB e FIFO/não-regular sem
  bloquear; uploads/workspace 0700/0600 + `O_NOFOLLOW`; MCP/browser/Playwright/
  `web_search`/`shell_*` hard-blocked em bounty; `TestConnection` só Sleep; deploy com
  sync de compose, smoke de sockets/container/logs e rollback com sandbox.
- **Validação:** QA independente r1 FAIL → r2 PASS → correções (`5e8affe`, `7330c24`,
  `252e4e7`, `04c4b76`) → QA final PASS + delta test-only (`cf2b2c3`, `65b2621`, docs
  `2b000b3`) PASS; reviewer r1–r4 REQUEST_CHANGES → r5 APPROVE + delta APPROVE; suítes
  finais (`server` ok 243.9s em DB fresco, `db` 169.0s, `evidence` 31.9s, `agent` 25.3s,
  demais pacotes ok, Python 14/14, integração real do sidecar PASS, frontend 32 testes/6
  locales/32 rotas); evidências em `docs/tasks/p4-1-hardening-egresso/{SUMMARY,
  TEST_REPORT,REVIEW}.md`. Imagem `sha-65b2621dfa58` construída de HEAD limpo
  `2b000b38344f` (docs-only sobre o código `65b2621`/`04c4b76`), `vcs.modified=false`,
  `vcs.revision=2b000b38344f`, `-X main.version=sha-65b2621dfa58`.
- **Residuais aceitos P4.1/P1.3:** file tools confinados por task/sessão (não por intent),
  `WalkDir` com TOCTOU teórico em descendentes, `workspaceAnchor` dependente do layout
  `tasks/sessions`, sidecar compartilha kernel/PID (`/proc` de filhos do agente visível a
  outras tarefas sem tokens do broker), `/tmp` compartilhado com umask 0007, sem
  `mem_limit`/`cpus`, pools UID/GID em memória, `dnsx` server-side com escopo/allowlist/
  rate fixo sem contabilização por consulta, IPv6 best-effort, modos legado/admin test
  locais por design, scanner como defesa em profundidade. P5 residuais mantidos
  (bundles sem GC, auto-bind `LIMIT 2000`, identificador de conta de teste em metadado,
  redaction regex, telas secundárias pt-BR parciais, `{{.DraftNotice}}` deprecated,
  `ReportTab` corrida visual mínima).
- **Gate de campanha real:** nenhuma campanha/tarefa real contra alvos AUVP/terceiros
  foi iniciada; escopo/autorização formais em `/srv/work/bugbounty/<programa>/<campanha>/`
  e aprovação humana continuam obrigatórios; MCP/browser/Playwright/`web_search` seguem
  desabilitados em bounty até roteamento proxy pinado testado.
- **Próximo passo:** Lote 3 — **P6** (ponte/API/MCP/CLI, avaliação/feedback, config-as-code
  e pt-BR restante) e depois **P7** (camada red team); programação/estado em
  `docs/tasks/LOTE_PROGRAM.md`.

## Estado atual (2026-12-26 — P6 em produção; Lote 3 em andamento)
- **Produção `/opt/artex`:** imagem ativa
  `ghcr.io/north-code-ltda/artex-global:sha-25fe71140586` (anterior
  `sha-65b2621dfa58`), backup `/opt/artex/backups/20261226T040451Z`, rollback
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T040451Z`.
  Containers `artex-artex-1` + `artex-sandbox-1` na imagem nova (rede
  `artex_sandbox_net` interna, caps exatas, tmpfs noexec, sockets 600); postgres
  preservado (`artex_pgdata` intacto). `/api/health` = `sha-25fe71140586`; `/` 200;
  `/api/settings`, `/api/tasks`, `/api/api-tokens`, `/api/config/export`,
  `/api/eval/suites`, `/api/campaigns/1/findings` e `POST /api/mcp-server` sem auth 401;
  DB `agent_prompts=12`, `findings=0`, `campaign_enabled=true`, tabelas P6
  (`api_tokens`, `api_token_audit`, `eval_runs`) presentes; logs limpos;
  `ARTEX_SELFUPDATE_DISABLED=1`.
- **P6 entregue:** tokens de API escopados (`artex_pat_`, SHA-256, TTL 60s–30d, escopos
  explícitos default-deny, revogação/auditoria, somente Bearer header); rotas novas
  `/api/campaigns/{id}/findings|tasks` e `/api/programs/{id}/findings`; MCP JSON-RPC
  `POST /api/mcp-server` com ferramentas e escopo por ferramenta; CLI host `cmd/artexctl`
  (`go build ./cmd/artexctl`) com download/export atômico 0600 sob
  `/srv/work/bugbounty/<programa>/<campanha>/` (default), quotas/anti traversal/symlink;
  config-as-code export/import JSON (prompts/templates de relatório/skills, quotas
  100 skills/16 MiB, staging/rollback); avaliação local offline juice-shop/dvwa com
  `authorize_local=true`, target loopback, métricas precision/recall/F1 e feedback de
  submissões; painel `P6BridgePanel` em System → Settings; pt-BR completo de
  `taskDetail`/`agentEditor`/`llmPage`/`notifyPage`/`approval` e namespace `p6Bridge` nos
  6 locales (3577 chaves).
- **Validação:** QA PASS (`c7e0c46`, `44d9643`, `25fe711`); reviewer REQUEST_CHANGES r1/r2
  → APPROVE final `25fe711`; suíte completa `./server` ok 249.5s (`p6v3_server`), `db`
  158.4s, `evidence` 17.5s, `agent` 13.4s, demais pacotes/`cmd/artexctl` ok; frontend
  `tsc`/biome 0 erros/vitest 33/`check:i18n` 3577/6/build:static 32 rotas/CJK 0.
  Evidências em `docs/tasks/p6-ponte-avaliacao-config/{SUMMARY,TEST_REPORT,REVIEW}.md`.
- **Residuais aceitos P6:** escopos globais sem multi-tenant por programa/campanha;
  auditoria sem GC; config-as-code sem transação única entre DB e skills (validação
  prévia completa); MCP sem SSE/streaming; `artexctl` fora da imagem (binário host);
  harness de avaliação offline (não sobe containers nem envia tráfego ao alvo); pt-BR
  dos 5 namespaces exigidos completo, demais namespaces ainda com inglês residual;
  `p2_api_test` cleanup ajustado com `testTempDir` (test-only). P4.1/P1.3 e P5 residuais
  permanecem registrados no `LOTE_PROGRAM`.
- **Gate de campanha real:** nenhuma campanha/tarefa real contra alvos AUVP/terceiros
  foi iniciada; escopo/autorização formais em `/srv/work/bugbounty/<programa>/<campanha>/`
  e aprovação humana continuam obrigatórios.
- **Próximo passo:** **P7** — camada red team (modo `redteam` funcional, ATT&CK mapping,
  fases recon→acesso inicial→pivot→objetivo, grafo credenciais/pivôs/loot, RoE/no-touch/
  deconfliction/janelas/OPSEC/cleanup/relatório, orçamento/guard/budget, testes
  isolados/UI mínima, reaproveitando P0–P6).

## Estado atual (2026-12-26 — P6 e P7 em produção; Lote 3 concluído)
- **Produção `/opt/artex`:** imagem ativa `ghcr.io/north-code-ltda/artex-global:sha-e2c3f56dbe5e` (anterior `sha-25fe71140586`), backup `/opt/artex/backups/20261226T044532Z`, rollback `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T044532Z`. Containers `artex-artex-1` + `artex-sandbox-1` (rede interna, caps exatas, sockets 600), postgres preservado (`artex_pgdata`). `/api/health`=`sha-e2c3f56dbe5e`; `/` 200; rotas novas/existentes sem auth 401; DB `agent_prompts=12`, `findings=0`, `campaign_enabled=true`, tabelas P6 (`api_tokens`, `api_token_audit`, `eval_runs`) e P7 (`redteam_plans`, `redteam_techniques`, `redteam_graph_nodes`, `redteam_cleanup_items`) presentes; logs limpos; `ARTEX_SELFUPDATE_DISABLED=1`.
- **P6 entregue/deployado:** tokens API `artex_pat_` escopados (SHA-256, TTL, revogação, auditoria, somente Bearer), MCP JSON-RPC `POST /api/mcp-server`, CLI host `cmd/artexctl` com download/export atômico sob `/srv/work/bugbounty/<programa>/<campanha>/`, config-as-code JSON (prompts/templates de relatório/skills com quotas 100/16MiB e staging/rollback), harness de avaliação local offline Juice Shop/DVWA (autorização local, loopback, precision/recall/F1, feedback/payout accepted/paid), painel `P6BridgePanel` em Settings, pt-BR completo de taskDetail/agentEditor/llmPage/notifyPage/approval + `p6Bridge` (3661 chaves/6 locales).
- **P7 entregue/deployado:** camada red team (schema `redteam_*`, domínio `redteam`, API `/api/redteam/attack-catalog` e `/api/tasks/{id}/redteam*` com escopo `redteam:write`/`read`, fases ordenadas, ATT&CK, RoE/no-touch/janela/timezone, OPSEC, budget, grafo credentials/pivots/loot com `secret_ref` opaco e sem segredos brutos/atributos sensíveis/aninhados, limpeza, conclusão imutável, relatório MD/JSON, painel `RedTeamPanel` no detalhe da task redteam e opção Red Team habilitada).
- **Validação:** P6 QA PASS + reviewer APPROVE (server final ok 249.5s); P7 rodadas `b18ebb5`/`0d18ba3` → `e2c3f56` QA PASS + reviewer APPROVE (server final ok 249.4s); db/evidence/agent/pkgs/redteam/artexctl verdes; frontend tsc/biome 0 erros/vitest 33/check:i18n 3661/6/build:static 32 rotas/CJK 0. Evidências em `docs/tasks/p6-ponte-avaliacao-config/*` e `docs/tasks/p7-camada-red-team/*`; consolidado em `docs/tasks/LOTE3_SUMMARY.md`.
- **Residuais aceitos:** P4.1/P1.3 (confinamento file tools por task/sessão, TOCTOU teórico WalkDir, kernel/PID compartilhado, /tmp, sem mem/cpu limits, dnsx server-side sem contabilização, IPv6 best-effort, legado/admin local); P5 (bundles sem GC, auto-bind LIMIT 2000, identifier em metadado, redaction regex, telas secundárias fora do escopo, DraftNotice deprecated, ReportTab corrida); P6 (escopos globais sem multi-tenant, audit sem GC, partial apply DB/skills, MCP sem SSE, artexctl fora da imagem, eval offline, demais namespaces i18n com inglês residual, test-only `p2_api_test` cleanup); P7 (redteam executa agentes como pentest sem sandbox bounty/no-touch runtime, no-touch sem DNS, CIDR IPv6 fail-closed, attributes escalares com heurística de segredo e overblocking de chave `pass`/`bypass`, plano concluído sem reabertura, concorrência sem lock pessimista, UI redteam pt-BR/EN nos demais locales).
- **Gate de campanha real:** nenhuma campanha/tarefa real contra alvos AUVP/terceiros foi iniciada; escopo/autorização formais em `/srv/work/bugbounty/<programa>/<campanha>/` e aprovação humana continuam obrigatórios.

## Lote 4 (2026-12-26) — POTÊNCIA MÁXIMA (P8 → P9 → P10; em execução)
- Nova diretriz de produto: máximo de capacidade/autonomia/ferramentas/técnicas para concluir objetivo em todos os modos; distinguir limites artificiais de capacidade (remover/relaxar/default-ON/configuráveis) de autorização/RoE/escopo/auditoria e proteção do host/segredos (manter). Pentest/redteam não herdam restrições de bounty; ações destrutivas/DoS só com RoE explícito; nenhuma campanha real AUVP.
- **P8 iniciado:** inventário/SPEC/PLAN em `docs/tasks/p8-auditoria-desbloqueio/`; implementação em andamento (perfis de capacidade, flags de capacidade default ON condicionadas a campanha/RoE/escopo, caps/limites configuráveis, ferramentas legítimas liberadas em pentest/redteam, roteamento proxy/sandbox em bounty, scanner/ffuf/nuclei/token etc., eval local). Produção permanece em `sha-e2c3f56dbe5e` até validação/deploy do P8. Sem campanha real/AUVP.

## Estado atual (2026-12-26 — P8 em produção; Lote 4 em andamento)
- **Produção `/opt/artex`:** imagem `ghcr.io/north-code-ltda/artex-global:sha-f971ac43b2b3` (anterior `sha-e2c3f56dbe5e`), backup `/opt/artex/backups/20261226T063643Z`, rollback `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T063643Z`. Containers artex+sandbox na imagem nova, postgres preservado; health=`sha-f971ac43b2b3`; `/` 200; `/api/capabilities`/settings/redteam 401 sem auth; DB `agent_prompts=12`, `campaign_enabled=true`, tabela `capability_audit` presente; logs limpos.
- **P8 entregue:** perfis de capacidade por modo (GET/PUT `/api/capabilities`, `capability_audit`); flags de capacidade default-ON quando campanha/escopo existem, override explícito e kill switch; caps/defaults generosos configuráveis; toolchain pentest/redteam operacional com token efêmero/revogação/API URL e RoE próprio (task_scope/company_scope/ativos ligados + redteam_plans.roe janela/no_touch/exclusões) aplicado em egresso/proxy/toolchain; overrides de features em runtime; pentest/redteam liberados; bounty toolchain/active ON e scanner com menos falsos positivos, mantendo hard-block de browser/MCP/web_search não roteados e isolamento proxy/sandbox bounty.
- **P8 residuais:** UI 6 locales de perfis/controles e eval real local (RF7) deferidos (P9/P10); browser/Playwright/MCP/web_search em bounty hard-blocked; token toolchain em BashEnv pentest/redteam pode aparecer em transcript bruto se modelo imprimir env (revogado/TTL/redação); no_touch URL host-wide redteam vs path-prefix egress; TTL token 2h sem margem no teto 7200s; knobs globais usam mínimo conservador (exposto em global_limits); `LoadTaskEgressPolicy` sem cache; sidecar reconstruído; anexos/templates/API token TTL inalterados.
- **Próximo:** P9 (reescrita total de prompts/diretrizes/skills pt-BR/EN por modo/papel + skills amplas + eval/A-B) e P10 (redteam runtime real + toolchain máxima + resolução dos resíduos). Nenhuma campanha/tarefa real AUVP iniciada; escopo/autorização formais e aprovação humana permanecem gate.

## Estado atual (2026-12-26 — P9 em produção; P10 próximo)
- **Produção `/opt/artex`:** imagem `ghcr.io/north-code-ltda/artex-global:sha-ec4e4d3d5a43` (anterior `sha-f971ac43b2b3`), backup `/opt/artex/backups/20261226T144536Z`, rollback `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T144536Z`. Containers artex+sandbox na imagem nova, postgres preservado; health=`sha-ec4e4d3d5a43`; `/` 200; `/api/capabilities`/`/api/eval/ab` 401 sem auth; DB `agent_prompts=23`, `agent_prompt_current=12`, `prompts_p9_rewrite_v1=true`, `campaign_enabled=true`; prompts legados migrados para v2 no boot; logs limpos.
- **P9 entregue:** prompts completos pt-BR/EN por modo/papel (sem CTF/flag/Han), redteam addendum em chat/standalone/goals/planner/worker, migração versionada preservando overrides/histórico, 11 skills 0 Han, UI capacities 6 locales + editor redteam, eval A/B sintético com métricas documentadas (legado 12/23 F1 0.6666 → novo 23/23 F1 1.0); suíte completa `./server` PASS 182.9s DB limpo; QA PASS + reviewer APPROVE.
- **Residuais P9/P8:** A/B sintético offline (sem Juice Shop/DVWA/E2E navegador); descrições `agent/tools.go` em chinês; trigger reporter V2 chinesa em DB legados; flag migração em falha parcial; prompts persistidos verbatim; P8: UI limits read-only via API, browser/MCP/web_search bounty hard-blocked, token toolchain BashEnv, semântica no_touch URL, TTL 2h, knobs globais mínimos, egress sem cache, anexos/templates/API token TTL inalterados.
- **Próximo:** P10 (redteam runtime real + expansão máxima de toolchain + resolução dos resíduos P8/P9). Nenhuma campanha/tarefa real AUVP iniciada; escopo/autorização formais e aprovação humana permanecem gate.

## Estado atual (2026-12-26 — P10 em produção; Lote 4 concluído)
- **Produção `/opt/artex`:** imagem `ghcr.io/north-code-ltda/artex-global:sha-87d987ac77de` (anterior `sha-ec4e4d3d5a43`), backup `/opt/artex/backups/20261226T164414Z`, rollback `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T164414Z`. Containers artex+sandbox na imagem nova (~4,93 GB com toolchain expandida), postgres preservado; health=`sha-87d987ac77de`; `/` 200; `/api/capabilities`/`/api/eval/ab`/`/api/redteam/attack-catalog` 401 sem auth; PATH do container sem `/opt/artex-tools/bin`; `agent_prompts=23`, `prompts_p9_rewrite_v1=true`, `campaign_enabled=true`; logs limpos.
- **P10 entregue:** runtime redteam real (contexto/tools em planner/worker/chat/mainagent), token toolchain fora do BashEnv em arquivo 0600/registro server-side/revogação/GC/margem TTL, cache egress deep-copy/locks podados/fail-closed, validação/redação de segredos redteam, no_touch URL host-wide, limites configuráveis (anexos/templates/API token TTL/toolchain token), guard de rede fail-closed em todos os modos (binários novos, prefixos, env -S após prefixos, interpretadores/scripts, caminho absoluto), toolchain/imagem pinada expandida (~4,93 GB), prompts/tools/trigger pt-BR/EN com migrações, eval real local Juice Shop/DVWA+Chromium (proxy determinístico sem LLM), UI 6 locales.
- **Residuais P10/P8/P9:** browser/Playwright/MCP/web_search em bounty hard-blocked (alternativa WebFetch/Bash sandbox+wrappers; P11 browser/MCP remoto isolado); vault/credenciais/pivôs/SOCKS/C2 nativos não embutidos (operador fornece refs/arquivos 0600/ambiente fora do transcript); dalfox/arjun bounty fail-closed; token file 0600 legível pelo mesmo UID no run não-sandbox/mapa em memória não sobrevive restart (TTL limitado); scripts/interpretadores arbitrários sem indicadores no argv e construções dinâmicas fora da inspeção estática (sandbox de rede P11); supply chain transitivo npm/gem/pip sem lockfile/integrity (top-level/checksums pinados); A/B real sem LLM (proxy determinístico); imagem ~4,9 GB; `go test ./server` flake ocasional de TempDir mitigado nos fixtures; P9: descrições de tools em `agent/tools.go` traduzidas (frente A), trigger reporter migrado, prompts custom verbatim.
- **Lote 4 concluído; próximo:** P11 (sandbox de rede/browser/MCP remoto isolado, vault/broker de segredos, lockfiles supply chain) quando autorizado. Nenhuma campanha/tarefa real AUVP iniciada; escopo/autorização formais e aprovação humana permanecem gate.

## Lote 5 (2026-12-26) — Fechamento total da base (P11/P12/P13) — decisão arquitetural pendente
- P11 iniciado por diagnóstico de viabilidade (`docs/tasks/p11-isolamento-real/FEASIBILITY.md`): sidecar atual (cap_drop ALL/seccomp default) não cria namespaces (`unshare` EPERM); host permite userns e teste não-root + seccomp unconfined cria user+net ns (`exit 0`). Opções: A rootless per-run namespaces no sidecar (recomendada), B containers irmãos via orquestrador/proxy Docker restrito, C sidecar privileged/SYS_ADMIN (não recomendada), D manter atual (não atende). **Aguardando escolha do usuário antes de alterar arquitetura/segredos.** Produção permanece `ghcr.io/north-code-ltda/artex-global:sha-87d987ac77de` (backup `20261226T164414Z`); P12/P13 dependem de P11 e (P13) de provider LLM/orçamento/labs locais. Nenhuma campanha real AUVP.

- **P13 — diretriz atualizada (2026-12-26):** provider ativo OpenCode Go — DeepSeek V4.1 Flash (Max) fixo; `max_cost_usd`/pricing do Campaign vazios (guard interno, sem teto USD; monitorar painel do provider); números iniciais 10M/US$25/500k/30m revogados; calibração inicial 1B tokens totais, 100M/3h por task/run, deep-dive 50M/2h (parar se estourar); estimador dinâmico de orçamento por papel/recurso via BudgetGuard/llm_usage/telemetria com presets generosos e estimativa em UI/capabilities, sem caps baixos hardcoded; smoke 3 tasks completas (Juice Shop/DVWA/WebGoat) antes da matriz old/new×seeds×labs; labs locais isolados aprovados (Juice Shop/DVWA/WebGoat/Vulhub/AD local); P13 só após P11/P12; sem campanha real AUVP.


## Estado atual (2026-12-26 — Lote 5 / P11 em produção; Lote 4 concluído)
- **Produção `/opt/artex`:** imagem `ghcr.io/north-code-ltda/artex-global:sha-063fdc52b6b7` (anterior P10 `sha-87d987ac77de`), backup/rollback P10 `/opt/artex/backups/20261226T184847Z` (`./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T184847Z`; backup pós-cutover `20261226T184916Z` não é rollback P10). Containers artex+sandbox na imagem nova; postgres/`artex_pgdata` preservados (3 dias, healthy); AppArmor `artex-p11-sandbox (enforce)` carregado/instalado; sidecar `seccomp=unconfined`, `MaskedPaths=[]`, `ReadonlyPaths=[]`, PATH sem `/opt/artex-tools/bin`, sockets runner/egress 0600; health=`sha-063fdc52b6b7`; `/` 200; rotas protegidas 401; logs limpos/self-test rootless OK.
- **DB/migração P11:** `p11_default_capabilities_v1=true`, `prompts_p9_rewrite_v1=true`, `agent_prompts=23`, 6 builtins `web_search=true`, browser MCP `/usr/local/bin/playwright-mcp|["--headless"]|enabled`; token broker `data/runtime/token-broker` 0700, `egress-tokens.json`/`tool-tokens.json` 0600 (somente hashes).
- **P11 entregue (commits `2e47a43`/`d885a2f`/`986a01d`/`063fdc5`/`85271b8`):** sandbox rootless por run em todos os modos; seccomp allowlist; AppArmor; boot self-test; sessões stdio MCP/browser (Playwright MCP real/Chromium pinado via proxy), MCP HTTP/SSE via proxy pinado, web_search proxy controlado allowlist; sem fallback MCP unconfined/startup discovery; raw_sockets opt-in (`DirectScopeCIDRs` com subtração/fail-closed, iptables owner-match IPv4/IPv6, DNS, janela clamp, kill switch sticky/emergency-stop/resume, IPv6 fail-closed); ledgers persistentes fail-closed (degraded/restart invalida tokens antigos, tombstones de revogação); websearch constant-time/porta CONNECT; dalfox/arjun server-side; perfis/UI/6 locales/prompts/skills; deploy AppArmor condicional no smoke/rollback; docs/QA/reviewer/evidências em `docs/tasks/p11-isolamento-real/`.
- **Residuais P11 (bloqueadores para campanha real só se fora de escopo/segurança; documentados):** PTY interativo e background tasks indisponíveis no sandbox (todos os modos); sem netns/cgroup por run (`/etc`,`/var` binds RO); raw_sockets sem filtro de portas/métodos; `egress_guard_enabled=false` diagnóstico relaxa escopo/janela no proxy; token toolchain server-side em argv/env curto (redigido); token search proxy loopback estático por boot (constant-time); descoberta/cache MCP adiada para runs; integração admin ScopeSentry server-side; migração de defaults one-time. **Lote 5:** P11 concluído; **P12** (vault/pivôs/C2/wrappers first-class/lockfiles/SBOM/otimização) e **P13** (eval real LLM + estimador dinâmico de orçamento + auditoria zero-limite + runbook AUVP) pendentes, P13 após P12. Nenhuma campanha/tarefa real AUVP/terceiros iniciada.


## Estado atual (2026-12-26 — Lote 5: P11 e P12 em produção; P13 próximo)
- **Produção `/opt/artex`:** imagem `ghcr.io/north-code-ltda/artex-global:sha-0d05de9217e9` (anterior P11 `sha-063fdc52b6b7`); backup/rollback P11 `/opt/artex/backups/20261226T202605Z` (`./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T202605Z`). Containers artex+sandbox na imagem nova; postgres/`artex_pgdata` preservados (3 dias healthy); health=`sha-0d05de9217e9`; `/` 200; `/api/capabilities`, `/api/vault/{status,secrets,audit}`, `/api/eval/ab`, `/api/redteam/attack-catalog`, `/api/mcp` 401 sem auth; AppArmor `artex-p11-sandbox (enforce)` + seccomp/systempaths + MaskedPaths=[]; PATH sem `/opt/artex-tools/bin`; `artex-pivot`/`playwright-mcp`/`artex-bounty-tool` presentes; sockets runner/egress 600; vault key `/opt/artex/data/runtime/vault/master.key` 600 root:root em dir 700; logs limpos/self-test rootless OK; DB 4 tabelas P12 (`vault_secrets/vault_audit/network_sessions/network_session_audit`), prompts 23, browser MCP enabled, 6 builtins web_search, findings=0/tasks=0; imagem 4.459.738.367 B (~4,46 GB; -468 MB), SBOM `version=sha-0d05de9217e9` 694 componentes.
- **P12 entregue (commits `2849f8b`, `7c1ed43`, `0d05de9`; QA PASS + reviewer APPROVE final; docs `REVIEW/TEST_REPORT/SUMMARY/SUPPLY_CHAIN`):** vault criptografado escopado AES-256-GCM com chave fora do sidecar/agente, AAD escopo+versão, API metadata-only, auditoria fail-closed, revogação/expiração/rotação, injeção efêmera redigida em toolchain (`secrets` vault://, env/arquivo/argv server-side root-only) e Bash sandbox (`secrets`→grant 0600→env filho→redação runner+servidor); sessões de rede gerenciadas (kinds socks/port_forward/listener/reverse_shell/c2; tools `artex-pivot`/socat; API/tools/lifecycle; `network_sessions` default ON pentest/redteam OFF bounty + `raw_sockets` explícito; limites 8/1..16 e 3600/30..7200; DirectCIDRs fail-closed p/ IP proibido; cancelamento síncrono confirmado; cleanup/grafo pivot verified; kill switch/expiry/reconcile/órfãos por RunID; iptables ESTABLISHED+shield atômico; LoopbackPorts só da task); wrappers AD/rede server-side JSON (nmap XML+allowlist NSE host-scoped sem `http-xssed`, nxc/netexec, impacket com senha sem delimitadores, certipy, bloodhound `.zip` seguro openat, enum4linux-ng; DNS obrigatório `checkDirectToolchainHost`); supply chain (Python hash lock 109/1794 hashes, npm lock/ci, Gemfile.lock, SBOM CycloneDX determinístico, verify_supply_chain, imagem 4,46 GB); UI VaultPanel/capabilities 6 locales; prompts/skills.
- **Residuais P12 (detalhados em SUMMARY/REVIEW/SUPPLY_CHAIN):** Metasploit não empacotado; listeners/reverse shells/C2 externos exigem relay/infra autorizada do operador (sidecar rede interna); `artex-pivot` helper confiável visível no sandbox (egresso barrado por iptables/escopo/RoE); segredo server-side em argv de wrappers AD root-only/efêmero/redação exata (transformações base64/URL não detectadas); Impacket rejeita `@ : / \`/espaços; artefatos BloodHound só `.zip`; chave do vault dependente de backup (perda exige recriar); PTY/background de agente desabilitados (P11); `ESTABLISHED,RELATED` por UID só replies loopback; apt transitivo/Playwright sem pin por pacote, Gemfile.lock sem checksums por gem, validação build amd64.
- **Próximo:** **P13** — eval real com LLM (provider fixo OpenCode Go DeepSeek V4.1 Flash Max; sem teto USD; orçamento dinâmico/estimador 1B tokens totais, 100M/3h task, 50M/2h deep-dive; smoke 3 labs locais Juice Shop/DVWA/WebGoat; matriz old/new×seeds×labs; auditoria zero-limite/runbook AUVP sem campanha real). Nenhuma campanha/tarefa real AUVP/terceiros iniciada.


## Estado atual (2026-12-26 — Lote 5 concluído: P13 em produção)
- **Produção `/opt/artex`:** imagem `ghcr.io/north-code-ltda/artex-global:sha-d2daa1dec9de` (anterior P12 `sha-0d05de9217e9`), 4,46 GB, SBOM `version=sha-d2daa1dec9de` 694 componentes; backup/rollback `/opt/artex/backups/20261226T225428Z` (`./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T225428Z`). Containers artex+sandbox na imagem nova; postgres/`artex_pgdata` preservados (healthy); `/api/health`=`sha-d2daa1dec9de`; `/` 200; rotas protegidas 401; AppArmor `artex-p11-sandbox (enforce)`, `MaskedPaths=[]`, CapDrop ALL; sockets 0600; logs limpos.
- **P13 entregue (commits `332c6b5`, `50f0b4c`, `cf9cc10`, `43e6838`, `d2daa1d`; QA PASS + reviewer APPROVE final; docs em `docs/tasks/p13-eval-real-llm/`):** orçamento opcional/tudo-zero=ilimitado; estimador dinâmico `GET /api/budget/estimates` + `budget_estimates` em `/api/capabilities` (telemetria `llm_usage` com cache no prompt, P50/P90, erros propagados, provider dinâmico, fórmula 32768/3072, multiplicador só em tokens, presets generosos/calibração 1B·100M/3h·referência deep-dive 50M/2h sem USD/pricing); UI campanhas/capabilities 6 locales (sem defaults 3600/1M/estagnação default on, preset P13); auditoria zero-limite (verifier sem clamp 8/300 + migração por eixo/flag fresh; goals sem 8 turnos; run_seconds default 0 + migração; deep-dive paralelo sem cap 1 ativo; `testTempDir`; checklist/limites/alternativas em `AUDIT_ZERO_LIMIT.md`); harness LLM real local/privado com `--confirm-disposable`/restauração e `build_legacy_config.py` endurecido; smoke real (novo 37,4M tokens/16 findings reais/1 dup/0 FP; legado 30,5M/21 reais/0 dup/DVWA 6/6 verificados); correção real `MissingSessionID` (session id sempre em ChatAgent/MainAgent), run_seconds em planner/mainagent/chat, `testLLM` profile_id completo, atribuição `llmrec.WithWorker/WithTaskID` em conversas; runbook AUVP pré-voo (`RUNBOOK_AUVP.md`).
- **DB produção P13:** `p13_zero_limit_defaults_v1=true`, `p13_verifier_zero_limit_v1=true`, `prompts_p9_rewrite_v1=true`, `campaign_enabled=true`; agentes builtin/verifier/reporter/retester `max_turns=0/run_seconds=0`; default `agents.run_seconds=0`; prompts 23; provider perfil 1 OpenCode Go — DeepSeek V4.1 Flash (Max) intacto; `tasks=0/findings=0`; 1 campanha pré-existente id=1 "AUVP BugPay — Campanha 2026-12" de 2026-12-24 sem tarefas (não criada pelo P13); nenhuma campanha real/AUVP/terceiros iniciada. Limitações P13 em `SUMMARY/EVAL_RESULTS/REVIEW` (matriz inicial 1 seed/480s, 50M referência, custo USD externo, verificação do smoke novo 0 por bug corrigido).
