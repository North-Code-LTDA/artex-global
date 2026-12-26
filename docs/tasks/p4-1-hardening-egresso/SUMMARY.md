# SUMMARY — P4.1/P1.3: Hardening de egresso isolado e broker de tokens

Status: **concluído, validado (QA independente PASS + reviewer APPROVE) e deployado**
em `/opt/artex` em 2026-12-26 (branch `feat/p0-fundacao-campanha`; commit de código
`04c4b76` + ajustes test-only `cf2b2c3`/`65b2621`; imagem
`ghcr.io/north-code-ltda/artex-global:sha-65b2621dfa58`; backup
`/opt/artex/backups/20261226T030914Z`; imagem anterior `sha-07313e57c30e`).

## Entregue
- **Sidecar de execução isolado (`sandbox`)**:
  - Novo serviço `sandbox` no `docker-compose.yml` usando a mesma imagem, somente na rede
    `sandbox_net` (`internal: true`), sem segredos/DB/LLM no ambiente, `cap_drop: ALL` +
    `CHOWN, DAC_OVERRIDE, FOWNER, KILL, NET_ADMIN, SETGID, SETUID`,
    `no-new-privileges`, `pids_limit: 512`; tmpfs `noexec,nosuid,nodev` ocultando
    `/opt/artex-tools/bin` e `/opt/sqlmap`; mounts apenas de `data/tasks`, `data/sessions`
    e `run/sandbox`.
  - Runner `artex sandbox-runner` (Unix socket 0600 em `/run/artex-sandbox/runner.sock`):
    consome grant one-shot 0600, aloca UID único por run e GID por tarefa/sessão,
    executa `bash` com `umask 0007` e credencial não-root, `HOME/TMPDIR/TMP/TEMP` em
    `/tmp/artex-run-<runID>` (root:taskGID `0770+setgid+sticky`), comando em `cmd.sh`
    (criado com `O_EXCL|O_NOFOLLOW` + `fchown`/`fchmod` via fd, 0400 do UID do run; não
    aparece no `/proc/cmdline`), mata grupo/UID ao fim/timeout/cancel, limpa resíduos
    `/tmp/artex-run-*`/CA antigos e grants stale no boot, e aplica `iptables` (cadeia
    `ARTEX_SANDBOX` em OUTPUT): root RETURN; UID do run só acessa TCP 127.0.0.1 nas
    portas loopback do próprio proxy/API; catch-all REJECT (inclusive rede interna/
    loopback alheio); remoção em loop até `Bad rule`/4 tentativas por porta.
  - Workspace por tarefa/sessão: `isolationRoot` recebe GID da tarefa, dirs
    `0770+setgid`, arquivos `0660` (exec preservado), bits de outros zerados; servidor
    tranca `data/tasks`/`data/sessions` no boot (`secureSandboxWorkRoots`: raiz `0711`,
    filhos diretos `0700` root); `ensureRunDir`/sessões/uploads `0700`/`0600` com
    `O_NOFOLLOW`. `prepareWorkDir` usa fd com `O_NOFOLLOW` + `fstat`/`fchown`/`fchmod`
    (sem Chmod/Lchown por caminho).
  - Forwarders loopback por run: proxy HTTP/CONNECT (injeta `Proxy-Authorization` via
    socket Unix 0600 do egress proxy; remove hop-by-hop) e fachada da API de toolchain
    (somente `/api/toolchain/{authorize,exec,ingest}`, injeta `X-ARTEX-Tool-Token`;
    timeout 330s para exec). Credenciais nunca entram no env/argv do filho.
- **Broker de credenciais (P1.3)**:
  - `egress.Proxy`: `IssueToken(taskID, ttl)`/`RevokeToken`/`ForgetTask` (revoga todos os
    grants da task), expiração, listener Unix 0600 opcional (`ProxyConfig.UnixSocket`).
  - `server/sandbox.go`: grant JSON 0600 por run (task/intent/proxy token/tool token/CA/
    expiração), tokens emitidos/revogados por run, timeout 10m, kill switch, contexto
    limitado; `sanitizeSandboxEnv` whitelist; `p4_flags.go` TTL + revogação de wrapper
    token; `toolchainEnv` sem token; `toolchainAuthorize` sem `proxy_url`/token.
- **Ferramentas de agente em bounty**:
  - `prepareBaseToolsForMode` substitui `Bash`/`WebFetch` pelos tools sandboxed (schema
    Bash sem `run_in_background`; rejeita background), remove `shell_*`; worker/planner/
    mainagent/chat usam `EnableWebFetch=false`, `DisableBackgroundTasks` e `BashEnv` sem
    proxy/token; web_search/MCP/browser/Playwright hard-blocked em bounty (o toggle
    legado `bounty_nonproxy_tools_enabled` permanece na API/UI mas não reabilita) e
    `checkEgress` bloqueia nomes MCP/browser/Playwright.
  - Custom tools em bounty: `command`/`script` via sidecar (script com stdin JSON/env
    `TOOL_*`); `http` via proxy pinado sem fallback direto; WebFetch sandboxed via
    `agentBountyFetch` (GET, limite 2MB, HTML→texto + extract básico, sem retry direto).
  - `TestConnection` do provider usa apenas tool `Sleep` (sem DefaultTools/shell).
  - File tools `Read`/`Write`/`Edit`/`LS` substituídos por `confinedFileTool` usando
    `os.Root` no **anchor confiável** task/sessão (`workspaceAnchor`: deriva
    `data/tasks/<taskID>` ou `data/sessions/<sessionID>` e o prefixo `wsRel`; valida
    `Lstat` do anchor e do pai `tasks/sessions` como diretórios reais não-symlink, pai
    sem escrita group/other) — WorkingDir trocado por symlink não escapa do anchor.
    `MultiEdit`/`Glob`/`Grep` removidos em bounty. `Read`/`Edit` limitados a 8 MiB
    (leitura com `O_NONBLOCK` + `Fstat` regular + `LimitReader`; Edit estima o tamanho
    resultante em int64 antes de alocar, rejeita `old_string` vazio/resultado >8 MiB;
    Write/Edit usam `writeConfinedRegular` com `O_NONBLOCK` + checagem de regular antes
    de truncar); FIFO/socket/dispositivo rejeitados sem bloquear em Read/Write/Edit/LS
    (`LS` abre com `O_RDONLY|O_NONBLOCK` antes de checar diretório).
- **Toolchain server-side e templates**:
  - Wrapper `artex-bounty-tool` não executa binários localmente: chama
    `/api/toolchain/exec` via broker loopback (`ARTEX_TOOL_API_URL`, header de token só
    via runner), timeout payload+30s; `parse_ffuf` lê JSON do stdout; `urlsplit` do ffuf
    com `ValueError` tratado; exceções inesperadas viram JSON sem traceback.
  - `server/toolchain_exec.go`: endpoint autenticado por token de wrapper, revalida
    campanha/task bounty, flags toolchain/active, kill switch, escopo/exclusões,
    allowlist passiva, wordlist (`basename`+realpath sob dir pinado), templates, params;
    monta argv fixo sem shell, env mínimo sem segredos do servidor, proxy token efêmero
    para HTTP/ativos com scrub no stdout/stderr, timeout/process-group kill; passivas/DNS
    sem proxy só com allowlist; ffuf outfile lido no servidor; nunca cria findings.
  - `normalizeToolchainHost`/`validateHostnameOrIP`/`parseToolchainHTTPURL` validam hosts
    estritamente: hostname RFC1123 (labels 1–63, sem `_`, `:`, portas, `..`, hífen nas
    pontas, ponto final único normalizado) ou IPv4/IPv6 válido `[]`; rejeitam
    newline/CR/espaço/opções/múltiplos hosts/URL com credenciais; host normalizado usado
    no escopo de authorize/exec (FQDN com ponto final aceito e normalizado).
  - Templates `nuclei` v10.5.4 embutidos via estágio Docker verificado por SHA-256
    (`403b5f3f...`), 14633 YAML no `/opt/nuclei-templates`.
  - Scanner de binários brutos revisado: substituições só bloqueiam menção em posição de
    comando; xargs só mention-check sem comando explícito; interpretadores/awk exigem
    construct de execução + menção; shell stdin não bloqueia menção em dados; mantém
    bloqueio de caminho raw, token, substituições executadas e invocações inline
    suspeitas.
- **Deploy**:
  - `Dockerfile`: `iptables` + estágio/cópia de templates pinados; imagem única para
    artex/sandbox.
  - `scripts/deploy-prod.sh`: `prepare_runtime_dirs` (`run/sandbox/grants` 0700,
    `data/tasks`, `data/sessions`), `sync_compose` validado por `docker compose config`,
    `up -d --remove-orphans --no-deps artex [sandbox]` (postgres não é recriado), smoke
    verifica health, container do sandbox, sockets `runner.sock`/`egress-proxy.sock`
    modo 600 e logs sem panic/fatal/init failed; rollback restaura compose/override do
    backup e sobe `sandbox` quando presente.
- **Testes**:
  - Unitários/integração novos em `egress`, `sandbox` (inclui integração real com caps
    exatas/tmpfs/`--network none`), `agent`, `server` (P41/P4/P5) e Python wrapper
    (14 testes); fixtures de servidor estabilizados com `testTempDir` (retry de cleanup)
    e cancelamento de verificação `queued/running` no `markVerified` do P5.
- **Documentação**: `docs/tasks/p4-1-hardening-egresso/{SPEC,PLAN,TEST_REPORT,SUMMARY,REVIEW}.md`.

## Validação final
- **QA independente**: r1 `fb487b7` FAIL → correções → r2 `5e8affe` PASS → correções de
  revisão → `7330c24` PASS → `252e4e7`/`04c4b76` PASS final; delta final em `65b2621`
  **PASS** (imagem `sha-65b2621dfa58`, smoke real do `sandbox-runner` com caps exatas).
  Ver `TEST_REPORT.md`.
- **Reviewer**: r1 `fb487b7` REQUEST_CHANGES → r2 REQUEST_CHANGES → r3 `7330c24`
  REQUEST_CHANGES → r4 `252e4e7` REQUEST_CHANGES (LS FIFO) → r5 `04c4b76` **APPROVE**;
  delta test-only/docs `65b2621`/`2b000b3` **APPROVE**. Ver `REVIEW.md`.
- Suítes finais: `go build ./... && go vet ./...` OK; `go test ./db` 169.0s,
  `./evidence` 31.9s, `./agent` 25.3s, `./config ./report ./notify ./traffic ./egress
  ./guard ./intercept ./sandbox` todos ok; `./server` **ok 243.9s** em DB fresco
  `p41v6_server`; `python3 scripts/toolchain/test_artex_bounty_tool.py` 14/14; integração
  real do sidecar PASS; `docker compose config -q` e `bash -n scripts/deploy-prod.sh` OK;
  frontend (sem mudanças no bloco) `tsc`/biome/vitest 32/i18n 3510/6/build 32 rotas/CJK 0.

## Deploy incremental em `/opt/artex` (2026-12-26)
- Comando: `./scripts/deploy-prod.sh deploy sha-65b2621dfa58`.
- Backup: `/opt/artex/backups/20261226T030914Z` (dump PostgreSQL, `data.tar.gz`,
  `skills.tar.gz`, compose/override, `.env` 600, `previous-image.txt =
  ghcr.io/north-code-ltda/artex-global:sha-07313e57c30e`, `SHA256SUMS`).
- Imagem: `ghcr.io/north-code-ltda/artex-global:sha-65b2621dfa58`, construída de HEAD
  limpo `2b000b38344f` (commit de docs/testes sobre `65b2621`; código de produção igual
  ao aprovado `04c4b76`), `vcs.modified=false`, `-X main.version=sha-65b2621dfa58`,
  `/app/artex` sha256 `287f4f5a85f3...` = host; 14633 YAML; iptables presente.
- Smoke pós-deploy:
  - `/api/health` = `{"ok":true,"service":"artex","version":"sha-65b2621dfa58"}`; `/`
    200; `/api/settings`, `/api/tasks`, `/api/submissions`, `/api/campaigns` sem auth 401.
  - `artex-artex-1` e `artex-sandbox-1` running na imagem nova; `artex-postgres-1`
    preservado (healthy, 2 dias, sem recreate); `artex_pgdata` intacto.
  - `artex-sandbox-1` somente na rede `artex_sandbox_net` (`internal=true`, 2
    containers); `cap_drop=[ALL]`, caps exatas `CHOWN/DAC_OVERRIDE/FOWNER/KILL/
    NET_ADMIN/SETGID/SETUID`, `no-new-privileges=true`, `pids_limit=512`, tmpfs
    `noexec,nosuid,nodev` em `/opt/artex-tools/bin` e `/opt/sqlmap`, mounts só
    `run/sandbox`, `data/tasks`, `data/sessions` (+ volume anônimo `/app/data` da imagem,
    vazio).
  - Sockets `runner.sock`/`egress-proxy.sock` modo `600` root; `run/sandbox` e `grants`
    `700`; `data/tasks`/`data/sessions` `711` root (filhos diretos `0700` no boot).
  - Logs sem panic/fatal/init failed; sandbox log `listening on /run/artex-sandbox/runner.sock`;
    DB preservado: `agent_prompts=12`, `campaign_enabled=true`, `findings=0` (nenhuma
    campanha real iniciada), tabelas P5 presentes.
- Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T030914Z`
  (restaura compose/override/tag `sha-07313e57c30e`, sobe `artex` e remove `sandbox`
  órfão via `--remove-orphans`; validado em teste nas rodadas anteriores).

## Limitações / residuais (aceitos e registrados)
- Modos legado pentest/chat e agentes fora de tarefa bounty continuam com execução local
  por design; `POST /api/tools/custom/test` (admin autenticado, sem contexto de
  tarefa/política) continua execução local para dry-run de ferramentas custom; não é
  alcançável por agentes bounty.
- File tools em bounty: confinamento é por **task/sessão** (anchor), não por `i<n>`
  individual; symlink dentro do anchor para outra área da mesma task/sessão é permitido
  (mesmo GID/workspace). Escapes para `/`, outra task, `/app/data`, `/proc` bloqueados.
- `prepareWorkDir` usa `WalkDir` por caminho para descendentes: TOCTOU teórico de
  symlink intermediário em corrida da mesma tarefa (componente final protegido por
  `O_NOFOLLOW`+fd).
- `workspaceAnchor` localiza o último segmento `tasks`/`sessions` do caminho; layout
  atual do servidor garante; registrar para mudanças futuras de layout.
- Sidecar compartilha kernel/PID namespace; argv de processos filhos lançados pelo
  comando do agente (fora do bash via `cmd.sh`) ainda é visível via `/proc` a outras
  tarefas (sem tokens do broker); `/tmp` global compartilhado com umask 0007 (arquivo
  `0660` do GID da tarefa); `runTmp` sticky/setgid; sem `mem_limit`/`cpus` explícitos
  (apenas `pids_limit`); pools UID/GID em memória (30k runs/20k tasks por processo) e
  GID por tarefa mantido até restart.
- Scanner pré-tool é defesa em profundidade; binários raw ausentes no sidecar e egresso
  proxy-only, mas código arbitrário pode usar o proxy local do próprio run (dentro da
  política/escopo/rate/guard).
- DNS ativo `dnsx` roda no servidor confiável com escopo/allowlist/rate fixo no argv
  (sem contabilização por consulta); passivas dependem de allowlist explícita; IPv6
  depende da rede Docker interna sem rota (iptables IPv6 best-effort).
- P5 residuais permanecem registrados no `LOTE_PROGRAM` (não tocados neste bloco):
  bundles sem GC, auto-bind `LIMIT 2000`, identificador de conta de teste em metadado,
  redaction regex, telas secundárias pt-BR parciais, `{{.DraftNotice}}` deprecated,
  `ReportTab` corrida visual mínima.
- Imagem `sha-65b2621dfa58` tem `vcs.revision=2b000b3` (commit docs-only sobre o código
  validado `65b2621`/`04c4b76`); versão de runtime = `sha-65b2621dfa58`.
- **Gate de campanha real:** nenhuma campanha/tarefa real contra alvos AUVP/terceiros
  foi iniciada. Escopo/autorização formais em `/srv/work/bugbounty/<programa>/<campanha>/`
  e aprovação humana continuam obrigatórios; MCP/browser/Playwright/`web_search` seguem
  desabilitados em bounty até roteamento proxy pinado testado.

## Próximo
- Lote 3: **P6** (ponte OpenCode/API/MCP + avaliação/feedback + config-as-code +
  pt-BR restante) e depois **P7** (camada red team). Programação em
  `docs/tasks/LOTE_PROGRAM.md`.
