# SUMMARY — P4.1/P1.3: Hardening de egresso isolado e broker de tokens

Status: implementado e aguardando QA independente/reviewer antes do deploy incremental em
`/opt/artex` (branch `feat/p0-fundacao-campanha`).

## Entregue
- **Sidecar de execução isolado (`sandbox`)**:
  - Novo serviço `sandbox` no `docker-compose.yml` usando a mesma imagem, somente na rede
    `sandbox_net` (`internal: true`), sem segredos/DB/LLM no ambiente, `cap_drop: ALL` +
    `CHOWN, DAC_OVERRIDE, FOWNER, KILL, NET_ADMIN, SETGID, SETUID`,
    `no-new-privileges`, `pids_limit: 512`; tmpfs ocultando `/opt/artex-tools/bin` e
    `/opt/sqlmap`; mounts apenas de `data/tasks`, `data/sessions` e `run/sandbox`.
  - Runner `artex sandbox-runner` (Unix socket 0600 em `/run/artex-sandbox/runner.sock`):
    consome grant one-shot 0600, aloca UID único por run e GID por tarefa/sessão,
    executa `bash -c` com `umask 0002` e credencial não-root, mata grupo/UID ao
    fim/timeout/cancel, e aplica `iptables` (cadeia `ARTEX_SANDBOX` em OUTPUT): root
    (runner) RETURN; UID do run só acessa TCP 127.0.0.1 nas portas loopback do próprio
    proxy/API; catch-all REJECT para todo o resto (inclusive rede interna/loopback alheio).
  - Workspace por tarefa/sessão: `isolationRoot` recebe GID da tarefa, dirs `0770`+setgid,
    arquivos `0660` (exec preservado), bits de outros zerados; servidor tranca
    `data/tasks` e `data/sessions` no boot (`0711` raiz, filhos diretos `0700` root);
    `ensureRunDir`/sessões criados `0700`. Impede leitura cruzada entre tarefas e
    permite runs concorrentes da mesma tarefa.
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
  - Templates `nuclei` v10.5.4 embutidos via estágio Docker verificado por SHA-256
    (`403b5f3f...`), 14633 YAML no `/opt/nuclei-templates`.
  - Scanner de binários brutos revisado: substituições só bloqueiam menção em posição de
    comando; xargs só mention-check sem comando explícito; interpretadores/awk exigem
    construct de execução + menção; shell stdin não bloqueia menção em dados; mantém
    bloqueio de caminho raw, token, substituições executadas e invocações inline
    suspeitas.
- **Deploy**:
  - `Dockerfile`: `iptables` + estágio/ cópia de templates pinados; imagem única para
    artex/sandbox.
  - `scripts/deploy-prod.sh`: `prepare_runtime_dirs` (run/sandbox/grants 0700,
    data/tasks, data/sessions), `sync_compose` validado por `docker compose config`,
    `up -d --remove-orphans --no-deps artex [sandbox]` (postgres não é recriado), smoke
    verifica health, container do sandbox, socket `runner.sock`/`egress-proxy.sock`
    modo 600 e logs sem panic/fatal; rollback restaura compose/override do backup e
    remove sandbox órfão.
- **Documentação**: `docs/tasks/p4-1-hardening-egresso/{SPEC,PLAN,TEST_REPORT,SUMMARY,REVIEW}.md`.

## Limitações / residuais
- Modos legado pentest/chat e agentes fora de tarefa bounty continuam com execução local
  por design (não há política de campanha/proxy pinado nesses contextos).
- `POST /api/tools/custom/test` (admin autenticado, sem contexto de tarefa/política)
  continua execução local para dry-run de ferramentas custom; não é alcançável por
  agentes. Documentado como residual/gate de escopo.
- Sidecar compartilha o kernel do host (containers com capabilities mínimas, sem socket
  Docker, sem segredos); IPv6 depende da rede Docker interna não ter rota IPv6 (padrão);
  `iptables` IPv6 é best-effort.
- Scanner pré-tool é defesa em profundidade; binários raw não existem no sandbox e o
  egresso é proxy-only, mas código arbitrário pode usar o proxy local do próprio run
  (dentro da política/escopo/rate/guard).
- DNS ativo `dnsx` roda no servidor confiável com escopo/allowlist e rate fixo no argv
  (sem contabilização por consulta); passivas dependem de allowlist explícita.
- Mapa GID por tarefa é mantido até o sidecar reiniciar (limite 20k tarefas por
  processo); UID único por run 30k concorrentes.
- P5 residuais permanecem registrados no LOTE_PROGRAM (não tocados neste bloco).
- Nenhuma campanha/tarefa real contra alvos AUVP foi iniciada; escopo/autorização
  continuam necessários em `/srv/work/bugbounty/`.

## Deploy
- Pendente de QA/reviewer. Imagem/tag, backup, rollback e smoke serão registrados aqui
  após o deploy incremental em `/opt/artex`.
