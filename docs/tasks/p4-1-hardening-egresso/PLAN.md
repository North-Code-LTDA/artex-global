# PLAN — P4.1/P1.3

## Componentes
1. **egress/proxy**: `ProxyConfig.UnixSocket` (listener Unix 0600, cleanup), store de
   tokens `tokenGrants{taskID, expires}` com `IssueToken`/`RevokeToken`/`ForgetTask`
   revogando todos os grants da task; `authenticate` checa expiração; mantém
   `TaskProxyURL` legado para compatibilidade/testes.
2. **sandbox package**:
   - `types.go`: Grant/ExecRequest/ExecResult/ErrorResponse.
   - `client.go`: cliente HTTP sobre Unix socket com fail-closed e resposta limitada.
   - `runner.go`: listener Unix 0600, consumo one-shot de grant 0600 (dono root, sem
     symlink, expiração), UID único por run (20000+) + GID por tarefa (30000+),
     `buildChildEnv` (whitelist não-secreta; proxy/CA reconstruídos), `runCommand` com
     `Credential` não-root (UID do run + GID da tarefa), `Setpgid`, `umask 0002`,
     timeout/cancel kill do grupo + `killUID` (fecha fuga setsid/double-fork), workspace
     por tarefa/sessão (`isolationRoot`) com grupo da tarefa, `0770`+setgid em dirs,
     `0660`/exec em arquivos, bits de outros zerados, sem seguir symlinks; servidor
     tranca workspaces legados (`0700`) no boot; CA por run em `/tmp` root 0644, grant
     removido no consumo.
   - `iptables.go`: cadeia `ARTEX_SANDBOX` em OUTPUT (uid 0 RETURN; ACCEPT por run limitado
     a 127.0.0.1:proxy/api; REJECT catch-all não-root), IPv6 best-effort, cleanup.
   - `forwarders.go`: proxy local por run (aceita sem auth só no loopback do UID; injeta
     Proxy-Authorization via socket Unix do egress; suporta HTTP e CONNECT/túnel;
     remove hop-by-hop) e fachada da API de toolchain por run (só POST
     `/api/toolchain/{authorize,exec,ingest}`, injeta `X-ARTEX-Tool-Token`; timeout 330s
     para exec).
3. **Servidor**:
   - `server/sandbox.go`: runtime config via env/default `/run/artex-sandbox`, limpeza de
     grants stale, `writeSandboxGrant` 0600 atômico, `sandboxExecHook` (valida bounty,
     kill switch, timeout cap 10m, emite proxy/tool token, TTL, grava grant, chama
     runner, revoga tokens/remove grant, sanitiza env), `formatSandboxToolResult`,
     `sanitizeSandboxEnv`.
   - `server/egress_broker.go`: base URL sem credencial, `issueEgressProxyCredential`
     (retorna URL com token + cleanup), `bountyProxyClient` (Transport Proxy fixo + CA,
     sem fallback), `agentBountyFetch` (GET com limite 2MB, HTML→texto + extract básico),
     `bountyHTTPRequest` (custom HTTP).
   - `server/toolchain_exec.go`: endpoint `/api/toolchain/exec` com validação completa,
     argv fixo por ferramenta, env mínimo (sem segredos do servidor), credencial de proxy
     efêmera, scrub do token do output, ffuf outfile server-side, timeout/process group
     kill; `toolchainEnv` sem token; authorize sem `proxy_url`.
   - `server/server.go`: inicializa Unix socket/egress broker, client sidecar, hooks
     globais `agent.SandboxExec`/`SandboxFetch`; rota exec; `p4_flags.go` TTL/revogação de
     wrapper token; `assembly.go` omite `shell_*` em bounty; `egress_guard.go` bloqueia
     MCP/browser/Playwright; `customtool.go` roteia command/script/http em bounty.
4. **Agentes**:
   - `agent/sandbox.go`: hooks, `RequiresSandbox` (bounty), filtro de env, tools
     `sandboxBashTool`/`sandboxWebFetchTool` (sem background; schema sem
     run_in_background; fail-closed sem hook), `prepareBaseToolsForMode` (substitui
     Bash/WebFetch, remove shell_*), `plannerBashEnv` (nil em sandbox).
   - worker/planner/mainagent/chat: base preparada antes de `AugmentTools`; `BashEnv`
     sem proxy/token em bounty; `EnableWebFetch=false`; `DisableBackgroundTasks` em
     sandbox; `toolchainEnv` token separado/removido.
   - `customtool.go`: command/script via sidecar; http via proxy pinado.
5. **Scanner/toolchain**:
   - `server/toolchain_guard.go`: substituições `$()`/backtick só bloqueiam menção em
     posição de comando; xargs só mention-check sem comando explícito; interpretadores e
     awk bloqueiam apenas com construct de execução + menção; shell stdin não bloqueia
     menção em dados; mantém bloqueio de caminho raw, token, substituições executadas e
     invocações inline suspeitas.
   - wrapper Python: API via `ARTEX_TOOL_API_URL` loopback (ou `PROD_API_URL` de teste),
     token header opcional (broker injeta), `api_exec` com timeout do payload+30, sem
     subprocess local; `parse_ffuf` lê JSON do stdout; `urlsplit` do ffuf com tratamento
     de `ValueError`; exceções inesperadas viram JSON sem traceback; testes Python
     reescritos para mock da API.
   - templates nuclei: `scripts/toolchain/install-nuclei-templates.sh` baixa
     `codeload.../v10.5.4`, verifica SHA-256
     `403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2`, extrai para
     `/opt/nuclei-templates` em stage Docker; valida >1000 YAML.
6. **Infra/deploy**:
   - `Dockerfile`: stage nuclei-templates; instala `iptables` no runtime; copia templates.
   - `docker-compose.yml`: rede `sandbox_net` interna; serviço `sandbox` (entrypoint
     `/app/artex sandbox-runner`, tmpfs ocultando bins/sqlmap, cap_drop ALL + CHOWN
     DAC_OVERRIDE FOWNER KILL NET_ADMIN SETGID SETUID, no-new-privileges, pids_limit,
     mounts run/sandbox,
     data/tasks, data/sessions); artex env `ARTEX_SANDBOX_*`, mount run, networks e
     depends_on sandbox.
   - `deploy-prod.sh`: `prepare_runtime_dirs`, `sync_compose` (valida `docker compose
     config`), deploy com `up -d --remove-orphans`, smoke do sidecar (container running,
     socket 0600, logs sem erro), rollback restaura compose/override do backup e remove
     órfãos.
   - `cmd/artex/main.go`: subcomando `sandbox-runner` com flags de socket/grants/egress/
     API/work roots.
7. **Testes**:
   - Go: egress proxy tokens/Unix socket; sandbox forwarders/client/grant/integration
     (flag `ARTEX_SANDBOX_INTEGRATION=1`, CAP_NET_ADMIN); agent tools/prepare/env;
     server broker grants/revogação/fail-closed/hard-block; toolchain exec validações/
     scrub/ffuf/nuclei/passive/dns; fetch pinado; suites completas DBs frescos.
   - Python: 14 testes do wrapper (mock authorize/exec/ingest, erros/timeout, ffuf URL
     malformada, payloads, loopback API URL).
   - Validação manual/descartável: imagem de teste com `iptables` + binário de teste em
     container `--cap-add NET_ADMIN --network none`; depois build da imagem final e
     execução do teste de integração com as mesmas caps/segurança do compose; deploy
     incremental com smoke/rollback documentado.
8. **Documentação**: SPEC/PLAN/SUMMARY/TEST_REPORT/REVIEW; atualizar LOTE_PROGRAM com
   evidências, dívidas/gates restantes e próximo épico.

## Ordem de execução
1. Proxy tokens/Unix socket → 2. pacote sandbox → 3. hooks agente → 4. broker servidor +
toolchain exec/wrapper → 5. compose/deploy/Dockerfile → 6. testes unitários e integração
real → 7. suítes completas e frontend → 8. commit → QA independente + reviewer → correções
→ 9. build/deploy incremental `/opt/artex` com backup/smoke → 10. resumo e registro.
