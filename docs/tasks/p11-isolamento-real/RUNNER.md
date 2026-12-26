# P11 full — Opção A: runner rootless por run no sandbox sidecar

**Data:** 2026-12-26 (UTC)  
**Repo:** `/srv/work/dev/artex` — branch `feat/p0-fundacao-campanha`, base `2e47a43`  
**Escopo:** implementação no workspace de dev, sem commit/push, sem tocar `/opt/artex` ou containers de produção.

## Resultado

**PASS** na integração real em container descartável (`TestRunnerIsolationIntegration`, 37,55s) com o binário de teste estático rodando sob o perfil AppArmor `artex-p11-sandbox`, `seccomp=unconfined`, `systempaths=unconfined`, `--network none`, `--pids-limit 512`, `no-new-privileges` e apenas as capabilities do sidecar (`CHOWN, DAC_OVERRIDE, FOWNER, KILL, NET_ADMIN, SETGID, SETUID`).

Cobertura validada no container (imagem `ghcr.io/north-code-ltda/artex-global:sha-87d987ac77de`):

- namespaces `user/pid/mnt/ipc/uts` por run com `uid_map`/`gid_map` `0 <outer_uid/gid> 1`, `setgroups=deny`, hostname UTS `artex-<12hex>` distinto por run;
- rootfs privado em tmpfs + `pivot_root`: `/workspace` = bind exato do `WorkingDir`; `/app`, `/app/data/tasks` e `/run/artex-sandbox` ausentes; `/opt/artex-tools/bin` e `/opt/sqlmap` mascarados por tmpfs `noexec/nosuid/nodev` (0 entradas); `/tmp`, `/run`, `/dev`, `/dev/shm`, `/proc` privados; `/bin,/sbin,/lib,/lib64` replicados de `/usr`; CA em `/tmp/artex-egress-ca.pem` modo 0400;
- `NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters=1`, `CapInh/CapPrm/CapEff/CapBnd/CapAmb=0`;
- seccomp allowlist x86_64 bloqueando 11 syscalls perigosas testadas (`unshare`, `mount`, `chroot`, `ptrace`, `setns`, `keyctl`, `bpf`, `perf_event_open`, `process_vm_readv`, `clone(CLONE_NEWNS)`, `socket(AF_PACKET)`) com `EPERM`; `clone3` retorna `ENOSYS`; `getpid` permitido;
- rede proxy-only: `curl` via proxy do run e API de ferramentas via forwarder loopback funcionam; bypasses negativos falham (socket Python, raw `AF_PACKET`, `curl --noproxy`, `/dev/tcp`, `nc`, symlink/cópia do `curl`, `1.1.1.1`, DNS); listener root em loopback recebeu 0 hits; porta proxy/API de sessão ativa inalcançável de outro outer UID; regras iptables por run removidas após cada exec/sessão;
- segredos: tokens ausentes de env, `/proc/self/environ`, argv, cmdline, saída e de `/proc/*/{environ,cmdline}` do host durante sessão ativa; grant 0600 consumido/removido; broker 0700 não listável;
- limites: `ulimit -n=1024`, `ulimit -u=256`, `core=0` observados no teste; `RLIMIT_FSIZE=512MiB` e `RLIMIT_CPU=timeout+5s` configurados no inner;
- Chromium/Playwright headless via proxy (`BROWSER_RESULT 200 proxy-ok:/browser`) e sessão stdio MCP-like via `/v1/session/start` + `/v1/session/attach` (JSON-RPC initialize + tools/call usando proxy, `proxy-ok:/mcp`), inclusive `_sandbox-bridge` com pipes reais;
- timeout de exec (1,2s) e de sessão sem attach (1,2s), escape `setsid`/double-fork e disconnect de sessão matam a árvore e limpam regras/runDir/processos;
- `Runner.Close` encerra sessão ativa, limpa regras/runDir/processos/grants e remove o socket;
- `go build ./...`, `go vet ./...`, `go test ./sandbox`, `apparmor_parser -Q` verdes; dispatch de `cmd/artex/main.go` validado (`_sandbox-bridge` sem args => rc 2; `_sandbox-launcher`/`_sandbox-inner` config inválida => rc 126/125).

## Arquitetura implementada

```
runner root (sidecar)
  └─ Credential{outerUID único, taskGID, Groups:[taskGID]}  (Setpgid, Pdeathsig=SIGKILL)
       exe _sandbox-launcher
         └─ clone(CLONE_NEWUSER|NEWPID|NEWNS|NEWIPC|NEWUTS), uid_map 0→outerUID, gid_map 0→taskGID, setgroups=deny
              exe _sandbox-inner (uid/gid 0 no userns = outer UID/GID no host)
                ├─ lê script/CA do runDir host antes do pivot
                ├─ monta rootfs tmpfs privado, binds RO, /workspace exato, tmpfs /tmp,/run,/dev,/dev/shm, proc privado
                ├─ pivot_root + umount(MNT_DETACH) oldroot
                ├─ RLIMITs, securebits 0x0f (NOROOT/NO_SETUID_FIXUP + locked), drop bounding caps/ambient, capset zero, no_new_privs
                ├─ instala BPF allowlist x86_64
                └─ unix.Exec(argv absoluto, env sanitizado)
```

- O runner root **não** cria namespaces diretamente: continua com o conjunto de capabilities do sidecar e apenas prepara UID/GID, forwarders, regras iptables, `runDir` e arquivos 0400.
- O `runDir` é `/tmp/artex-run-<runID>` no host do sidecar, modo 0700 owner `outerUID:taskGID`, contendo `ca.pem` e (em Exec) `cmd.sh`, ambos 0400. O filho não vê esse diretório: o `/tmp` do rootfs é um tmpfs privado e o `/tmp` do host não é bindado. O `cmd.sh` do host é copiado para `/tmp/cmd.sh` no rootfs com modo 0400 e o argv do filho só contém `/tmp/cmd.sh`.
- `WorkingDir` exato é bindado em `/workspace` (sem árvore pai); o filho faz `chdir("/workspace")`.
- `/usr`, `/etc`, `/opt`, `/var` (se existirem) e `/ms-playwright` são binds read-only (`MS_RDONLY|MS_NOSUID`); `/opt/artex-tools/bin` e `/opt/sqlmap` são cobertos por tmpfs `noexec,nosuid,nodev` quando existem.
  - **Racional `/etc` e `/var` RO:** o sidecar não recebe segredos de campanha/tokens (grant fica no diretório do broker 0700 e é consumido antes do spawn; o broker/egress socket em `/run/artex-sandbox` não entra no rootfs). `/etc`/`/var` entram somente leitura para bibliotecas, CA do sistema, locales e ferramentas; `/app`, `/app/data/tasks` e `/run/artex-sandbox` não são montados.
- O namespace de rede é compartilhado; o isolamento de saída continua por iptables `owner --uid-owner <outerUID>`: chain `ARTEX_SANDBOX` com `uid 0 RETURN`, `ACCEPT` por UID/dport apenas para proxy forwarder e API forwarder do run, e `REJECT` catch-all. O `ip6tables` já é configurado pelo `iptablesManager` existente com o mesmo layout (`uid 0 RETURN` + `REJECT` catch-all), cobrindo IPv6 sem regras por run (os forwarders são `127.0.0.1` IPv4; se `ip6tables` não estiver disponível, o container sem rota IPv6 permanece isolado pelo REJECT ausente + rede Docker).
- Credenciais nunca entram no `helperConfig`/`ARTEX_SANDBOX_CFG` nem no env do filho: `ProxyToken`/`ToolToken` ficam apenas em memória nos forwarders do runner; o forwarder de proxy injeta `Proxy-Authorization` no socket Unix do egress e o de API injeta `X-ARTEX-Tool-Token` server-side.
- `kill/cancel/timeout`: `killTree` mata o process group (`-pid`) + pid e `killUID(outerUID)` mata qualquer processo com o UID único do run (fecha escape `setsid`/double-fork); `waitUIDGone` aguarda processos vivos zerarem (ignora zumbis). O PID namespace faz o init (bash/processo da sessão) ser PID 1; com `Pdeathsig=SIGKILL` runner→launcher e launcher→inner. Não foi ativado `PR_SET_CHILD_SUBREAPER` nem cgroup por run (ver Limitações).
- Limites no inner: `RLIMIT_CORE=0`, `NOFILE=1024`, `FSIZE=512MiB`, `NPROC=256` (UID único por run ⇒ efetivamente por run), `CPU=timeout+5s`; `RLIMIT_AS` intencionalmente não é definido para não quebrar reservas de VA do Chromium/Playwright.

### Seccomp

- Allowlist x86_64 gerada de `/usr/include/x86_64-linux-gnu/asm/unistd_64.h` (`sandbox/seccomp_allowlist.go`, 324 syscalls). `runtime.GOARCH != "amd64"` falha no `NewRunner` e no `installSeccomp`.
- Default: `SECCOMP_RET_ERRNO|EPERM`. `arch` diferente de `AUDIT_ARCH_X86_64` mata o processo (`SECCOMP_RET_KILL_PROCESS`).
- Regras dedicadas antes da allowlist:
  - `clone3(435)` → `ENOSYS` (fallback glibc para `clone`);
  - `clone(56)` com qualquer bit `CLONE_NEW*` em `0x7e020000` (`NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET`) → `EPERM`; demais clones permitidos;
  - `socket(41)` com `AF_PACKET(17)` → `EPERM`; demais domínios permitidos.
- Excluídos da allowlist: `unshare, setns, mount, umount2, pivot_root, chroot, ptrace, process_vm_*, kcmp, bpf, perf_event_open, userfaultfd, io_uring_*, keyctl, add_key, request_key, kexec*, init_module, finit_module, delete_module, reboot, swap*, acct, settimeofday, clock_settime, clock_adjtime, adjtimex, sethostname, setdomainname, open_by_handle_at, name_to_handle_at, quotactl*, move_mount, open_tree, fsopen, fsconfig, fsmount, fspick, mount_setattr, seccomp` (além de `clone/clone3/socket` tratados acima).

## API adicionada

Tipos (`sandbox/types.go`):

```go
type SessionStartRequest struct {
    RunID      string   `json:"run_id"`
    Command    []string `json:"command"`
    WorkingDir string   `json:"working_dir"`
    TimeoutMS  int      `json:"timeout_ms"`
    Env        []string `json:"env,omitempty"`
}
type SessionStartResponse struct {
    SessionID string `json:"session_id"`
}
```

- `POST /v1/session/start`: valida request (sem campos de credencial, `DisallowUnknownFields`, corpo limitado 8MiB), consome grant 0600, resolve `WorkingDir`/`Command` (argv[0] absoluto via PATH fixo do filho ou `/workspace/<rel>`), prepara UID/GID/forwarders/iptables/runDir/CA/workspace, inicia o processo rootless com stdin/stdout em pipes e stderr em buffer limitado 64KiB, e retorna `{"session_id":"<32hex>"}`.
- `GET /v1/session/attach?id=<id>`: aceita **um único** attach (segundo attach recebe HTTP 409). Faz hijack da conexão Unix, responde exatamente `HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: artex-sandbox-session\r\n\r\n` e bombeia conn ↔ stdin/stdout. A sessão é encerrada e limpa quando: a conexão fecha/EOF, o processo morre/stdout fecha, o timeout expira, o runner fecha ou o cliente chama `Close`.
- Cliente (`sandbox/client.go`): `Client.StartSession(ctx, req) (SessionStartResponse, error)` e `Client.AttachSession(ctx, sessionID) (io.ReadWriteCloser, error)`. O `ctx` de `AttachSession` limita dial/handshake; após o 101 o deadline é limpo e o stream vive até Close/EOF.
- `sandbox.RunBridge(args []string) int` + subcomando `_sandbox-bridge --socket <sock> --session <id>`: anexa à sessão e copia stdin/stdout do processo helper (usado pelo servidor atrás de `mcp.NewStdioClient`). EOF no stdin do bridge fecha a conexão e mata/limpa a sessão.
- Dispatch no topo de `cmd/artex/main.go`: `sandbox.HandleHelperArgs(os.Args)` trata `_sandbox-launcher`, `_sandbox-inner`, `_sandbox-bridge` antes do parsing de flags. `sandbox/helper_test.go` tem `TestMain` com o mesmo dispatch para os testes de integração.

### Ciclo de vida de sessão (timeout/Close/disconnect)

- **Sem attach:** o timer de timeout (normalizado por `normalizeTimeout`: mínimo 1s, default 120s, máximo 2h+5min) é armado no start e encerra/limpa a sessão se ninguém anexar. O timeout é total a partir do start (não reinicia ao anexar).
- **Disconnect/EOF:** fechar a conexão de attach (ou EOF em qualquer direção, incl. stdin do bridge) dispara `requestTerminate`; o supervisor mata o process group + todos os processos do outer UID, aguarda o launcher (até 3s, com timeout extra), aguarda UID livre, remove regras iptables, fecha forwarders, remove runDir, libera o UID (se a remoção de regras teve sucesso; senão mantém reservado e loga WARN) e remove a sessão do mapa.
- **Processo morre:** `cmd.Wait` acorda o supervisor; se houver attach, dá até 500ms para drenar stdout, depois mata resíduos do UID, fecha a conexão (cliente vê EOF) e faz o mesmo cleanup. `Runner.Close` chama `requestTerminate` em todas as sessões, cancela execs ativos, aguarda `wg` (até 3s), mata UIDs restantes, fecha iptables e remove o socket.

## Arquivos alterados/criados (somente escopo autorizado)

- `sandbox/helper.go` (novo) — dispatch `HandleHelperArgs`, launcher, inner/rootfs/seccomp, `RunBridge`.
- `sandbox/seccomp_allowlist.go` (novo) — allowlist x86_64 gerada do header.
- `sandbox/rootless.go` (novo) — `preparedRun`, `prepareRun`/cleanup, start rootless, `resolveArgv`, `runRootlessExec`, `killTree`, `waitUIDGone`.
- `sandbox/session.go` (novo) — sessão, supervisor/finalize, handlers `/v1/session/*`, attach/pumps.
- `sandbox/helper_test.go` (novo) — `TestMain` com dispatch dos helpers.
- `sandbox/types.go` — `SessionStartRequest`/`SessionStartResponse`.
- `sandbox/client.go` — `StartSession`, `AttachSession` e conexão de stream.
- `sandbox/runner.go` — rotas de sessão, mapa de sessões, `Close` encerra sessões, `handleExec` na engine rootless, `buildChildEnv` adaptado (`HOME/TMPDIR/TMP/TEMP=/tmp`, CA `/tmp/artex-egress-ca.pem`, `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright` quando existe e aceito como chave não-secreta fornecida, `NODE_USE_ENV_PROXY`, tokens nunca incluídos).
- `sandbox/sandbox_test.go` — expectativas de env rootless e testes unitários de `resolveArgv`/validação de sessão.
- `sandbox/runner_integration_test.go` — integração rootless, seccomp, rede, browser, sessão MCP/attach/bridge, timeout/Close/cleanup.
- `sandbox/apparmor/artex-p11-sandbox` (novo) — perfil AppArmor do sidecar.
- `cmd/artex/main.go` — dispatch `sandbox.HandleHelperArgs(os.Args)` no topo de `main()`.
- `docs/tasks/p11-isolamento-real/RUNNER.md` — este documento.

Não foram editados `server/`, `agent/`, `egress/`, `web/`, `Dockerfile`, `docker-compose.yml`, `scripts/deploy-prod.sh`, `sandbox/prototype/*` nem docs fora deste arquivo.

## AppArmor (`sandbox/apparmor/artex-p11-sandbox`)

Perfil mínimo validado com `apparmor_parser -Q` e carga temporária (`apparmor_parser -r -W`) durante o teste no container descartável; **não está carregado permanentemente** no host (o deploy deverá carregá-lo):

- `capability sys_admin` — necessário empiricamente neste kernel (`apparmor_restrict_unprivileged_userns=1`) para permitir o `CLONE_NEWUSER` do launcher não-root; a capability **não** está no capability set do container (`--cap-drop ALL` + lista do sidecar).
- `capability setpcap` — necessário para o inner conseguir `PR_CAPBSET_DROP` (sem isso `CapBnd` permanecia com todos os bits).
- demais capabilities: `chown, dac_override, fowner, kill, net_admin, setgid, setuid`; regras `network, unix, signal, mount, umount, pivot_root, userns, file`; `#include <abstractions/base>`.
- denies: `/proc/sysrq-trigger rwklmx`, `/proc/kcore rwklmx`, `/sys/firmware/** rwlkm`, `/sys/kernel/security/** rwlkm`, `/sys/kernel/debug/** rwlkm`.

## Reprodução / evidências executadas

```bash
cd /srv/work/dev/artex
apparmor_parser -Q sandbox/apparmor/artex-p11-sandbox
apparmor_parser -r -W sandbox/apparmor/artex-p11-sandbox
CGO_ENABLED=0 go test -c ./sandbox -o /tmp/sandbox.test && chmod 0755 /tmp/sandbox.test
docker run --rm --name artex-p11-runner-test \
  --entrypoint /tmp/sandbox.test --cap-drop ALL \
  --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL \
  --cap-add NET_ADMIN --cap-add SETGID --cap-add SETUID \
  --security-opt no-new-privileges:true --security-opt seccomp=unconfined \
  --security-opt apparmor=artex-p11-sandbox --security-opt systempaths=unconfined \
  --network none --pids-limit 512 -e ARTEX_SANDBOX_INTEGRATION=1 \
  -v /tmp/sandbox.test:/tmp/sandbox.test:ro \
  ghcr.io/north-code-ltda/artex-global:sha-87d987ac77de \
  -test.run TestRunnerIsolationIntegration -test.v
# === RUN   TestRunnerIsolationIntegration
# --- PASS: TestRunnerIsolationIntegration (37.55s)

go build ./...      # rc 0
go vet ./...        # rc 0
go test ./sandbox   # ok github.com/Autumn-27/artex/sandbox 0.031s
```

- O teste exige o perfil `artex-p11-sandbox` previamente carregado no host do container e verifica dentro do filho `artex-p11-sandbox (enforce)`.
- Perfil e artefatos temporários (`artex-p11-sandbox`, `artex-p11-proto` carregado durante diagnóstico, `/tmp/sandbox.test`, logs) foram removidos ao final; nenhum container criado por esta tarefa (`artex-p11-runner-test`/`artex-p11-probe`) ficou. Containers de produção e o container pré-existente `artex-p11-pg` não foram tocados.

## Limitações e observações

- **Mudanças de deploy (fora deste escopo):** o sidecar em produção precisará do perfil `artex-p11-sandbox` carregado no host e aplicado no compose, além de `seccomp=unconfined` e `systempaths=unconfined` (ou ajuste equivalente de `maskedPaths`) para o `mount("proc")` dentro do userns. Sem isso o setup do inner falha fechado com erro explícito.
- **Root dentro do namespace:** o filho executa como UID/GID 0 dentro do userns (mapeado para o outer UID/GID único do run, sem capabilities). Ferramentas que testam `id -u == 0` verão 0, porém não há capabilities (`CapEff=0`), `NoNewPrivs=1` e o UID real no host é único por run.
- **`/etc` e `/var`:** binds read-only do sidecar; não contêm segredos de campanha, mas eventual endurecimento futuro pode substituí-los por rootfs template pinado.
- **Rede:** sem netns por run; rede compartilhada com bloqueio por `iptables` owner-match (IPv4) e `ip6tables` catch-all (IPv6). O proxy/API forwarders são loopback dentro do namespace de rede do sidecar.
- **Recursos:** sem cgroup por run e sem `RLIMIT_AS` (Chromium); `PR_SET_CHILD_SUBREAPER` não foi ativado — o PID namespace por run (init PID 1), o wait do launcher e `killUID`/`waitUIDGone` cobrem a terminação/limpeza testada; memória/CPU por run ficam para cgroup se necessário.
- **`/v1/exec`:** script continua em arquivo 0400 no runDir host e cópia 0400 em `/tmp/cmd.sh` no rootfs; argv do filho é `/bin/bash /tmp/cmd.sh` (nunca o corpo do comando). stdout/stderr combinados com limite de 16MiB e marcador de truncamento.
- **Sessões:** o attach é único; o timer de timeout vale desde o start e não é reiniciado pelo attach; stderr do processo é capturado em memória limitado a 64KiB e apenas erros de setup dos helpers (`artex-sandbox-inner:`/`artex-sandbox-launcher:`) são logados (trecho limitado), evitando vazar saída arbitrária do filho para logs. Disconnect/EOF mata a sessão; `Runner.Close` encerra todas e limpa.
- **Bridge:** `_sandbox-bridge` roda como processo helper root do servidor conectado ao socket 0600 do runner; apenas bombeia stdin/stdout.
- **Browser/Playwright:** validado Chromium headless real com `--no-sandbox --disable-dev-shm-usage` e proxy via forwarder; `NODE_PATH` não é incluído por padrão no env (o teste o exporta no script), enquanto `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright` é incluído quando o diretório existe e aceito como variável não-secreta fornecida. O `@playwright/mcp` real e `web_search` não foram exercitados aqui (o QA/servidor deve validar o fluxo MCP real usando `StartSession`/`AttachSession`/`RunBridge`).
- **Observabilidade:** `handleExec` preserva o comportamento de status HTTP/JSON existente; falhas de setup do inner retornam código de saída 125 do launcher e mensagem no stderr combinado.
- Sem commit/push nesta rodada.

## Atualização P11 full (integração servidor/raw_sockets/Playwright MCP real)

- **Modo sandbox para todos os engajamentos:** `agent.RequiresSandbox` passou a retornar
  `true` (bounty, pentest e redteam). Bash, custom command/script, WebFetch, HTTP custom
  tool, MCP stdio (sessão rootless) e browser/Playwright via MCP usam o mesmo isolamento;
  MCP HTTP/SSE usa o proxy pinado da tarefa; `web_search` usa o proxy controlado com
  allowlist do backend de busca. `interactive_shell` (PTY) e `background_tasks` ficaram
  indisponíveis no sandbox por run em todos os modos (capability profiles/UI reportam
  `unsupported_in_sandbox`; sem caminho de processo não confinado).
- **Raw sockets somente por opt-in explícito + escopo/RoE:** nova capability
  `raw_sockets` (default OFF; rejeitada em bounty) e campo `DirectCIDRs` no
  `ExecRequest`. `egress.DirectScopeCIDRs` resolve hosts/domínios do escopo no servidor,
  subtrai IPs/CIDRs/hosts excluídos (inclusive exclusões de host/URL host-wide) e
  recusa fail-closed exclusões path-specific, wildcard/opacas, hosts não resolvíveis ou
  listas >512 prefixos. O runner adiciona regras iptables owner-match do UID do run para
  cada prefixo (`ip4`/`ip6`, fail-closed se IPv6 for pedido sem `ip6tables`) + Docker DNS
  `127.0.0.11:53` (UDP/TCP, apenas se houver DirectCIDRs); todo o resto continua REJECT
  pelo catch-all. O sidecar agora fica também na rede `default` (rota necessária para os
  destinos explicitamente permitidos); o root runner continua confiável e os UIDs dos
  runs só alcançam proxy/API loopback + CIDRs autorizados. `parseDirectCIDRs` valida,
  normaliza e limita os prefixos; cleanup remove todas as regras (teste de integração
  `4b` com `DirectCIDRs: ["127.0.0.1/32"]` conectando ao listener bloqueado e regra
  removida após o run).
- **Playwright MCP real:** o teste de integração agora inicia
  `/usr/local/bin/playwright-mcp --headless --isolated --no-sandbox --proxy-server
  "$HTTP_PROXY" --executable-path <chromium pinado>` via `StartSession`/`AttachSession`
  e executa `browser_navigate` para `http://allowed.test:8080/browser`, comprovando que o
  Chromium real sai pelo proxy forwarder do run. O servidor (`server/mcp_sandbox.go`)
  normaliza a linha legada `npx @playwright/mcp` para o binário global pinado e envolve a
  execução com descoberta do Chromium em `/ms-playwright/chromium-*/chrome-linux*/chrome`
  + `--no-sandbox` + `--proxy-server "$HTTP_PROXY"` (o MCP 0.0.88 embute playwright-core
  com revisão de browser diferente da imagem; o `--executable-path` aponta para o binário
  pinado) e remove `--proxy-server/--proxy-bypass` obsoletos do row de captura.
- **Evidência final do container descartável** (após essas mudanças):
  `TestRunnerIsolationIntegration` → `PASS (38.74s)`; `go build ./...`, `go vet ./...`,
  `go test ./sandbox`, `go test ./agent ./egress ./mcphttp ./redteam ./evidence ./report`
  e frontend `tsc --noEmit`, 39 testes vitest, `check:i18n` (3745 chaves/6 locales) verdes.


## Correções pós-revisão P11 (fail-closed e isolamento total)

- **MCP sem fallback unconfined:** `connectForRun` exige `RunInfo.TaskID>0` e contexto
  de tarefa; `connectMCP` valida erros localizados e retorna
  `errMCPUnconfinedDisabled`; `discoverAndCacheMCP` também falha sem task e
  `discoverEmptyMCPsOnStartup` é no-op (não spawna `browser`/stdio/HTTP/SSE no boot).
  Conversas triggered de tarefas pentest/redteam recebem `RunInfo` completo (TaskID/
  ExplorationID/EngagementMode/SessionID) para resolverem sandbox/escopo; chat sem task
  falha fechado para MCP. `pgSaveMCP` não auto-descobre sem sandbox.
- **IPv6 fail-closed:** `newIPTablesManager` detecta rota IPv6 default
  (`/proc/net/ipv6_route` em interface não-loopback) e falha o start se `ip6tables`
  não estiver disponível/operacional; `ipv6DefaultRouteIn` tem teste unitário.
- **Revogação fail-closed:** `egress.Proxy` e `toolTokenBroker` marcam estado `degraded`
  se a persistência do ledger falhar (autenticação/validação/emissão passam a negar);
  em restart, grants/tokens emitidos por instância anterior são invalidados fail-closed
  (não ressuscitam mesmo se uma revogação não pôde ser persistida); tombstones de
  revogação de tool tokens permanecem persistidos até expirar. Testes de restart,
  degradação e corrupção/permissões.
- **raw_sockets:** kill switch verificado antes do opt-in em `capabilityFeatureValue`;
  timeout do run é limitado ao fim da janela autorizada (`policy.window_end`), e o
  toggle do kill switch chama `emergencySandboxStop` (endpoint runner
  `/v1/emergency-stop`): cancela execs/sessões ativos e aplica lockdown iptables
  (somente root RETURN + catch-all REJECT). Sem netns por run, portas/métodos não são
  filtrados no allowlist raw (qualquer porta para os prefixos autorizados) — documentado.
- **Sessões/attach:** endpoint `POST /v1/session/cancel?id=` + `Client.CancelSession`;
  falha de attach/initialize no MCP revoga token e cancela a sessão no runner; teste de
  integração cobre cancelamento.
- **Boot self-test rootless:** `Runner.Start` executa `/bin/true` pelo caminho
  rootless completo (namespaces/rootfs/pivot/seccomp/AppArmor) antes de ouvir o socket;
  falha derruba o sidecar no boot, coberto pelo smoke de deploy.
- **Deploy:** `ensure_sandbox_apparmor` valida/carrega o perfil a partir do compose novo
  antes de backup/mutar compose/.env/containers; smoke verifica seccomp/apparmor/
  systempaths e `/proc/self/attr/current` do sidecar.
- **websearch proxy:** comparação do token Basic com `subtle.ConstantTimeCompare`;
  teste de CONNECT autenticado permitido/negado sem código morto.
- **Residuais atualizados:** ver `SPEC.md`/`SUMMARY.md` (egress_guard_enabled=false,
  proxy token do toolchain em argv/env server-side, token estático loopback do search
  proxy, descoberta MCP adiada para runs, integração admin ScopeSentry).


## Correções da 2ª re-revisão (rollback/kill-switch sticky)

- **Smoke de rollback:** os checks P11 (`seccomp=unconfined`, `apparmor=artex-p11-sandbox`,
  `systempaths=unconfined`, `/proc/self/attr/current`) agora só rodam quando o
  `$COMPOSE_FILE` ativo referencia `artex-p11-sandbox`; rollback para compose pré-P11
  mantém os checks genéricos (sidecar/socket 0600/logs) sem falhar.
- **Kill switch sticky/race:** `iptablesManager.lock` + `Runner.lockedDown`; novo run/sessão
  recebe 503 enquanto locked; `handleExec`/`handleSessionStart` checam antes do grant e
  antes de registrar ativo; `prepareRun -> ipt.addRun` falha se locked; `/v1/emergency-stop`
  liga o lock e drena regras (root RETURN + catch-all), `/v1/resume` limpa o lock quando o
  kill switch é desligado; `Server` reconcilia o estado no boot (retry curto) e o toggle
  do settings chama emergency/resume. Teste de integração cobre exec bloqueado, grant não
  consumido e exec após resume.
- **`raw_sockets` janela:** `clampRawSocketTimeout` falha fechado se `window_end` inválido,
  expirado ou faltar <1s (sem piso que ultrapasse a janela); teste unitário.
- **Tool broker degraded:** teste de falha de persistência da revogação (diretório virou
  arquivo), estado degraded, rejeição de emissão e rejeição fail-closed após restart com
  ledger antigo restaurado.
- **Websearch proxy:** CONNECT só permite a porta esperada do backend (443 por padrão;
  porta do base URL DeepSeek custom); teste rejeita `html.duckduckgo.com:8443`.
- **LD-6/7/8:** `SPEC/SUMMARY` atualizados (restart invalida grants/tokens anteriores
  fail-closed; tombstones de tool tokens persistem), smoke/rollback condicionado.
