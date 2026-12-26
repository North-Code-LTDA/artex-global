# P11 — Protótipo da Opção A (sandbox rootless por run no sidecar)

**Data:** 2026-12-26 (UTC)  
**Base:** branch `feat/p0-fundacao-campanha`, HEAD `8899c16`  
**Escopo:** protótipo descartável, sem alterar produção (`/opt/artex`/containers de produção intocados), sem commit/push, sem campanha/alvos reais.

## Veredito

**PASS — Opção A é viável** para o protótipo executável em container descartável: **27/27 checks PASS** no harness real (`sandbox/prototype/cmd/p11proto`), incluindo namespaces por run, rootfs privado com `pivot_root`, `/proc` privado, seccomp BPF efetivo, AppArmor ativo, rede proxy-only por iptables owner-match no outer UID, segredos 0600/revogação, timeout/kill de `setsid`/double-fork, RLIMITs, Chromium/Playwright headless via proxy e MCP stdio simples via proxy.

A viabilidade **depende de mudanças de deploy/endurecimento** (não aplicadas nesta rodada): perfil seccomp/AppArmor próprio para o sidecar, `systempaths=unconfined` (ou remoção dos `maskedPaths` sob `/proc`), e launcher não-root com user namespace (detalhes abaixo). Sem essas mudanças, o sidecar atual (seccomp/AppArmor `docker-default` e `systempaths` default) falha ao montar rootfs/`/proc` em namespace de usuário não privilegiado. Se o host/deploy não permitir essas mudanças, o fallback B continua sendo a alternativa recomendada.

## Arquivos criados (somente novos, nada de produção alterado)

- `sandbox/prototype/cmd/p11proto/main.go` — protótipo Go estático (launcher não-root, inner em userns+pid/mnt/ipc/uts, rootfs/`pivot_root`, seccomp BPF, harness com broker fake, proxy forwarders, iptables, testes).
- `sandbox/prototype/apparmor/artex-p11-proto` — perfil AppArmor temporário de protótipo (permite `userns`/`mount`; `deny /proc/sysrq-trigger` e `/sys/firmware`).
- `sandbox/prototype/run.sh` — reprodução completa: build estático, probe `docker-default`, carga/remoção do perfil AppArmor, execução do container descartável `artex-p11-proto-test`, coleta de evidências.
- `docs/tasks/p11-isolamento-real/prototype-evidence.log` — log bruto da última execução (27/27 PASS).
- `docs/tasks/p11-isolamento-real/PROTOTYPE.md` — este relatório.

Nenhum arquivo existente do servidor/runner/compose/Dockerfile foi editado; `git status` contém apenas os arquivos novos acima (untracked).

## Como reproduzir

```bash
cd /srv/work/dev/artex
./sandbox/prototype/run.sh
```

O script:
1. compila `p11proto` estático (`CGO_ENABLED=0`) em `/tmp/p11proto`;
2. roda um probe com `docker-default` (mostra que o AppArmor default bloqueia `mount` dentro de userns);
3. carrega o perfil temporário `artex-p11-proto` via `apparmor_parser -r`;
4. executa o container descartável `artex-p11-proto-test` com a imagem local de produção `ghcr.io/north-code-ltda/artex-global:sha-87d987ac77de`, rede `none`, `pids_limit=512`, `--cap-drop ALL` + `CHOWN,DAC_OVERRIDE,FOWNER,KILL,NET_ADMIN,SETGID,SETUID`, `no-new-privileges`, `seccomp=unconfined`, `apparmor=artex-p11-proto`, `systempaths=unconfined`;
5. remove containers, descarrega o perfil e preserva o log em `docs/tasks/p11-isolamento-real/prototype-evidence.log`.

## Resultado por critério (evidência real)

Saída resumida da execução final (`prototype-evidence.log`): `SUMMARY total=27 passed=27 failed=0`, `blockedListenerHits=0`, `egressInvalidAuth=1` (o teste de revogação pós-run), `egressTotalHits=5`, `apiHits=2`.

### 1) Namespaces/rootfs por run — PASS
- Launcher não-root (outer UID único `20001`/`20002`, GID `30001`/`30002`) cria `user+pid+mnt+ipc+uts` namespaces; `uid_map` observado: `0 20001 1` / `0 20002 1`; o root do runner nunca cria userns diretamente.
- Dois runs concorrentes tiveram `user/pid/mnt/ipc/uts` com inodes distintos; hostname UTS por run (`p11-...`) diferente do host.
- Rootfs privado montado em tmpfs com `pivot_root`: `/usr`, `/etc`, `/opt`, `/var`, `/ms-playwright` em bind read-only, `/workspace` = somente o workspace do run, `/tmp`/`/run`/`/dev` tmpfs privados, `/proc` privado, `bin/sbin/lib/lib64` recriados.
- `/app`, `/app/data/tasks`, `/run/artex-sandbox` e `/tmp/p11-proto-test` **ausentes** dentro do run; `/opt/artex-tools/bin` e `/opt/sqlmap` ocultados por tmpfs `noexec` (0 entradas), espelhando o sidecar.
- `/proc` do run mostra apenas o PID namespace próprio (`PID 1 = bash /tmp/cmd.sh`, sem processos do runner/outros runs).
- **Rede:** o namespace de rede foi intencionalmente compartilhado (ver item 3); o critério permitia `iptables` owner-match por outer UID. `CLONE_NEWNET` não foi usado no protótipo; a prova anterior de viabilidade de netns (`unshare -Urn`) não foi integrada porque o proxy TCP loopback precisaria de relay via socket Unix dentro do netns. Isso é trabalho restante, não bloqueio do protótipo.

### 2) Seccomp/AppArmor/caps — PASS (com requisitos de deploy)
- Dentro do run: `NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters=1`, `CapEff=0`, `CapPrm=0`, `CapBnd=0` (caps/bounding zerados após o setup; root interno com UID 0 mapeado ao outer UID único, sem caps no userns inicial/host).
- Filtro BPF próprio carregado antes do `exec`: 10/10 syscalls perigosas testadas retornaram `EPERM` (`unshare`, `mount`, `chroot`, `ptrace`, `keyctl`, `bpf`, `perf_event_open`, `setns`, `clone(CLONE_NEWNS)`, `socket(AF_PACKET)`); `clone3` retorna `ENOSYS` para fallback glibc.
- AppArmor ativo dentro do run: `artex-p11-proto (enforce)`; tentativa de mount/escape é bloqueada por seccomp/AppArmor e o rootfs/pivot_root isolam o restante.
- **Achados de compatibilidade reais (documentados no log):**
  - `docker-default` bloqueia `mount(2)` dentro de userns com `EACCES` (probe 0). Foi necessário um perfil AppArmor com `userns,` e `mount,` (perfil temporário de protótipo; não é um perfil hardened de produção).
  - `kernel.apparmor_restrict_unprivileged_userns=1`: root do container com `cap_drop ALL` falha em `uid_map` (`EPERM`); o launcher precisa ser um processo não-root (outer UID único) e o perfil precisa permitir `userns`.
  - `maskedPaths` sob `/proc` do Docker fazem `mount("proc")` em userns falhar com `EPERM` (`mnt_already_visible`); foi necessário `--security-opt systempaths=unconfined` no container de teste. Sem isso o `/proc` privado não monta.

### 3) Rede/proxy-only — PASS
- Cadeia `iptables` `P11_PROTO` no OUTPUT, com layout do sidecar: `uid 0 RETURN`, regras `ACCEPT` por outer UID/dport apenas para proxy forwarder e API forwarder do run, `REJECT` catch-all para não-root.
- Dois runs concorrentes: cada um acessou apenas seu próprio proxy/API (`proxy-ok:<runID>:...`, `{"allowed":true,...,"run":"<runID>"}`); run 2 não alcançou o proxy nem a API do run 1 (timeout/negado), e o listener root bloqueado em loopback recebeu **0 hits**.
- Bypasses negativos do run 1 falharam como esperado (8/8): Python raw socket, `curl --noproxy`, `/dev/tcp`, `nc`, symlink para `curl`, cópia de `curl`, internet direta `1.1.1.1`, DNS/`example.com`; além disso, socket `AF_PACKET` foi bloqueado por seccomp.
- Tokens nunca entraram no ambiente do filho; o forwarder injeta `Proxy-Authorization: Basic task:<token>` no socket Unix do egress broker, e o API forwarder injeta `X-ARTEX-Tool-Token` server-side.

### 4) Segredos — PASS
- Grant por run gravado `0600` root no diretório `broker/grants` (`0700` root) e consumido/removido pelo runner antes do spawn.
- Provas de leitura como outro outer UID e como o próprio outer UID do run falharam (`Permission denied`) no grant e no diretório `broker`; workspace 0700 de um run não foi legível por outro outer UID.
- Tokens ausentes de `env`, `/proc/self/environ`, `/proc/1/cmdline`, argv e saída do run.
- Pós-run: grant removido (`grantsRemoved=true`), tokens revogados no broker fake (`activeProxyTokens=0`, `activeAPITokens=0`), token revogado rejeitado com `407 Proxy Auth Required`, porta do forwarder fechada, diretório do run removido e regras `iptables` sem `--dport`.
- Limitação: o broker fake mantém tokens em memória (como o sidecar atual); persistência/ledger sobrevivente a restart não foi implementada no protótipo (requisito P11 full).

### 5) Recursos/kill — PASS (com ressalvas)
- `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=1MiB`, `RLIMIT_NPROC=16` aplicados e observados (`ulimit -n/-f/-u`); o teste de fork atingiu o limite (`forks_ok 14, fork_fail 1`) e a escrita de 2MiB falhou (`OSError`, arquivo truncado em 1MiB). `RLIMIT_CPU` e `RLIMIT_CORE=0` também foram configurados.
- Timeout de 1,5s matou o run com processo `setsid`/double-fork em **1,605s** (`TimedOut=true`, 0 processos vivos com o outer UID, 0 sentinelas). Run que saiu normalmente deixando processo `setsid` em background também foi limpo (`remainingUIDProcs=0`, `sentinelHits=0`).
- Cleanup: sem regras iptables residuais, sem diretórios de run residuais, sem containers residuais; `pids_limit=512` aplicado no container.
- Ressalva: o contador do harness ignora processos zumbis (`State: Z`); em P11 full o runner deve ser `PR_SET_CHILD_SUBREAPER` e colher zumbis, e usar cgroup por run (memória/CPU/pids) além de RLIMIT/pids_limit se quiser contabilidade forte. O protótipo não implementou cgroup por run.

### 6) Browser/MCP/search/ferramentas legítimas — PASS (escopo do protótipo)
- `bash`, `python3`, `curl`, `node` e o wrapper `artex-bounty-tool --help` executaram dentro do rootfs; diretórios de binários raw ficaram ocultos.
- **Chromium/Playwright headless** rodou dentro do namespace (com `--no-sandbox`, `--disable-dev-shm-usage`, e env de proxy do run), navegou para `http://allowed.test:8080/browser` e recebeu `200` via proxy forwarder (`BROWSER_RESULT 200 proxy-ok:<runID>:/browser`; `browserHits=1`).
- **MCP stdio** simples (JSON-RPC 2.0 `initialize` + `tools/call`) rodou dentro do namespace com stdin/stdout reais e a chamada de ferramenta buscou `http://allowed.test:8080/mcp` pelo proxy (`proxy-ok:<runID>:/mcp`, `mcpHits=1`).
- Limitações: não foi o `@playwright/mcp` real e não houve teste específico de `web_search`; o browser usou `--no-sandbox` e rede compartilhada. P11 full deve validar o MCP/browser reais com netns+relay ou owner-match e revisar flags de sandbox do Chromium.

### 7) Testes/evidências e limpeza — PASS
- 27 checks PASS/27 no container descartável `artex-p11-proto-test` (sem tocar `artex-artex-1`, `artex-sandbox-1`, `artex-postgres-1` ou `/opt/artex`).
- Containers `artex-p11-proto-*` removidos; perfil AppArmor temporário descarregado; `/tmp/artex-p11-proto*.apparmor` removidos.
- Sem commit/push; branch e HEAD originais preservados; apenas arquivos novos sob `sandbox/prototype/` e `docs/tasks/p11-isolamento-real/`.

## Mudanças necessárias para P11 full (a partir do protótipo)

1. **Runner/sidecar:** implementar launcher em Go (ou helper estático auditável) com fork+setuid para outer UID único por run, `clone(CLONE_NEWUSER|NEWPID|NEWNS|NEWIPC|NEWUTS)` com map `outer→0`, rootfs template/pinned (não bindar `/etc`/`/var` inteiros sem revisão), `pivot_root`, `/proc` privado, `RLIMIT`, drop de caps/bounding, `no_new_privs` e filtro seccomp BPF próprio; limpar zumbis com subreaper/reap e considerar cgroup por run.
2. **Deploy Docker do sidecar:** adicionar perfil seccomp customizado (allowlist para `unshare`/`clone` de namespaces/`mount` no launcher; manter o filtro BPF do filho) **ou** `seccomp=unconfined` combinado com o filtro in-process; adicionar perfil AppArmor endurecido (com `userns`/`mount` restritos ao necessário) carregado pelo host/compose; adicionar `--security-opt systempaths=unconfined` (ou remover `maskedPaths` sob `/proc`) para permitir `proc` privado em userns. Validar compatibilidade em host de produção antes de trocar o sidecar.
3. **Rede:** manter e formalizar `iptables` owner-match por outer UID (validado aqui) **ou** implementar netns por run + relay de proxy via socket Unix/FD; o protótipo não fechou netns por run.
4. **Segredos/broker:** manter grants 0600 root consumidos antes do spawn, forwarders em memória; implementar ledger persistente/revogação sobrevivente a restart (P11/P12) e testes de crash/restart.
5. **Rootfs/ferramentas:** consolidar rootfs mínimo imutável/template com versões pinadas, esconder binários raw em tmpfs `noexec` e validar ferramentas legítimas + browser/MCP reais; revisar necessidade de `/etc`/`/var` e `systempaths=unconfined` frente ao modelo de ameaça.
6. **Revisão/QA:** repetir o harness em container descartável, adicionar testes de AppArmor/seccomp negativos no CI/host de deploy, e só então promover mudanças no runner/compose de produção.

## Decisão

**A viável no protótipo (27/27 PASS) com as mudanças de deploy listadas acima.** Não é necessário acionar o fallback B neste momento; se o host/deploy de produção não puder aplicar o perfil AppArmor/seccomp e `systempaths=unconfined` necessários, então **fallback B** (containers irmãos via orquestrador Docker restrito) passa a ser a recomendação.
