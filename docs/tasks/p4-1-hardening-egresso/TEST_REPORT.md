# TEST_REPORT — P4.1/P1.3: hardening de egresso, broker de tokens e toolchain

## Ambiente
- Repositório `/srv/work/dev/artex`, branch `feat/p0-fundacao-campanha`.
- Commits da entrega: `fb487b7` (implementação), `5e8affe`, `7330c24`, `252e4e7`,
  `04c4b76` (correções QA/reviewer) + `cf2b2c3`, `65b2621` (estabilidade de fixtures de
  teste, sem alteração de código de produção) + commit de docs/deploy.
- PostgreSQL descartável `artex-p41-pg` (`127.0.0.1:55441`, DBs `p41*`/`qa*`); sem
  alvos reais/AUVP. `/opt/artex` só foi acessado no deploy/smoke final.
- Imagem final limpa: `ghcr.io/north-code-ltda/artex-global:sha-65b2621dfa58`,
  construída por `./scripts/deploy-prod.sh build --tag sha-65b2621dfa58` a partir de HEAD
  limpo (`vcs.revision=2b000b38344f...`, commit de docs/testes; `vcs.modified=false`,
  `-X main.version=sha-65b2621dfa58`), `/app/artex` na imagem = `dist/amd64/artex` do host
  (sha256 `287f4f5a85f3...`). O código de produção é idêntico ao revisado/aprovado em
  `04c4b76`; os commits seguintes ajustaram somente testes de servidor e documentação.
  A imagem inicial de rascunho `sha-p41test` era de árvore suja/commit antigo e **não**
  deve ser usada; foi substituída pela imagem final limpa em todas as validações finais.

## Testes adicionados/atualizados
- `egress/proxy_test.go`: `TestProxyIssueTokenTTLRevokeForgetAndUnixSocket` (TTL,
  revogação, `ForgetTask`, listener Unix 0600, 407 sem auth, remoção do socket no Close).
- `sandbox/sandbox_test.go`: forwarder HTTP/CONNECT (injeção de credencial, overwrite de
  header forjado, túnel), fachada da API de toolchain (allowlist + injeção de token),
  `buildChildEnv` (strip de tokens/proxy/CA, HOME/TMPDIR privados), client fail-closed,
  grant 0600/symlink, `prepareWorkDir` sem seguir symlink (fd `O_NOFOLLOW`/`fchown`/`fchmod`).
- `sandbox/runner_integration_test.go` (`ARTEX_SANDBOX_INTEGRATION=1`, caps exatas do
  compose: `cap_drop ALL`, `CHOWN, DAC_OVERRIDE, FOWNER, KILL, NET_ADMIN, SETGID,
  SETUID`, `no-new-privileges`, tmpfs `noexec/nosuid/nodev`, `--network none`): proxy
  permitido via broker; env sem tokens; UID não-root; broker dir inacessível; API de
  toolchain com token injetado; negativos Python raw socket, `curl --noproxy`, `nc`,
  `/dev/tcp`, symlink/cópia de curl, socket direto à porta raiz; workspace compartilhado
  na mesma tarefa via GID e leitura cruzada de outra tarefa bloqueada; `/tmp` `0660`
  ilegível por outra tarefa; `HOME/TMPDIR` privados; `cmd.sh` fora do argv/`/proc/cmdline`;
  processo `setsid` órfão morto; grant expirado rejeitado; grant stale removido no boot;
  cadeia iptables sem ACCEPT residual após exec.
- `agent/sandbox_test.go`: `RequiresSandbox` só bounty; substituição Bash/WebFetch,
  remoção `shell_*`/`MultiEdit`/`Glob`/`Grep`; env seguro; fail-closed sem hook; background
  rejeitado; WebFetch sandboxed/estático; `BashEnv` nil em sandbox;
  `TestBountyFileToolsAreConfinedToTaskWorkspace`: Read/Write/Edit/LS via `os.Root` no
  anchor task/session (bloqueia absoluto externo, `..`, symlinks para fora/outra tarefa,
  `/proc/self/environ`, `/etc/passwd`, WorkingDir trocado por symlink `/` ou `../8/i1`,
  FIFO sem bloquear em Read/Write/Edit/LS com timeout, arquivo esparso >8MiB, expansão
  `replace_all` >8MiB sem OOM, `old_string` vazio, Write >8MiB).
- `server/p41_test.go`: broker de grants/socket fake + proxy real (grant 0600, token
  válido durante run, revogação 407 após, wrapper token revogado, sem segredo no RPC/env,
  kill switch/non-bounty/socket ausente fail-closed, `toolchainEnv` sem token, hard-block
  MCP/browser/Playwright mesmo com toggle); `/api/toolchain/exec` com binários fake
  (httpx com proxy/env sem segredo e token redigido, FQDN trailing dot, ffuf
  outfile/traversal/FUZZ, subfinder passivo sem proxy/allowlist, dnsx, nuclei templates
  ausentes, escopo/token/campo desconhecido/active off/kill switch/toolchain off, hosts
  DNS inválidos: newline/CR/space/tab/comma/URL+newline/porta/underscore/`..`/label
  longo/`[]`/`-dhost`); custom command/script via sandbox; WebFetch/custom HTTP pinados;
  `TestP41UploadPermissionsAndSecureWorkRoots` (raízes 0711, legado 0700, upload 0600,
  `saveUpload` recusa symlink).
- `server/finding_verifications_test.go`: stub de teste do sandbox emite/revoga token real
  do proxy para os testes P3 de verifier/reporter Bash.
- `server/p5_api_test.go`: grava `authPassKey` no DB (elimina flake 401 por TTL de cache).
- `server/p4_test.go`/`agent/p1_2_nonproxy_test.go`: authorize sem `proxy_url`, hard-block
  nonproxy, casos de falsos positivos/negativos do scanner de binários brutos.
- `scripts/toolchain/test_artex_bounty_tool.py`: 14 testes para o contrato API exec
  (mock authorize/exec/ingest), sem binários locais; URL malformada sem traceback;
  timeout/exit; token header opcional (broker); URL API loopback; payloads ffuf/dnsx/
  sqlmap/nuclei/katana/gau/wayback.

## QA independente e reviewer — histórico
- **QA r1 (`fb487b7`) — FAIL**: imagem de evidência `sha-p41test` obsoleta/árvore suja
  (não do código final); `Read/LS/Edit/Write` locais root aceitavam caminho absoluto
  (leitura de outros workspaces/grants/`/proc`); uploads/workspace `0755/0644` criados
  após boot; testes/lows.
- **Reviewer r1 (`fb487b7`) — REQUEST_CHANGES**: bypass alto de escopo no `dnsx` por
  newline/múltiplos hosts; TOCTOU de symlink no `prepareWorkDir`; `umask 0002` + `/tmp`
  compartilhado; comando em `/proc/cmdline`; remoção de regra iptables ignorada; rollback
  não subia `sandbox`; config só-socket; tmpfs sem `noexec`; docs.
- **Correções `5e8affe`**: `normalizeToolchainHost`; `prepareWorkDir` fd `O_NOFOLLOW`;
  `umask 0007` + `HOME/TMPDIR` por run; comando via `cmd.sh`; remoção iptables com erro/
  quarentena de UID; rollback com sandbox; socket-only seguro; tmpfs `noexec`;
  `confinedFileTool` (`os.Root`); uploads/workspaces 0700/0600 + `O_NOFOLLOW`; P5 fixture;
  setsid real.
- **QA r2 (`5e8affe`) — PASS**; **Reviewer r2 — REQUEST_CHANGES**: escape alto do file
  tool via symlink no componente `WorkingDir` (`tasks/<id>/i<n>` substituído por symlink);
  validação de host ainda aceitava `:`/`[]`/`_`; `Read/Edit` sem limite de tamanho; lows
  (`runTmp` sticky/fd, grants, /tmp cleanup).
- **Correções `7330c24`**: `workspaceAnchor` no anchor confiável task/sessão + validação
  de âncora/pai + `os.Root(anchor)`/`anchoredWorkspacePath`; validação RFC1123/IP;
  limite 8MiB em Read/Edit/Write; `writeFileExclusive` por fd; `runTmp` sticky/setgid;
  cleanup `/tmp`; loop de remoção iptables; config socket-only; testes de upload/roots.
- **QA r3 (`7330c24`) — PASS**; **Reviewer r3 — REQUEST_CHANGES**: expansão do `Edit`
  sem limite de saída/OOM; FIFO bloqueando Read/Write/Edit; limpeza de grants stale
  removida do `NewRunner`; FQDN trailing dot rejeitado; docs.
- **Correções `252e4e7`**: estimativa de tamanho do Edit em int64 + rejeição de
  `old_string==""`/resultado >8MiB; `readConfinedLimited`/`writeConfinedRegular` com
  `O_NONBLOCK`+`Fstat` regular; limpeza de grants restaurada; `validateHostnameOrIP`
  normaliza um ponto final (mantendo rejeição de `host..`) e URLs usam host normalizado
  no escopo; testes de FIFO/expansão/trailing dot/grant stale.
- **Reviewer r4 (`252e4e7`) — REQUEST_CHANGES**: apenas FIFO via `LS` (`root.Open`).
- **Correção `04c4b76`**: `LS` usa `OpenFile(O_RDONLY|O_NONBLOCK)` antes de `Stat`/IsDir/
  ReadDir + teste `LS FIFO`.
- **QA delta final (`04c4b76`) — PASS**; **Reviewer final (`04c4b76`) — APPROVE**.
  QA validou build/vet, `agent/sandbox/egress`, `TestBountyFileTools...` (FIFO/LS,
  WorkingDir symlink `/`/outra tarefa, >8MiB/expansão, etc.), `TestP41` em DB fresco
  (`ok 15.5s`), Python 14/14, integração real caps exatas (`PASS 28.99s`) e probe do
  `sandbox-runner` real da imagem; reviewer confirmou todos os achados anteriores
  resolvidos sem regressão.
- **Estabilização test-only (`cf2b2c3`, `65b2621`)**: a suíte completa do servidor
  revelou flakes de fixture (não de produção) — `markVerified` do P5 deixava uma
  verificação `queued` que o dispatcher reivindicava (`verifying`); `TempDir` de
  fixtures de verificação/P5 corria com workers residuais no cleanup. Correções:
  cancelar linhas `queued/running` no `markVerified` e helper `testTempDir` com retry de
  remoção. Após isso: `TestSchedulerDefersReporterUntilVerified` 3x PASS e suíte completa
  `go test ./server -count=1` **ok 243.9s** em DB fresco (`p41v6_server`). Sem alteração
  em binário de produção (imagem final `sha-65b2621dfa58`).
- **QA delta final test-only/docs (`65b2621` + docs `2b000b3`) — PASS**;
  **Reviewer delta — APPROVE**. QA confirmou diff só em testes/docs, `go build/vet`,
  `agent/sandbox/egress`, focados P5/scheduler `-count=2` em DB fresco (`ok 13.27s`) e
  smoke real do `sandbox-runner` da imagem `sha-65b2621dfa58` (UID 20000, cmdline
  `cmd.sh`, sem ACCEPT residual, tmpfs oculto, grant stale removido). Reviewer confirmou
  que não há alteração de produção nem mascaramento de bug.

## Resultados finais das suítes (commits finais; DBs frescos)
- `CGO_ENABLED=0 go build ./... && go vet ./...` OK.
- `go test ./db -count=1` → **ok 169.0s**; `./evidence` → **ok 31.9s**; `./agent` →
  **ok 25.3s**; `./config ./report ./notify ./traffic ./egress ./guard ./intercept
  ./sandbox` → **todos ok**.
- `go test ./server -count=1` → **ok 243.9s** em DB fresco `p41v6_server` no commit final
  `65b2621` (também passou em `5e8affe` **ok 203.3s** pela QA e focos P41/P4/P5/upload
  **ok 41.4s** nas rodadas anteriores).
- `python3 scripts/toolchain/test_artex_bounty_tool.py` → **14/14 OK**.
- Integração real do sidecar (caps exatas do compose, imagem final userland/test binary
  HEAD): **PASS 28.3–29.0s** (execuções repetidas ao longo das rodadas).
- Imagem final `sha-65b2621dfa58`: `/app/artex` sha256 = host (`287f4f5a85f3...`);
  `vcs.revision=2b000b38344f` (commit de docs/testes sobre `65b2621`), `vcs.modified=false`,
  `-X main.version=sha-65b2621dfa58`; wrapper hash igual ao HEAD;
  14633 YAML em `/opt/nuclei-templates`; `iptables`/`ip6tables`; tmpfs ocultando bins;
  `sandbox-runner` real executa com UID não-root, `cmd.sh` sem comando no argv, HOME/TMPDIR
  privados, socket 600/grants 700, cadeia iptables sem ACCEPT residual.
- Frontend: `npx tsc --noEmit` OK; biome 0 erros; vitest 9 arquivos/32 testes OK;
  `npm run check:i18n` 6 locales/3510 chaves OK; `npm run build:static` 32 rotas OK;
  `check-web-cjk.py` 0 Han; `check-doc-links.py` 0 links quebrados.
- `docker compose config -q` OK; `bash -n scripts/deploy-prod.sh` OK.

## Limitações/residuais registrados
- File tools em bounty: confinamento é por **task/sessão** (anchor), não por `i<n>`
  individual; symlink dentro do anchor para outra área da mesma task/sessão é permitido
  (mesmo GID/workspace); escapes para `/`, outra task, `/app/data`, `/proc` são bloqueados.
- `prepareWorkDir` usa `WalkDir` por caminho para descendentes (TOCTOU teórico de
  symlink intermediário em corrida da mesma tarefa; componente final protegido por
  `O_NOFOLLOW`+fd).
- `workspaceAnchor` localiza o último segmento `tasks`/`sessions` do caminho; layout
  atual do servidor garante; válido registrar para mudanças futuras de layout.
- Sidecar compartilha kernel/PID namespace; argv de processos filhos lançados pelo
  comando do agente (fora do bash via `cmd.sh`) ainda é visível via `/proc` a outras
  tarefas (sem tokens do broker); `runTmp` é por run sticky/setgid; `/tmp` global
  compartilhado com umask 0007 (arquivo `0660` do GID da tarefa); sem `mem_limit`/`cpus`
  explícitos (apenas `pids_limit`); pools UID/GID em memória (30k runs/20k tasks por
  processo) e GID por tarefa mantido até restart.
- Modos legado pentest/chat e `POST /api/tools/custom/test` (admin autenticado) continuam
  execução local por design; não são alcançáveis por agentes bounty.
- Scanner pré-tool é defesa em profundidade; binários raw ausentes no sidecar e egresso
  proxy-only; `dnsx` ativo roda no servidor confiável com escopo/allowlist/rate fixo no
  argv (sem contabilização por consulta); IPv6 depende da rede Docker interna sem rota
  (iptables IPv6 best-effort).
- P5 residuais permanecem registrados no `LOTE_PROGRAM` (não tocados neste bloco).

## Deploy incremental (2026-12-26)
- `./scripts/deploy-prod.sh deploy sha-65b2621dfa58`: backup em
  `/opt/artex/backups/20261226T030914Z` (dump, data/skills tar, compose/override,
  `.env` 600, `previous-image.txt=sha-07313e57c30e`, `SHA256SUMS`); `artex` recriado e
  `sandbox` criado na rede interna `artex_sandbox_net`; `postgres` preservado (sem
  recreate, `artex_pgdata` intacto).
- Smoke: `/api/health` = `sha-65b2621dfa58`, `/` 200, rotas protegidas sem auth 401,
  `artex-sandbox-1` running com caps exatas/`pids_limit=512`/tmpfs `noexec`/somente rede
  interna, sockets `runner.sock`/`egress-proxy.sock` 600 root, `data/tasks`/`sessions`
  711 root, logs sem panic/fatal/init failed, `agent_prompts=12`, `campaign_enabled=true`,
  `findings=0` (nenhuma campanha real). Rollback documentado:
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T030914Z`.
- Detalhes completos em `SUMMARY.md` e `LOTE_PROGRAM.md`.
