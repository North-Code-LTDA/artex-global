# TEST_REPORT — P11 (commit final de código `063fdc52b6b7`; script smoke `85271b8`)

## Build/vet/unitários
- `go build ./...` PASS; `go vet ./...` PASS (executado pelo autor, QA e reviewer final).
- `go test ./agent ./egress ./sandbox ./mcphttp ./redteam ./evidence ./report ./db` PASS.
- `go test ./db` com PostgreSQL (DB limpo) PASS 70.7s.
- `go test ./server` suíte completa com PostgreSQL limpo:
  - `d885a2f31ed7`: **ok 150.590s** (pré-correções de revisão; QA independente 149.4s).
  - `986a01dd3189`: **ok 159.142s**; QA independente **ok 152.010s**.
  - `063fdc52b6b7`: **ok 121.019s** (pós-correções finais); QA focado `TestP11*`/`TestConnectMCPErrorsLocalized`/`TestP6` PASS.
- Testes P11 específicos: `egress/p11_ledger_test.go` (restart fail-closed/degraded/falha persistência), `egress/p11_raw_scope_test.go` (escopo/subtração IPv6/fail-closed path/wildcard/opaco/não resolvível), `server/p11_token_broker_test.go` (degraded falha persistência/restart), `server/p11_raw_sockets_test.go` (opt-in/kill switch/scope/clamp janela), `server/p11_websearch_proxy_test.go` (auth/allowlist HTTP+CONNECT/porta/upstream), `server/p11_mcp_sandbox_test.go` (sessão sandbox fake, guards, revogação, migração defaults, unconfined fail-closed), `server/p11_toolchain_test.go` (dalfox/arjun argv/authorize/exec/guard), `sandbox/p11_iptables_test.go` (parse DirectCIDRs/IPv6 default).

## Integração rootless real em container descartável
Imagem base `sha-87d987ac77de`/`sha-063fdc52b6b7`, perfil AppArmor temp
`artex-p11-sandbox`, `--cap-drop ALL` + CHOWN/DAC_OVERRIDE/FOWNER/KILL/NET_ADMIN/SETGID/SETUID,
`no-new-privileges`, `seccomp=unconfined`, `systempaths=unconfined`, `--network none`,
`--pids-limit 512`.

- `TestRunnerIsolationIntegration`: **PASS** (37.55s protótipo; 38.74s P11 full; 39.38s fixes;
  **38.59s** final local; **38.26s** QA no commit final `063fdc5`).
- Cobertura: boot self-test rootless; namespaces user/pid/mnt/ipc/uts, uid/gid map,
  hostname distinto; rootfs/pivot_root/proc privados; `/app`/broker/host ausentes;
  binários crus mascarados; seccomp allowlist (unshare/mount/chroot/ptrace/setns/keyctl/
  bpf/perf_event_open/process_vm_readv/clone_newns/AF_PACKET→EPERM; clone3→ENOSYS;
  getpid permitido); caps efetivas/permitidas/bounding zeradas; RLIMITs; AppArmor enforce;
  proxy-only (proxy/API loopback), 8+ bypasses negativos falhando, listener root 0 hits;
  grant 0600 consumido/removido, tokens ausentes de env/argv/proc/saída; raw
  `DirectCIDRs: ["127.0.0.1/32"]` conecta só ao permitido e regra removida; Chromium
  headless + **`@playwright/mcp` real** navegando via proxy forwarder; sessão stdio
  JSON-RPC + `_sandbox-bridge`; cancel session; emergency stop sticky (regras/processos
  removidos, exec 503 sem consumir grant) + resume; timeout/escape setsid/disconnect/
  Runner.Close sem resíduos.

## Frontend / i18n / toolchain
- `cd web && npx tsc --noEmit` PASS; `npx vitest run` **39/39** (11 arquivos); `npm run check:i18n` PASS 3745 chaves 6 locales.
- `python3 scripts/toolchain/test_artex_bounty_tool.py` 19 testes PASS; `bash scripts/check-toolchain.sh` PASS (19 wrapper tests).
- `docker compose config -q` PASS; `apparmor_parser -Q sandbox/apparmor/artex-p11-sandbox` PASS.

## Imagem/deploy
- Imagem `ghcr.io/north-code-ltda/artex-global:sha-063fdc52b6b7`: `dist/amd64/artex` `vcs.revision=063fdc52b6b74ea6613f9984479eee19297cf933`, `vcs.modified=false`; SHA-256 `/app/artex` confere (`66148be45498...`); PATH sem `/opt/artex-tools/bin`; `playwright-mcp`, wrapper e Chromium `chromium-1260` presentes; `/opt/artex-tools/bin` vazio no sidecar.
- Deploy incremental `/opt/artex`: imagem ativa `sha-063fdc52b6b7`; backup pré-upgrade
  **`/opt/artex/backups/20261226T184847Z`** (previous `sha-87d987ac77de`, compose P10 sem
  perfil P11); segundo backup pós-cutover `20261226T184916Z` (mesma imagem; não é ponto de
  rollback para P10). Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T184847Z`
  (restaura compose/env P10; dump do PostgreSQL pré-migração em `artex.dump` disponível para
  restauração manual se necessário).
- Smoke produção: `/api/health`=`sha-063fdc52b6b7`; `/` 200; `/api/capabilities`,
  `/api/eval/ab`, `/api/redteam/attack-catalog`, `/api/mcp` 401 sem auth; containers
  artex/sandbox `sha-063fdc52b6b7` running, postgres preservado (3 dias, healthy,
  `artex_pgdata`); sandbox `SecurityOpt=[no-new-privileges:true, seccomp=unconfined,
  apparmor=artex-p11-sandbox]`, `MaskedPaths=[]`, `ReadonlyPaths=[]`,
  `/proc/self/attr/current`=`artex-p11-sandbox (enforce)`; profile em
  `/etc/apparmor.d/artex-p11-sandbox`; sockets runner/egress `600`, dir/grants `700`;
  logs sidecar só listening (self-test rootless OK), artex sem panic/fatal/migration failed;
  DB: `prompts_p9_rewrite_v1=true`, `p11_default_capabilities_v1=true`, `agent_prompts=23`,
  6 builtins com `web_search=true`, browser MCP `/usr/local/bin/playwright-mcp|["--headless"]|t`;
  token broker `runtime/token-broker` 700 com `egress-tokens.json`/`tool-tokens.json` 600
  (somente hashes/estado vazio inicial).
- Script de deploy: primeiro deploy (`184847Z`) aplicou imagem/containers mas smoke falhou
  porque `systempaths=unconfined` é consumido pelo Docker (`MaskedPaths=[]`) e não fica em
  `HostConfig.SecurityOpt`; corrigido em `85271b8` (check de `MaskedPaths==[]`); segundo
  deploy `deploy sha-063fdc52b6b7` retornou **rc=0**/deploy concluído.

## QA / reviewer
- Rodada 1 `d885a2f`: QA PASS; reviewer REQUEST_CHANGES (MCP unconfined/startup, IPv6 sem
  ip6tables, revogação persist fail-open, raw kill-switch/janela, achados menores).
- Rodada 2 `986a01d`: QA PASS (152s); reviewer REQUEST_CHANGES (smoke rollback quebrado,
  race kill switch×raw, falta teste degraded tool broker, piso janela 1s, doc restart,
  porta CONNECT).
- Rodada 3 `063fdc5`: QA delta **PASS**; reviewer **APROVADO** (todos bloqueadores fechados;
  sugestões baixas de ordem `resume`/releitura no boot/teste simplificado não aplicadas).
- Deploy script fix `85271b8`: smoke validado no deploy real com rc=0.
