# TEST_REPORT — P12 (em validação; QA independente + deploy pendentes)

## Ambiente
- Repo `/srv/work/dev/artex`, branch `feat/p0-fundacao-campanha`.
- PostgreSQL descartável `artex-p12-pg` em `127.0.0.1:55456`
  (`p12test:p12test`), DBs temporárias; produção `/opt/artex` intocada durante
  o desenvolvimento (imagem ativa ainda `sha-063fdc52b6b7`).

## Testes locais executados
| Comando | Resultado | Evidência |
|---|---|---|
| `go build ./...`; `go vet ./...` | PASS | exit 0 |
| `go test ./vault ./agent ./egress ./sandbox ./mcphttp ./redteam ./evidence ./report ./config ./db -count=1` | PASS | todos ok (`vault 0.011s`, `agent 1.306s`, `egress 0.207s`, `sandbox 0.024s`, `db 0.107s`) |
| `go test ./server -run 'TestP8|TestP11|TestP10|TestP12|TestConnectMCPErrorsLocalized' -count=1` (DB limpo) | PASS | `ok server 33.058s` |
| `go test ./server -run TestP12 -count=1` (DB limpo, iterações pós-correções) | PASS | `ok server 5.355s`/`6.878s`/`9.953s` |
| `ARTEX_PG_DSN=.../p12full go test ./server -count=1 -timeout 600s` | PASS | `ok server 144.657s` |
| `ARTEX_PG_DSN=.../p12full2 go test ./server -count=1 -timeout 600s` (pós-ajustes de rede) | PASS | `ok server 154.624s` |
| `ARTEX_PG_DSN=.../p12fix2 go test ./server -run 'TestP12\|TestP11RawSockets\|TestP11Toolchain\|TestP8' -count=1` (pós-correções de revisão) | PASS | `ok server 20.726s` |
| `ARTEX_PG_DSN=.../p12fixfull go test ./server -count=1 -timeout 600s` (pós-correções de revisão, DB limpo) | PASS | `ok server 145.359s` |
| `ARTEX_PG_DSN=.../p12finalfull go test ./server -count=1 -timeout 600s` (pós-follow-up órfãos/NSE, DB limpo) | PASS | `ok server 160.308s` |
| `go test ./vault ./egress ./sandbox ./agent ./db -count=1` (pós-correções) | PASS | todos ok; inclui P12 forbidden resolved IP, lockdown shield, vault perms, pivot |
| `CGO_ENABLED=0 go test -c ./sandbox` + container descartável rootless/AppArmor/seccomp/caps (`--network none`) `TestRunnerIsolationIntegration -test.v` | PASS | **42.63s** (inclui P12 9e secrets/redação e 9f LoopbackPorts com regra ESTABLISHED + cleanup) |
| `python3 scripts/toolchain/test_artex_bounty_tool.py` | PASS | 21 testes |
| `PYTHONDONTWRITEBYTECODE=1 python3 -W ignore scripts/toolchain/test_artex_pivot.py` | PASS | 5 testes loopback (listener/forward/SOCKS5/reverse-shell/inválido) |
| `./scripts/check-toolchain.sh` | PASS | pins/locks/SBOM/pivot/wrappers OK |
| `cd web && npx tsc --noEmit`; `npm run lint`; `npx vitest run`; `npm run check:i18n`; `npm run build:static` | PASS | tsc 0 erros; lint rc=0 (177 warnings/751 infos pré-existentes); 42 testes/12 arquivos; 3797 chaves/6 locales; build 32 rotas |
| `docker build --target python-tools/ruby-tools` + imagem final temporária (subagente supply chain) | PASS | `pip check` OK; `evil-winrm -h`; SBOM 693 componentes reproduzível; tamanho 4,46 GB (antes 4,93 GB) |
| `docker inspect .Size` imagem antes/depois | OK | 4.927.757.769 B → 4.459.240.999 B (-468,5 MB) |

## Cobertura P12 (detalhes)
- Vault: criptografia/AAD/rotação/revogação/expiração/escopo implícito+explícito/
  troca de ciphertext/auditoria sem plaintext; injeção toolchain (impacket) com
  redação env/argv/arquivo e auditoria; Bash sandbox com grant 0600, env apenas
  no filho, redação no runner+servidor, LoopbackPorts da própria task e rejeição
  de revogado antes do runner.
- Rede: argv fixo por kind/tool, TTL clamp, escopo/`no_touch`/modo/bounty/
  `raw_sockets`/kill switch, conflito/auto porta local, limite ativo, stop com
  falha de cancelamento mantendo sessão ativa, idempotência, redteam grafo
  `pivot`+cleanup pending→verified, expiração/reconciliação de sessão morta,
  kill switch/emergency stop+resume, hooks de agente/cross-task/bounty.
- AD/rede: validação de argv/escopo/hash/protocolos/scripts/certipy/BloodHound/
  enum4linux; authorize pentest vs bounty; `nmap` XML→JSON; BloodHound com
  vault secret redigido e artefato `artifacts/out.zip` 0640 + SHA-256.
- Runner/i ptables: regra `ESTABLISHED,RELATED` por UID permite replies de
  listener loopback sem liberar NEW; cleanup remove regra/portas; negative
  bypass e DirectCIDRs P11 continuam passando.


## Correções pós-revisão (rodada 2)
- **Escopo/DNS:** `DirectScopeCIDRs` falha fechado para IP proibido resolvido de
  host/domínio do escopo sem IP/CIDR explícito (testes loopback/metadados/mixed
  em `egress/p11_raw_scope_test.go`); `checkDirectToolchainHost` resolve DNS
  sempre (timeout 3s + `CheckTargetScopeResolved`) para wrappers AD/rede e
  sessões de rede; teste `TestP12DirectWrappersRejectForbiddenResolvedHost`.
- **Cleanup confirmado:** `POST /v1/session/cancel` aguarda `session.finalize`
  (até 10s; 504 se não confirmar); stop/expiração/kill switch só fecham/verificam
  após confirmação; falha mantém active/pending (teste
  `TestP12NetworkSessionCleanupRequiresConfirmedCancel`); `EmergencyStop`
  bem-sucedido antecede closeAll; integração rootless 42.76s passou.
- **Lockdown atômico:** shield `ARTEX_SANDBOX_LOCK` instalada antes do rebuild
  da chain principal (`TestP12LockdownShieldInstalledBeforeMainFlush`);
  `resume` retorna erro e só destrava após remover shield; integração P11/P12
  42.76s passou.
- **Nmap NSE allowlist**, senha Impacket sem delimitadores, artefatos BloodHound
  apenas `.zip` via openat O_NOFOLLOW/O_EXCL, auditoria explícita em
  revoke/delete do vault, vault sem chmod silencioso + validação de owner,
  `network_session_max_active` máximo 16 e `--build-arg ARTEX_VERSION=<tag>` no
  build de deploy.


## QA delta (commit `7c1ed4376176`)
- QA independente: **PASS** — `go build/vet`; `go test ./vault ./egress ./sandbox ./agent ./db`;
  `./server` focado P12/P11Raw/P11Toolchain/P8 `28.811s`; suíte completa `./server`
  **182.226s** em DB limpo `qap12d`; integração rootless real **44.53s**
  (perfil AppArmor mantido carregado, produção intocada); `check-toolchain.sh`
  OK; imagem `sha-7c1ed4376176` metadata/version, SBOM `version=sha-...` 694
  componentes, pivot 755, smoke de ferramentas, tamanho 4,46 GB.
- QA observou corretamente o follow-up concorrente (órfãos `starting` por
  `RunID` e remoção de `http-xssed`) ainda não commitado; revalidado localmente
  em `7c1ed4376176+follow-up` com suíte completa `./server` **160.308s** e
  testes focados; novo commit/imagem e QA delta curto finais registrados no
  fechamento abaixo.


## QA delta final (`0d05de9217e9`) e deploy
- QA independente final: **PASS** — `go build/vet`; `./server` focados
  P12/P11Raw/P11Toolchain/P8 **20.077s**; suíte completa `./server` **138.202s**
  em DB limpo `qap12e`; `check-toolchain.sh` OK (verify_supply_chain + 21 wrapper
  + 5 pivot); worktree limpo; imagem `sha-0d05de9217e9` metadata
  `vcs.revision=0d05de9217e9... modified=false`, SBOM version
  `sha-0d05de9217e9` 694 componentes, pivot 755, tamanho 4.459.738.367 B;
  integração rootless/frontend inalterados desde 7c1ed43 (44.53s/42.76s).
- **Deploy `/opt/artex`:** `./scripts/deploy-prod.sh deploy sha-0d05de9217e9`
  rc=0; backup `/opt/artex/backups/20261226T202605Z` (previous
  `sha-063fdc52b6b7`). Smoke produção: health=`sha-0d05de9217e9`; `/` 200;
  `/api/capabilities`/`/api/vault/*`/`/api/eval/ab`/`/api/redteam/attack-catalog`/
  `/api/mcp` 401; artex+sandbox running na imagem nova; postgres/`artex_pgdata`
  preservados (3 dias healthy); sandbox AppArmor enforce + seccomp/systempaths
  + `MaskedPaths=[]`; PATH padrão; pivot/mcp/wrapper 755; sockets 600;
  `data/runtime/vault/master.key` 600 em 0700; logs limpos; DB 4 tabelas P12,
  prompts 23, browser MCP enabled, 6 builtins web_search, findings=0/tasks=0.
- Limpeza local: container PG descartável `artex-p12-pg`, imagens
  intermediárias e temporários removidos; perfil AppArmor mantido carregado.
