# TEST_REPORT — P4.1/P1.3

## Ambiente
- Repositório `/srv/work/dev/artex`, branch `feat/p0-fundacao-campanha`.
- PostgreSQL descartável `artex-p41-pg` (`127.0.0.1:55441`, DBs `p41*`); nenhum alvo
  real/AUVP, nenhum `/opt/artex` acessado durante os testes.
- Imagem descartável `ghcr.io/north-code-ltda/artex-global:sha-p41test` (build local)
  usada para validar iptables/templates/caps sem tocar produção.

## Testes adicionados/atualizados
- `egress/proxy_test.go`: `TestProxyIssueTokenTTLRevokeForgetAndUnixSocket` (TTL,
  revogação, `ForgetTask`, listener Unix 0600, 407 sem auth, remoção do socket no Close).
- `sandbox/sandbox_test.go`: forwarder HTTP/CONNECT (injeção de credencial, overwrite de
  header forjado, túnel), fachada da API de toolchain (allowlist + injeção de token),
  `buildChildEnv` (strip de tokens/proxy/CA), client fail-closed, grant 0600/symlink.
- `sandbox/runner_integration_test.go` (`ARTEX_SANDBOX_INTEGRATION=1`): teste real em
  container com `NET_ADMIN` + caps exatas do compose (`cap_drop ALL`, `no-new-privileges`,
  `--network none`): proxy permitido via broker; env sem tokens; UID não-root; impossível
  listar broker; API de toolchain com token injetado; negativos Python raw socket,
  `curl --noproxy`, `nc`, `/dev/tcp`, symlink/cópia de curl, socket direto à porta raiz;
  workspace compartilhado na mesma tarefa via GID e leitura cruzada de outra tarefa
  bloqueada; processo `setsid` órfão morto; grant expirado rejeitado.
- `agent/sandbox_test.go`: `RequiresSandbox` só bounty; substituição Bash/WebFetch e
  remoção shell_*; env seguro; fail-closed sem hook; background rejeitado; WebFetch
  sandboxed/schema/estático; `BashEnv` nil em sandbox.
- `server/p41_test.go`: broker de grants/socket fake + proxy real (grant 0600, token
  válido durante run, revogação 407 após, wrapper token revogado, sem segredo no RPC/env,
  kill switch/non-bounty/socket ausente fail-closed, `toolchainEnv` sem token, hard-block
  MCP/browser/Playwright); `/api/toolchain/exec` com binários fake (httpx com proxy/env
  sem segredo do servidor e token redigido, ffuf outfile/traversal/FUZZ, subfinder
  passivo sem proxy/allowlist, dnsx, nuclei templates ausentes, escopo/token/campo
  desconhecido/active off/kill switch/toolchain off); custom command/script via sandbox;
  WebFetch e custom HTTP pinados.
- `server/finding_verifications_test.go`: stub de teste do sandbox (emula broker emitindo/
  revogando token real do proxy) para os testes P3 de verifier/reporter Bash.
- `server/p4_test.go`: expectativa de authorize sem `proxy_url`; casos adicionais de
  falsos positivos do scanner (Python/Node/awk/`$()`/xargs/pipe-shell benignos e
  execução inline ainda bloqueada).
- `scripts/toolchain/test_artex_bounty_tool.py`: 14 testes reescritos para o contrato
  API exec (mock authorize/exec/ingest), sem binários locais; URL malformada sem
  traceback; timeout/exit; token header opcional (broker); URL API loopback; payloads
  ffuf/dnsx/sqlmap/nuclei/katana/gau/wayback.

## Resultados (pré-QA, DBs frescos `p41z_*`)
- `CGO_ENABLED=0 go vet ./...` OK; `go build ./...` OK.
- `go test ./db -count=1`: **ok 105.6s**.
- `go test ./evidence -count=1`: **ok 17.3s**.
- `go test ./agent -count=1`: **ok 13.7s**.
- `go test ./config ./report ./notify ./traffic ./egress ./guard ./intercept ./sandbox -count=1`:
  **todos ok** (traffic 5.6s; sandbox 0.08s; demais &lt;0.4s).
- `go test ./server -count=1`: **ok 180.7s** (suíte completa; falhas transitórias de
  testes legados P3 sem stub de sandbox e flake de TempDir em P4DeepDive foram corrigidas
  e revalidadas).
- `python3 scripts/toolchain/test_artex_bounty_tool.py`: **14/14 OK**.
- Integração real do sidecar (caps exatas do compose, imagem `sha-p41test` com
  `iptables`): **PASS 27.4s**.
- Frontend: `npx tsc --noEmit` OK; `npx biome check --diagnostic-level=error` 0 erros;
  vitest 9 arquivos/32 testes OK; `npm run check:i18n` 6 locales/3510 chaves OK;
  `npm run build:static` OK (32 rotas); `scripts/check-web-cjk.py` 0 vazamentos;
  `scripts/check-doc-links.py` 0 links quebrados.
- Compose: `docker compose config -q` OK; `deploy-prod.sh` `bash -n` OK; imagem validada
  com 14633 templates YAML, `iptables`, subcomando `sandbox-runner`, wrapper e tmpfs
  ocultando bins; container `sandbox-runner` sobe com caps exatas/socket 600/grants 700.

## QA independente e reviewer
- Pendente (executar sobre o commit de implementação antes do deploy).
