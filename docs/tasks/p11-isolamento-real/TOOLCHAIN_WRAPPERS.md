# P11 — Correção server-side de dalfox/arjun e wrappers

Data: 2026-12-26. Escopo: `server/toolchain_exec.go`, `server/toolchain_api.go`,
`server/toolchain_guard.go`, `scripts/toolchain/artex-bounty-tool`,
`scripts/toolchain/test_artex_bounty_tool.py`, `scripts/check-toolchain.sh`,
teste novo `server/p11_toolchain_test.go` e este documento. Sem commit/push;
`/opt/artex` e produção não foram tocados.

## Mudanças

- `toolchainWrappers` agora inclui `dalfox: active` e `arjun: active`
  (opt-in via `active_tools`, como ffuf/nuclei/sqlmap). Authorize e exec
  continuam exigindo campanha/política/escopo, kill switch, janela e proxy
  pinado; ingest aceita os dois tools via o mesmo mapa e mantém saída como
  fatos/leads (sem criar findings).
- `buildToolchainArgv`:
  - **dalfox**: valida target com `parseToolchainHTTPURL` + `checkToolchainScope`
    (escopo, exclusões, no_touch, janela) e monta argv sem shell:
    `scan <target> -f json -S --no-color --proxy {{PROXY_URL}} --workers 1 --rate-limit 5 --timeout 10 --scan-timeout 60`.
    `proxyNeeded=true`. `--skip-mining-dom` foi conferido no help mas **não**
    usado para não desativar capacidade sem motivo.
  - **arjun**: mesma validação de URL/escopo; argv sem shell:
    `-u <target> -o {{TMPDIR}}/arjun.json -t 1 -T 10 --rate-limit 5 -q`.
    `proxyNeeded=true`; arjun não tem flag `--proxy`, recebe o proxy pinado via
    `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY` (e variantes minúsculas) injetado pelo
    `toolchainExec`.
  - Timeout efetivo continua vindo do perfil de capacidade (`toolchainExec`).
- `toolchainExec`: generalizou o arquivo de saída server-side (ffuf/arjun);
  para arjun lê `filepath.Join(tmpDir, "arjun.json")` como stdout quando
  existe, aplica o limite de saída e a redação do token proxy antes de
  responder. O placeholder `{{TMPDIR}}` é substituído pelo diretório
  temporário do run; `{{PROXY_URL}}` nunca chega literal ao binário.
- Wrapper `scripts/toolchain/artex-bounty-tool`: removido o aviso P10 de que o
  servidor ainda não incluía dalfox/arjun; help atualizado. Os subcomandos já
  enviavam `tool`/`target` via authorize/exec/ingest e nunca executam binário
  localmente; testes Python passaram a validar que o payload de exec não
  carrega proxy/token.
- `toolchain_guard.go`: confirmado (sem alteração necessária) que
  `artex-bounty-tool dalfox|arjun` é permitido pelo scanner de Bash bounty
  (inclusive sob `env`/`sudo` e caminho absoluto do wrapper), enquanto
  `dalfox`/`arjun` crus e `/opt/artex-tools/bin/dalfox|arjun` são bloqueados.
  Coberto por `TestP11ToolchainGuardDalfoxArjunWrapperAllowedRawBlocked` e pelo
  teste P10 existente de binários expandidos.

## Flags conferidas na imagem `sha-87d987ac77de`

Comandos executados com `docker run --rm --entrypoint ...` (sem tocar produção):

- `dalfox --help` / `dalfox scan --help`: dalfox v3.3.0; `scan` é subcomando;
  existem `-f/--format` (inclui `json`), `-S/--silence`, `--no-color`,
  `--proxy <PROXY>`, `--workers`, `-r/--rate-limit`, `--timeout`,
  `--scan-timeout` e `--skip-mining-dom` (não usado). Binário em
  `/opt/artex-tools/bin/dalfox`.
- `arjun --help`: arjun 2.2.7; existem `-u`, `-o`/`-oJ` (arquivo JSON), `-t`,
  `-T`, `-q`, `--rate-limit`; **não existe** `--proxy`. `/opt/artex-tools/bin/arjun`
  é symlink para `venv/bin/arjun`. Inspeção do pacote confirmou que o exporter
  JSON grava em `mem.var['json_file']` (o caminho de `-o`) quando há parâmetros
  e que `requests` usa proxy do ambiente por padrão (`trust_env`).

## Testes e resultados

- `go build ./...` — **PASS**.
- `go vet ./...` — **PASS**.
- `python3 scripts/toolchain/test_artex_bounty_tool.py` — **PASS** (19 testes).
- `bash scripts/check-toolchain.sh` — **PASS** (`check-toolchain: OK (pins verified per artifact, 19 wrapper tests passed)`).
- `ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55453/artex_test?sslmode=disable' go test ./server -run 'TestP11Toolchain' -count=1 -v` — **PASS**:
  - `TestP11ToolchainDalfoxArjunArgvAuthorizeAndScope`: argv/placeholder em
    bounty e pentest; authorize retorna `allowed=true`, `action=active`,
    `proxy_required=true`; rejeita fora de escopo, exclusão, URL com
    credenciais, esquema inválido e no_touch redteam; `active_tools` off nega
    authorize e exec (403).
  - `TestP11ToolchainDalfoxArjunExecProxyOutputAndRedaction`: scripts fake em
    `toolchainBinDir` capturam argv/env; dalfox recebe `--proxy` resolvido e
    devolve JSON stdout; arjun recebe `-o <tmp>/arjun.json` e env
    `HTTP(S)_PROXY/ALL_PROXY`, tem o arquivo lido como stdout (ruído de stdout
    ignorado); token proxy é redigido em stdout/stderr/arquivo e nunca aparece
    na resposta nem o placeholder literal chega ao binário.
  - `TestP11ToolchainGuardDalfoxArjunWrapperAllowedRawBlocked`: wrapper
    permitido, binário cru bloqueado.
- PG descartável `artex-p11-toolchain-pg` (Postgres 16, `127.0.0.1:55453`)
  removido ao final.

### Observações de execução

- `go test ./server -run 'TestP11Toolchain|TestP8|TestP41' -count=1` executou
  com PG descartável e **falhou apenas em 2 testes fora do escopo desta
  frente**, por mudanças concorrentes em arquivos de outro trabalho
  (`server/p4_flags.go`, `server/capability_profiles.go`, `server/egress_guard.go`):
  - `TestP41SandboxBrokerGrantsRevocationAndFailClosed` — motivo retornado
    para `mcp__browser__navigate` foi `"egress: MCP tool without determinable
    target is blocked in bounty mode (fail-closed)"` em vez de conter
    `"disabled"`.
  - `TestP8CapabilitiesProfilesAdminAPIOverridesAuditAndLimits` — `bounty` expõe
    `non_proxy_tools=true` com `origin=default`.
- `TestP10NewWrappersFailClosedInServerAllowlist` (em
  `server/p10_network_guard_test.go`, arquivo não editado por esta frente)
  ficou obsoleto: ele afirmava que dalfox/arjun eram negados como
  "unsupported tool wrapper", comportamento intencionalmente alterado aqui.
  Precisa ser atualizado pela integração para o novo contrato (active opt-in).
