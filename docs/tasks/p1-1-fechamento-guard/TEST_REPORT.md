# P1.1 — Test Report

## Rodada QA 1 (commit `e5d1947`)
- Veredito: **FAIL** apenas em 1 requisito: dupla contagem de rate/concorrência para
  Bash/WebFetch (preflight P1 + proxy P1.1); também observou fail-closed de `taskNum<=0`.
- Todos os demais critérios PASS: CA 0600, tokens/auth 407, isolamento por tarefa,
  credenciais fora de prompt/tráfego/gravação/log, HTTP/HTTPS pinado sem DNS real,
  escopo/exclusão/IP proibido/método/janela/kill switch/guard disabled, redirects
  out-of-scope 403 e same-host 200 (HTTP/HTTPS), captura de tráfego sem credenciais,
  `trafficRecording` desacoplado, `-race` determinístico (5/5), Settings/i18n/UI e
  regressões P0/P1/P2.

## Correções (`f051cb4`, `2cd9c86`, `211169c`)
- Rate/concorrência em camada única: `egress.IsProxyEgressTool` (Bash/WebFetch/shell
  interativo) → preflight valida apenas política (`CheckWithIPs applyRate=false`), proxy
  aplica rate/concorrência por requisição HTTP(S).
- Host validado em HTTP e CONNECT; rotação de folha/TTL 24h; CA 0600/symlink-safe;
  `NO_PROXY` limpo; timeouts/WaitGroup/close; redirects múltiplos/controle/backslash;
  HEAD CL; `GetTask` fail-closed; `taskNum<=0` fail-closed; hook forget token; comentário
  ProxyCACert atualizado; limitações documentadas.
- Testes adicionados: proxy HTTP/HTTPS/curl/token/Host/redirect variants/leaf rotation/CA
  perms/symlink/Close auth; server integração DB/kill switch/guard disabled/rate
  30 req/min+max_concurrent=1/shell tools/ForgetTask via DeleteTask; `RecordExchange`; NO_PROXY.

## Rodada QA 2 (follow-up focado delta `e5d1947..211169c`)
- Veredito: **PASS** (timebox 20 min, ~5 min, PostgreSQL 16 próprio; sem tocar `/opt/artex`).
- `go build/vet`, `go test ./...` sem DB, server/agent/egress/traffic focados, `-race`
  (inclusive budget `-count=3`) — OK.
- Reprodução real do fluxo pré-tool+proxy com política `requests_per_minute=30` e
  `max_concurrent=1` para Bash/WebFetch/shell_open/shell_send: preflight `release=nil`,
  1ª requisição HTTP pelo proxy **200**, 2ª imediata **403 rate**, concorrência em voo
  **403** e liberação posterior **200**; ferramenta não proxyada mantém lease no preflight.
- Frontend inalterado desde `e5d1947` (0 linhas em `web/`); checagens da rodada 1 mantidas
  (vitest 21, i18n 3235, biome 0 erros, tsc, build:static).

## Deploy/smoke
- Imagem `ghcr.io/north-code-ltda/artex-global:sha-211169ceb0c1`; backup
  `/opt/artex/backups/20261225T172114Z`; `/opt/artex` checkout `211169c`.
- Smoke: `/api/health` OK versão nova; `/` 200; `/api/settings` sem auth 401; container
  `ARTEX_SELFUPDATE_DISABLED=1`; `/app/data/egress-proxy-ca.pem` modo `600`; logs sem
  panic/fatal/migration failed; postgres preservado.
- Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261225T172114Z`.
