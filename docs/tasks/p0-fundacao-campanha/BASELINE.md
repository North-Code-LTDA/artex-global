# Baseline — 2026-12-24

Ambiente: VPS de desenvolvimento (`/srv/work/dev/artex`), host `linux/x86_64`, Docker
`29.10.2`, Node `v22.24.0`, npm `10.9.9`. Go e `psql` não estão instalados no host;
baseline executado com contêineres `golang:1.26` (go1.26.12) e `postgres:16-alpine`
temporários. Nenhum dado ou contêiner de produção foi tocado.

## Backend — sem DB (CI `go` job)

Comando:

```bash
docker run --rm -v /srv/work/dev/artex:/src -w /src golang:1.26 \
  sh -c 'go build ./... && go vet ./... && go test ./... -count=1'
```

Resultado: **PASS** (`BUILD_OK`, `VET_OK`, `EXIT=0`).

- `go build ./...` — OK
- `go vet ./...` — OK
- `go test ./... -count=1` — todos os 17 pacotes com testes OK (`agent`, `cmd/artex`,
  `config`, `db`, `evidence`, `guard`, `intercept`, `llmpool`, `llmrec`, `mcphttp`,
  `notify`, `report`, `selfupdate`, `server`, `sidequestion`, `traffic`; `enrich` sem
  testes). Testes que exigem DB são pulados nesse modo.

## Backend — integração com PostgreSQL (CI `go-db` job)

PostgreSQL 16 temporário em rede Docker isolada (`artex-baseline-pg` /
`artex-baseline-net`, removidos ao final), um banco limpo por pacote, comando por
pacote:

```bash
docker run --rm --network artex-baseline-net -v /srv/work/dev/artex:/src -w /src \
  -e ARTEX_PG_DSN='postgres://artex:artex@pg:5432/test_<pkg>?sslmode=disable' \
  golang:1.26 go test ./<pkg>/ -count=1
```

Resultado: **PASS** (`DB_BASELINE_EXIT=0`) para os pacotes do matrix do CI:

| Pacote | Resultado | Tempo |
| --- | --- | --- |
| `agent` | ok | 28.966s |
| `config` | ok | 0.037s |
| `db` | ok | 135.449s |
| `evidence` | ok | 10.862s |
| `llmrec` | ok | 3.545s |
| `server` | ok | 99.834s |

## Frontend — CI `web` job

Comandos em `/srv/work/dev/artex/web` (e guarda CJK na raiz):

```bash
npm ci --no-audit --no-fund
npm run test -- --run
npm run check:i18n
npm run build:static
npm run check
python3 -I ../scripts/check-web-cjk.py
```

Resultado: **PASS** (`EXIT=0`).

- `npm ci` — OK
- Vitest — 6 arquivos / 19 testes passaram
- `check:i18n` — OK (chaves dos 5 locales consistentes)
- `build:static` — OK (Next.js compilou e exportou 31/31 páginas)
- `biome check` — OK, 0 erros; 127 warnings e 659 infos (dívida de lint pré-existente,
  warnings não bloqueiam o gate)
- Guarda CJK — 30 HTML verificados, 0 vazamentos de hanja

## Produção (somente leitura)

- `/opt/artex` no commit `06b36d7`, remoto `origin` = `jiwoochris/artex-global`
  (atenção: aponta para o upstream, não para o fork).
- Containers: `artex-artex-1` (`ghcr.io/jiwoochris/artex-global:v0.3.15-global.1`) e
  `artex-postgres-1` (`postgres:16-alpine`, volume `artex_pgdata`).
- `GET /api/health` → `{"ok":true,"service":"artex","version":"0.3.15-global.1"}`.
- `/opt/artex/data` ~136 KB (índice de tráfego/CA).

## Observações

- Artefatos gerados pelo baseline no workspace: `web/node_modules/`, `web/.next/`,
  `web/out/` (ignorados pelo Git). Nenhuma alteração em código-fonte.
- O binário com frontend embutido (`-tags embedui`) será validado no pipeline de
  build/deploy do fork (P0), pois o baseline cobriu build Go e build estático do web
  separadamente, igual ao CI atual.
