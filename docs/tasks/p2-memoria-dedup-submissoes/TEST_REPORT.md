# P2 — Test Report

## Rodada local (implementador)
- `go build ./... && go vet ./...` — OK.
- `go test ./... -count=1` sem DB — OK.
- PostgreSQL 16 temporário: `go test ./db/` (P2/schema/archive/facts/dedup) e
  `go test ./server/` suíte completa em DB fresco (`ok server 156.219s`) — OK.
- Frontend: vitest 21 testes (7 arquivos), `check:i18n` 3233 chaves, `biome check` 0
  erros, `tsc --noEmit`, `build:static` 31 rotas — OK.

## QA independente — rodada 1 (commit `328f8d8`)
- **FAIL**: fingerprint grosseiro sem endpoint/param/root cause; sem known issues;
  sanitização insuficiente; digest fora do bloco/limite; ingestão incompleta; API sem
  ownership de campanha/task; submissions criando em status terminal; export sem
  tráfego/download/UI; cobertura baixa. Corrigido em `475462a` e seguintes.

## QA independente — rodada 2 (commit `d033df1`)
- Sessão antiga (commit `475462a`) excedeu 1h20 rodando suítes completas repetidas;
  foi interrompida (`session.interrupt`), processo/container `qa-p2-pg-475462a`
  removidos e a ocorrência registrada. QA fresca executada em cópia limpa
  `/tmp/qa-p2-d033`, timebox 25 min (~15 min), PostgreSQL 16 próprio porta 55443.
- **Veredito: PASS** em RF-P2-01..08, archive/restore, UI mínima, auth/flag e mount.
- Comandos: build/vet; `go test ./...` sem DB (18 pacotes ok); DB focado 9 testes
  (22.2s); server focado 6 testes (24.2s); probes QA próprios DB (5 testes) e server
  via `Handler()` real (12 rotas 401/404, export/redação/symlink/export_dir=/ 400);
  vitest 21 testes; i18n; biome 0 erros; tsc; build:static 31 rotas — **todos OK**.
- Sem falhas bloqueantes; observações não bloqueantes: layout de export com IDs,
  known_issue não altera status, sem fallback por nome, redação por regex, SUMMARY
  atualizado após a QA.

## Incidente/timebox
- A primeira QA da rodada 2 foi cancelada após >1h20 sem limite; nova QA independente
  concluiu em ~15 min com escopo focado e `timeout` explícito por comando.

## Deploy
- Imagem `ghcr.io/north-code-ltda/artex-global:sha-d033df133615`; backup
  `/opt/artex/backups/20261224T235618Z`; `/api/health` OK; `/` 200; rota P2 sem auth
  401; schema/colunas P2 verificados; rollback documentado no SUMMARY.
