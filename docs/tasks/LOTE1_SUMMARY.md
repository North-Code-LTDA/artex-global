# Lote 1 — Núcleo Bug Bounty: resumo consolidado (P0 + P1 + P2)

Data: 2026-12-24 (deploy final 2026-12-24T23:56Z)
Status: **Lote 1 concluído e deployado** — P0, P1 e P2 validados com QA
independente + reviewer e deploy incremental em `/opt/artex`.
Imagem ativa: `ghcr.io/north-code-ltda/artex-global:sha-d033df133615`
(backup `/opt/artex/backups/20261224T235618Z`; rollback com
`./scripts/deploy-prod.sh rollback /opt/artex/backups/20261224T235618Z`).

## Épicos, commits e imagens
- **P0 — Fundação de campanha** (`docs/tasks/p0-fundacao-campanha/`):
  commits `59efa42`..`7c88e16`/`5be30a3`; imagem inicial `sha-754124a488a4`
  (backups `/opt/artex/backups/pre-p0-20261224T184315Z`,
  `/opt/artex/backups/20261224T184318Z`). Programa/Policy/Campanha, budget
  compartilhado com reserva atômica, objetivo contínuo, estagnação estrita e retomada,
  prompts bounty versionados, archive/restore, UI mínima de campanhas/retomada,
  selfupdate neutralizado, pipeline do fork.
- **P1 — Guard determinístico de RoE/escopo/rate limit**
  (`docs/tasks/p1-guard-deterministico/`): commits `a73f5c3`, `5be30a3`,
  `c658501`; imagem `sha-5be30a35e852` (backup `20261224T203926Z`). Pacote `egress`,
  escopo/exclusões/IPs proibidos/DNS, métodos/janela fail-closed, rate/concurrency,
  kill switch, hooks em worker/planner/mainagent, auditoria, settings e UI de
  egresso/export_dir em Settings. Limitações P1 documentadas (DNS rebinding,
  redirects, parser shell não é sandbox).
- **P2 — Memória/fingerprint/dedup/submissões/exportação**
  (`docs/tasks/p2-memoria-dedup-submissoes/`): commits `328f8d8`, `475462a`,
  `4b32012`, `d033df1`; imagem final `sha-d033df133615` (backup
  `20261224T235618Z`). Memória por programa com sanitização/limites/digest no
  contexto, fingerprint forte (endpoint/param/root cause), known issues,
  `possible_duplicate` conservador, ledger de submissions transacional, archive/restore
  de submissions, exportação JSON/MD redigida com download autenticado e UI mínima
  (memória, submissions, downloads, Settings).

## Validação consolidada
- Go: `go build ./...`, `go vet ./...`, `go test ./...` sem DB; PostgreSQL 16:
  suítes `db`, `server` (completa em DB fresco para P2: `ok 156.2s`), `egress`,
  `guard`, `agent` — OK.
- Frontend: vitest 21 testes, `check:i18n` (3233 chaves), `biome check` 0 erros,
  `tsc --noEmit`, `build:static` (31 rotas) — OK.
- QA/reviewer: P0/P1 com rodadas de correção e QA/reviewer finais; P2 QA rodada 1
  FAIL → correções `475462a`; reviewer rodada 1 REQUEST_CHANGES → `4b32012` +
  `d033df1`; QA independente fresca em `d033df1` PASS (~15 min, timebox 25 min);
  reviewer delta APPROVE. Incidente: QA antiga >1h20 no commit antigo foi cancelada e
  substituída por QA fresca focada (registrado em `LOTE_PROGRAM.md` e no
  `TEST_REPORT.md` do P2).
- Deploy/smoke final: `/api/health` → `{"ok":true,"service":"artex","version":"sha-d033df133615"}`;
  `/` 200; `/api/programs/1/memory` sem auth 401; schema P2 presente; postgres preservado;
  logs sem panic/fatal/migration failed; rollback documentado.

## Como testar na UI (produção)
- Habilitar `campaign_enabled` em **System → Settings** se ainda desligado; a flag é
  fail-closed por default.
- **Campaigns**: criar/gerenciar Program/Policies/Campaigns; botão **Memory** abre o
  CRUD de memória do programa (proveniência/seen_count); botões JSON/MD baixam o bundle
  da campanha (salvar no host em `/srv/work/bugbounty/<programa>/<campanha>/` — o
  container não monta essa árvore).
- **Findings → detalhe**: fingerprint/força, endpoint/param/root cause, vínculos de
  duplicata/possível duplicata, known issue; painel de submissions (criar draft,
  transicionar status, excluir quando permitido) e botões JSON/MD (somente com
  `campaign_enabled` e finding vinculado a programa).
- **Settings**: card de egress guard (`egress_guard_enabled`, kill switch),
  `export_dir` (caminho absoluto no servidor; opcional) e nota de download.
- API autenticada (JWT): `/api/programs/{id}/memory`, `/api/memory/{id}`,
  `/api/findings/{id}/submissions`, `/api/submissions/{id}`,
  `/api/findings/{id}/export/download`, `/api/campaigns/{id}/export/download`.

## Atualização pós-Lote 1
- **P1.1 concluído e deployado em 2026-12-25** (Lote 2): imagem
  `ghcr.io/north-code-ltda/artex-global:sha-211169ceb0c1`, backup
  `/opt/artex/backups/20261225T172114Z`, QA independente PASS + reviewer APPROVE;
  ver `docs/tasks/p1-1-fechamento-guard/SUMMARY.md`.
- **P3 + carry-over P1.2 concluídos e deployados em 2026-12-25** (Lote 2): imagem
  `ghcr.io/north-code-ltda/artex-global:sha-5dd77df38efa`, backup
  `/opt/artex/backups/20261225T205147Z`, QA independente PASS (após correções) +
  reviewer APPROVE; commits `d5cf1e4`, `b188f4a`, `0ef2521`, `5dd77df`; flags
  `finding_verification_enabled`/`bounty_nonproxy_tools_enabled` default false; ver
  `docs/tasks/p3-verificacao-triagem/SUMMARY.md`. Próximo épico do Lote 2: P4
  (browser/Playwright via proxy pinado; residual de sockets diretos em Bash/scripts é
  gate antes da primeira campanha real).

## Limitações/riscos e próximos passos
- **P1.1 concluído (texto histórico do fechamento do Lote 1):**
  egresso com IP pinado via proxy dedicado e tratamento de redirects fora do escopo,
  eliminação do flake de timing do `server -race`, e ajustes finais de status/toggles do
  guard se simples. Enquanto P1.1 não estiver em produção, **o guard P1 NÃO é barreira
  dura para campanhas reais**.
- Nenhuma campanha/tarefa real contra alvos AUVP foi iniciada; pré-requisito continua
  sendo P1.1 em produção + escopo/autorização registrados em `/srv/work/bugbounty/`.
- Redação de export/memória é por padrões regex; revisão humana recomendada antes de
  compartilhar relatórios.
- `export_dir` no container só escreve em caminhos internos (ex.: `/app/data`); para
  levar bundles a `/srv/work/bugbounty/<programa>/<campanha>/`, usar download pela
  UI/API e salvar pelo host/OpenCode.
- Layout de export usa IDs de programa/campanha para evitar colisão de slugs; fingerprint
  completo está no conteúdo do bundle.
- `known_issue` não altera status do finding (não há finding alvo), apenas marca
  finding/memória.
