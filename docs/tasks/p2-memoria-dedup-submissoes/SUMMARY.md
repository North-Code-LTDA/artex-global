# P2 — Memória de Programa + fingerprint/dedup + ledger + exportação (SUMMARY)

Data: 2026-12-24 (deploy madrugada 2026-12-25 UTC)
Commits: `328f8d8` (implementação inicial), `475462a` (correções pós-QA/reviewer:
fingerprint forte/possível duplicata, known issues, sanitização robusta, digest no
contexto, ingestão de fatos/assets, submissions, archive/restore e UI/download),
`4b32012` e `d033df1` (achados da revisão: PATCH memória/UI, submissions ativas
concorrentes, redação/export, symlinks, flag de UI e observações baixas).
Imagem em produção: `ghcr.io/north-code-ltda/artex-global:sha-d033df133615`.
Backup do deploy: `/opt/artex/backups/20261224T235618Z` (imagem anterior
`sha-328f8d8eb88d`). Rollback:
`./scripts/deploy-prod.sh rollback /opt/artex/backups/20261224T235618Z`.
Status: **concluído, QA independente PASS e deploy validado** (Lote 1 fechado).

## Entregue
- **Schema aditivo/idempotente:** `program_memory` (escopo por `program_id`,
  `seen_count` com merge incremental, UNIQUE `(program_id, kind, fingerprint)`),
  `findings` com `fingerprint`, `duplicate_of_id`, `possible_duplicate_of_id`,
  `fp_class/asset/endpoint/param/root_cause`, `fp_strength`, `known_issue`,
  `program_id/campaign_id`; `submissions` com índices por finding/program/status;
  setting `export_dir` (default vazio).
- **Memória escopada por programa/company:** CRUD/API (`/api/programs/{id}/memory`,
  `/api/memory/{id}`) com validação de pertencimento de `campaign_id`/`task_id` ao
  programa, sanitização/redação robusta (JSON/headers/Cookie/Set-Cookie, URL userinfo,
  Bearer/JWT/basic, chaves `access_token/client_secret/session_id/csrf`, cloud tokens
  AWS/GitHub/Slack/OpenAI/Google, PEM, `key is/was`), limites/truncamento, `credential_ref`
  apenas metadados/ref (rejeita `user:pass`, assignments e tokens), proveniência
  campaign/task/timestamps e `seen_count`.
- **Ingestão automática:** findings geram memória `finding` (duplicatas/possíveis links
  têm entrada própria sem sobrescrever o achado original); facts via `record_fact` mapeiam
  conclusões negativas para `dead_end`, preservam `confidence=inferred`, e anchors de assets
  geram `asset_tested`/`endpoint_tested`; digest prioriza finding/dead_end/hypothesis sobre
  notas e é seção delimitada dentro de `[CONTEXTO DE CAMPANHA]` (após status/escopo e antes
  da rubrica), com caps 6.000/4.000 bytes e truncamento explícito.
- **Fingerprint/dedup:** SHA-256 canônico sobre programa + classe + asset(host) +
  endpoint/path + parâmetro + root cause. Extração automática de endpoint/parâmetro da
  evidência/assets e campos opcionais no `report_finding` (`endpoint`, `parameter`,
  `root_cause`). Dedup automático somente em match forte/exato dentro do mesmo programa e
  contra alvos ativos (`pending/in_progress/confirmed/risk_accepted`); caso contrário
  registra vínculo `possible_duplicate_of_id` mantendo o status original. Nunca apaga o
  finding; duplicata exata não reseta estagnação nem dispara notificação de "novo finding".
  `known_issues` da policy snapshot é comparado e registrado em `known_issue` + memória
  (`status=known_issue`), sem apagar o finding.
- **Ledger de submissões:** criação restrita a `draft/ready`, plataforma obrigatória,
  uma submissão ativa (`draft/ready/submitted`) por finding/plataforma (advisory lock por
  finding + rechecagem em create/update/troca de plataforma/`withdrawn→draft`), transições
  validadas em transação com `SELECT ... FOR UPDATE`, validação de amount/currency/URL/
  severity, exclusão restrita a `draft/ready/withdrawn` (histórico preservado), sem
  submissão externa automática.
- **Exportação/download:** bundle finding JSON+Markdown (metadados, fingerprint/identidade,
  known issue, vínculos de duplicata, resumo/evidência/relatório sanitizados, submissões
  sanitizadas, referências de tráfego apenas metadados — sem headers/bodies crus) e bundle
  campanha JSON+Markdown (findings com resumo/relatório sanitizados, submissions). Downloads
  autenticados via `GET /api/findings/{id}/export/download?format=json|md` e
  `GET /api/campaigns/{id}/export/download` (JWT + flag). Escrita opcional em `export_dir`
  absoluto, não-root, symlink-safe, atomic write, `safeJoin`/slug sem `..`, diretórios com
  IDs de programa/campanha e `POST .../export` continua disponível quando `export_dir` está
  configurado.
- **Archive/restore:** snapshot inclui `submissions`; restore reinsere submissões,
  sanitiza `program_id`/`campaign_id`/`duplicate_of_id`/`possible_duplicate_of_id` órfãos e
  preenche defaults das novas colunas em archives antigos (com warnings).
- **UI mínima:** painel de memória do programa na página Campaigns (listar/criar/editar/
  excluir/proveniência/seen_count), painel de submissões no detalhe do finding (criar,
  transicionar status, excluir quando permitido) e botões de exportação condicionados a
  `campaign_enabled` + vínculo ao programa, indicadores de fingerprint/duplicata/known
  issue + links de vínculo no detalhe e badges na lista, botões de download JSON/MD por
  finding e por campanha, e card em Settings com toggles de `egress_guard_enabled`/
  `egress_kill_switch` e configuração de `export_dir`.
- **Nota de produção:** o container monta apenas `/opt/artex/data` e `/opt/artex/skills`;
  `/srv/work/bugbounty` não é montado. O fluxo para salvar bundles em
  `/srv/work/bugbounty/<programa>/<campanha>/` é o download autenticado pela UI/API, feito
  pelo usuário/OpenCode no host fora do container.

## Validação e QA
- Local: `go build/vet`, `go test ./...` sem DB, PostgreSQL 16 (DB/API P2/archive/schema),
  suíte completa `server` em DB fresco (156s), frontend vitest 21 testes, i18n 3233 chaves,
  biome 0 erros, tsc, build:static 31 rotas — OK.
- QA independente rodada 1 (commit `328f8d8`): FAIL — achados corrigidos em `475462a`.
- QA independente fresca (commit `d033df1`, timebox 25 min, ~15 min): **PASS** em todos os
  RF-P2 e probes próprios (DB/server/UI/export/symlink/archive).
- Reviewer rodada 1 (`475462a`): REQUEST_CHANGES — corrigido em `4b32012`/`d033df1`;
  rodada 2 (`4b32012`): **APPROVE** (observações baixas corrigidas em `d033df1`).
- Incidente de processo: a primeira QA da rodada 2 ficou >1h20 rodando suítes completas no
  commit antigo `475462a`; sessão interrompida, container/processo limpos e QA fresca focada
  executada com timebox explícito. Registro em `TEST_REPORT.md`/`LOTE_PROGRAM.md`.
- Detalhes: `docs/tasks/p2-memoria-dedup-submissoes/TEST_REPORT.md` e `REVIEW.md`.

## Deploy/smoke
- Build a partir de `d033df1`; `/opt/artex` checkout `d033df133615`; imagem
  `ghcr.io/north-code-ltda/artex-global:sha-d033df133615`.
- Backup `/opt/artex/backups/20261224T235618Z` (dump + data/skills + compose/.env + imagem
  anterior); `postgres:16-alpine` preservado.
- Smoke: `/api/health` → `{"ok":true,"service":"artex","version":"sha-d033df133615"}`;
  `/` HTTP 200; `/api/programs/1/memory` sem auth HTTP 401; schema verificado
  (`program_memory`, `submissions`, `seen_count`, `possible_duplicate_of_id`,
  `known_issue`, `fp_endpoint` = 1/3); `ARTEX_SELFUPDATE_DISABLED=1`; logs sem
  panic/fatal/migration failed.
- Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261224T235618Z`.

## Limitações/observações
- **P1.1 ainda não implementado:** o guard P1 (egress) NÃO é barreira dura para campanhas
  reais até IP pinado via proxy dedicado + tratamento de redirects fora do escopo; nenhuma
  campanha/tarefa real contra alvos AUVP deve ser iniciada até P1.1 em produção e
  escopo/autorização registrados em `/srv/work/bugbounty/`.
- Fingerprint forte exige endpoint + (parâmetro ou root cause); casos sem endpoint ou sem
  esses dados ficam como `possible_duplicate`, nunca `duplicate` (fallback por nome não é
  usado para evitar colisões).
- `known_issue` marca o finding/memória (`status=known_issue`) sem alterar o status do
  finding nem apontar `duplicate_of_id` (não há finding alvo).
- Layout de exportação usa `<program-slug>-<id>/<campaign-slug>-<id>/finding-<id>-<fp12>`;
  difere do literal da SPEC (`<program_slug>/<campaign_slug>/<finding_fingerprint>`) para
  evitar colisão de slugs; fingerprint completo está no JSON/Markdown.
- Redação é por padrões/regex; revisão humana continua recomendada antes de compartilhar
  relatórios externamente.
- Ingestão de assets/endpoints é derivada de facts ancorados (cobertura pode ser parcial).
- `-race` do server tem flake de timing conhecido (será tratado em P1.1).
