# P5 — Evidência, relatórios/templates e pt-BR (SUMMARY)

Status: **concluído, validado (QA independente PASS + reviewer APPROVE) e deployado em produção (`/opt/artex`) em 2026-12-26**. Fecha o Lote 2.
Commits: `f43b36b` (implementação), `07313e5` (correções QA/reviewer) + commit de docs.
Imagem ativa: `ghcr.io/north-code-ltda/artex-global:sha-07313e57c30e`
(anterior `sha-65e44dc9266c`; backup `/opt/artex/backups/20261226T005756Z`).
Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T005756Z`.

## Entregue
- **pt-BR/pt real no backend:** `config.NormalizeLanguage` aceita `pt`, `pt-br`, `pt_BR`,
  `pt-BR` e canonicaliza para `pt-BR` (demais locales preservados; legados/desconhecidos
  caem em fallback seguro); `agent.SupportedOutputLangs`/`langPhrase`/`langBare` +
  `langDirective` pt-BR mantendo o raciocínio interno em chinês intacto; notificações
  (markdown/HTML/Telegram/Feishu/DingTalk/etc.) com catálogo próprio para 6 idiomas e
  severidade/status/links/placeholders localizados; `trMsg` com pt-BR curado + fallback
  para inglês (nunca coreano/chinês) e catálogo extra para mensagens P5; validação de
  `output_language` em settings com erro localizado; prompts/config existentes preservados
  (sem migração destrutiva).
- **Relatórios localizados + templates por plataforma:** `report/lang.go` (catálogo 6
  idiomas) aplicado a `report.Markdown`, `FindingsMarkdown`, `SingleFindingMarkdown`,
  `FindingsCSV` e `findingTrafficMarkdown` (mantendo golden coreano); `report/templates.go`
  com `generic`, `bugpay`, `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, defaults
  localizados, placeholders validados/sem campos arbitrários/limite 20 KB, override
  customizado por settings `report_templates`, watermark de rascunho que não pode ser
  removido por template custom, vídeo BugPay opcional (link http(s), sem upload), agregados
  de tarefa/campanha; APIs `GET/PUT/DELETE /api/report/templates...`,
  `GET /api/findings|tasks|campaigns/{id}/report` (JSON/MD; gate JWT+campanha); relatório
  final somente para finding `verified` quando a verificação independente está ativa
  (rascunho claramente marcado caso contrário; legado flag-off preservado).
- **Evidência/PoC por finding:** tabelas aditivas `finding_attachments`,
  `finding_evidence_bundles`; `evidence/redact.go` (headers/cookies/auth removidos,
  PII/segredos/URLs/curl sanitizados, detecção de binário, limite de corpo 256 KB,
  filename seguro); `evidence/auto_bind.go` (vínculo determinístico host+path exatos em
  janela de verificação P3/descoberta, cap 5, proveniência `[auto:*]`, sem duplicar,
  preservando edição/remoção/ordenação); `evidence/bundle.go` (preview redigido com
  contagem/rótulos, versão incremental atômica, ZIP com manifesto+hashes SHA-256 por
  arquivo e do pacote, report.md, finding.json, evidências ordenadas com request/response
  redigidos, curl.sh, anexos, verificação/referências, validação anti zip-slip/traversal,
  limites 10 MiB/anexo e 25 MiB/finding e 50 MiB/bundle, escrita atômica 0600, download
  autenticado com verificação de hash/tamanho); APIs de preview/listagem/exportação/
  download, anexos (multipart com filename bruto validado) e auto-bind.
- **Ledger P2 integrado/auditado:** tabela `submission_audit`; auditoria transacional em
  create/update/transition/delete com changes/actor; gate `verified` para `ready`/
  `submitted` também no DB (quando campanha+verificação ativas; legado flag-off mantido);
  APIs `GET /api/campaigns/{id}/submissions`, `.../submissions/audit`; UI de submissões no
  detalhe com edição manual de ID/URL/severidade/payout/feedback + histórico de auditoria;
  painel de submissões/auditoria na campanha; nenhuma submissão externa automática.
- **UI/i18n 6 locales:** locale `pt-BR` no seletor/runtime/loaders/date-locale;
  `web/messages/pt-BR.json` com paridade total (3510 chaves) e tradução dos namespaces
  principais (nav, Settings, Campaigns, Recon, Tasks, Findings, verificação, relatório,
  exportação, submissões, erros de UI); novos painéis: relatório/evidência/anexos/bundles
  no detalhe do finding, submissões campanha + relatório agregado (diálogo), card de
  templates de relatório em Settings, relatório por template na aba Report da tarefa;
  `Markdown` não carrega imagens remotas (conteúdo de alvo não confiável).
- **Correções pós-reviewer (rodada 1):** auto-bind determinístico com consulta SQL por
  janela temporal + host exato (sem `LIMIT 200 ASC` ruidoso/substring), hosts e candidatos
  ordenados por `(ts,id)`, hook `AutoBindEnabled` ligado a `campaignEnabled` (legado sem
  auto-bind), watermark de rascunho sempre prefixado e vídeo BugPay por AST, `BundleVersion`
  preenchido no render, `final` recalculado dentro da transação via
  `VerificationGateEnabled`, anexos `BYTEA` carregados só no bundle, `SubmissionPatch` com
  limpeza explícita de campos/`clear_amount` na UI/API, `Content-Disposition` via
  `mime.FormatMediaType`, `Cache-Control: no-store`/`nosniff` nas respostas JSON P5,
  heurística de redação ampliada para headers/query (`X-Custom-Auth`, `Authentication`,
  `pass`, `credential`). Testes adicionados para volume >200, multi-host/cap, hook on/off,
  watermark/vídeo injetados, `BundleVersion`, gate transacional, limpeza de campos e
  headers no-store.
- **Testes:** backend (config/agent/notify/report/db/evidence/server) incluindo golden
  pt-BR sem vazamento coreano/chinês, templates/placeholders, rascunho/final, BugPay/vídeo,
  agregados, redação/curl, auto-bind cap/janela/dedup/edição, bundle ZIP/hashes/limites/
  anexos, gate de submissão servidor+DB, auditoria, download auth, settings pt; frontend
  vitest 32 (incl. pt-BR), tsc, biome 0 erros, check:i18n 3510 chaves, build:static 32
  rotas, check-web-cjk 0 vazamentos.

## Limitações/riscos
- Redação é por padrões/regex; revisão humana explícita continua obrigatória; anexos de
  imagem/PDF fornecidos pelo usuário não são redigidos no conteúdo (aviso na UI e no
  manifesto; anexos texto .txt/.log/.json/.csv são redigidos no upload). Formatos exóticos
 /ofuscados ainda podem escapar (limitação residual de regex; heurísticas de headers/query
  ampliadas pós-QA: `pass`, `sid`, `PHPSESSID`, `signature`, `<password>`, `<input>`,
  `Bearer` curto, continuação de header dobrado).
- Identificador de conta de teste é mantido como metadado de reprodução (decisão da SPEC);
  não passar e-mail/senha/segredo como identifier — apenas rótulo/identificador de conta
  de teste cadastrada pelo operador.
- Tradução pt-BR cobre os namespaces/fluxos principais (nav, Settings, Campaigns, Recon,
  Tasks, Findings, verificação, relatórios/exportação, submissões, templates, auth) e o
  seletor/runtime/6 locales; telas secundárias (parte de taskDetail/agentEditor/llmPage/
  notifyPage/approval) permanecem parcialmente em inglês como dívida de tradução.
- O bundle P5 é baixado autenticado pela UI/API e salvo pelo usuário/OpenCode em
  `/srv/work/bugbounty/<programa>/<campanha>/`; o container não monta a árvore de campanhas
  e `export_dir` do P2 não é usado por esse fluxo.
- Auto-vínculo usa host+path exatos + janela temporal (índice de tráfego não tem atribuição
  por tarefa), limitado a 5 vínculos/finding, revisável/removível.
- Bundles ficam no store de evidência do container sem GC específico por versão (arquivos
  órfãos após exclusão do finding podem permanecer; DB cascateia).
- Vídeo BugPay é apenas referência http(s) opcional; sem upload automático.
- Gates para campanha real (P4.1/P1.3) permanecem abertos e registrados em
  `LOTE_PROGRAM.md`; nenhuma campanha real foi iniciada.


## Validação, QA/reviewer e deploy
- **Autor (commit `07313e5`, DBs frescos `p5fin_*`)**: `go build ./...`, `go vet ./...`;
  `./db` 113.4s; `./evidence` 13.9s; `./agent` 18.0s; `./server` 177.7s; `./config`,
  `./report`, `./notify`, `./traffic`, `./egress`, `./guard`, `./intercept` ok; frontend
  `tsc`, biome 0 erros, vitest 9/32, `check:i18n` 3510 chaves/6 locales, `build:static`
  32 rotas, `check-web-cjk` 0 Han; `check-doc-links` 0 quebrados.
- **QA independente**: rodada 1 **FAIL** em `f43b36b` (watermark suprimível, auto-bind
  volume/determinismo/hook, gate `final` fora da tx, `BundleVersion=0`, ledger sem limpar
  campos + achados baixos/médios: agregado vazio final, manifesto `redaction.reviewed`,
  redação de formatos corporais/URL/header dobrado, ReportTab) → correções em `07313e5` →
  rodada 2 **PASS** (testes + probes independentes; achados remanescentes apenas baixos/
  limitações documentadas). Ver `TEST_REPORT.md`.
- **Reviewer independente**: rodada 1 **REQUEST_CHANGES** (alto: auto-bind SQL/LIMIT 200 e
  determinismo; médios: hook incondicional, watermark/vídeo por substring, `BundleVersion`,
  gate fora da tx; baixos: anexos BYTEA em relatórios, limpeza de campos, Content-Disposition,
  cache/no-store, heurística de redação, docs) → correções em `07313e5` → rodada 2
  **APPROVE** (sem bloqueadores; baixos residuais aceitos/documentados). Ver `REVIEW.md`.
- **Deploy incremental em `/opt/artex`**: `./scripts/deploy-prod.sh build --tag
  sha-07313e57c30e` + `deploy sha-07313e57c30e`; backup
  `/opt/artex/backups/20261226T005756Z` (pg_dump, data, skills, compose/.env anterior,
  previous-image `sha-65e44dc9266c`); `postgres` preservado (artex_pgdata intacto); apenas
  `artex-artex-1` recriado.
- **Smoke**: `/api/health` → `{"ok":true,"service":"artex","version":"sha-07313e57c30e"}`;
  `/` 200; `/api/settings`, `/api/report/templates`, `/api/findings/1/evidence/preview`,
  `/api/findings/1/report`, `/api/campaigns` sem auth → 401; tabelas novas presentes
  (`finding_attachments`, `finding_evidence_bundles`, `submission_audit`);
  `campaign_enabled=true`; flags P3/P4/P5 ausentes/default off; `output_language` ausente
  (default en; pt-BR disponível no seletor/API); `agent_prompts=12` preservado; logs sem
  panic/fatal/migration failed; `ARTEX_SELFUPDATE_DISABLED=1`; containers ativos apenas
  `artex-artex-1` (`sha-07313e57c30e`) e `artex-postgres-1`. Container descartável de
  testes removido ao final.
