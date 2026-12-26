# P5 — Evidência, relatórios/templates e pt-BR (PLAN)

Data: 2026-12-26. Branch atual `feat/p0-fundacao-campanha`, commits incrementais no fork.
Ordem: T1 idioma → T2 relatórios/templates → T3 evidência/bundle/anexos/auto-bind → T4 ledger
auditoria/DB gate → T5 frontend pt-BR/UI P5 → T6 testes → T7 QA/reviewer → T8 docs/deploy.

## Tarefas
- **T1 (pt-BR backend):** `config/config.go` (pt-BR aliases/normalização), `agent/outputlang.go`
  (`SupportedOutputLangs`, `langPhrase/langBare`), prompts/verifier com langDirective,
  `notify/notify.go` + render localizado 6 locales, `server/server.go` validação/mensagem,
  `server/errmsg_i18n.go` fallback + `server/errmsg_catalog.go`/novo catálogo pt-BR.
  Testes: config/agent/notify/server locales; legado/fallback.
- **T2 (report):** `report/lang.go` (catálogo 6 idiomas), `report/report.go` e
  `report/findings.go` localizados (mantendo strings coreanas atuais para testes existentes);
  `report/templates.go` (plataformas, defaults localizados, validação/render custom com
  placeholders permitidos, watermark rascunho, BugPay campos/vídeo opcional, agregados);
  `server/report_api.go` (templates CRUD settings `report_templates`, relatórios finding/task/
  campaign, gate `final` por verificação, downloads MD); rotas em `server/server.go`.
  Testes: golden pt-BR/en/ko sem vazamento, placeholders inválidos, verified/draft, BugPay,
  agregados, template override/reset.
- **T3 (evidência):** schema `finding_attachments`/`finding_evidence_bundles`; `evidence/redact.go`
  (cabeçalhos/cookies/auth, PII/segredos, contagem de redações, preview limitado, curl seguro);
  `evidence/auto_bind.go` (candidatos determinísticos descoberta/verificação P3); `evidence/bundle.go`
  (manifest/ZIP seguro, hashes, limites, dump redigido, relatório/template, verificação);
  `server/evidence_api.go` (preview, criar bundle/versionar, listar, download autenticado,
  anexos upload/list/delete, auto-bind); rotas; ganchos best-effort pós-finding/verificação.
  Testes: redaction/curl/zip-slip/limites/hash/versão/bundle/download auth/auto-bind/anexos.
- **T4 (ledger):** `db/schema.sql` `submission_audit`; `db/p2.go` auditoria transacional em
  create/update/delete, gate DB verified para ready/submitted quando flag ativa, listagem por
  campanha e auditoria; `server/p2_api.go` endpoints campanha/auditoria (JWT+flag).
  Testes: transições válidas/inválidas, auditoria, gate verificado, isolamento básico.
- **T5 (frontend/UI):** `web/src/i18n/*`, `web/messages/pt-BR.json` (paridade 6 locales +
  traduções principais), `web/src/lib/types.ts`/`api.ts` (P5 clients/tipos); UI: Finding Detail
  painel de Relatório/Evidência (template, vídeo BugPay, preview/redação, confirmar, gerar
  bundle/versões/download, anexos, auto-bind), submissões com auditoria; Campaigns: painel de
  submissões da campanha + relatório agregado (preview/download); Settings: card de templates
  de relatório; ReportTab de tarefa com template/plataforma; tradução pt-BR das telas
  principais; testes vitest/i18n/tsc/biome/build:static.
- **T6 (testes):** suítes unit/integração isoladas (DBs frescos, fixtures locais), `go build/vet`,
  `go test ./...` focados e completos `db/agent/server`, frontend checks. Atualizar
  `db/campaign_schema_test.go` para novas tabelas.
- **T7 (QA/reviewer):** QA independente com timebox 20–30 min (sem `/opt/artex`, sem alvos
  AUVP) cobrindo P5; reviewer independente do diff; corrigir achados até PASS/APPROVE.
- **T8 (docs/deploy):** atualizar `LOTE_PROGRAM.md` (P5 + dívidas/gates P4.1/P1.3),
  `PROJECT_CONTEXT.md`, `SUMMARY.md`/`TEST_REPORT.md`/`REVIEW.md`; commits/push no fork;
  build/deploy incremental `/opt/artex` com backup/smoke/rollback; smoke de produção;
  resumo final P5 + consolidado do Lote 2.

## Matriz de testes (resumo)
| Área | Casos |
|---|---|
| idioma | config normalize pt/pt-BR/legado; agent langDirective pt-BR sem vazamento; notify labels/textos pt-BR; server settings pt-BR + erro traduzido + fallback |
| report | golden pt-BR/en/ko/es/ja/zh sem coreano/chinês indevido; findings/report localizados; templates default/custom/placeholders inválidos/tamanho; BugPay vídeo opcional; draft vs final; agregados task/campaign |
| evidência | redação Authorization/Cookie/Set-Cookie/PII/CPF/cartão/telefone/email/JWT/tokens/URL userinfo; preview sem segredo; curl quote seguro; ZIP sem traversal/absoluto; manifesto+sha256; limites corpo/anexos; versão incremental; download exige JWT+flag e valida hash; anexos tipo/tamanho/filename; auto-bind host+path exatos/janela/cap/dedup; vínculos editáveis |
| ledger | create/update/delete auditados; transições; gate verified server+DB; submissões campanha; payout/ID/URL/feedback manuais |
| UI/i18n | 6 locales paridade; pt-BR presente em nav/settings/campaigns/recon/tasks/findings/verification/report/export; runtime loaders; vitest/tsc/biome/build |
