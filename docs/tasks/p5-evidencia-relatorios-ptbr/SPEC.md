# P5 — Evidência/PoC, relatórios/templates de submissão e pt-BR (SPEC)

Status: em implementação — 2026-12-26. Depende de P0/P1/P1.1/P2/P3/P4. Fecha o Lote 2.

## Objetivo
1. **Evidência/PoC por finding:** bundle reproduzível e versionado contendo request/response
   ordenados (método/URL/status/timestamp/identidade/conta de teste em metadado), comando
   reproduzível (`curl`), anexos/screenshots quando houver, manifesto e SHA-256 por arquivo
   e do pacote. Vínculo automático de tráfego relevante da descoberta/verificação P3,
   preservando revisão/edição/remoção/ordenação dos vínculos. Redação de PII/segredos (nunca
   senhas/tokens/cookies) com preview e confirmação humana antes de exportar; conteúdo do alvo
   é não confiável e limitado em tamanho/total. Download autenticado seguro (ZIP com
   Markdown+JSON+anexos/PoC, anti zip-slip/path traversal, verificação de hash) para o
   usuário/OpenCode salvar em `/srv/work/bugbounty/<programa>/<campanha>/` no host — o
   container NÃO monta a árvore de campanhas.
2. **Relatórios/templates:** templates configuráveis por plataforma (`generic`, `bugpay`,
   `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`) preenchendo apenas dados do finding;
   BugPay com descrição objetiva, etapas de reprodução com evidências, impacto, conclusão e
   campo opcional de vídeo privado/não listado (sem upload automático). Relatório por finding
   e agregado de tarefa/campanha no idioma selecionado. Corrigir `report/report.go` e
   `FindingsMarkdown` para abandonar o esqueleto fixo coreano e seguir o idioma ativo. Somente
   finding `verified` gera relatório marcado como final; caso contrário, rascunho claramente
   marcado (watermark). Ledger P2 integrado com transições válidas, gate de `verified` para
   `ready`/`submitted` (também no DB), auditoria de cada mutação/transição, registro manual de
   ID/URL/feedback/payout (sem submissão externa automática) e UI no detalhe/campanha.
3. **pt-BR/pt:** suporte real no idioma de saída (`config`, `agent.langDirective`, validação de
   settings, prompts/agentes, chat, findings, relatórios, notificações) e UI principal
   traduzida (nav, Settings, Campaigns, Recon, Tasks, Findings, verificação, Report,
   exportação) + erros de backend relevantes. Aliases `pt`/`pt-BR` canonicalizam para `pt-BR`.
   Seletor de locale inclui `pt-BR`. Prompts internos de raciocínio permanecem intactos.
   Config/prompts existentes são preservados e locales legados/desconhecidos caem em fallback
   seguro. UI com 6 locales (`en`, `ko`, `zh`, `es`, `ja`, `pt-BR`).
4. **Testes/segurança:** fixtures locais isolados (nunca alvos AUVP): vínculo de tráfego,
   redação PII/segredos, versão/hash, bundle seguro, templates/placeholders, bloqueio de
   relatório final sem `verified`, transições/auditoria do ledger, download autenticado,
   pt-BR e demais locales sem vazamento coreano/chinês; QA independente + reviewer;
   deploy incremental com backup/smoke/rollback. Dívidas/gates P4.1/P1.3 registrados em
   `LOTE_PROGRAM.md`; nenhuma campanha real AUVP é iniciada.

## Modelo de dados (aditivo/idempotente em `db/schema.sql`)
- `finding_attachments`: id, finding_id FK cascade, filename, content_type, size_bytes,
  sha256, note, data BYTEA, created_at. Limites: 10 MiB por anexo, 25 MiB por finding;
  allowlist de tipos (png/jpeg/gif/webp/pdf/txt/log/json/csv), filename sanitizado.
- `finding_evidence_bundles`: id, finding_id FK cascade, version (único por finding),
  platform, language, final boolean, redacted boolean, redaction_reviewed boolean,
  manifest JSONB, bundle_sha256, bundle_size, report_sha256, bundle_path (relativo seguro),
  created_at.
- `submission_audit`: id, submission_id (SET NULL), finding_id (CASCADE), platform,
  action (`create|update|transition|delete`), from_status, to_status, changes JSONB,
  actor, created_at. Criada/atualizada na mesma transação das mutações do ledger.
- Settings KV: `report_templates` (JSON map plataforma→corpo customizado), preservando
  `export_dir`, `output_language` e demais chaves existentes.

## APIs (JWT + `campaign_enabled`)
- `GET /api/findings/{id}/evidence/preview?platform=&video_url=` → preview redigido
  (agrupado, metadados/hashes, curl, relatório em rascunho/final, resumo de redação e anexos).
- `POST /api/findings/{id}/evidence/bundles` `{platform, video_url?, confirm_redaction:true,
  impact?, conclusion?}` → exige confirmação explícita de revisão; gera ZIP atômico,
  incrementa versão, grava linha com hashes; retorna download_url.
- `GET /api/findings/{id}/evidence/bundles` → histórico de versões (sem binário).
- `GET /api/findings/{id}/evidence/bundles/{version}/download` → ZIP autenticado
  (Content-Disposition sanitizado, nosniff, no-store, valida hash/tamanho antes de servir).
- `POST /api/findings/{id}/traffic/auto-bind` → vínculo automático determinístico de tráfego
  relevante (mesmo host + path exatos + janela de verificação/descoberta, cap por finding,
  sem duplicar; trilha de proveniência na nota); vínculos seguem editáveis/removíveis.
- `GET/POST/DELETE /api/findings/{id}/attachments[/{aid}]` → anexos com validação/limites.
- `GET /api/findings/{id}/report?platform=&video_url=` → relatório por finding (JSON; `format=md`
  para download); `GET /api/tasks/{id}/report?platform=` e
  `GET /api/campaigns/{id}/report?platform=` → agregados (JSON/MD).
- `GET/PUT/DELETE /api/report/templates[/{platform}]` → templates configuráveis com validação
  de placeholders permitidos e limite de tamanho.
- `GET /api/campaigns/{id}/submissions` → ledger da campanha com título do finding;
  `GET /api/findings/{id}/submissions/audit` (ou `/api/submissions/{id}/audit`) → auditoria.
- Gate de `verified`: `ready`/`submitted` do ledger exige finding verificado quando a
  verificação independente está ativa (server + DB); novo relatório/template/bundle só é
  `final=true` quando verificado, senão rascunho marcado. Nenhuma submissão externa.

## pt-BR / idiomas
- `config.SupportedLanguages`: `en, ko, zh, es, ja, pt-BR` (aceita `pt`, `pt-br`, `pt_BR`).
- `agent.SupportedOutputLangs` + `langPhrase/langBare`: `pt-BR` ("葡萄牙语（Português do
  Brasil）"); `langDirective` em chinês (raciocínio intacto) exige superfície em pt-BR.
- Notificações: labels e textos de markdown/HTML/Telegram/Feishu/webhook/email localizados
  para os 6 idiomas (pt-BR sem coreano/chinês).
- Relatórios: catálogo de strings em `report` para 6 idiomas (pt-BR sem coreano/chinês);
  templates padrão localizados; customizados renderizados no idioma ativo.
- `server/errmsg_catalog.go`/`errmsg_i18n.go`: tradução pt-BR e fallback seguro (`pt-BR` →
  `en` →原文); novos erros P5 catalogados em pt-BR/en/etc.
- UI: `LOCALES`/`LOCALE_LABELS` + `web/messages/pt-BR.json` com paridade total de chaves;
  tradução dos namespaces principais; `i18n` runtime/request/loaders com 6 locales.
- Prompts/config existentes preservados (sem migração destrutiva); locale desconhecido em
  settings/config cai para o default seguro sem corromper prompts.

## Não escopo / gates
- Nenhuma campanha/tarefa real contra alvos AUVP; nenhum upload externo de vídeo/submissão;
  nenhum mount de `/srv/work/bugbounty` no container; gates P4.1/P1.3 permanecem registrados.
