# P2 — Memória de Programa + fingerprint/dedup + ledger de submissões (SPEC)

Status: em execução no Lote 1 (fallback manual autorizado). Depende de P0/P1.

## Requisitos
- **RF-P2-01 Memória persistente por Programa/Campanha:** tabela de memória
  (`program_memory`) com entradas estruturadas e sanitizadas: endpoints/parâmetros testados,
  becos sem saída, hipóteses, achados anteriores, credenciais apenas como REFERÊNCIA
  (nunca segredo). Escopo: `program_id` obrigatório, `campaign_id` opcional, `task_id`
  opcional; dedup por `(program_id, kind, fingerprint)` (upsert/merge de contagem/last_seen).
- **RF-P2-02 Ingestão automática:** relatórios/eventos das tarefas alimentam a memória:
  - finding registrado → entrada `finding` resumida (sem segredo);
  - fato com conclusão negativa (`record_fact`, confidence/blocked) → `dead_end`/`note`;
  - asset/endpoint novo → `asset_tested`/cobertura (quando ligado a task/program).
  - API autenticada para CRUD/consulta (`GET/POST/PATCH/DELETE /api/programs/{id}/memory`).
- **RF-P2-03 Digest de memória nos prompts:** planner/worker em bounty recebem seção
  `[MEMORIA DO PROGRAMA]` limitada/truncada deterministicamente (prioridade após
  status/exclusões e antes de rubrica; nunca segredos); mesmo princípio de truncamento
  explícito do contexto P0.
- **RF-P2-04 Fingerprint determinístico de finding:** SHA-256 canônico sobre
  `program_id` (ou campaign→program), `vulnclass` normalizado, host/asset alvo normalizado
  e endpoint/parâmetro canônico (quando presentes; fallback nome normalizado). Persistido
  em `findings.fingerprint` (aditivo) e em índice.
- **RF-P2-05 Deduplicação:** ao registrar finding em tarefa de campanha/programa, calcular
  fingerprint e verificar:
  - findings existentes do mesmo programa (incluindo outras tarefas) e known_issues da
    policy (título normalizado/disposição);
  - se duplicado: marcar `findings.duplicate_of_id` e `status='duplicate'` (ou
    `candidate_duplicate`? usar status existente `duplicate`), registrar evento/atividade
    e retornar no resultado `duplicate_of`/`fingerprint`; não apagar histórico.
  - se novo: salvar fingerprint; reutilizar fingerprint em re-registro.
- **RF-P2-06 Ledger de submissões:** tabela `submissions`: finding_id (FK), program_id,
  campaign_id, platform, external_id, external_url, status
  (`draft|ready|submitted|accepted|rejected|duplicate|paid|withdrawn`), severity,
  amount/currency, feedback, submitted_at, timestamps. API:
  `GET/POST /api/findings/{id}/submissions`, `PATCH/DELETE /api/submissions/{id}`;
  transições validadas; uma submission ativa por finding/plataforma? permitir histórico.
- **RF-P2-07 Exportação para campanha:** exportar finding/evidência/submission em bundle
  Markdown+JSON (metadados, fingerprint, severidade, relatório, evidências de tráfego
  referenciadas, submissões) para diretório configurável
  (`export_dir` setting, default desabilitado/vazio; quando configurado, caminho
  `<export_dir>/<program_slug>/<campaign_slug>/<finding_fingerprint>/...` com validação de
  path traversal). API `POST /api/findings/{id}/export` e `POST /api/campaigns/{id}/export`.
  Nunca exportar segredos/PII não redigidos; testes usam TempDir (não tocar
  `/srv/work/bugbounty` automaticamente).
- **RF-P2-08 Compatibilidade/segurança:** migrações aditivas/idempotentes; pentest/legacy
  sem fingerprint/dedup obrigatório (podem calcular sob demanda quando vinculados? manter
  comportamento atual); JWT existente; limites de corpo; sem vazamento de segredos em
  memória/prompts/logs/exports.

## Critérios de aceite
- Testes unitários/integração: fingerprint canônico/estável (variações de caixa/espaço/
  URL), dedup intra/intertarefas e known issues, memória upsert/merge/CRUD/digest/truncamento,
  ledger transitions/API, exportação path-safe/conteúdo sem segredos, isolamento pentest.
- `go build/vet/test` (sem DB + PostgreSQL 16) + frontend checks se UI tocada; QA/reviewer
  verdes; deploy incremental com backup/migração/smoke/rollback.
