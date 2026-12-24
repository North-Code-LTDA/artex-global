# P2 — PLAN técnico

## Schema aditivo (`db/schema.sql`)
- `program_memory(id, program_id FK programs RESTRICT, campaign_id nullable FK campaigns SET NULL,
  task_id nullable, kind CHECK IN ('endpoint_tested','param_tested','dead_end','hypothesis',
  'finding','asset_tested','credential_ref','note'), key text, fingerprint text, summary text,
  detail text, status text, confidence text, first_seen_at, last_seen_at, created_at, updated_at,
  UNIQUE(program_id, kind, fingerprint))` + índice `(program_id, kind, last_seen_at desc)`.
- `findings` add columns: `fingerprint TEXT`, `duplicate_of_id BIGINT REFERENCES findings(id)
  ON DELETE SET NULL`, `program_id BIGINT`, `campaign_id BIGINT`; índices parciais/unique
  `(program_id, fingerprint)` não único (histórico) + índice fingerprint.
- `submissions(id, finding_id FK findings CASCADE, program_id nullable, campaign_id nullable,
  platform text, external_id text, external_url text, status text CHECK ..., severity text,
  amount numeric, currency text, feedback text, submitted_at timestamptz nullable,
  created_at, updated_at)` + índices finding/program/status.
- `settings.export_dir` (vazio = desabilitado; configurável via `/api/settings`).

## Pacotes/funções
- `db/memory.go`: `ProgramMemoryEntry`, `UpsertProgramMemoryTx`, `ListProgramMemory`,
  `Create/Update/DeleteProgramMemory`, `ListProgramMemoryDigest(programID, limit)`.
- `db/fingerprint.go`: `NormalizeFingerprint`, `ComputeFindingFingerprint(programID, vulnclass,
  name, host/url/endpoint/param)`, `FindDuplicateFindingTx`, `FindKnownIssueDuplicate`.
- `db/submissions.go`: `Submission` CRUD + `ValidateSubmissionTransition`.
- `server/memory_api.go`: rotas `/api/programs/{id}/memory` (JWT; flag? memória de programa
  pertence ao sistema de campanhas: exigir `campaign_enabled` para novas rotas? ou sempre
  disponível quando program existe; seguir flag para consistência).
- `server/campaign_tasks_api.go`/server routes: submissions endpoints + export endpoints.
- `server/export.go`: bundle Markdown/JSON + validação de slugs/paths (sem traversal), usa
  `db.DB`/`evidence`/`traffic` referências sem ler conteúdo sensível além do necessário;
  setting `export_dir` (vazio por default; nunca grava fora do root configurado).
- `agent`/`server` integrations:
  - `RecordFindingTx`/server finding recorder: ao registrar finding em task bounty/campanha,
    calcular fingerprint e dedup no mesmo tx/servidor; preencher program/campaign/fingerprint,
    duplicata marca status duplicate + `duplicate_of_id`; retornar info no resultado da tool.
    (Se finding recorder fora de tx, adicionar helper transacional no servidor/repositório.)
  - Hooks de progresso existentes + chamar `UpsertProgramMemoryTx` em finding/fact/asset
    (kind mapping), com sanitização (truncar/remover segredos; nunca gravar credenciais).
  - Contexto de campanha: adicionar seção `[MEMORIA DO PROGRAMA]` (planner/worker) após
    exclusões/status; limite por seção e truncamento explícito; testes de determinismo.
- Testes: unitários puros fingerprint/matching/validação de transições/export path; integração
  PostgreSQL (memória upsert/digest, dedup intertarefas, known issue, submissions CRUD/transição,
  export TempDir), server API com JWT/flag, e regressão pentest (sem dedupe forçado).
- Rollout: migração aditiva; feature flag? fingerprint/dedup em bounty; export_dir desabilitado
  por default; deploy com backup/tag imutável/smoke/rollback.
