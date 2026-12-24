# P2 — Memória de Programa + fingerprint/dedup + ledger + exportação (SUMMARY)

Data: 2026-12-24
Commit: `328f8d8` (branch `feat/p0-fundacao-campanha`, push no fork)
Imagem/deploy: `ghcr.io/north-code-ltda/artex-global:sha-328f8d8eb88d`
Backup: `/opt/artex/backups/20261224T214141Z`

## Entregue
- **Schema aditivo/idempotente:** `program_memory` (UNIQUE program_id+kind+fingerprint),
  `findings.fingerprint/duplicate_of_id/program_id/campaign_id`, `submissions` (status
  constraints/índices), setting `export_dir` (vazio = exportação desabilitada).
- **Memória escopada por programa/company:** `db.UpsertProgramMemoryTx/ListProgramMemory/
  Update/Delete/ProgramMemoryDigest`; ingestão automática de findings e facts
  (`RecordFindingFingerprintTx`, `RememberExplorationFactTx`); sanitização/redação de
  segredos (password/token/Bearer/JWT/long tokens), limites por runes, `credential_ref`
  apenas metadados/ref; digest injetado em planner/worker com marcador explícito de
  conteúdo NÃO confiável (defesa contra prompt injection persistente) e escopo estrito
  por program_id (isolamento testado).
- **Fingerprint/dedup:** SHA-256 normalizado (programa + classe + nome + asset), escopo
  apenas dentro do mesmo programa; duplicata marca `duplicate_of_id` e
  `status='duplicate'` sem apagar finding; `RecordedFinding` expõe fingerprint/duplicate_of.
- **Ledger de submissões:** CRUD/transições validadas (`draft→ready→submitted→accepted/
  rejected/duplicate/withdrawn`, `accepted→paid` etc.), sem qualquer submissão externa
  automática; API JWT/flag `campaign_enabled`.
- **Exportação:** bundle JSON+Markdown por finding e JSON por campanha somente sob
  `export_dir` configurado; `safeJoin` bloqueia path traversal/seções inválidas;
  conteúdo redigido via sanitização (sem env/settings/segredos/traffic raw); testes usam
  TempDir; `/srv/work/bugbounty` não foi tocado.
- **APIs:** `/api/programs/{id}/memory` (GET/POST), `/api/memory/{id}` (PATCH/DELETE),
  `/api/findings/{id}/submissions` (GET/POST), `/api/submissions/{id}` (PATCH/DELETE),
  `/api/findings/{id}/export`, `/api/campaigns/{id}/export`.

## Testes
- `go build ./... && go vet ./...` — OK.
- `go test ./... -count=1` sem DB — OK.
- PostgreSQL 16 temp: `TestCampaignSchemaLegacyMigrationAndIdempotency`,
  `TestSanitizeMemoryTextAndFingerprint`,
  `TestProgramMemoryIsolationAndSubmissions` (isolamento entre programas, redação,
  digest untrusted, dedup intra-programa sem apagar, transições de submission) — OK;
  suítes `server` de campanha/egress/archive — OK.
- **Pendência de processo:** QA independente + reviewer dedicados ao P2 ainda não foram
  executados nesta rodada (foram executados no P0/P1). Executar antes de considerar P2
  formalmente fechado.

## Deploy/smoke
- `/opt/artex` checkout `328f8d8`; imagem `sha-328f8d8eb88d`; `postgres` preservado;
  `/api/health` OK (`sha-328f8d8eb88d`); `/function/campaigns` HTTP 200; logs sem
  panic/fatal/migração com erro. Rollback: `./scripts/deploy-prod.sh rollback
  /opt/artex/backups/20261224T214141Z`.

## Limitações/riscos
- UI dedicada para memória/submissões/exportação não foi adicionada (APIs disponíveis;
  UI mínima existente de campanhas/tarefas mantida).
- Fingerprint P2 usa classe+nome+asset (endpoint/parâmetro/root cause são suportados
  pela função mas ainda não extraídos automaticamente do finding/evidência).
- Exportação inclui texto de resumo/evidência/relatório apenas redigido por padrões de
  segredo; revisão humana continua necessária antes de compartilhar externamente.
- **P1.1 ainda não implementado:** o guard P1 NÃO é barreira dura para campanhas reais
  até IP pinado via proxy/redirect enforcement, correção do flake `-race` e (se simples)
  toggles na UI de Settings. Nenhuma campanha/tarefa real contra alvos AUVP deve ser
  iniciada antes disso e do registro de escopo/autorização em `/srv/work/bugbounty/`.
