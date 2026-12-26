# TEST_REPORT — P6

## Ambiente
- Repositório `/srv/work/dev/artex`, branch `feat/p0-fundacao-campanha`.
- PostgreSQL descartável `artex-p6-pg` (`127.0.0.1:55442`, DBs `p6*`/`p6run_*`).
- Sem alvos reais, sem campanhas/tarefas reais; `/opt/artex` só no deploy final.

## Testes novos
- `server/p6_test.go`:
  - `TestP6APITokensScopesTTLHashRevokeAudit`: criação/validação de escopos/TTL, token
    `artex_pat_` com hash SHA-256 armazenado (plaintext nunca persistido/listado), escopo
    `read` em programs/campaign findings/tasks, negação 403 em rotas fora do escopo
    (POST tasks, api-tokens admin, settings), `findings:write` PATCH finding e negação em
    leitura/escrita alheia, MCP initialize/tools/list/call com autorização por ferramenta
    (`read` não pode `set_finding_status`, `findings:write` pode), revogação imediata 401,
    expiração 401, token bogus 401, auditoria `create/use/revoke/denied/mcp_denied`.
  - `TestP6ConfigAsCodeExportImportAndSafety`: export determinístico com prompts, template
    de relatório e skill (`SKILL.md`+arquivo), symlink não exportado, import modificando
    skill/template, prompts iguais pulados, conteúdo atualizado em disco, rejeição de
    traversal `../escape.txt` sem criar arquivo fora, schema inválido 400, token
    `config:read` exporta mas não importa (403).
  - `TestP6LocalEvaluationMetricsAndFeedback`: validações de autorização local/campanha/
    suíte/alvo não-loopback, execução juice-shop sobre finding IDOR (caso `broken-access`
    coberto), métricas precision/recall/F1, feedback de submissão aceita/paga (total,
    feedback, payout, taxa), listagem/filtro por campanha, GET run, escopos `eval:read` vs
    `eval:write`, ferramenta MCP `list_eval_suites`, rejeição de `10.0.0.1`.
- `cmd/artexctl/main_test.go`: `TestArtexctlDownloadExportConfigEvalAndSafety` — CLI contra
  `httptest` (Bearer token), programs/findings/tasks list e get, `evidence download` seguro
  sob root temporário (0600, conteúdo, recusa overwrite sem `--force`), export campaign md
  e finding json, rejeição de slugs inválidos/traversal, recusa de symlink em componente
  sem escrita fora, config export/import, eval suites/runs/run, erro sem token.
- `web/src/i18n/pt-br.test.ts`: inclui chaves `p6Bridge.*` no teste de tradução pt-BR.

## Resultados locais (DBs frescos em `artex-p6-pg`)
- `go build ./...` / `go vet ./...`: OK.
- `go test ./server -run '^TestP6' -count=1 -v`: PASS (10.1s).
- `go test ./cmd/artexctl -count=1`: PASS.
- Suítes completas: `./db` **ok 158.4s** (em `p6run_db3`; a primeira execução falhou
  apenas porque `db/campaign_schema_test.go` simulava baseline pré-T1 sem remover as
  novas tabelas P6 com FK para campaigns — corrigido com `DROP TABLE IF EXISTS
  eval_runs/api_token_audit/api_tokens` e verificação de existência), `./evidence`
  **ok 17.5s**, `./agent` **ok 13.4s**, `./server` **ok 237.3s** (`p6run_server`),
  `./config ./report ./notify ./traffic ./egress ./guard ./intercept ./sandbox
  ./cmd/artexctl` todos ok.
- Frontend: `tsc` OK; `biome check` 0 erros; `vitest` 32/32; `check:i18n` 3577 chaves/6
  locales; `build:static` 32 rotas; `check-web-cjk` 0 Han.
## Rodada de correção pós-QA/reviewer (`44d9643`)
- QA inicial `c7e0c46`: **PASS** (sem bloqueadores; baixos: config export overwrite sem
  force/não atômico, TTL overflow teórico admin).
- Reviewer inicial `c7e0c46`: **REQUEST_CHANGES**: ALTO bypass de escopo em
  `GET /api/exploration/findings/export` (token `read`); MÉDIO PAT via query/cookie;
  MÉDIO CLI `config export --file`; MÉDIO quotas/limites de skills; BAIXO payout incluir
  não aceitos; BAIXO docs/i18n.
- Correções `44d9643`: export legado exige `evidence:read`; PAT só Bearer header; CLI
  `writeFileAtomic` + `--force`; quotas globais de skills (100/16 MiB) + skip de
  big/binary/symlink no export; payout só accepted/paid; TTL validado em segundos; teste
  vitest de placeholders/ICU/tags. Testes novos/atualizados em `server/p6_test.go`,
  `cmd/artexctl/main_test.go`, `web/src/i18n/pt-br.test.ts`.
- QA delta do commit `44d9643`: **PASS**.
- Re-revisão `44d9643`: **REQUEST_CHANGES** em um achado médio introduzido pela quota:
  o pré-cálculo de `replacedSkills/Bytes` fazia `Lstat`/`WalkDir` em
  `filepath.Join(skillDir, sk.Name)` antes de validar `sk.Name` (nome como `../../etc`
  podia percorrer caminho fora de `skillDir` com token `config:write`). Corrigido no
  commit seguinte: validação de `validSkillName`/duplicidade + verificação
  `filepath.Rel` de contenção antes de qualquer `Lstat`/uso; quota só é checada quando o
  bundle contém skills; teste com `../../etc`, `/etc`, `..`, `a/b` → 400. QA/re-revisão
  final e suíte completa no commit final: (preencher após deploy).
