# PLAN — P7

1. **Schema aditivo** (`db/schema.sql`): `redteam_plans` (unique deconfliction lower),
   `redteam_techniques`, `redteam_graph_nodes`, `redteam_cleanup_items` + índices/triggers.
2. **Persistência** (`db/redteam.go`): plano default/ensure/get/save com conflito de
   deconfliction, CRUD de técnicas/grafo/limpeza, contagem de findings da task.
3. **Domínio puro** (`redteam/`): fases/transições, validações de plano/RoE/OPSEC/
   orçamento, catálogo ATT&CK + normalização, no-touch matching, validação de grafo
   (sem segredo bruto), limpeza, uso/budget/completion gate, sumário e Markdown.
4. **API** (`server/redteam_api.go` + rotas `server/server.go`): GET/PUT plano, CRUD
   técnicas/grafo/limpeza, relatório, catálogo; helper de task redteam; escopo de token
   `redteam:write` em `server/api_tokens.go`.
5. **UI** (`web/src/components/redteam-panel.tsx`, detalhe da task, criação de task,
   `api.ts`/`types.ts`, namespace `redteam` nos 6 locales): painel mínimo e opção habilitada.
6. **Testes**: `redteam/redteam_test.go`, `server/p7_test.go`, `db/campaign_schema_test.go`
   (baseline legado), `pt-br.test.ts` (paths redteam).
7. **Validação/deploy/docs**: suítes completas, QA independente + reviewer, build de
   imagem limpa, deploy incremental em `/opt/artex` com backup/smoke/rollback, docs finais
   e Lote 3 consolidado.
