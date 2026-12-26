# SUMMARY — P7: Camada Red Team

Status: implementado; aguardando suítes completas finais, QA independente/reviewer e deploy.

## Entregue
- **Schema/persistência:** novas tabelas aditivas `redteam_plans`, `redteam_techniques`,
  `redteam_graph_nodes`, `redteam_cleanup_items` (índices/triggers; índice único de
  `deconfliction` case-insensitive quando não vazio); `db/redteam.go` com plano default
  (fase recon/active, OPSEC médio, budget 50/20/10), ensure/get/save com conflito de
  deconfliction, CRUD e contagem de findings da task.
- **Domínio `redteam`:** fases ordenadas `recon→initial_access→pivot→objective` (sem
  retrocesso), status, obrigatórios/limites, RoE (no_touch, janela RFC3339 válida/início
  antes do fim, IANA timezone, notas), OPSEC (nível, redaction, cleanup, notas),
  orçamento (max_actions/max_techniques/max_findings); catálogo ATT&CK (T1595, T1592,
  T1589, T1190, T1078, T1110, T1566, T1059, T1068, T1021, T1550, T1005, T1560, T1041,
  T1486) com tática/fase default, IDs `Txxxx(.yyy)` e validação tática↔fase; no-touch
  matching (CIDR/IP/domínio/subdomínio/curinga); validação de grafo (secret_ref opaco
  obrigatório em credencial, sem espaços/segredo bruto; atributos com chaves sensíveis
  rejeitados; ciclo/parent da task bloqueados); limpeza; uso/orçamento; gate de conclusão
  (fase objective, cleanup obrigatório verificado); sumário e relatório Markdown.
- **API:** `GET /api/redteam/attack-catalog`, `GET/PUT /api/tasks/{id}/redteam`,
  `POST/PATCH/DELETE /api/tasks/{id}/redteam/techniques[/{tid}]`,
  `POST/PATCH/DELETE /api/tasks/{id}/redteam/graph[/{nid}]`,
  `POST/PATCH/DELETE /api/tasks/{id}/redteam/cleanup[/{cid}]`,
  `GET /api/tasks/{id}/redteam/report?format=json|md`; endpoints exigem task redteam;
  orçamento/no-touch/tática-fase/cleanup gate aplicados no servidor; novo escopo de token
  `redteam:write` (GET exige `read`).
- **UI mínima:** `RedTeamPanel` no detalhe de task redteam (plano/fases/RoE/OPSEC/
  orçamento, técnicas ATT&CK, grafo credenciais/pivôs/loot, limpeza, download MD);
  opção Red Team habilitada na criação de tarefa; namespace `redteam` nos 6 locales
  (pt-BR traduzido); methods/tipos em `api.ts`/`types.ts`.
- **Testes:** `redteam/redteam_test.go` (domínio), `server/p7_test.go` (fluxo API
  completo, duplicidade de deconfliction, fase reversa, no-touch, budget, grafo bruto/
  ciclo, cleanup gate, relatório, escopos), `db/campaign_schema_test.go` (baseline legado
  com novas tabelas), `pt-br.test.ts`.

## Validação
- (preencher após suítes completas/QA/reviewer)
## Deploy
- (preencher)
## Limitações/residuais
- (preencher após revisão)
