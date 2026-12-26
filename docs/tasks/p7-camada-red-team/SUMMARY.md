# SUMMARY — P7: Camada Red Team

Status: **concluído, validado (QA independente PASS + reviewer APPROVE) e deployado**
em `/opt/artex` em 2026-12-26 (commit final de código `e2c3f56dbe5e`, imagem
`ghcr.io/north-code-ltda/artex-global:sha-e2c3f56dbe5e`, backup
`/opt/artex/backups/20261226T044532Z`, anterior `sha-25fe71140586`).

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
- Build/vet, `redteam`, `cmd/artexctl`, `server -run '^TestP7'`, migração legada e
  regressão focada P4/P4.1/P5/P6 verdes; suítes completas `db` 134.3s, `evidence` 24.0s,
  `agent` 20.3s, demais pacotes/redteam/artexctl e `server` (rodada inicial b18ebb5 258.3s;
  rodada final no commit final em preenchimento).
- Frontend: tsc, biome 0 erros, vitest 9 arquivos/33 testes, check:i18n 3661 chaves/6
  locales, build:static 32 rotas, check-web-cjk 0 Han.
- Rodadas QA/reviewer: QA inicial `b18ebb5` FAIL (bloqueador `auth` em attributes);
  reviewer REQUEST_CHANGES (PUT parcial zerando gates, segredos em secret_ref/attrs,
  mutações em plano concluído, no-touch parsing, escape Markdown) → `0d18ba3` → QA/reviewer
  REQUEST_CHANGES (POST técnica ainda mutava concluído, CIDR no-touch, `pass`) →
  `e2c3f56` → QA delta final **PASS** + reviewer final **APPROVE**. Suíte completa final
  `./server` **ok 249.4s** (`p7v3_server`); `db/evidence/agent/pkgs/redteam` verdes.
- Correções aplicadas: PUT parcial por subcampo (merge), cleanup_required bloqueado após
  operações, plano concluído imutável em todas as mutações (PUT/POST/PATCH/DELETE),
  `secret_ref` com esquema opaco (`vault|secret|ref|credential|cred|kms|keychain://`),
  atributos apenas escalares + regex de chaves sensíveis incluindo auth/pass/pwd/cred/
  creds/pin/jwt/bearer/recovery + detecção de segredos brutos em valores, no-touch
  estrito/fail-closed com `//`, IPv6 brackets/porta e CIDR overlap, revalidação de
  técnicas existentes ao alterar no_touch, escape uniforme Markdown, `tactic_phase`
  completo.

## Deploy incremental (2026-12-26)
- Comando: `./scripts/deploy-prod.sh deploy sha-e2c3f56dbe5e`; backup
  `/opt/artex/backups/20261226T044532Z` (anterior `sha-25fe71140586`).
- Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T044532Z`.
- Smoke: health=`sha-e2c3f56dbe5e`; `/` 200; `/api/settings`, `/api/api-tokens`,
  `/api/redteam/attack-catalog`, `/api/tasks/1/redteam` sem auth 401; `artex-artex-1` e
  `artex-sandbox-1` na imagem nova; sockets 600; `artex-postgres-1` preservado (3 dias,
  sem recreate); DB `agent_prompts=12`, `findings=0`, `campaign_enabled=true`, tabelas
  P7 `redteam_plans/redteam_techniques/redteam_graph_nodes/redteam_cleanup_items` = 4;
  logs limpos; nenhuma campanha real/AUVP iniciada.

## Limitações / residuais
- A camada P7 é plano/registro/validação/relatório: os agentes redteam continuam
  executando como pentest (sem sandbox/proxy pinado do bounty) e no_touch/window/RoE não
  são aplicados automaticamente no tráfego dos agentes em runtime; sandbox bounty segue
  inalterado. `no_touch` não resolve DNS para comparar hostnames com CIDRs; IPv6 sem
  brackets com porta ambígua e regras antigas malformadas dependem da validação; valores
  string livres em attributes (chaves neutras) podem conter segredo arbitrário sem
  padrão reconhecível (política: apenas referências `secret_ref` com esquema; nunca
  armazenar segredo bruto). Conclusão de plano é imutável (não há reabertura via API).
  UI/namespace `redteam` traduzido em pt-BR; demais locales ficam em inglês (fallback).
  Tokens de API têm escopos globais (inclui `redteam:write`), sem multi-tenant; auditoria
  sem GC. Concorrência entre conclusão e mutações não é transacional (checagem+escrita
  separadas; sem lock pessimista). CIDR IPv6 em alvo/regra é fail-closed/rejeitado nesta
  rodada (bug funcional baixo conhecido; não há bypass); regex de attributes por substring
  pode bloquear chave benigna (ex. `bypass`). Nenhuma campanha real/AUVP iniciada.
