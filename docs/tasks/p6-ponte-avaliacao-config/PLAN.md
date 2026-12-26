# PLAN — P6

1. **Schema/DB:** append aditivo em `db/schema.sql` (`api_tokens`, `api_token_audit`,
   `eval_runs`); `db/api_tokens.go` com criação/listagem/autenticação atômica/revogação/
   auditoria.
2. **Autenticação/autorização:** `requireAuth` tenta JWT e depois token `artex_pat_`; mapa
   default-deny `apiTokenScopeForRequest`; `server/api_tokens.go` com geração/hash/TTL/
   endpoints admin; `server/api_tokens_decode.go` decoder estrito.
3. **MCP/rotas:** `server/mcp_server.go` JSON-RPC + ferramentas e escopos; novas rotas
   `campaignFindings/campaignTasks/programFindings` em `server/p6_api.go`.
4. **Config-as-code:** `server/config_as_code.go` export determinístico (prompts, report
   templates, skills) e import com validação/staging/rollback.
5. **Avaliação:** `server/eval_api.go` + `eval_query.go` suítes internas, validação
   loopback/autorização, métricas e feedback de submissões persistidos.
6. **CLI:** `cmd/artexctl` com cliente HTTP, comandos de leitura/export/evidence/config/
   eval e escrita segura sob árvore de bug bounty.
7. **UI/i18n:** API client/types + `P6BridgePanel` em Settings; namespace `p6Bridge` nos 6
   locales; tradução pt-BR de `taskDetail/agentEditor/llmPage/notifyPage/approval`.
8. **Testes:** `server/p6_test.go`, `cmd/artexctl/main_test.go`, `pt-br.test.ts`, suítes
   completas backend/frontend.
9. **Validação/deploy:** QA independente e reviewer; build de imagem limpa; deploy
   incremental `/opt/artex` com backup/smoke/rollback; docs e resumo.
