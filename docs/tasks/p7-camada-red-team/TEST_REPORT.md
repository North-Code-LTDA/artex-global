# TEST_REPORT — P7

## Ambiente
- `/srv/work/dev/artex`, branch `feat/p0-fundacao-campanha`; PostgreSQL descartável
  `artex-p7-pg` (`127.0.0.1:55443`). Sem alvos/campanhas reais.

## Testes novos
- `redteam/redteam_test.go`: no-touch CIDR/IP/domínio/curinga/URL; normalização ATT&CK
  conhecida/desconhecida/inválida e mismatch tática↔fase; transição de fase; validação
  de plano/janela/OPSEC/deconfliction; grafo (secret_ref obrigatório/opaco, atributo
  sensível, kinds); limpeza; usage/budget/completion gate; relatório Markdown/sumário.
- `server/p7_test.go`: task redteam vs bounty (400); catálogo; plano default; PUT plano
  com RoE/OPSEC/budget/deconfliction; deconfliction duplicada 409; fase reversa 400;
  técnicas ATT&CK + no-touch 400 + mismatch 400 + budget 409 + patch status; grafo
  credencial→pivot→loot + segredo bruto/atributo sensível 400 + ciclo 400; cleanup gate
  409 → verify → completar; redução de budget abaixo do uso 409; relatório MD/JSON;
  tokens `read` vs `redteam:write`.
- `db/campaign_schema_test.go`: baseline legado agora remove/verifica as 4 tabelas P7.
- `web/src/i18n/pt-br.test.ts`: paths `redteam.title` e paridade de placeholders inclui
  namespace `redteam`.

## Resultados
- `go build ./...`, `go vet ./...` OK; `go test ./redteam` e `server -run '^TestP7'` PASS;
  `db -run TestCampaignSchemaLegacyMigrationAndIdempotency` PASS.
- Frontend: `tsc`, biome 0 erros, vitest 9 arquivos/33 testes, check:i18n 6 locales
  (3661 chaves), build:static 32 rotas, check-web-cjk 0 Han.
- Suítes completas/QA/reviewer/deploy: (preencher).
