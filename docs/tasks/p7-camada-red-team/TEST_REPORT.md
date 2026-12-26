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
- Rodada inicial `b18ebb5`: suítes completas `db` 134.3s, `evidence` 24.0s, `agent`
  20.3s, pkgs/redteam/artexctl ok, `server` ok 258.3s (`p7run_server`); QA FAIL (bloqueador
  `auth`) e reviewer REQUEST_CHANGES (gates/no-touch/segredos/Markdown).
- Rodada `0d18ba3`: QA FAIL e reviewer REQUEST_CHANGES (POST técnica ainda mutava plano
  concluído com budget folga; CIDR no-touch bypass; chave `pass`). Testes/domínio/API
  focados verdes; regressão focada P4/P4.1/P5/P6 ok; migração legada ok.
- Rodada `e2c3f56`: `createRedTeamTechnique` usa `redteamEditablePlan` + teste em plano
  concluído com budget default; CIDR no-touch parse antes de path/overlap; `pass/cred/
  creds` na regex; testes de domínio/API adicionados; rodada final QA/reviewer e suíte
  completa `./server` em `p7v3_server` (preencher resultados finais).
