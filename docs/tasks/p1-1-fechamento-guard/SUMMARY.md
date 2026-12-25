# P1.1 — Guard de egresso com IP pinado + redirects + flake `-race` (SUMMARY)

Data: 2026-12-25
Status: implementação + correções pós-revisão concluídas no workspace (commit
`e5d1947` + correções seguintes); QA/reviewer independentes e deploy incremental pendentes. **Enquanto não estiver em produção, o guard P1 NÃO é barreira
dura para campanhas reais.**

## Implementado
- **Proxy dedicado `egress.Proxy`:** listener localhost, autenticação Basic por token
  aleatório por tarefa (`TaskProxyURL`), CA ECDSA próprio gravado com 0600 e certificados
  folha por host (DNS/IP SAN), MITM HTTP/1.1 sobre CONNECT.
- **IP pinado sem TOCTOU:** `egress.Engine.CheckWithIPs` valida usando o conjunto de IPs
  resolvido uma única vez pelo callback do servidor; o proxy disca exatamente o
  `PinnedIP` retornado (sem nova resolução DNS). `ResolveHost` exportado.
- **Redirects:** respostas 3xx têm `Location` resolvido e validado (escopo/exclusões/IPs
  proibidos/método/janela) antes de serem repassadas; bloqueio retorna HTTP 403; redirect
  permitido é revalidado na requisição seguinte.
- **Fail-closed sem bypass de fallback:** requisições negadas (inclusive HTTPS/CONNECT)
  recebem resposta HTTP 403 via MITM (não erro de proxy/CONNECT), evitando retry direto do
  WebFetch; erros de lookup/policy/kill switch bloqueiam; credenciais do proxy removidas
  antes de encaminhar/gravar.
- **Wiring dos agentes:** tarefas bounty recebem o proxy pinado em worker/planner/mainagent
  (worker prompt exibe proxy sem userinfo; token só no env das ferramentas); captura de
  tráfego quando ligada registra exchanges via `traffic.RecordExchange`; `trafficRecording`
  desacoplado do CA para não injetar nota de `traffic_*` com captura desligada; cleanup
  de token em delete de tarefa.
- **Settings/UI:** toggles existentes `egress_guard_enabled`/`egress_kill_switch` +
  status `egress_proxy_active` no payload de settings e card de Settings (i18n 5 locales).
- **Flake `-race`:** `TestCampaignEvalSharedTimeStopsAllActiveTasksAndCleansIntents` avança
  o relógio do avaliador após ambos os tasks estarem ativos, removendo dependência do
  wall-clock de 1s sob instrumentação; cleanup de settings de egress nos testes corrigido
  (t.Cleanup antes de fechar DB).

## Testes adicionados/executados
- `egress/proxy_test.go`: HTTP/HTTPS pinado (host `.invalid`/`pinned.example` sem DNS real),
  forwarding/headers/body, autenticação 407/tokens por tarefa, HTTPS MITM, CONNECT negado
  retorna 403, redirect out-of-scope bloqueado, redirect same-host permitido, gravação de
  exchange sem Proxy-Authorization, curl real via env HTTPS_PROXY/CA.
- `server/egress_proxy_test.go`: fluxo real com DB/Policy/Company scope/resolver fake:
  permitido pinado 127.0.0.1, exclusão 403, fora de escopo 403, redirect 403, kill switch
  403, guard disabled 200.
- `traffic/record_exchange_test.go`: RecordExchange grava exchange/headers corretamente.
- `agent/proxy_display_test.go`: prompt do worker não vaza credenciais do proxy.
- `go build/vet`, testes unitários sem DB, `-race` nos testes de orçamento compartilhado e
  egress proxy; frontend vitest 21, i18n, biome 0 erros, tsc, build:static (31 rotas).

## Correções pós-revisão
- Preflight de Bash/WebFetch/shell interativo (`shell_open`/`shell_send`/`shell`) não
  consome mais rate/concorrência (proxy é a única camada para HTTP(S) proxyado; teste
  `TestServerEgressProxyRateNotDoubleCounted` com RPS=0.1 e max_concurrent=1 + preflight
  de Bash/WebFetch/shell_open/shell_send; shell interativo herda BashEnv/CA).
- Validação de `Host` contra alvo em HTTP e HTTPS/CONNECT (403 em mismatch; testes HTTP e
  HTTPS).
- Rotação de certificado folha expirado (TTL 24h, cache limitado) + testes com relógio
  injetado; CA com 0600 garantido e symlink rejeitado.
- `proxyEnv` limpa `NO_PROXY`/`no_proxy` herdados (teste com env definido).
- Redirects: rejeita múltiplos `Location`, backslash/controle/userinfo e testa
  301/302/303/307/308/relativo/protocol-relative; HEAD preserva Content-Length.
- Proxy com Read/Write/Idle timeouts, deadline CONNECT, WaitGroup no Close; token removido
  via hook de forget/delete do Manager; `GetTask` antes de qualquer retorno (inclusive
  guard disabled); fail-closed também para bounty sem task id/proxy.
- Teste de orçamento de 1s agora usa budget 60s + relógio avançado deterministicamente
  sob `-race` (sem janela wall-clock).
- Limitações adicionais documentadas na SPEC (token em env mesma conta, sem cap de
  conexões por tarefa, `global_proxy` não usado, sem streaming/HTTP2, TTL 24h; rate/
  concorrência em camada única só para HTTP(S) via proxy; comandos diretos não-HTTP em
  shell ficam só com validação pré-tool de política).

## Pendências
- QA independente focada no delta P1.1 + reviewer; deploy incremental (backup/smoke/
  rollback) em `/opt/artex`; atualizar `LOTE_PROGRAM.md`/`LOTE1_SUMMARY.md` e status do
  guard após deploy.
- Limitações: sockets diretos/scripts que ignoram proxy e MCP/browser fora do proxy da
  tarefa continuam sob parser pré-tool (não pinados); buffer 32 MiB/HTTP1.1; `global_proxy`
  não usado pelo proxy pinado.
