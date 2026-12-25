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

## QA/reviewer e deploy
- QA 1 (`e5d1947`): FAIL só na dupla contagem de rate (Bash/WebFetch) + observação fail-closed
  taskNum; demais critérios PASS. Correções em `f051cb4`/`2cd9c86`; reviewer rodada 3
  (`2cd9c86`) **APPROVE** (observações baixas de documentação/cobertura opcional).
- QA 2 follow-up focada em `211169c`: **PASS** em ~5 min (timebox 20): build/vet, testes sem
  DB, server/egress/agent/traffic focados, `-race` budget 3x + proxy, e probe real
  pré-tool+proxy com `requests_per_minute=30`/`max_concurrent=1` para Bash/WebFetch/
  shell_open/shell_send (1ª 200, 2ª 403 rate/concurrency; release=nil no preflight; ferramenta
  não proxyada mantém lease). Frontend inalterado desde `e5d1947` (checks PASS).
- Deploy: `/api/health` → `sha-211169ceb0c1`; `/` 200; `/api/settings` sem auth 401;
  `ARTEX_SELFUPDATE_DISABLED=1`; `/app/data/egress-proxy-ca.pem` modo 600; logs sem
  panic/fatal/migration failed; postgres preservado.
- Relatórios: `TEST_REPORT.md` e `REVIEW.md` nesta pasta.

## Limitações registradas (operacionais)
- Sockets diretos/scripts que ignoram `HTTP(S)_PROXY` (ex.: Python raw socket) e
  MCP/browser fora do proxy da tarefa não são pinados; ficam sob parser pré-tool
  (escopo/exclusões/IPs proibidos/bloqueio de bypass) e política de ferramentas.
- Rate/concorrência em camada única valem para HTTP(S) roteado pelo proxy; comandos
  diretos não-HTTP em shell não têm rate/concorrência (só validação pré-tool).
- Buffer 32 MiB/HTTP1.1; `global_proxy` não é usado pelo proxy pinado; sem cap dedicado
  de conexões por tarefa; token do proxy fica no env da tarefa (mesma conta de SO);
  certificados folha TTL 24h com rotação automática.
