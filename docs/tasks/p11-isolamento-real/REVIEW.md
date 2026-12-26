# REVIEW — P11 (revisões independentes + fechamento)

## Rodada 1 — `d885a2f31ed7`
- QA independente: **PASS** (build/vet, suite completa server 149.4s DB limpo, integração
  rootless 42.0s, frontend 39 testes/i18n 3745 chaves/6 locales, toolchain 19+19, compose
  config, metadata imagem/sha).
- Reviewer: **REQUEST_CHANGES**:
  - BLOQUEANTE: MCP stdio/HTTP/SSE ainda podia rodar sem sandbox (`discoverEmptyMCPsOnStartup`
    → `connectMCP`/`mcp.NewStdioClient`, fallback `connectForRun` sem task, chats/triggered
    pentest/redteam sem RunInfo).
  - ALTO: IPv6 fail-open se rota default sem `ip6tables`.
  - MÉDIO: revogação de tokens só em memória em falha de persistência (fail-open após restart).
  - MÉDIO: raw_sockets kill switch/janela só no início do run.
  - Baixos/sugestões: kill switch antes do opt-in em capability, egress_guard=false,
    proxy token toolchain em argv/env server-side, token estático search proxy, attach
    failure sem cancel, ordem AppArmor x mutação deploy, código morto teste CONNECT, docs.
- Correções: `986a01dd3189` (MCP unconfined fechado/startup no-op/RunInfo triggered;
  detecção rota IPv6; ledgers degradados/restart fail-closed; emergency stop sticky/kill
  switch; attach cancel; self-test rootless no boot; deploy AppArmor antes de mutar; docs).

## Rodada 2 — `986a01dd3189`
- QA independente: **PASS** (suite completa 152.0s DB limpo, integração 38.1s, foco P11).
- Reviewer: **REQUEST_CHANGES**:
  - BLOQUEANTE: regressão de rollback — smoke P11 exigia security_opt/AppArmor mesmo em
    compose antigo restaurado pelo backup.
  - IMPORTANTE: race kill switch × raw_sockets (hook em voo podia readicionar regras após
    lockdown); falta teste de falha persistência/`degraded` no tool broker.
  - SUGESTÕES: piso de 1s no clamp podia ultrapassar `window_end`; SPEC desatualizada sobre
    grants no restart; CONNECT permitia porta arbitrária no host do backend.
- Correções: `063fdc52b6b7` (smoke condicional P11; sticky lockedDown/iptables locked +
  `/v1/resume`/boot reconcile; `clampRawSocketTimeout` fail-closed <1s; teste tool broker
  degraded/restart; CONNECT porta esperada; integração 9d emergency/resume; docs).

## Rodada 3 — `063fdc52b6b7`
- QA delta final: **PASS** (build/vet, `agent/egress/sandbox/mcphttp`, foco P11/Connect/P6,
  integração rootless 38.26s com emergency/resume e Playwright MCP real, metadata/hash
  imagem, `bash -n` deploy).
- Reviewer final: **APROVADO** — todos os achados anteriores fechados; sem novos
  bloqueadores; sugestões baixas não bloqueantes (ordem `resume()`/`ipt.resume()`, releitura
  do setting no retry de boot, simplificação de condição em teste) e residuais aceitos.

## Deploy — `85271b8` (fix smoke systempaths) + imagem `sha-063fdc52b6b7`
- Primeiro `deploy sha-063fdc52b6b7` subiu containers/imagem mas smoke falhou por checar
  `systempaths=unconfined` em `HostConfig.SecurityOpt` (Docker consome a opção em
  `MaskedPaths=[]`). Corrigido no script (`85271b8`) e reexecutado com **rc=0**; produção
  validada (health/routes/containers/security_opt/AppArmor/sockets/logs/DB/migração/ledgers).
- Backup rollback P10: `/opt/artex/backups/20261226T184847Z` (previous `sha-87d987ac77de`);
  backup pós-cutover `20261226T184916Z` não é ponto de rollback para P10.

## Riscos residuais aceitos (ver SPEC/SUMMARY/RUNNER)
- PTY interativo/background tasks desabilitados no sandbox (todos os modos).
- Sem netns/cgroup por run (iptables owner-match outer UID + PID ns/RLIMITs); `/etc`/`/var` RO.
- raw_sockets opt-in explícito não filtra portas/métodos (qualquer porta nos prefixos do
  escopo/RoE); kill switch/emergency stop e janela limitam o run.
- `egress_guard_enabled=false` (diagnóstico) relaxa escopo/janela no proxy (kill switch
  permanece); não usar em campanha real.
- Token efêmero do proxy de toolchain ainda em argv/env dos binários server-side durante
  o run (redigido da saída; `/proc` root-only); evolução forwarder/arquivo 0400.
- Search proxy usa token loopback estático por boot (comparação constant-time); rotação por
  run fica P12. Integração admin ScopeSentry permanece server-side (não é tool de agente).
- Descoberta/cache MCP não roda no boot/refresh sem task (tools conectadas por run em
  sandbox/proxy; cache UI best-effort).
- Migração `p11_default_capabilities_v1` reativa browser MCP/web_search dos builtins uma vez.
- Vault/credenciais reais/pivôs/SOCKS/C2 nativos (P12) e eval real com LLM (P13) pendentes.
