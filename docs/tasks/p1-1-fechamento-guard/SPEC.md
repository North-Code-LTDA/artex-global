# P1.1 — Fechamento do guard de egresso (SPEC)

Status: em execução no Lote 2 (fallback manual autorizado). Depende de P0/P1/P2.

## Objetivos
- Fechar as limitações registradas do P1:
  1. **IP pinado via proxy dedicado:** todo tráfego HTTP(S) dos agentes de tarefas
     bounty (Bash/curl env + WebFetch) passa por um proxy local dedicado; o proxy resolve
     o host **uma única vez**, valida os IPs resolvidos contra snapshot da Policy + escopo
     vivo da Company (exclusões, IPs proibidos, métodos, janela, rate/concorrência) e
     disca exatamente o IP validado (sem segunda resolução DNS → fecha TOCTOU/rebinding).
  2. **Redirects fora do escopo:** o proxy faz MITM HTTP(S) com CA próprio e inspeciona
     respostas 3xx (`Location`) antes de repassá-las; destino fora do escopo/exclusão/IP
     proibido é bloqueado com HTTP 403; redirect permitido é validado novamente na
     requisição seguinte. Bloqueios retornam resposta HTTP 403 (não erro de túnel/CONNECT)
     para evitar fallback direto de clientes como WebFetch.
  3. **Flake `server -race`:** tornar determinístico o teste de orçamento compartilhado de
     1s (avanço controlado do relógio do avaliador em vez de depender do wall-clock sob
     instrumentação).
  4. **Settings:** manter/confirmar toggles `egress_guard_enabled` e `egress_kill_switch`
     na UI de Settings e expor status do proxy pinado (`egress_proxy_active`).
- Registrar claramente que, **até o deploy do P1.1 em produção**, o guard P1 não é
  barreira dura para campanhas reais; após o deploy, o proxy pinado é a barreira para
  clientes HTTP(S) suportados, mantendo as limitações de ferramentas fora do proxy.

## Critérios de aceite
- Proxy dedicado autenticado por token de tarefa; credenciais não aparecem em prompts,
  tráfego encaminhado/gravado ou logs; CA próprio por instância com permissão 0600.
- Requisição HTTP/HTTPS permitida encaminhada ao IP pinado (host não resolvível por DNS
  normal comprova que o proxy não faz segunda resolução); Host/TLS SNI preservados.
- Host fora de escopo, exclusão de policy, IP proibido, método não permitido, janela e rate
  limit bloqueados; kill switch bloqueia; guard disabled (modo diagnóstico) continua
  funcionando com pinagem.
- HTTPS via CONNECT negado retorna HTTP 403 dentro do túnel MITM (sem erro de CONNECT).
- Redirect 3xx para host fora do escopo é bloqueado antes de chegar ao cliente; redirect
  same-host permitido é seguido normalmente.
- Captura de tráfego (quando `traffic_capture` ligado) continua registrando exchanges do
  proxy pinado no índice de tráfego (sem headers/corpo de credenciais do proxy).
- Teste de orçamento compartilhado de 1s passa repetidamente com `-race`.
- UI Settings mostra toggles e status do proxy; i18n nas 5 locales, tsc/biome/build verdes.
- Compatibilidade: pentest/legado sem proxy de guarda; testes P0/P1/P2 continuam verdes.
- QA independente + reviewer; deploy incremental com backup/smoke/rollback em `/opt/artex`.

## Limitações registradas
- Ferramentas que abrem sockets diretos sem respeitar `HTTP_PROXY/HTTPS_PROXY`
  (ex.: Python `socket` raw/scripts próprios, MCP/browser fora do proxy da tarefa) não são
  pinadas pelo proxy; continuam cobertas pelo parser determinístico pré-tool (bloqueio de
  comandos de rede sem alvo/bypass, escopo/exclusões/IPs proibidos) e pela política de
  ferramentas. Gateway de rede/namespace isolado é a evolução para garantia de SO.
- Proxy faz buffer de corpos até 32 MiB e túneis HTTPS em HTTP/1.1 (sem streaming/HTTP2);
  downloads/streams muito grandes ou protocolos não-HTTP sobre CONNECT não são suportados.
- `global_proxy` upstream não é usado pelo proxy pinado (ele disca o IP validado
  diretamente para garantir pinagem); ambientes que exigem proxy corporativo de saída
  precisarão de extensão futura com CONNECT-para-IP preservando SNI.
