# P1.1 — Review

## Rodada 1 (`e5d1947`) — REQUEST_CHANGES
- Alto: rate/concorrência dupla contagem preflight+proxy; Host header do CONNECT não
  confrontado com alvo (vhost/domain-fronting); folhas MITM sem rotação (TTL 24h).
- Médio: relógio do teste `-race` ainda com janela wall-clock; `NO_PROXY` herdado podia
  contornar proxy.
- Baixo: CA 0600 só na criação/symlink; timeouts/limites; `GetTask`/taskNum fail-closed;
  limpeza de token fora do delete HTTP; redirect múltiplos/backslash; HEAD CL; data race
  no teste; gaps de cobertura e docs.

## Rodada 2 (`f051cb4`) — REQUEST_CHANGES
- Todos os anteriores corrigidos, mas classificação `proxyHandled` só cobria Bash/WebFetch
  e deixava shell interativo (`shell_open`/`shell_send`/`shell`) sujeito a dupla contagem
  (ou bypass se não herdasse proxy env). Também apontou uso de WaitGroup em Close sem
  controle de admissão e cobertura do hook/Manager/rate/shell.

## Rodada 3 (`2cd9c86` + docs `211169c`) — APPROVE
- `IsShellEgressTool`/`IsProxyEgressTool` centralizados e usados pelo Extractor e
  preflight; rate testado com preflight de Bash/WebFetch/shell_open/shell_send; shell
  interativo herda `BashEnv`/CA via `ToolContext.Env`; `Close` com `wgMu`/`closing`
  impedindo Add durante Wait; hook real de `Manager.DeleteTask → ForgetTask` validado
  (407 após delete); Host mismatch HTTP verifica upstream sem hit; comentários/limitações
  ajustados.
- Observações não bloqueantes (registradas): rate/concorrência em camada única valem para
  HTTP(S) via proxy; comandos diretos não-HTTP em shell ficam só com validação pré-tool de
  política. Testes opcionais de Close concorrente/raw mismatch HTTP não são bloqueantes.
