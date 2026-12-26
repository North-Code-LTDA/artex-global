# REVIEW — P8

## Rodada 1 (`278241a8`) — REQUEST_CHANGES / QA FAIL
- Toolchain pentest/redteam sem token/URL (401) e sem Policy/RoE (fail-closed) + proxy/guard non-bounty sem escopo; overrides de features não aplicados runtime; limites globais por máximo; TTL sandbox >3600 rejeitado; timeout forwarder.

## Rodada 2 (`5926684`) — REQUEST_CHANGES / QA PASS
- ToolchainEnv token/URL+cleanup, RoE derivada, hooks de features, locks, TTL 4h/forwarders. Restou: Policy redteam sem janela/no_touch/exclusões; limites globais por máximo divergindo do exibido; escopo derivado com assets não vinculados/keyword/ICP amplo; token em transcript/env documentado.

## Rodada 3/final (`f971ac4`) — APPROVE / QA PASS
- `loadTaskRoEPolicy` mapeia redteam_plans.roe (no_touch→exclusões; window/timezone→Policy.Window; inválido fail-closed) e Policy pentest default; egress/proxy/toolchain aplicam janela/métodos/rate/exclusões non-bounty.
- Limites por modo no ponto de uso (confined/sandbox), globais via mínimo conservador exposto em global_limits; escopo restrito a task_scope/company_scope/ativos explicitamente ligados.
- QA delta final PASS; reviewer final APPROVE; deploy `sha-f971ac43b2b3` backup `20261226T063643Z` smoke verde.

## Riscos residuais aceitos
- UI 6 locales de perfis/controles e eval real local (RF7) deferidos (P9/P10); browser/Playwright/MCP/web_search em bounty hard-blocked sem roteamento proxy/sandbox verificado; token toolchain em BashEnv pentest/redteam pode aparecer em transcript bruto (revogado/TTL/redação em atividades); no_touch URL host-wide em redteam vs path-prefix no egress; TTL token 2h sem margem no teto 7200s; knobs globais mínimos; egress policy sem cache; sidecar rebuild no deploy; anexos/templates/API token TTL inalterados.
