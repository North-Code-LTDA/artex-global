# SPEC — P8: Auditoria e desbloqueio de capacidade

## Filosofia
Máximo de capacidade, autonomia, ferramentas e técnicas para concluir o objetivo em
todos os modos. Limites de **capacidade** (flags default-off, caps baixos, métodos
restritos, ferramentas desligadas, scanner/bloqueios conservadores) são removidos,
relaxados, configuráveis ou default ON quando houver campanha/RoE/escopo. Permanecem
**apenas** fronteira de autorização/RoE/escopo (nunca bloquear ação autorizada; ações
destrutivas/DoS só com RoE explícito) e proteção do host/segredos/auditoria.

## Requisitos
- **RF1 — Perfis de capacidade por modo:** `GET /api/capabilities` expõe perfis
  efetivos para bounty/pentest/redteam (features, limites, origem default/override) e
  `PUT /api/capabilities`/settings auditado permite override do operador; defaults
  maximizam capacidade. Flag de capacidade efetiva fica ON quando o pré-requisito
  (campanha/escopo/RoE) existe e só desliga por escolha explícita do operador ou kill
  switch.
- **RF2 — Flags P4/P3/P5 default ON:** deep-dive, recon ingest, toolchain, active tools,
  verificação e demais capacidades de campanha passam a default ON quando campanha/RoE/
  escopo configurados; `/api/settings` reflete valores efetivos e overrides; UI mostra
  toggles reais (desligar é escolha explícita).
- **RF3 — Caps configuráveis sem tetos baixos:** deep-dive turns/duration, toolchain
  timeout/output/rate, context bytes, auto-bind cap/janela, budgets redteam/campanha,
  limites de anexos/arquivos passam a ler perfil/configuração com defaults generosos e
  sem hard cap baixo (mantendo limites de sanidade/proteção do host configuráveis).
- **RF4 — Métodos/rate/janela do RoE:** derivados do Policy/RoE por modo/engajamento e
  sobrescrevíveis com auditoria; pentest/redteam usam RoE próprio (não herdam restrições
  de bounty); redteam mantém no_touch/deconfliction/cleanup; kill switch global preservado.
- **RF5 — Ferramentas legítimas:** pentest/redteam com todas as ferramentas legítimas
  (shell interativo, background, MCP/browser/Playwright/web_search/toolchain) disponíveis
  conforme RoE; bounty com browser/Playwright/MCP/web_search/toolchain roteados pelo
  proxy/sandbox sem bypass (ou justificativa técnica documentada + alternativa); scanner
  de binários com falso positivo reduzido (sandbox é a barreira dura em bounty);
  explorar listeners/pivôs/interactive shell conforme autorização/modo.
- **RF6 — P4.1/P1.3 residuais:** resolver ou documentar com alternativa: falsos
  positivos do scanner, ffuf/URL, nuclei templates, token fora do env, HTML tool output.
- **RF7 — Eval real:** harness local autorizado capaz de exercitar Juice Shop/DVWA
  (ou alvo local descartável) para medir efetividade (achados válidos/tempo/tokens) e
  alimentar A/B de prompts/skills (P9) e runtime redteam (P10).
- **RF8 — UI 6 locales** para perfis/controles de capacidade (mínimo) e testes/QA/reviewer/
  deploy incremental com backup/smoke/rollback.

## Critérios de aceite
- Testes unitários/API cobrindo perfis, flags default ON, overrides explícitos, caps
  configuráveis, métodos/rate/janela, autorização/RoE preservada, ausência de bypass de
  escopo em ferramentas roteadas.
- Nenhuma regressão de segurança P0–P7; gates de autorização/escopo/redteam mantidos;
  nenhuma campanha real/AUVP; deploy validado e residual documentado.
