# PLAN — P8

1. Inventário (INVENTORY.md) e classificação capacidade × autorização × host.
2. Criar `server/capability_profiles.go` + `capability_profiles` setting JSON com defaults
   máximos por modo; efetivar flags P4/P3/P5 default ON (override explícito off), budget/
   caps configuráveis; API `/api/capabilities` (GET admin; PUT auditado) e helpers de
   leitura usados pelos gates existentes.
3. Substituir tetos hardcoded: deep-dive (`agent/hunter.go`), toolchain
   (`server/toolchain_api.go`/`exec.go`: rate/timeout/output/config; métodos/rate/janela
   via perfil/Policy), context bytes, auto-bind, templates/budget redteam etc.
4. Desbloqueio de ferramentas: liberar todas em pentest/redteam; em bounty remover
   hard-block de MCP/browser/Playwright/web_search somente com roteamento proxy/sandbox
   efetivo (env de proxy + guarda/escopo + auditoria) e toolchain/active ON por default;
   revisar scanner de binários (menos falsos positivos; sandbox segue barreira dura).
5. Eval real local (subir alvo descartável autorizado/loopback via compose/profile Docker
   ou harness) e métricas; documentar limites físicos/alternativas.
6. Testes: perfis/flags/overrides/caps/RoE/tools; regressão P0–P7; frontend/i18n;
   QA independente + reviewer; build/deploy incremental `/opt/artex` com backup/smoke/
   rollback; docs/SUMMARY/TEST_REPORT/REVIEW e LOTE_PROGRAM/PROJECT_CONTEXT.
