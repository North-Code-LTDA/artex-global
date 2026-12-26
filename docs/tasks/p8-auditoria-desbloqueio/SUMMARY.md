# SUMMARY — P8: Auditoria e desbloqueio de capacidade

Status: implementação backend concluída e validada (sem commit/push; UI de perfis e eval real local ficam como residuais documentados).

## O que foi implementado

### 1. Perfis de capacidade por modo (`server/capability_profiles.go`)
- Setting JSON `capability_profiles` com overrides parciais por modo (`bounty`, `pentest`, `redteam`), distinguindo ausente de `false`/valor explícito.
- `GET /api/capabilities` (JWT admin): perfis efetivos por modo com `features`, `feature_origins`, `limits`, `limit_origins`, `prerequisites`, `overrides` e últimas entradas de auditoria.
- `PUT /api/capabilities` (JWT admin): valida features/limites e faixas de sanidade, aplica overrides parciais (ou `reset:true`), persiste no setting, reaplica hooks de runtime e grava auditoria na tabela `capability_audit` (`db/schema.sql`).
- Perfis default-máximo: `pentest`/`redteam` têm todas as capacidades liberadas; em `bounty`, capacidades de rede não roteadas pelo proxy pinado (`web_search`, MCP/browser/Playwright, `non_proxy_tools`) e shell interativo/background do sandbox permanecem hard-blocked e não podem ser habilitadas pelo perfil (erro 400/origem `hard_blocked_proxy_routing_unavailable`).

### 2. Flags P4/P3/P5 default ON com override explícito
- `server/p4_flags.go`: `deep_dive_enabled`, `recon_ingest_enabled`, `bounty_toolchain_enabled`, `bounty_active_tools_enabled` passam a default ON (quando o pré-requisito de campanha existe); `false` explícito via setting ou perfil desliga; `campaign_enabled` segue gate mestre; kill switch desliga toolchain/active.
- `server/finding_verifications.go`: `finding_verification_enabled` default ON com `campaign_enabled` como pré-requisito, override explícito OFF mantido.
- `PUT /api/settings` continua compatível com os toggles legados e, ao alterar uma feature, limpa o override de perfil correspondente para que o toggle da UI seja escolha explícita efetiva.
- `server/engine.go`/`server/task_llm.go`: resolução de deep-dive por modo via perfil (worker/planner/engine), mantendo fallback legado fail-closed em erro de DB.

### 3. Caps configuráveis e defaults generosos
- Deep-dive (`agent/hunter.go`): default 160 turnos / 60 min, hard 320 / 4h (antes 48/64 e 20/30 min); `deep_dive_default_*`/`deep_dive_max_*` configuráveis via perfil e aplicados no worker/planner e nos hard limits do agente.
- Toolchain (`server/toolchain_api.go`, `server/toolchain_exec.go`): DNS rate default 20 configurável; timeout default 300s, máximo 1800s, sqlmap 1200s; output 16 MiB e stderr 1 MiB configuráveis; profundidade katana default 5; limites lidos do perfil do modo da task.
- Contexto de campanha (`agent/campaign_context.go`): planner 24.000 bytes / worker 16.000 bytes default, configuráveis via perfil (hooks aplicados no boot e no PUT de capacidades).
- Auto-bind de evidência (`evidence/auto_bind.go`, hooks em `server/capability_profiles.go`): cap 25 achados/auto-bind e prefiltro 10.000 (antes 5 e LIMIT 2000), configuráveis via perfil; `LIMIT ?` parametrizado.
- Redteam (`db/redteam.go`): budget default 500 ações / 200 técnicas / 100 achados (antes 50/20/10), configurável via perfil redteam.
- Arquivos/sandbox (`agent/sandbox.go`, `sandbox/types.go`, `server/sandbox.go`): `confinedFileTool` 64 MiB configurável via perfil; timeout máximo do sandbox 30 min configurável via perfil (limites altos de sanidade preservados no protocolo); output do sidecar 16 MiB.

### 4. Desbloqueio de ferramentas legítimas e fronteiras mantidas
- `pentest`/`redteam`: ferramentas legítimas liberadas (shell interativo/background, MCP/browser/Playwright/web_search quando configurados, toolchain); toolchain API deixou de ser exclusiva de bounty e usa perfil do modo + política/escopo (fail-closed sem policy; mantém validação de escopo/exclusões/IPs proibidos, janela do RoE via `egress.CheckWindow` e proxy pinado).
- `bounty`: toolchain/active default ON com scope/exclusions/kill-switch preservados; scanner de binários (`server/toolchain_guard.go`) deixou de bloquear menção ao diretório `/opt/artex-tools/bin` (ex.: `ls`, documentação), mantendo bloqueio de invocações reais e de inspeção de `ARTEX_TOOL_TOKEN`; o sandbox segue como barreira dura. Browser/Playwright/MCP/web_search continuam sem bypass direto (sem roteamento proxy/sandbox verificado nesta rodada).
- Fronteiras preservadas: autorização/escopo/exclusões, egress guard/proxy/kill switch, RoE redteam (no-touch/cleanup/deconfliction), segredos/redação, `os.Root` do file tool e auditoria.

## Arquivos principais
- Novos: `server/capability_profiles.go`, `server/p8_test.go`, `agent/p8_test.go`, `evidence/p8_test.go`.
- Alterados: `server/server.go`, `server/p4_flags.go`, `server/finding_verifications.go`, `server/engine.go`, `server/task_llm.go`, `server/toolchain_api.go`, `server/toolchain_exec.go`, `server/toolchain_prompt.go`, `server/toolchain_guard.go`, `server/sandbox.go`, `agent/hunter.go`, `agent/campaign_context.go`, `agent/sandbox.go`, `agent/worker.go`, `agent/planner.go`, `evidence/auto_bind.go`, `db/redteam.go`, `db/schema.sql`, `sandbox/types.go`; testes legados ajustados (`server/p4_test.go`, `server/p2_api_test.go`, `server/p7_test.go`, `agent/hunter_test.go`, `agent/campaign_context_test.go`, `agent/sandbox_test.go`, `evidence/p5_test.go`).

## Residuais / limitações
- UI 6 locales para perfis/controles de capacidade não foi implementada nesta rodada (API backend completa; toggles legados existentes seguem funcionando). `docs`/README de UI podem ser incrementados no próximo bloco.
- `bounty`: browser/Playwright/MCP/web_search permanecem bloqueados por ausência de roteamento proxy/sandbox verificado; perfil rejeita habilitá-los e a origem efetiva é `hard_blocked_proxy_routing_unavailable`. Alternativa atual: usar `WebFetch`/Bash sandboxed via proxy pinado e toolchain estruturado.
- Sidecar sandbox: constantes de protocolo (`sandbox/types.go`) foram elevadas para 30 min / 16 MiB, mas o container do sidecar precisa ser reconstruído/reiniciado no deploy para adotar os novos limites (servidor/host já leem o perfil).
- Métodos/rate/janela de RoE continuam sendo impostos pelo egress guard/proxy pinado em bounty; em pentest/redteam não herdam restrições de bounty (RoE redteam validado na camada redteam). Overrides de perfil para rate/timeout são auditados; não foi criado motor novo de override de métodos/janela além do Policy existente.
- Limites de anexos de evidência/templates/API token TTL não foram ampliados nesta rodada (permanecem proteções de volume atuais); auto-bind/prefiltro, arquivos confinados e sandbox foram ampliados/configurados.
- Eval real local (RF7) não executado nesta rodada.
