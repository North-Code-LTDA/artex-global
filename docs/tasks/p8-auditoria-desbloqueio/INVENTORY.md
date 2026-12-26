# Inventário P8 — travas atuais (capacidade × autorização/RoE × proteção do host)

## A. Limites ARTIFICIAIS de capacidade (remover/relaxar/default ON/configurável)
- **Flags default-off:** `deep_dive_enabled`, `recon_ingest_enabled`,
  `bounty_toolchain_enabled`, `bounty_active_tools_enabled`,
  `finding_verification_enabled`, `campaign_enabled` (gate mestre), toggle legado
  `bounty_nonproxy_tools_enabled` (hoje ignorado por hard-block P4.1/P1.3).
  `server/p4_flags.go`, `server/finding_verifications.go`, `server/campaign_flag.go`.
- **Bloqueios de ferramentas em bounty:** `filterModeDisallowedTools` remove
  MCP/browser/Playwright/`web_search`; `checkEgress` hard-bloqueia `WebSearch`,
  MCP/browser/Playwright e invocação direta de binários do toolchain; `web_search`
  desligado em worker/planner/chat em bounty; Bash/WebFetch viram sandbox; `shell_*`,
  `Glob`, `Grep`, `MultiEdit` removidos; background Bash desabilitado; toolchain só via
  wrapper e `dnsx` com rate fixo 5; passive datasources só allowlist explícita.
  `agent/tools.go`, `agent/sandbox.go`, `server/egress_guard.go`,
  `server/toolchain_api.go`, `server/toolchain_exec.go`.
- **Caps hardcoded:** deep-dive 48/64 turnos e 20/30 min (`agent/hunter.go`); contexto
  de campanha 6k/4k bytes (`agent/campaign_context.go`); saída toolchain 4 MiB/256 KiB,
  timeout 120–300s/5s sqlmap 240s (`server/toolchain_exec.go`); auto-bind cap 5 e
  prefiltro `LIMIT 2000`; anexos evidência; relatórios/templates; `confinedFileTool`
  8 MiB; API token TTL máx 30d; orçamento redteam default 50/20/10; rate/window/methods
  derivados de Policy com default conservador; tool output caps em tools.
- **Sandbox/isolamento:** `RequiresSandbox` só bounty (pentest/redteam locais);
  `shell_*`/interactive shell filtrados em bounty; scanner de binários brutos
  (`server/toolchain_guard.go`) bloqueia por menção (falsos positivos); tmpfs esconde
  binários no sandbox; egresso só proxy loopback (por design para bounty).
- **Harness de avaliação:** offline; não executa alvo (capacidade de benchmark).

## B. Fronteira de AUTORIZAÇÃO / RoE / escopo / auditoria (MANTER e tornar precisa)
- Escopo/exclusões/ativos/companies, IPs proibidos/privados/loopback, redirects fora do
  escopo, DNS rebinding, resolução pinada, método/janela/rate/concurrency no proxy
  (`egress/`, `guard/`, `server/egress_guard.go`, `server/toolchain_api.go`).
- Guard determinístico + intercept rules/approval/auditoria (`guard/`, `intercept/`),
  kill switch (`egress_kill_switch`), `TestConnection`, auth JWT/setup token/bcrypt,
  API tokens escopados/auditados (`api_tokens`, `api_token_audit`), MCP tools escopadas.
- Redteam: RoE/no_touch/janelas/deconfliction/OPSEC/cleanup/conclusão imutável/budget
  (`redteam/`, `server/redteam_api.go`), sem herdar restrições de bug bounty.
- Ações destrutivas/DoS apenas com RoE explícito do engajamento.
- Nenhuma campanha/tarefa real AUVP iniciada; escopo/autorização formais continuam gate.

## C. PROTEÇÃO DO HOST / segredos (MANTER)
- Segredos fora de env/argv/transcript; token broker one-shot 0600/revogação; wrapper
  Python sem binários raw; hash SHA-256 de tokens API; bcrypt/JWT; redaction de
  evidências/PII; sandbox sem socket Docker/segredos/volume de campanhas; `os.Root`;
  backups/rollback de deploy; não tocar Tailscale `:8443`/`artex_pgdata`.
- `secret_ref` opaco e sem segredos brutos em attributes; Markdown escapado.
- TOCTOU/limites de memória/arquivo do host: manter limites configuráveis altos, não
  remover validação de contenção.

## D. Onde estão os maiores ganhos de capacidade (prioridade P8)
1. Perfis de capacidade por modo (`bounty`/`pentest`/`redteam`) default-máximo, com
   flags efetivas ON quando campanha/RoE/escopo existem e override auditado do operador.
2. Remover caps baixos hardcoded (deep-dive, toolchain timeouts/output/rate, budgets,
   auto-bind, context bytes) tornando-os configuráveis com defaults generosos.
3. Derivar métodos/rate/janela do Policy/RoE com override auditado; pentest/redteam com
   RoE próprio (não herdar bounty).
4. Rotear browser/Playwright/MCP/web_search/toolchain em bounty pelo proxy/sandbox
   (sem bypass) e liberar ferramentas legítimas em pentest/redteam; revisar scanner de
   binários (falso positivo) e explorar fronteira sandbox (listeners/pivots/interactive
   shell conforme modo).
5. Eval local real (Juice Shop/DVWA) para medir prompts/skills (P9) e redteam runtime
   efetivo (P10).
