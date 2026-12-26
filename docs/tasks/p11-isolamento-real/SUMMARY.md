# SUMMARY — P11 (Lote 5): Isolamento real de execução/rede + destravar capacidades

## Resultado
Implementado, validado localmente e pronto para deploy incremental (QA PASS +
reviewer APPROVE após correções). Produção permanece intocada até o deploy.

## Entregue
- **Sandbox rootless por run em todos os modos (bounty/pentest/redteam):** launcher
  não-root cria user/pid/mnt/ipc/uts namespaces (mapa inner 0→outer UID/GID único),
  rootfs tmpfs privado + `pivot_root`, binds RO de `/usr,/etc,/opt,/var,/ms-playwright`,
  workspace exato em `/workspace`, `/tmp,/run,/dev,/dev/shm,/proc` privados, binários
  crus de toolchain mascarados; seccomp BPF allowlist x86_64 (default EPERM, clone3→
  ENOSYS, clone namespaces/AF_PACKET bloqueados); caps/bounding/ambient zeradas,
  no_new_privs, securebits, RLIMITs; AppArmor `artex-p11-sandbox`.
- **Boot self-test rootless** no runner (antes de ouvir o socket) + **emergency stop**
  (`/v1/emergency-stop` → cancela runs/sessões e aplica lockdown iptables root RETURN +
  catch-all REJECT) ligado ao kill switch; **cancel session** (`/v1/session/cancel`).
- **Rede controlada:** proxy-only por padrão via iptables owner-match por outer UID
  (forwarders proxy/API + IPv4/IPv6 catch-all); **raw_sockets** somente por opt-in
  explícito da capability (default OFF, proibido em bounty), derivado por
  `egress.DirectScopeCIDRs` (escopo resolvido server-side, subtração de exclusões,
  fail-closed para path/wildcard/opacas/não resolvíveis), iptables por prefixo + DNS
  Docker só quando raw, timeout limitado ao fim da janela (fail-closed <1s/inválida);
  IPv6 fail-closed se houver rota default sem `ip6tables`; kill switch aciona
  emergency stop sticky (cancela runs/sessões, lockdown root RETURN + catch-all REJECT,
  503 até `/v1/resume` reconciliado no boot/toggle).
- **Token broker persistente/fail-closed:** grants 0600 one-shot; ledgers 0600/0700
  fora do share do sandbox em `runtime/token-broker` (egress + tool-wrapper, somente
  hashes SHA-256, atômicos); estado `degraded` em falha de escrita rejeita auth/emissão
  (testado no tool broker e egress); restart invalida todos os tokens de instância
  anterior fail-closed (revogação nunca ressuscita, mesmo se a escrita da revogação
  falhou), tombstones de revogação de tool tokens persistem/GC; TTLs configuráveis.
- **MCP/browser/web_search:** MCP stdio em sessão sandbox rootless; MCP HTTP/SSE via
  proxy pinado; removido qualquer fallback unconfined (sem task → fail-closed; startup
  discovery no-op; refresh admin sem spawn; conversas triggered pentest/redteam recebem
  RunInfo da task). Browser MCP habilitado/visível por migração `p11_default_capabilities_v1`,
  comando normalizado `/usr/local/bin/playwright-mcp`, wrapper Playwright com
  `--no-sandbox --proxy-server "$HTTP_PROXY" --executable-path` do Chromium pinado;
  `@playwright/mcp` real testado no container. `web_search` default-ON via proxy local
  autenticado (constant-time) com allowlist do host do backend (ddgs/brave/tavily/deepseek)
  e encadeamento do `web_search_proxy` do operador; pré-requisitos campanha/escopo/RoE/
  kill switch respeitados.
- **dalfox/arjun:** wrappers server-side ativos (opt-in `active_tools`), argv fixo,
  escopo/exclusões/no_touch/janela, proxy pinado, saída JSON (arjun via arquivo),
  redação de token; guard permite wrapper e bloqueia binário cru.
- **Perfis/UI/6 locales/prompts/skills/deploy:** `raw_sockets` opt-in explícito;
  `interactive_shell`/`background_tasks` marcados `unsupported_in_sandbox` em todos os
  modos; painel/6 locales/prompts/skills atualizados; compose com seccomp=unconfined/
  apparmor=artex-p11-sandbox/systempaths=unconfined e rede default+sandbox_net; deploy
  carrega/valida AppArmor antes de mutar produção e smoke confere seccomp/apparmor/
  systempaths/perfil ativo/socket 0600; runner self-test no boot.
- **Docs:** `SPEC.md`, `PLAN.md`, `RUNNER.md`, `TOOLCHAIN_WRAPPERS.md`, `FEASIBILITY.md`,
  `PROTOTYPE.md` + testes P11.

## Validação local (pré-deploy)
- `go build ./...`, `go vet ./...`.
- `go test ./server` suíte completa em DB limpo (após correções de revisão):
  150.6s antes das correções finais e reexecutada no commit final (ver TEST_REPORT).
- `go test ./db ./agent ./egress ./sandbox ./mcphttp ./redteam ./evidence ./report`.
- Integração rootless em container descartável (`TestRunnerIsolationIntegration`):
  namespaces/rootfs/proc/seccomp/caps/RLIMITs, proxy-only/bypasses, grant 0600,
  DirectCIDRs, Chromium + `@playwright/mcp` real via proxy, sessões/bridge/cancel/
  timeout/disconnect/Close, cleanup.
- Frontend `tsc --noEmit`, 39 vitest, `check:i18n` 3745 chaves/6 locales; Python wrapper
  19 testes; `check-toolchain.sh` OK (19 testes).

## Residuais honestos
- PTY interativo e background tasks desabilitados no sandbox por run em todos os modos.
- Sem netns/cgroup por run (iptables owner-match por UID unique + PID ns/RLIMITs);
  `/etc`/`/var` binds RO do sidecar; memória/CPU por cgroup fica para evolução.
- `egress_guard_enabled=false` (diagnóstico) relaxa escopo/janela no proxy (kill switch
  ainda bloqueia); não usar em campanha real.
- Token efêmero do proxy pinado em argv/env dos binários server-side do toolchain
  (dalfox/arjun/ffuf/etc.) durante a execução no container do servidor (redigido da
  saída; `/proc` root-only); evolução forwarder/arquivo 0400.
- `web_search` proxy local usa token estático por boot (comparação constant-time;
  rotação por run fica P12); integração admin ScopeSentry permanece server-side.
- `raw_sockets` não filtra portas/métodos (qualquer porta nos prefixos autorizados);
  requer opt-in explícito + escopo/RoE/janela; kill switch/emergency stop encerra runs.
- Descoberta/cache de tools MCP não roda no boot/refresh sem task (tools são conectadas
  por run em sandbox/proxy; cache UI é best-effort).
- Migração `p11_default_capabilities_v1` reativa browser MCP/web_search dos builtins uma
  única vez (default-on); toggles posteriores preservados.
- Vault/credenciais reais, pivôs/SOCKS/C2 nativos e eval real com LLM continuam P12/P13.
- Nenhuma campanha/tarefa real contra AUVP/terceiros executada.


## Deploy e fechamento (2026-12-26)
- **Commit de código:** `063fdc52b6b7` (imagem ativa
  `ghcr.io/north-code-ltda/artex-global:sha-063fdc52b6b7`); fix de smoke do deploy
  `85271b8`.
- **Produção `/opt/artex`:** imagem ativa `sha-063fdc52b6b7` (rollback P10 via
  `/opt/artex/backups/20261226T184847Z`, previous `sha-87d987ac77de`; segundo backup
  `20261226T184916Z` é pós-cutover). Deploy validado com rc=0; containers artex+sandbox
  running, postgres/`artex_pgdata` preservados; health/rota `/` 200; rotas protegidas 401;
  sandbox `seccomp=unconfined`/`apparmor=artex-p11-sandbox`/`MaskedPaths=[]`/AppArmor
  enforce; sockets 0600; self-test rootless OK no boot; logs limpos; migração
  `p11_default_capabilities_v1=true`, browser MCP habilitado/`/usr/local/bin/playwright-mcp`,
  6 builtins `web_search=true`, ledgers 0600.
- **QA/reviewer final:** QA delta **PASS** + reviewer **APROVADO** em `063fdc5`; detalhes
  em `TEST_REPORT.md`/`REVIEW.md`.
- **Nenhuma campanha/tarefa real AUVP/terceiros executada.**
