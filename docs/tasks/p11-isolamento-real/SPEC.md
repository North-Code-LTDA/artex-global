# SPEC — P11: Isolamento real de execução/rede + destravar capacidades

## Objetivo
Substituir o sandbox UID/iptables plano por isolamento rootless real por run (Opção A
aprovada; fallback B somente se o host/deploy não suportar), fechar o token broker de
forma persistente, reabilitar browser/Playwright/MCP/web_search em bounty com roteamento
verificado e corrigir dalfox/arjun/wrappers sem afrouxar autorização/escopo/RoE/auditoria.

## Requisitos funcionais
1. **Sandbox por run (todos os modos bounty/pentest/redteam):**
   - launcher não-root cria `user+pid+mnt+ipc+uts` namespaces (mapa inner 0→outer UID/GID
     único por run, setgroups deny), rootfs tmpfs privado com `pivot_root`, binds RO de
     `/usr,/etc,/opt,/var,/ms-playwright`, `/workspace` = bind exato do WorkingDir,
     `/tmp,/run,/dev,/dev/shm,/proc` privados; `/app`, `/run/artex-sandbox` e outros
     workspaces ausentes; binários crus de toolchain mascarados por tmpfs noexec.
   - seccomp BPF allowlist x86_64 própria (default EPERM; clone3 ENOSYS; clone de
     namespaces/AF_PACKET bloqueados), caps/bounding/ambient zeradas, no_new_privs,
     securebits, RLIMITs (core=0, nofile, fsize, nproc, cpu).
   - AppArmor `artex-p11-sandbox` + `seccomp=unconfined`/`systempaths=unconfined` no
     sidecar (perfil carregado pelo host no deploy) e caps do sidecar inalteradas.
   - todo processo/ferramenta/interpretador/script/MCP/browser disparado por agente roda
     no sandbox; Bash/custom commands/scripts/WebFetch/HTTP custom/MCP stdio (sessões
     stdio/attach) e browser via MCP; MCP HTTP/SSE via proxy pinado; web_search via proxy
     de busca controlado com allowlist do backend. `interactive_shell`/`background_tasks`
     ficam indisponíveis no sandbox (capability `unsupported_in_sandbox`, sem bypass local).
2. **Rede controlada:** proxy-only por padrão (iptables owner-match por outer UID para os
   forwarders loopback proxy/API + catch-all REJECT IPv4/IPv6). Sockets crus apenas com
   opt-in explícito da capability `raw_sockets` (default OFF, proibida em bounty) e com
   escopo/RoE/janela válidos: `DirectScopeCIDRs` resolve hosts/domínios do escopo,
   subtrai exclusões (host/IP/CIDR/url host-wide) e falha fechado para exclusões
   path-specific/wildcard/opacas/não resolvíveis; iptables aceita apenas os prefixos
   derivados (+ DNS Docker 127.0.0.11 quando há DirectCIDRs); regras removidas no cleanup.
3. **Token broker persistente:** grants 0600 one-shot consumidos antes do spawn; tokens
   nunca em env/argv/config/transcript. Ledgers 0600/0700 fora do share do sandbox em
   `dataDir/runtime/token-broker/` para tokens egress e tool-wrapper (somente hashes
   SHA-256): grants ativos sobrevivem restart até TTL; revogação persiste e continua
   rejeitada após restart; corrupção/permissão inválida falha fechado; GC de expirados.
4. **Browser/Playwright/MCP/web_search em bounty:** perfis default-ON quando campanha/
   escopo/RoE existem; sem hard-block; browser MCP habilitado/visível por migração
   versionada (`p11_default_capabilities_v1`), comando legado normalizado para
   `/usr/local/bin/playwright-mcp`; sessão stdio sandbox com proxy forwarder e Chromium
   pinado; `web_search` default-ON (global e agentes) via proxy local autenticado que só
   permite o host do backend configurado (ddgs/brave/tavily/deepseek) e encadeia o
   `web_search_proxy` do operador; pré-requisitos de campanha/escopo/RoE/kill switch
   aplicados no perfil e no guard.
5. **dalfox/arjun e wrappers:** server-side em bounty/pentest/redteam como tools ativas
   (opt-in `active_tools`), argv fixo validado, escopo/exclusões/no_touch/janela,
   proxy pinado, saída JSON (arjun via arquivo), redação de token; um único caminho
   estruturado (`artex-bounty-tool`), binários crus bloqueados em bounty.
6. **Perfis/UI/prompts/skills:** capability profiles, UI e 6 locales refletem raw_sockets
   (opt-in explícito) e sandbox-unsupported; prompts/toolchain/redteam/skills atualizados
   para usar MCP/browser/web_search/wrappers sob sandbox/proxy/guard.
7. **Testes:** unitários/integração negativos de bypass/namespace/rootfs/seccomp/rede/
   escopo/proxy/auth/rate, sessões MCP reais (`@playwright/mcp` + Chromium), ledger
   restart/revogação, raw_sockets allowlist/subtraction/fail-closed, suite completa
   server/db/frontend/toolchain, QA independente + reviewer + deploy backup/smoke/rollback.

## Fora de escopo / residuais documentados
- PTY interativo e background tasks dentro do sandbox (desabilitados honestamente em
  todos os modos; capability `unsupported_in_sandbox`).
- Vault/credenciais reais/pivôs/SOCKS/C2 nativos (P12).
- Interpretadores/scripts dinâmicos: confinamento garantido pelo sandbox/iptables/proxy;
  o guard estático permanece defesa em profundidade (sem confiar nele para rede).
- Netns por run/cgroup por run/`/etc`,`/var` template (rede owner-match; RLIMIT/PID ns).
- `egress_guard_enabled=false` (diagnóstico legado P10): o proxy pinado libera escopo/
  política/janela enquanto o toggle estiver desligado (kill switch continua bloqueando);
  não usar em campanha real. Documentado como residual de diagnóstico.
- Token efêmero do proxy pinado em argv/env dos binários server-side do toolchain
  (dalfox/arjun/ffuf/etc.) durante a execução no container do servidor: redigido da
  saída; `/proc/<pid>` do servidor é root-only. Evolução: forwarder/arquivo 0400 por run.
- Proxy de web_search usa token loopback estático por boot do servidor (comparação
  constant-time) e allowlist do host do backend; rotação por run fica para P12.
- Descoberta/cache de tools MCP não roda mais no boot nem em refresh administrativo sem
  task (não há spawn unconfined); tools são conectadas por run em sessão sandbox/proxy.
- Integrações administrativas ScopeSentry (cliente MCP HTTP do servidor para sincronizar
  dados de programa) permanecem server-side fora do sandbox de agente.
- Migração `p11_default_capabilities_v1` reativa browser MCP e web_search dos builtins
  uma única vez (default-on); toggles posteriores são respeitados.
