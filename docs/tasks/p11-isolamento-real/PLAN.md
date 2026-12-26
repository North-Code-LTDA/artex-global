# PLAN — P11

1. **Runner rootless:** `sandbox/helper.go` (launcher/inner/rootfs/pivot/seccomp/bridge),
   `rootless.go` (preparedRun/rootless exec/cleanup), `session.go` (stdio MCP sessions),
   `iptables.go` (proxy/API + DirectCIDRs + DNS owner-match), `apparmor/artex-p11-sandbox`.
2. **Servidor:** `RequiresSandbox` todos os modos; `sandboxExecHook` grant/tool token/raw
   scope; `egress.DirectScopeCIDRs`; `egress/proxy.go` ledger; `server/token_broker.go`
   ledger; `capability_profiles.go` features default/opt-in/unsupported + UI 6 locales.
3. **MCP/browser/web_search:** `server/mcp_sandbox.go` (stdio sandbox client, Playwright
   wrapper/proxy/executable, HTTP/SSE mcphttp proxy), `mcphttp` client constructors,
   `server/websearch_proxy.go`, migração DB `p11_default_capabilities_v1`, prompts/skills.
4. **Toolchain:** dalfox/arjun no mapa/argv/exec + wrapper/tests.
5. **Deploy:** `docker-compose.yml` security_opt/redes; `deploy-prod.sh` AppArmor
   load/smoke; build/commit/deploy incremental com backup/rollback.
6. **Validação:** unitários, integração container rootless (Chromium/Playwright MCP real,
   raw CIDR, bypass/segurança), suite completa `./server`/`./db`, frontend/i18n,
   toolchain, QA independente + reviewer.
