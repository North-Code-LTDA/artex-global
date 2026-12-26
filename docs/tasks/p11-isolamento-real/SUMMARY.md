# SUMMARY — P11 (em validação QA/reviewer/deploy)

Implementação concluída no workspace: runner rootless (namespaces/rootfs/proc/seccomp
allowlist/AppArmor/caps/RLIMITs) para todos os modos, sessões stdio MCP e browser real
Playwright via sandbox/proxy, raw_sockets opt-in com allowlist derivada de escopo/RoE
menos exclusões, ledgers persistentes de tokens (egress/tool) 0600, web_search via proxy
controlado, dalfox/arjun server-side, migração de defaults (browser MCP/web_search),
capabilities/UI/6 locales/prompts/skills, compose/deploy AppArmor.

Validação local: `go build/vet ./...`; `go test ./server` full **ok 150.590s** em DB
limpo; `go test ./db` ok; `agent/egress/sandbox/mcphttp/redteam/evidence/report` ok;
integração container rootless **PASS (38.74s)** incluindo `@playwright/mcp` real +
Chromium via proxy e `DirectCIDRs`; frontend `tsc`, 39 vitest, i18n 3745 chaves/6 locales;
toolchain wrappers 19+19 testes OK.
