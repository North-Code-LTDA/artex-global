# PLAN — P12

1. **Vault core:** `vault/vault.go` (chave/master key, AES-256-GCM+AAD, parse de
   refs, redação), `db/vault.go` + schema `vault_secrets/vault_audit`; testes.
2. **Vault API/injeção:** `server/vault_api.go`, `server/vault_resolve.go`,
   wiring em `Server.New` (chave), rotas auth; integração com
   `server/toolchain_exec.go` (`secrets`, redação/auditoria) e
   `agent/sandbox.go` + `sandbox/{types,rootless,runner}.go`
   (`SecretRefs`/grant secrets/env de filho/redação); prompt/UI.
3. **Sessões de rede:** schema `network_sessions/network_session_audit`,
   `db/network_sessions.go`, extensões no runner (`DirectCIDRs`/`LoopbackPorts`
   em sessões/exec, `GET /v1/sessions`), `server/network_sessions.go` + rotas,
   integração redteam (grafo pivot+cleanup), kill switch/emergency stop,
   hooks/tools de agente (`agent/tools_network.go`), capability/limites/UI.
4. **Wrappers AD/rede:** `server/toolchain_api.go`/`toolchain_exec.go` (ações
   ad/network, parsers JSON, validações/argv, secrets), `artex-bounty-tool`
   subcomandos e testes Python; prompt/docs.
5. **Supply chain/SBOM/imagem:** `scripts/toolchain/requirements-python.lock.txt`
   (hashes), `npm` lockfile, `Gemfile.lock`, `generate-sbom.sh`,
   `scripts/check-toolchain.sh`, `Dockerfile` (npm ci/bundler/poda segura) e
   medição de tamanho/ferramentas; testes.
6. **UI 6 locales:** `VaultPanel` + Settings, `network_sessions`/limites em
   capabilities; paridade de chaves/placeholders; tsc/vitest/check:i18n.
7. **Validação/deploy:** build/vet, suítes focadas + completa `./server` em
   PostgreSQL descartável, integração rootless/runner, frontend/toolchain,
   imagem/otimização, QA independente + reviewer com correções, deploy
   incremental em `/opt/artex` com backup/smoke/rollback e docs finais
   (`SUMMARY/TEST_REPORT/REVIEW`, `LOTE_PROGRAM/PROJECT_CONTEXT`).
