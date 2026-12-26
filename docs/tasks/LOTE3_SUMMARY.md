# LOTE 3 — Resumo consolidado (P4.1/P1.3 + P6 + P7)

## Concluído e em produção em 2026-12-26
- **P4.1/P1.3 — hardening de egresso/broker/toolchain:** sidecar sandbox isolado (rede interna, caps mínimas, iptables por UID, tmpfs noexec, UID/GID por run/task, broker de tokens one-shot/revogação, wrapper Python server-side, templates nuclei pinados, validação estrita de hosts, file tools confinados em os.Root com limite 8MiB/FIFO, uploads 0700/0600, MCP/browser/Playwright/web_search bloqueados em bounty). Tag `sha-65b2621dfa58`, backup `20261226T030914Z`; QA PASS + reviewer APPROVE. Docs em `docs/tasks/p4-1-hardening-egresso/`.
- **P6 — ponte/avaliação/config-as-code/pt-BR:** tokens API `artex_pat_` (SHA-256/TTL/escopos/revogação/auditoria, só Bearer), MCP JSON-RPC `/api/mcp-server`, CLI host `cmd/artexctl` (download/export atômico 0600 sob `/srv/work/bugbounty/<programa>/<campanha>/`), config-as-code JSON (prompts/templates/skills com quotas e staging/rollback), avaliação local offline Juice Shop/DVWA com métricas e feedback de submissões, painel em Settings, pt-BR completo de taskDetail/agentEditor/llmPage/notifyPage/approval + namespace p6Bridge (3661 chaves/6 locales). Tag `sha-25fe71140586`, backup `20261226T040451Z`; QA PASS + reviewer APPROVE. Docs em `docs/tasks/p6-ponte-avaliacao-config/`.
- **P7 — camada red team:** fases recon→initial_access→pivot→objective, ATT&CK, RoE/no-touch/janela/timezone, OPSEC, budget, grafo credenciais/pivôs/loot com referências opacas sem segredos brutos, limpeza/gate de conclusão/imutabilidade, relatório MD/JSON, API escopada `redteam:write`/`read`, painel `RedTeamPanel` e opção Red Team habilitada. Tag `sha-e2c3f56dbe5e`, backup `20261226T044532Z`; QA PASS + reviewer APPROVE. Docs em `docs/tasks/p7-camada-red-team/`.

## Produção atual
- Imagem `ghcr.io/north-code-ltda/artex-global:sha-e2c3f56dbe5e` (anterior `sha-25fe71140586`), backup `/opt/artex/backups/20261226T044532Z`, rollback `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T044532Z`.
- Containers `artex-artex-1` + `artex-sandbox-1` (rede interna, caps exatas, sockets 600), `artex-postgres-1` preservado (sem recreate; `artex_pgdata` intacto). Health=`sha-e2c3f56dbe5e`; `/` 200; rotas protegidas sem auth 401; `agent_prompts=12`, `findings=0`, `campaign_enabled=true`; tabelas P6/P7 presentes; logs limpos; `ARTEX_SELFUPDATE_DISABLED=1`.

## Validação consolidada
- Backend: `go build ./...`/`go vet ./...` OK; suítes finais P6/P7: `server` ok 249.5s/249.4s em DBs frescos; `db`, `evidence`, `agent`, pacotes (`redteam`, `cmd/artexctl`, `sandbox`, `egress`, etc.) verdes; QA independente e reviewer em todas as rodadas (correções registradas em REVIEW/TEST_REPORT de cada épico).
- Frontend: `tsc` OK, biome 0 erros, vitest 9 arquivos/33 testes, check:i18n 3661 chaves/6 locales, build:static 32 rotas, check-web-cjk 0 Han.
- Git/push: branch `feat/p0-fundacao-campanha` enviada ao fork `North-Code-LTDA/artex-global` ao final de cada bloco.

## Residuais e gates
- Residuais técnicos registrados em `LOTE_PROGRAM.md` e nos SUMMARY/REVIEW de P4.1/P1.3, P5, P6 e P7 (destaques: P7 é camada de plano/registro/validação — agentes redteam executam como pentest sem sandbox bounty/no-touch runtime; tokens de API globais sem multi-tenant; config-as-code sem transação única DB+skills; harness de avaliação offline; CIDR IPv6 fail-closed em P7; tradução pt-BR restante fora dos namespaces cobertos).
- **Nenhuma campanha/tarefa real contra alvos AUVP/terceiros foi iniciada.** Escopo/autorização formais em `/srv/work/bugbounty/<programa>/<campanha>/` e aprovação humana continuam obrigatórios, assim como os gates de P4.1/P1.3 para bounty.
- `artex_pgdata`/postgres preservados; Tailscale `:8443` não tocado; sem segredos em arquivos/logs.
