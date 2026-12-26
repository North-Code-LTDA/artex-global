# P13 — TEST_REPORT (validação independente + final)

Data: 2026-12-26. Escopo: orçamento opcional/dinâmico, auditoria zero-limite,
harness eval real com LLM, runbook AUVP, smoke 3 labs + braço legado, correção
de session header do verifier.

## 1. QA independente (subagente `qa`, sem editar código)
- **Rodada 1 (`332c6b5`): PASS** (achados baixos de fórmula/docs; sem bloqueio).
  `go build/vet`; focados P13/P4/P8/P12 FindingVerification PASS; suíte completa
  `./server` 163.358s PASS; `./db` 77.374s PASS; `./agent` 89.992s PASS; demais
  pacotes PASS; frontend tsc/i18n/vitest(42)/build:static PASS; harness recusou
  hosts externos/credenciais; migração legada 8/300 e 1200→0 simulada PASS.
- **Rodada 2 (`50f0b4c`): FAIL** por 2 achados (shadowing `out` no fallback
  API-only do harness; `fd00:ec2::254` metadata IPv6 aceito), ambos corrigidos.
- **Rodada 3 (`cf9cc10`): PASS** — reverificou shadowing (API-only mock
  `tokens=120/calls=2`), rejeição metadata IPv6/link-local, `ensure_scope`
  localhost→127.0.0.1+::1 e ::1 preservado, `max_wait_hit` aborta execução/exit 1
  com pausa confirmada, `build_legacy_config.py` (12 prompts incluindo reporter,
  sem `report_templates`, symlink/limite/commit não-ancestral rejeitados, env
  sanitizado/GOPROXY=off), `TestP13TestLLMProfileIDUsesStoredConfig` PASS,
  `TestP13ZeroLimitAgentDefaultsAndMigration` (8/300→0/0, 12/450 preservado,
  misto 8/450→0/450) PASS, `TestP13BudgetTelemetryAggregationAndEstimator` PASS,
  `./agent` completo PASS, `./db` 87.167s PASS, frontend tsc/i18n/vitest PASS.
- **Achados remanescentes da rodada 3 (endereçados no delta final):** planner
  `clamped` com `run_seconds` (corrigido para `clampMaxDuration(tc.DeadlineUnix,
  p.runTimeout)` + teste), ambiente/caches do dumper legado (HOME/caches temp,
  commit restrito a ancestral de `3a7e7a5`), teste de telemetria P90 global
  (relaxado/robusto + teste de erro de query em `db`), harness `--confirm-disposable`
  + restauração de settings/capabilities, isolamento dos agentes no teste de
  migração, nome único de profile no teste `testLLM`, atribuição de tokens de
  conversas (`llmrec.WithWorker/WithTaskID`).

## 2. Revisão independente (subagente `reviewer`, read-only)
- Rodada 1 (`332c6b5`): REQUEST_CHANGES (hosts metadata, métricas fallback,
  migração verifier fresh install, estagnação default UI, deep-dive 50M/2h
  honestidade, docs/runbook/testes).
- Rodada 2 (`50f0b4c`): REQUEST_CHANGES (shadowing fallback, metadata IPv6,
  hardening `build_legacy_config`, `run_seconds` mainagent/planner, abort loop
  max-wait, docs 50M).
- Rodada 3 (`cf9cc10`): todos os altos/médios principais fechados; restaram
  itens médios/baixos (planner `clamped`, HOME/caches do dumper legado, restrição
  de commit legado, teste P90 global/erro, confirmação de stack descartável,
  isolamento de testes, profile name único, docs históricos). Todos corrigidos
  no delta final (`fix(p13)` seguinte + resultados versionados).

## 3. Verificação final executada (implementador + QA delta)
- `go build ./...` — PASS exit 0
- `go vet ./...` — PASS exit 0
- `go test -p 1 ./agent ./db ./server -count=1 -timeout 600s` em PG limpo
  (`artex_final`, pacotes sequenciais): **agent PASS 15.792s**; **db PASS
  71.217s**; **server 302.589s com 1 flake conhecido sob carga**
  (`TestFindingVerificationRunnerReproduciblePinnedProxyBudgetAndSanitization`;
  isolado em PG limpo `artex_iso` **PASS 3.211s**).
- **QA final independente em `43e6838` (bancos limpos separados/sequenciais):**
  `./agent` **PASS 20.506s**; `./db` **PASS 88.114s**; `./server` **PASS
  236.648s (sem flake)**; `TestFindingVerificationRunner... -count=3`
  **PASS 4.293s**; focados P13/P4/P8/P12/FindingVerification/capabilities
  **PASS 34.612s**; `TestClampMaxDurationOwnBudgetVsTaskDeadline` /
  `TestBudgetTelemetryPropagatesQueryError` / `TestP13TestLLMProfileID...`
  PASS; frontend tsc/i18n/vitest/build PASS; harness `--confirm-disposable`,
  restore, fallback mock, hosts, `build_legacy_config` PASS; **veredito QA:
  PASS**; reviewer final **APPROVE**.
- Focados finais: `TestP13TestLLMProfileIDUsesStoredConfig`,
  `TestP13BudgetTelemetryAggregationAndEstimator`,
  `TestP13ZeroLimitAgentDefaultsAndMigration`, `TestBudgetEstimates*`,
  `TestCampaignAPICRUD*`, `TestP4DeepDive*`, `TestP8*`, `TestP12*`,
  `TestFindingVerif*`, `TestChatAgentAlwaysCarriesSessionIDForProviders`,
  `TestClampMaxDurationOwnBudgetVsTaskDeadline`, `TestBudgetTelemetryPropagatesQueryError`
  — PASS.
- `cd web && npx tsc --noEmit` — PASS; `npm run check:i18n` — PASS (6 locales,
  3816 chaves); `npx vitest run` — 12 arquivos / 42 testes PASS;
  `npm run build:static` — PASS (32 rotas).
- Harness:
  - `py_compile scripts/eval/real_llm_eval.py scripts/eval/build_legacy_config.py` — PASS.
  - Hosts: aceita loopback/RFC1918/ULA; rejeita 169.254.169.254, fe80::1,
    fd00:ec2::254, ::ffff:169.254..., 8.8.8.8, metadata, userinfo/query em URL.
  - Mock API-only fallback: `tokens=120 calls=2 llm_used=true`; guard
    `--campaign-tokens 100` → exit 1; `--campaign-tokens 0` → exit 0.
  - `max_wait_hit` mock: aborta antes de novo lab, pausa confirmada, exit 1.
  - `build_legacy_config.py --commit 3a7e7a5`: 12 prompts (reporter incluído),
    3 skills, sem report_templates, 259.088 B; commit não-ancestral/HEAD e
    symlink/arquivo grande rejeitados.
- Smoke/legado: ver `EVAL_RESULTS.md` (novo 37.419.867 tokens/16 findings;
  legado 30.545.442 tokens/21 findings; DVWA legado 6/6 verificados pós-fix de
  session header; smoke novo detectou e motivou o fix `MissingSessionID`).
- QA funcional sem DB: `TestServerErrorConstantsLocalized`,
  `TestServerHandlersResponsesLocalized` PASS; `testLLM` profile_id validado
  permanente e via QA overlay.

## 4. Deploy incremental / produção
- Build local determinístico: `./scripts/deploy-prod.sh build` → imagem
  `ghcr.io/north-code-ltda/artex-global:sha-d2daa1dec9de` (4,46 GB; SBOM
  CycloneDX `version=sha-d2daa1dec9de`, 694 componentes).
- Deploy: `./scripts/deploy-prod.sh deploy sha-d2daa1dec9de` — rc=0; backup
  `/opt/artex/backups/20261226T225428Z` (`previous-image.txt =
  sha-0d05de9217e9`); rollback documentado:
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T225428Z`.
  Apenas artex+sandbox recriados; postgres/`artex_pgdata` preservados (healthy,
  3 dias); AppArmor `artex-p11-sandbox` recarregado antes do cutover.
- Smoke produção: `/api/health` = `sha-d2daa1dec9de`; `/` 200;
  `/api/capabilities`, `/api/budget/estimates`, `/api/vault/status`,
  `/api/tasks`, `/api/campaigns` = 401 sem auth; containers artex+sandbox na
  imagem nova; sandbox `no-new-privileges`, `seccomp=unconfined`,
  `apparmor=artex-p11-sandbox`, `CapDrop=["ALL"]`, `MaskedPaths=[]`, AppArmor
  `artex-p11-sandbox (enforce)`; sockets runner/egress 600 root:root; logs sem
  panic/fatal/erro.
- DB produção: `p13_zero_limit_defaults_v1=true`,
  `p13_verifier_zero_limit_v1=true`, `prompts_p9_rewrite_v1=true`,
  `campaign_enabled=true`; agentes `goals/planner/mainagent/worker/auto/
  verifier/reporter/retester` com `max_turns=0/run_seconds=0`; default da
  coluna `agents.run_seconds=0`; prompts 23; provider perfil 1 OpenCode Go —
  DeepSeek V4.1 Flash (Max) com chave/default intactos; `tasks=0`,
  `findings=0`; 1 campanha pré-existente id=1 "AUVP BugPay — Campanha
  2026-12" (created_at/updated_at 2026-12-24, sem tarefas; não criada pelo
  P13). Nenhuma campanha real AUVP iniciada.

## 5. Limitações / observações
- Smoke/legado usaram timeout explícito de 480s/task (vs teto de calibração 3h)
  e 1 seed/lab (matriz inicial reduzida; harness suporta `--seeds N`).
- Bug `MissingSessionID` do verifier só apareceu no smoke com provider real
  OpenCode Go; corrigido e validado end-to-end no braço legado (DVWA 6/6).
- Tokens de conversas (verifier/reporter/retester) não foram atribuídos a
  `task_id`/`worker` durante o smoke/legado (5,49M tokens/283 calls sem
  task_id na stack); correção `llmrec.WithWorker/WithTaskID` aplicada no deploy
  final (testes de atribuição não reexecutados com LLM real por custo/tempo).
- Nenhuma campanha/tarefa real AUVP/terceiros foi iniciada; alvos somente labs
  locais isolados. `RUNBOOK_AUVP.md` permanece pré-voo.
