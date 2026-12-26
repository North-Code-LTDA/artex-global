# P13 — REVIEW

Revisão independente (`reviewer`, read-only) + QA (`qa`). Resultado final:
**APPROVE** (reviewer) e **PASS** (QA) no commit `43e6838`; deploy validado em
`sha-d2daa1dec9de`.

## Rodadas
1. `332c6b5`: reviewer **REQUEST_CHANGES** (hosts metadata no harness, fallback
   de métricas, migração verifier em fresh install, estagnação default UI,
   promessa 50M/2h não aplicada, docs/runbook/testes); QA **PASS** com achados
   baixos (fórmula 16k/2k vs 32k/3k, contagem testTempDir, extras).
2. `50f0b4c`: reviewer **REQUEST_CHANGES** (shadowing `out` no fallback
   API-only, `fd00:ec2::254` aceito, hardening `build_legacy_config`, exposição
   `run_seconds` mainagent/planner, abort loop max-wait, docs 50M); QA **FAIL**
   nos dois achados obrigatórios (shadowing e metadata IPv6), demais PASS.
3. `cf9cc10`: reviewer **REQUEST_CHANGES** (planner `clamped` com run_seconds,
   HOME/caches do dumper legado, commit legado restrito, teste P90/erro
   telemetria, confirmação de stack descartável/restauração, isolamento de
   testes, profile único, docs); QA **PASS**.
4. `43e6838`: reviewer **APPROVE**; QA **PASS** (bancos limpos separados:
   agent 20.506s, db 88.114s, server 236.648s sem flake; `-count=3` do teste
   historicamente flaky PASS; frontend tsc/i18n/vitest/build; harness mock/
   hosts/restore/confirm-disposable; `build_legacy_config` 3a7e7a5 válido e
   commits não legados/symlink/limites rejeitados).

## Achados corrigidos (todos os altos/médios)
- Harness: somente loopback/RFC1918/ULA (rejeita metadata IPv4/IPv6/link-local/
  públicos), sem userinfo/query em URL, API-only fallback correto (`outp`),
  `tokens_used`, `max_wait_hit` aborta/exit não-zero com pausa confirmada,
  timeout default 0 baseado em budget, `deep_time` ajusta default+max 2h,
  `llm_used` derivado, `--confirm-disposable` + restauração de settings/
  capabilities, `ensure_scope` valida scope_added/invalid e localhost inclui
  IPv4+IPv6 (`::1` preservado).
- Bundle legado: commit ancestral de HEAD e `3a7e7a5`, ambiente mínimo com
  HOME/TMPDIR/GOPATH/GOCACHE temporários e `GOPROXY/GOSUMDB=off`, GOMODCACHE
  host (cache público de módulos), timeouts; reporter/verifier/retester
  incluídos; `report_templates` omitido para preservar templates; symlinks/
  limites/UTF-8 validados.
- Verifier/sessão: `ChatAgent` e `MainAgent` sempre anexam session id (corrige
  `400 MissingSessionID` do OpenCode Go em verifier sem transcript); migração
  verifier por eixo (8→0, 300→0, preserva 12/450, misto 8/450→0/450) e flag
  marcada também em instalação nova; `run_seconds` honrado em goals (timeout
  ctx), planner (`clampMaxDuration` com `clamped` correto), mainagent/chat;
  `testLLM` usa config completa do profile e erro explícito para profile
  inexistente.
- Budget/telemetria: fórmula 32768/3072, multiplicador só em tokens, cache
  read/write incluído no piso de prompt; telemetria propaga erro; provider
  dinâmico do perfil ativo; snapshot de capabilities/prereqs; testes com P50/
  P90 sanidade, erro de query e nome único.
- UI/docs: estagnação default off e preset desliga; `budgetRequired` removido
  dos 6 locales; `defaultPolicy` localizado; 50M/2h sempre como referência
  (não guarda separada); escopos `artexctl` no runbook; resultados smoke/legado
  e `EVAL_RESULTS.md`/`TEST_REPORT.md` versionados.
- Atribuição de tokens: `server/conversations.go` aplica `llmrec.WithWorker` +
  `WithTaskID` para conversas vinculadas a task (verifier/reporter/retester/
  trigger), sem alterar BudgetGuard.

## Ressalvas baixas / não bloqueantes (registradas)
- `configure_instance` no harness muta settings antes do `try/finally` de
  restauração; falha excepcional no meio da configuração em stack descartável
  pode deixar settings alterados (mitigado por `--confirm-disposable`; stack
  descartável).
- `GOMODCACHE` do dumper legado é o cache público de módulos do host (não
  fisicamente read-only); a fronteira real é o commit ancestral confiável
  restrito a `3a7e7a5`/pré-P9 + env sanitizado/`GOPROXY=off`.
- Credenciais padrão públicas do Juice Shop (`admin@juice-sh.op/admin123`)
  aparecem como evidência de achado no lab descartável; não são segredos reais.
- Teste `TestFindingVerificationRunnerReproduciblePinnedProxyBudgetAndSanitization`
  é historicamente sensível a carga na suíte completa; no run do implementador
  falhou 1x sob carga, isolado passou (`3.2s`) e na QA final a suíte completa
  limpa passou (236.6s) + `-count=3` passou (4.29s).
- Matriz old×new: 1 seed/lab e timeout 480s; não é conclusão estatística.
- Nenhuma campanha real/AUVP/terceiro foi executada; `RUNBOOK_AUVP.md` é
  pré-voo e o escopo/autorização formais + aprovação humana permanecem gate.

## Veredito
**APPROVE** para `43e6838` (deploy `sha-d2daa1dec9de`), com as ressalvas
baixas acima e QA final PASS.
