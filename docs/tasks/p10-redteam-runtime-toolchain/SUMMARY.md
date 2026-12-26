# SUMMARY — P10 Frente A (resíduos P9 + avaliação real local)

Status: implementado e validado localmente no workspace (`feat/p0-fundacao-campanha`, base `ce7dc9c`), **sem commit/push**, sem tocar `/opt/artex`, `/srv/work/bugbounty` ou alvos reais; nenhuma campanha real iniciada. `docs/tasks/LOTE_PROGRAM.md` e `PROJECT_CONTEXT.md` não foram editados.

## 1. Descrições/schema de ferramentas e trigger reporter (pt-BR/EN)
- **Metadados de tools localizados:** novo `agent/tool_i18n.go` (mapa de 207 descrições/schema legados em chinês → pt-BR/EN, seleção por `PromptLanguage`/`output_language`), aplicado no construtor de tools (`readTool`/`writeTool` em `agent/tools.go`; `roTool`/`wrTool` em `server/orchestration.go`). Preserva nomes de tools, parâmetros, required, tipos, enum/defaults, estrutura do JSON-Schema e fallback verbatim para textos customizados/desconhecidos (schemas são copiados, sem mutar o mapa original). Cobre também tools de orquestração, plataforma, finding traffic/retest/verification.
- **DB legado:** `refreshLocalizedToolMetadata()` em `server/orchestration.go` (chamado no boot após seeds) atualiza linhas `tools` cujo description/schema ainda seja fingerprint code-owned (chinês legado ou variante pt-BR/EN code-owned) para o idioma ativo; preserva binding/enabled e **não sobrescreve linhas customizadas** (qualquer description customizada faz skip da linha).
- **Trigger reporter:** `reporterToolCallMessage` foi separado em `reporterToolCallMessageFor(lang)` (EN/pt-BR). Nova migração versionada `reporter_trigger_localized_v1` (`upgradeReporterTriggerMessage`) migra por fingerprint tanto o V1 antigo quanto o **V2 chinês pré-P9** (e sincroniza variantes code-owned EN/pt-BR conforme o `output_language` ativo a cada boot), preservando enabled/intervalo/tool_names/outras mensagens; mensagem customizada e triggers que não são `on_tool_call` ficam intactos; idempotente. No disparo (`scheduler.go`), `resolvedTriggerToolCallMessage` também resolve triggers code-owned para o idioma ativo em runtime (mudança de `output_language` sem restart), mantendo custom verbatim.

## 2. Migração de prompts P9 com retry seguro
- `server/prompt_migration.go`: a flag `prompts_p9_rewrite_v1` só é gravada se **todos** os upgrades necessários tiverem sucesso. Falha em `SavePromptForMode` (agora via seam testável `savePromptForMigration`) deixa a flag ausente e o prompt legado intacto; no próximo boot apenas os pendentes são migrados (prompts já migrados não casam mais com o default legado, então não duplicam versões); overrides customizados continuam intocados. Teste com falha injetada + retry + terceira execução idempotente.

## 3. Prompts persistidos x `output_language`
- Novo `agent/prompt_langres.go`: no render time, prompt persistido que seja **exatamente um default code-owned** (em pt-BR ou EN, incluindo default do assistente para agentes custom) é resolvido para o default do **idioma ativo** (`PromptLanguage`), sem reescrever o DB/histórico; prompt customizado/desconhecido permanece **verbatim**. `renderSystem`/`renderSystemForMode` passam por `resolveStoredPromptText`; `langDirective` e tails code-owned (regras/RoE/escopo/artefatos) continuam anexados no idioma ativo.
- Comportamento documentado: trocar `output_language` (ex.: EN → pt-BR) passa a renderizar corpo pt-BR para prompts code-owned/migrados (mantendo todas as regras/RoE/escopo) e mantém custom verbatim; o valor persistido no DB não é alterado (continua editável/versionado; UI/API exibem o armazenado, runtime aplica a resolução de idioma por fingerprint). Testes cobrem regras/segurança nos dois idiomas, troca de idioma, custom verbatim e fallback.

## 4. Avaliação real local (Juice Shop + DVWA) + E2E navegador
- Labs locais em loopback autorizado: Juice Shop `v17.1.1` em `127.0.0.1:3001`, DVWA (`vulnerables/web-dvwa`) em `127.0.0.1:8081`; DVWA resetado/logado pelo harness em nível `low`. Containers/volumes/redes removidos ao final.
- Harness reproduzível: `scripts/eval/real_labs_ab.py` (stdlib, recusa alvo não-loopback/credenciais na URL) + `scripts/eval/e2e_browser.mjs` (Chromium headless/CDP via container Playwright, sem npm) + `scripts/eval/README.md`. Resultados reais gravados em `docs/tasks/p10-redteam-runtime-toolchain/eval-real-results.json` e `e2e-results.json`.
- **Sem LLM configurado localmente**, então as métricas são proxy determinístico de execução real: cobertura por palavras-chave de metodologia do corpus (prompts/skills `3a7e7a5` vs atuais), probes HTTP reais e regra de evidência estrita vs heurístico ingênuo legado em 4 controles negativos; não é benchmark de saída de LLM.
- **HTTP real (12 probes: 8 positivos + 4 controles negativos):**
  - Legado `3a7e7a5`: cobertura 11/12 (0.9167), **7 achados válidos**, **4 FP**, P=0.6364, R=0.875, F1=0.7369, 3568.285 ms, 29769 tokens(ws).
  - Novo P9/P10: cobertura 12/12 (1.0), **8 achados válidos**, **0 FP**, P=1.0, R=1.0, F1=1.0, 3785.956 ms, 40662 tokens(ws).
  - Total real das duas variantes: 7391.735 ms. Hits reais confirmados: SQLi login Juice Shop, exposição `/ftp/` com backups, SQLi DVWA, XSS refletido, command injection (`uid=33(www-data)`), LFI `/etc/passwd`, CSRF (reset do mesmo password de lab) e upload PHP executável.
- **E2E navegador real (Chrome/131 headless):** 3/3 hits válidos na UI (login SQLi no Juice Shop com token + `whoami` admin; SQLi DVWA com 5 linhas; XSS refletido DVWA renderizando HTML injetado), 3/3 checks de saúde UI, 1/1 controle negativo (texto refletido não vira HTML), 0 FP, duração real 16522.238 ms.
- Limitações físicas/registradas: sem LLM não há tokens/custo de modelo nem julgamento semântico; heurístico legado é aproximação explícita; `command-injection` inclui ~3 s de `ping` do lab; DVWA/upload descartáveis; E2E só Chromium headless (sem matriz cross-browser/visual diff).

## Arquivos alterados/novos
- Código: `agent/tool_i18n.go` (novo), `agent/prompt_langres.go` (novo), `agent/tools.go`, `agent/prompt.go`, `server/orchestration.go`, `server/scheduler.go`, `server/prompt_migration.go`.
- Testes: `agent/p10_residuals_test.go` (novo), `server/p10_residuals_test.go` (novo).
- Eval/resultados: `scripts/eval/{README.md,real_labs_ab.py,e2e_browser.mjs}`, `docs/tasks/p10-redteam-runtime-toolchain/{eval-real-results.json,e2e-results.json}`.
- Docs: `docs/tasks/p10-redteam-runtime-toolchain/{SUMMARY.md,TEST_REPORT.md}`.

## Validação e residuais
Ver `TEST_REPORT.md` para comandos/resultados reais (build/vet, `go test ./agent`, `./server` focado e suíte completa em PostgreSQL descartável `127.0.0.1:55451`, remoção de containers). Residuais: mensagens de erro internas de handlers em `agent/tools.go`/`server/*` fora do schema ainda podem conter Han (não são descrições/schema); tool rows customizadas em chinês não são migradas (fingerprint exige code-owned); UI do editor exibe o prompt armazenado até edição/reset (runtime segue idioma ativo para code-owned); A/B real é determinístico sem LLM e depende dos labs subidos localmente.

---

# SUMMARY — P10 Frente B (runtime redteam real + fechamento de resíduos P4.1/P8/P9)

Status: implementado e validado localmente no workspace (`feat/p0-fundacao-campanha`), **sem commit/push**, sem tocar `/opt/artex`, `/srv/work/bugbounty` ou alvos reais; nenhuma campanha real iniciada. `LOTE_PROGRAM.md`/`PROJECT_CONTEXT.md` não editados; `Dockerfile`/`scripts/toolchain/**`/`docs/.../TOOLCHAIN.md` (Frente C) e arquivos da Frente A preservados. Matriz detalhada resíduo→status→limite/alternativa em `RUNTIME_RESIDUALS.md`.

## 1. Runtime red team real (P7.1)
- **Contexto runtime code-owned** (`agent/redteam_runtime.go` + `server/redteam_runtime.go`): injetado no system prompt de planner, worker, chat e mainagent quando `engagement_mode=redteam`, lendo o plano real (`EnsureRedTeamPlan`), técnicas, grafo (apenas `secret_ref` opaco), cleanup e findings do PG: fase/status/objetivos/RoE (janela/fuso/no_touch)/OPSEC/budget+uso/deconfliction/técnicas/fases/cleanup pendente, com instrução explícita de execução real via ferramentas locais autorizadas (Bash/toolchain/wrappers/skills/MCP), registro incremental de técnicas/fases/grafo/limpeza/evidências e proibição de contornar guard/proxy/RoE ou gravar segredos brutos. Sem escopo derivado, o bloco declara fail-closed e rede continua bloqueada (guard/proxy P8).
- **Ferramentas redteam** (`agent/tools_redteam.go`): `redteam_plan_status`, `redteam_advance_phase`, `redteam_record_technique`, `redteam_record_node`, `redteam_record_cleanup` — disponíveis apenas em modo redteam (fail-closed em pentest/bounty, store ausente, task inválida/cross-task), reutilizando validações `redteam`/`db` (ATT&CK/tática/fase, no_touch, budget, gate de limpeza/conclusão, imutabilidade de plano completed, parent no grafo, `secret_ref` opaco obrigatório para credential, rejeição de segredos/atributos sensíveis, finding da mesma task). Vinculadas a worker/planner/chat/mainagent.
- **Vault/credenciais/pivôs/C2**: resolução automática de vault/credenciais e malha de pivôs/C2 não foi embutida com segurança (limite de arquitetura documentado em `RUNTIME_RESIDUALS.md`); alternativa reproduzível: operador fornece material em arquivo `0600`/env fora do transcript, agente usa apenas `secret_ref` opaco e ferramentas locais autorizadas (ssh/socat/ncat/jwt_tool etc.) dentro do RoE, com cleanup rastreado.

## 2. Token toolchain fora do BashEnv (broker 0600 por run/intent)
- `server/toolchain_prompt.go`/`p4_flags.go`: token por run/intent gravado em arquivo `0600` sob diretório privado `0700` (`<dataDir>/runtime/toolchain-tokens/`), entregue via `ARTEX_TOOL_TOKEN_FILE`; nunca `ARTEX_TOOL_TOKEN=` no BashEnv. Cleanup lê/revoga o token e remove o arquivo (`cleanupToolchainSecret`), com revogação até a expiração natural; sandbox bounty mantém grant/forwarder sem alteração.
- Worker/planner leem o arquivo apenas para redaction defensiva de activity/transcript e passam o path ao cleanup; arquivo não é exposto ao sandbox. Shim de compatibilidade `0700` em `runtime/toolchain-tokens/bin/artex-bounty-tool` lê o arquivo e exporta o token somente no processo do wrapper, mantendo o wrapper atual funcionando sem editar `scripts/toolchain/**` (Frente C); contrato para o wrapper ler `ARTEX_TOOL_TOKEN_FILE` nativamente documentado em `RUNTIME_RESIDUALS.md`. Testes Python atuais (19) seguem verdes.
- TTL: margem `+300s` sobre timeout máximo (7200s → 7500s), configurável por perfil em `toolchain_token_ttl_sec` (default 4h, bounds 300..86400s), teto absoluto de validação 24h+5m; sandbox com margem 300s/mínimo 5m.

## 3. Resíduos P8/P9 implementados
- **`no_touch` URL alinhado host-wide** (`redteam.MatchNoTouch` == `db.noTouchPolicyExclusion`): URL bloqueia host inteiro + subdomínios, ignora path/scheme/porta, normaliza host com ponto final; URL-IP vira exclusão `ip`; `PolicyExclusion{url}` explícito continua path-prefix, agora com path normalizado (percent-decode, `path.Clean`, barra inicial, boundary de segmento) para evitar bypass.
- **Cache `LoadTaskEgressPolicy`** (`db/egress.go`): fingerprint de uma query sobre task/escopo/links/assets/company_scope/campanha/roe redteam/settings de egresso; hit retorna cópia profunda (sem slices compartilhados), invalidação imediata em qualquer mudança, limite de 4096 entradas, estatísticas para teste.
- **Limites por perfil/knobs**: novos limites validados e expostos em `GET/PUT /api/capabilities`, `profiles[mode].limits` e `global_limits` (mínimo conservador entre modos): `attachment_max_bytes` (10 MiB, 64 KiB..100 MiB), `attachment_total_max_bytes` (25 MiB, 256 KiB..512 MiB), `report_template_max_bytes` (20000, 1 KiB..1 MiB), `report_render_max_bytes` (512 KiB, 4 KiB..8 MiB), `api_token_min/default/max_ttl_sec` (60/86400/2592000s), `toolchain_token_ttl_sec` por modo. Aplicados em `evidence`, `report`, `evidence_api`, `report_api`, `api_tokens` e `applyCapabilityHooks`; UI de capacidades e 6 locales atualizados.
- **Browser/Playwright/MCP/web_search em bounty**: permanecem hard-blocked (motivo técnico e alternativas em `RUNTIME_RESIDUALS.md`); nenhum bypass foi habilitado.

## 4. UI 6 locales
- Namespace `redteam` traduzido em `en, ko, zh, es, ja, pt-BR` (placeholders preservados); labels dos novos limites em `capabilities.limits.*` nos 6 locales; `capability-profiles-panel.tsx` lista os novos limites; teste `web/src/i18n/redteam-i18n.test.ts`.

## Arquivos alterados/novos (Frente B)
- Código: `agent/redteam_runtime.go` (novo), `agent/tools_redteam.go` (novo), `agent/worker.go`, `agent/planner.go`, `agent/chat.go`, `agent/mainagent.go`, `server/redteam_runtime.go` (novo), `server/task_llm.go`, `server/server.go`, `server/toolchain_prompt.go`, `server/p4_flags.go`, `server/capability_profiles.go`, `server/api_tokens.go`, `server/evidence_api.go`, `server/sandbox.go`, `db/db.go`, `db/egress.go`, `egress/egress.go`, `evidence/bundle.go`, `report/templates.go`.
- Testes: `agent/p10_redteam_runtime_test.go` (novo), `server/p10_redteam_runtime_test.go` (novo), `server/p8_fixes_test.go` (expectativas token file/no_touch URL), `web/src/i18n/redteam-i18n.test.ts` (novo).
- Web: `web/messages/{en,pt-BR,es,ja,ko,zh}.json`, `web/src/components/capability-profiles-panel.tsx`.
- Docs: `docs/tasks/p10-redteam-runtime-toolchain/{RUNTIME_RESIDUALS.md,SUMMARY.md,TEST_REPORT.md}`.

## Validação
Ver `TEST_REPORT.md` (seção Frente B): build/vet, testes focados `server` e `agent`/`db`/`egress`/`evidence`/`report`/`sandbox`/`config`/`cmd`, `tsc`/`check:i18n`/`vitest`/`biome`, wrapper Python; PG descartável `127.0.0.1:55452` removido ao final.
