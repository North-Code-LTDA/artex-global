# Programação de lotes — execução autônoma aprovada (2026-12-24)

## Lotes (≤3 épicos por lote, em ordem)
- **Lote 1 — Núcleo Bug Bounty:** P0 → P1 → P2 (aprovado no gate, condicionado aos 9
  ajustes já incorporados em SPEC/PLAN/deploy-pipeline v2).
- **Lote 2 — Caça e conversão:** P3 → P4 → P5.
- **Lote 3 — Ecossistema:** P6 → P7 (se P6 for grande, separar avaliação/métricas antes
  de P7 e registrar o ajuste de ordem aqui).

## Regras de execução
- Sem gate entre épicos do lote; só parar em blocker técnico sem solução segura, decisão
  de produto irreversível, risco a dados/segurança ou conflito com diretriz.
- Um épico por vez: branch/commits por épico, testes unitários/integração, QA independente
  + review. Não avançar com teste/QA/review vermelhos; até 3 ciclos de correção.
- Deploy incremental direto em `/opt/artex` ao final de cada épico validado: backup
  (`pg_dump` + `data/` + tag anterior), imagem do fork com tag imutável `sha-<12>`,
  migrações aditivas/idempotentes, feature flags default off, restart só do necessário,
  smoke (`/api/health`, login/UI, fluxo afetado), rollback documentado. Falha de
  deploy/smoke → reverter e parar o lote avisando o usuário.
- Antes do primeiro deploy do Lote 1: neutralizar selfupdate/upstream, origin de
  `/opt/artex` e compose de produção para a imagem do fork com tag imutável.
- **Exceção registrada (2026-12-24):** o `agy-run` atingiu cota (`RESOURCE_EXHAUSTED`)
  durante T9; o usuário autorizou fallback de implementação manual direta no workspace
  `/srv/work/dev/artex`, mantendo SPEC/PLAN, branch, commits por tarefa, testes
  unitários/integração, QA independente + reviewer, backup/migração/smoke/rollback no
  deploy e registro em docs. Quando a cota voltar, reavaliar o uso do `agy-run` para os
  épicos maiores; se a implementação direta for mais produtiva, registrar a decisão.
- Ao final de cada épico: atualizar `docs/` e resumir (mudanças, arquivos, testes/resultado,
  tag/imagem em produção, como testar na UI, limitações/riscos). Ao final do lote: resumo
  consolidado.
- Preservar compatibilidade, mudanças modulares, sem segredos em arquivos versionados.
- Não tocar Tailscale `:8443 -> 127.0.0.1:49374`; não remover `artex_pgdata`.

## Estado de execução
- [x] P0 — Fundação de campanha (P0a backend/API/engine/prompts + P0b UI) + deploy — concluído em 2026-12-24 (tag `sha-754124a488a4`; ver `docs/tasks/p0-fundacao-campanha/SUMMARY.md`)
- [x] P1 — Guard determinístico de RoE/escopo/rate limit + deploy — concluído em 2026-12-24 (tag `sha-5be30a35e852`; ver `docs/tasks/p1-guard-deterministico/SUMMARY.md`)
- [x] P2 — Memória de Programa + fingerprint/dedup + ledger de submissões + deploy — concluído em 2026-12-24/25 (tag final `sha-d033df133615`, backup `20261224T235618Z`; commits `328f8d8`, `475462a`, `4b32012`, `d033df1`; QA independente PASS e reviewer APPROVE; ver `docs/tasks/p2-memoria-dedup-submissoes/SUMMARY.md`)
- [x] P1.1 — Fechamento do guard (IP pinado via proxy dedicado + redirects fora do escopo, flake `server -race`, status/toggles/status do guard) — concluído e deployado em 2026-12-25 (tag `sha-211169ceb0c1`, backup `20261225T172114Z`; commits `e5d1947`, `f051cb4`, `2cd9c86`, `211169c`; QA independente PASS, reviewer APPROVE; ver `docs/tasks/p1-1-fechamento-guard/SUMMARY.md`). 
- **Nota de barreira (atualizada P3/P1.2):** com P1.1 em produção, o proxy pinado é a barreira para clientes HTTP(S) suportados (Bash/shell/WebFetch via proxy) com validação de escopo/exclusões/IPs proibidos/método/janela/rate/redirects; o P1.2 (carry-over do P3, em produção) desabilita por default MCP/browser/Playwright/`web_search` em bounty (inclusive deferred/globais), força `web_search` off em ChatAgent/worker/planner/mainagent em bounty e aplica proxy/guard/RunInfo/budget a runs triggered de bounty; `bounty_nonproxy_tools_enabled` é apenas opt-in diagnóstico. **Residual/gate:** sockets diretos/scripts em Bash que ignoram `HTTP(S)_PROXY` (ex.: Python raw socket) continuam sob parser pré-tool determinístico (escopo/exclusões/IPs proibidos/bloqueio de bypass) — isso e o browser/Playwright do P4 (que deverá usar o proxy pinado antes de ser habilitado em bounty) permanecem **gates obrigatórios antes da primeira campanha real**. Ainda assim, nenhuma campanha/tarefa real contra alvos AUVP deve iniciar até escopo/autorização serem registrados em `/srv/work/bugbounty/`.
- [x] P3 — Verificação/triagem independente + carry-over P1.2 — concluído e deployado em 2026-12-25 (tag `sha-5dd77df38efa`, backup `20261225T205147Z`; commits `d5cf1e4`, `b188f4a`, `0ef2521`, `5dd77df`; QA independente PASS após correções, reviewer APPROVE após re-revisão; ver `docs/tasks/p3-verificacao-triagem/SUMMARY.md`, `TEST_REPORT.md`, `REVIEW.md`). Inclui verificador em contexto limpo via proxy/guard pinados, lifecycle `unverified→queued→verifying→verified/needs_evidence/rejected/duplicate/error`, relatório final/submission-ready só após verified, reporter adiado/pós-verified, decisão manual auditada, UI/APIs/i18n, contabilidade/usage, PII/segredos e P1.2 default-deny de ferramentas não-proxiadas.
- [x] P4 — Deep-dive hunter + ingestão de recon + toolchain — concluído e deployado em 2026-12-25/26 UTC (tag `sha-65e44dc9266c`, backup `20261225T232619Z`; commits `92127df`, `b0b89f9`, `65e44dc` + docs; QA independente PASS após 2 rodadas de correção, reviewer APPROVE após re-revisão; ver `docs/tasks/p4-hunter-recon-toolchain/{SPEC,PLAN,SUMMARY,TEST_REPORT,REVIEW}.md`). Flags novas default off em produção (`deep_dive_enabled`, `recon_ingest_enabled`, `bounty_toolchain_enabled`, `bounty_active_tools_enabled`, `bounty_passive_datasources` vazio). Inclui deep-dive com orçamento limitado/scratchpad persistido/1 ativo por tarefa, ingestão de recon com escopo fail-closed/PII/atomicidade/API+UI, toolchain Docker pinada por SHA-256 com wrapper JSON, token HMAC por task/intent, proxy canônico, scanner de binários brutos, bloqueio de ingest de findings automáticos e P3 na fila de verificação.
- **Lote 1 concluído (2026-12-24/25):** resumo consolidado em `docs/tasks/LOTE1_SUMMARY.md`; imagem ativa `ghcr.io/north-code-ltda/artex-global:sha-d033df133615`; backup `20261224T235618Z`. P1.1 (Lote 2) pode iniciar.
- **Incidente de processo (QA):** a primeira QA independente da rodada 2 do P2 rodou >1h20 em suítes completas no commit antigo `475462a`; sessão foi interrompida, container/processo limpos e uma QA fresca, independente e com timebox de 25 min validou `d033df1` em ~15 min (PASS). Regra operacional: QA sempre com escopo focado no delta, `timeout` explícito e limite de 20–30 min; se estourar, parar e reportar diagnóstico.
- **QA/reviewer P3:** QA rodada 1 FAIL (6 achados) → `b188f4a` → QA PASS; reviewer rodada 1 REQUEST_CHANGES → `0ef2521` → re-review APPROVE; QA follow-up `0ef2521` FAIL só cartão 15 dígitos → `5dd77df` → QA final PASS. Lições: cartões 15–19 dígitos, `report_final` legado/flag-off, mascarar veredito staged e garantir `web_search` fora da lista efetiva (não só filtrada) em bounty.
- **QA/reviewer P4:** QA r1 FAIL (2 bloqueadores: bypass de binário bruto no Bash + PII CPF/cartão/telefone em URL) → `b0b89f9` → QA r2 FAIL (bypasses residuais `env -S`/`export`/`awk` + telefone parcial) → `65e44dc` → QA r3 **PASS**; reviewer r1 REQUEST_CHANGES → `b0b89f9` → r2 REQUEST_CHANGES (bypasses ANSI-C/`env -S`/substituição, `ARTEX_TOOL_TESTING` em env, corrida de reserva deep-dive, PII/ffuf query, DNS sem deadline) → `65e44dc` → r3 **APPROVE** (ressalvas baixas registradas).
- **Dívidas/gates P4 registradas (não bloquearam o deploy; revisar antes de campanha real):**
  - **Browser/Playwright/MCP** seguem desabilitados em bounty; habilitar exige roteamento pelo proxy pinado + teste (gate P1.2).
  - **Templates nuclei** não embutidos; montar `/opt/nuclei-templates` (wrapper falha claramente sem eles).
  - **Scanner de binários brutos** cobre Bash/shell_open/shell_send, wrappers, interpretadores inline e substituições conhecidas; scripts/sockets/cópias/symlinks executados por código arbitrário no mesmo UID/container e `su -c`/`alias` permanecem residuais/gate. A checagem por menção é fail-closed (pode bloquear comandos benignos citando nomes de ferramentas em dados/arquivos); `ffuf` com URL malformada pode gerar traceback Python (corrigir junto com próxima rodada); profundidade excessiva falha fechada.
  - **Token de wrapper**: HMAC por task/intent, TTL 2h, redigido nas atividades persistidas (`redactWorkerSecret`), mas presente no BashEnv do worker por design (transcript bruto pode conter se o modelo imprimir `env`); sem revogação explícita ao fim do run.
  - **Recon**: PII formatada e chaves PII conhecidas são redigidas; PII não formatada em segmento/chave neutra (`/users/12345678909`, `?q=11999998888`) é preservada como tradeoff para não corromper IDs; regex pode ter falsos positivos (ex.: `hotel` contém `tel`); fila não gera intenções automaticamente; advisory lock global de company scope mantido durante lote de import (serializa mutações de assets em lotes grandes); resolução DNS de exclusões IP/CIDR é best-effort com deadline 5s/cap 64 hosts (proxy pinado revalida no egress real).
  - **Deep-dive**: base ilimitada (0) passa a ser limitada aos caps default 48 turnos/20m; tokens/custo dependem do BudgetGuard existente de tarefas bounty/campanha; máximo 1 deep-dive ativo por tarefa (inclusive retomada por chat).
  - **Toolchain**: passive datasources só via allowlist explícita e acesso direto a terceiros (fora do proxy Company); DNS ativo com rate via flag do wrapper (sem contabilização por consulta no servidor); HTTP/ativos limitados pelo proxy/policy; nuclei/ffuf/sqlmap geram apenas fatos/leads `untrusted` (nunca findings; sem detecção semântica de prompt injection em texto livre); P3/verificação permanece obrigatória para finding candidato.
- **Estado atual (2026-12-26 UTC):** P3/P1.2 + P4 em produção (`sha-65e44dc9266c`, backup `20261225T232619Z`); `campaign_enabled=true`; flags P3/P4 default off (sem linha em settings; efetivo false). Próximo épico do Lote 2: P5.
