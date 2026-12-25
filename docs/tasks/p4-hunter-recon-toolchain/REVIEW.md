# P4 — Revisão independente (REVIEW)

Data: 2026-12-25
Commit revisado: `92127df` (diff `6d263ad..92127df`)
Revisor: subagente `reviewer` (read-only)

## Rodada 1 — Veredito: REQUEST_CHANGES
Resumo: P4A bem estruturado no caminho comum do worker (flag default off, gating de
`deep_dive`, caps de budget, estado sanitizado, liberação por defer, integração P1/P2/P3
preservada). Porém foram apontados bypass do bloqueio de binários brutos, gates de
flag/token/ambiente do P4C incompletos, lacunas de redação/canonicalização no P4B, furo na
reserva de deep-dive em retomada destacada e um teste que mascara regressão.

## Achados (a corrigir)
| Sev. | Local | Achado | Correção exigida |
|---|---|---|---|
| Bloqueante | `server/egress_guard.go`; `guard/guard.go`; `egress/egress.go`; `server/p4_test.go` | Bloqueio de binários brutos contornável via `shell_send` (`{"text":...}`), `env -i`, `xargs -n1`, `sudo -u`, `sh -c`, atribuição indireta (`c=subfinder; $c`), `if subfinder`, etc. | Extrair comando também de `text`; resolver wrappers/interpretadores/atribuições e cobrir os casos com testes. |
| Alto | `server/toolchain_api.go`; `server/toolchain_prompt.go` | `bounty_toolchain_enabled` não exige `campaign_enabled` no servidor (authorize/ingest/prompt/env). | Enforce `campaignEnabled()` em `bountyToolchainEnabledBool`/handlers/prompt/env e testar com campanha off. |
| Alto | `server/toolchain_prompt.go`; `agent/worker.go`; `server/toolchain_api.go` | Token interno único por instalação, sem vínculo a tarefa/intenção, injetado no BashEnv de todo worker bounty; pode ser impresso e usado em outra tarefa. | Token curto por run vinculado a task/intent (HMAC + expiração) validado contra o corpo; não expor segredo global; sanitizar/remover do env de filhos e bloquear referência explícita. |
| Alto | `scripts/toolchain/artex-bounty-tool` | Wrapper confia em env mutável: `ARTEX_API_URL`, proxy, `ARTEX_TOOL_BIN_DIR`, `ARTEX_WORDLIST_DIR`, `ARTEX_NUCLEI_TEMPLATES_DIR`, task/intent. | Fixar defaults de produção, permitir overrides só em modo de teste explícito, validar URL local/loopback, usar proxy canônico retornado pelo authorize (comparar com env; mismatch falha), wordlist restrita, timeouts validados. |
| Alto | `recon/recon.go` | Redação/canonicalização: path percent-encoded (`alice%40example.com`) e tokens em path (`/invite/<token>`, `/api/key/<key>`) podem ficar em claro; query malformada (`?a;token=SECRET`) pode manter `RawQuery` original; valores repetidos de mesma chave não têm ordem normalizada para dedup. | Redigir path decodificado (e-mails/tokens/segmentos após palavras-chave sensíveis), rejeitar query malformada ou sempre reconstruir `out.Encode()`, ordenar valores de chaves repetidas e testar. |
| Médio | `server/engine.go` | Reserva de 1 deep-dive ativo só em `claimNext`; `runDetachedIntent` (chat em intenção pausada) não reserva/verifica, permitindo 2 deep-dives simultâneos. | Reservar/liberar também no caminho destacado e testar conflito. |
| Médio | `server/recon_api.go`; `db/recon.go` | Commit não é atômico com ativos/proveniência: upserts ocorrem antes da transação do lote/fila; falha deixa ativos/links órfãos. | Criar ativos/links dentro da mesma transação (`CommitReconImportWithAssets`/callback transacional) e testar rollback forçado. |
| Médio | `server/toolchain_api.go` | Ingest não valida escopo de `req.Target`/fatos; fatos livres entram como `confirmed` e podem conter prompt injection; `len(facts)>20` trunca em silêncio. | Validar escopo do target/âncoras, rejeitar >20 fatos, marcar/sanitizar fatos como não confiáveis e testar target/fato fora do escopo. |
| Médio | `scripts/toolchain/artex-bounty-tool`; testes | `ffuf` é chamado com `-u <target>` sem `FUZZ`; falta teste feliz do ffuf. | Anexar/validar `FUZZ` no alvo e testar `-u ...FUZZ` + `-w` restrito. |
| Médio | `agent/hunter_test.go` | Asserção `if !res.IsError && !strings.Contains(...)` mascara erro não relacionado à flag. | Trocar por `if !res.IsError || !strings.Contains(...)` e verificar Frontier vazia. |
| Baixo | `recon/recon.go`; `db/hunter.go`; `agent/hunter.go` | Sanitização inconsistente de bidi/format chars em filename/hunter state; trace trunca por bytes podendo cortar UTF-8. | Reutilizar strip de controle/bidi em filename/hunter e truncar por runas/UTF-8 válido; testar. |
| Baixo | `scripts/toolchain/artex-bounty-tool` | Env inteiro (inclui `ARTEX_TOOL_TOKEN`) é repassado aos binários filhos; saída `sample_assets` sem sanitização de controle/bidi; timeout inválido gera traceback. | Remover `ARTEX_*` do env dos filhos, sanitizar/limitar saída, validar timeout com erro JSON e testar. |
| Baixo | `server/recon_api.go`; `egress/egress.go` | Resolução DNS sequencial de até 128 hosts × 3s sem deadline total no preview/commit. | Deadline total do lote e/ou limite menor/concorrência; documentar/testar. |
| Baixo | testes/fixtures/CI/UI | Fixtures P4 pulam sem PG; wrapper sem cobertura de sqlmap/gau/waybackurls/katana/ffuf feliz/timeout/env; `check-toolchain.sh` não valida cada checksum; UI lê arquivo com `file.text()` (substitui UTF-8 inválido antes do servidor). | Cobertura adicional, checksum por artefato, upload com `TextDecoder(fatal)`/rejeição de UTF-8 inválido; manter skips apenas quando PG ausente como no resto do repo. |

## Critérios de re-revisão
- Todos os achados bloqueante/altos corrigidos com testes de regressão.
- Médios/baixos corrigidos ou com justificativa registrada em `SUMMARY.md`/`LOTE_PROGRAM.md`.
- Rodada 2 do reviewer deve emitir APPROVE para seguir ao deploy.


## Rodada 2 — correções aplicadas (aguardando re-revisão)
- **Bloqueante (scanner de binários brutos):** `server/toolchain_guard.go` substitui o
  parser simples: extrai `command`/`text` (inclui `shell_send`), tokeniza shell com
  quotes/operadores, resolve `env/sudo/doas/timeout/time/nice/ionice/stdbuf/exec/command/
  nohup/setsid/watch/strace/ltrace/xargs`, `sh/bash -c` recursivo, `eval`, interpretadores
  inline (`python/perl/ruby/node/php`), `find -exec`, keywords (`if/while/...`), atribuições
  e `$var`, substituições `$()`/backticks inclusive em aspas duplas, caminhos absolutos e
  referência explícita a `ARTEX_TOOL_TOKEN`. Binários brutos fora do PATH
  (`/opt/artex-tools/bin`); testes cobrem todos os probes QA/reviewer e casos benignos.
- **Alto (campanha):** `bountyToolchainEnabledBool` exige `campaignEnabled()`;
  authorize/ingest/prompt/env efetivos só com campanha ativa; teste de regressão campanha off.
- **Alto (token):** segredo global vira só chave HMAC; token por execução
  `v1.task.intent.exp.hmac` (12h) validado contra task/intent do corpo; authorize/ingest
  rejeitam segredo bruto, cross-task e cross-intent (401); wrapper remove `ARTEX_*` do env
  dos filhos; comandos que citam `ARTEX_TOOL_TOKEN` são bloqueados.
- **Alto (wrapper):** produção fixa API loopback/127.0.0.1:8787, bin dir
  `/opt/artex-tools/bin`, wordlist e templates; overrides apenas em
  `ARTEX_TOOL_TESTING=1`; proxy canônico vem do authorize (`proxy_url`) e mismatch com env
  falha; wordlist confinada por realpath; timeout inválido → JSON exit 2; saída sanitizada;
  `ffuf` recebe `/FUZZ`; testes ampliados (12 casos).
- **Alto (recon):** PII (e-mail/CPF/cartão/telefone) e tokens redigidos em query/path
  decodificado; query malformada rejeitada; valores repetidos ordenados; inválidos
  sanitizados; limite de entradas inclui duplicadas/inválidas; testes do probe QA.
- **Médio (deep-dive destacado):** `runDetachedIntent` reserva via
  `reserveDetachedDeepDive` (limite 1 ativo/tarefa), libera em falha/CAS/fim; teste do
  caminho real mantém intenção paused.
- **Médio (atomicidade):** `CommitReconImportWithAssets` cria lote/itens/fila/assets/links
  na mesma transação; API usa callback transacional; teste de rollback forçado sem órfãos.
- **Médio (ingest fatos):** valida escopo de `target`, exige target em escopo ou ativo
  aceito para fatos, rejeita >20 fatos (400), sanitiza markup/bidi/PII/segredos e marca
  `untrusted=true`/`trust=tool_output`; testes de target fora de escopo, fatos sem âncora,
  >20 fatos e facts-only in-scope.
- **Médio (ffuf/teste):** `FUZZ` anexado/validado; teste feliz confere `-u ...FUZZ` e `-w`
  confinado; asserção do teste de `add_intent` corrigida.
- **Baixos:** bidi/format removidos de filename/hunter state; trace trunca por runas;
  deadline DNS total 5s/cap 64; UI rejeita UTF-8 inválido com `TextDecoder(fatal)`;
  `check-toolchain.sh` valida cada pin/checksum; wrapper tests ampliados.
