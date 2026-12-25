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
- **Alto (wrapper):** (corrigido definitivamente na rodada 3) hook `ARTEX_TOOL_TESTING` e
  overrides por env removidos do artefato de produção: API loopback fixa, bin dir/wordlist/
  templates fixos; testes offline carregam o módulo e patcham constantes em processo; proxy
  canônico vem do authorize (`proxy_url`) e mismatch com env falha; wordlist confinada por
  realpath; timeout inválido → JSON exit 2; saída sanitizada; `ffuf` recebe `/FUZZ` no path
  antes de query/fragmento; 14 testes offline.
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


## Rodada 2 — Veredito: REQUEST_CHANGES (commit `b0b89f9`)
Avanços confirmados: campanha obrigatória no toolchain, token HMAC por task/intent,
proxy canônico, commit transacional, ingest com escopo/limite/untrusted, asserção de teste
corrigida, bidi/truncamento, UTF-8 estrito da UI, env de filhos/amostras/timeout do wrapper.
Achados remanescentes (tratados na rodada 3):
1. **Bloqueante**: scanner ainda contornável por `$'...'`/`$"..."`, `env -S`, concatenação
   `sub''finder` em `xargs`/shell, substituição dentro de `bash -c`, `$(echo subfinder)` como
   comando, `find -ok`, caminho alternativo/symlink de binário, profundidade fail-open e CPU.
   → Corrigido: tokenizer trata `$'`/`$"`; `env -S`/`--split-string`; `export/declare/typeset/
   local/readonly`; `awk/gawk/mawk/nawk` + interpretadores inline; `stripShellQuotes` para
   menções em `xargs`/shell stdin/interpretadores; `scan()` varre substituições em comandos
   aninhados; `bannedMentioned` dentro de substituições falha fechado; `find -exec/-ok`;
   profundidade > limites falha fechado; `/opt/artex-tools/bin` bloqueado no Bash.
2. **Alto**: `ARTEX_TOOL_TESTING=1` controlável pelo agente reabria overrides do wrapper.
   → Corrigido: hook e overrides de ambiente removidos do script de produção; testes usam
   harness que carrega o módulo e altera constantes em processo; teste de override de API/
   wordlist por env confirma que são ignorados.
3. **Alto**: corrida em `reserveDetachedDeepDive` com `active == node.ID`.
   → Corrigido: qualquer `active != 0` é rejeitado; teste de dupla reserva do mesmo ID.
4. **Médio**: telefone/regex sem âncora corrompia IDs numéricos/parciais; cadeia de path
   sensível não propagava redação.
   → Corrigido: padrões ancorados ao valor/segmento; chaves PII redigem valor inteiro;
   `redactNext` propaga por palavras sensíveis; testes com IDs comuns e cadeias
   `/password/reset/<x>`, `/invite/activate/<x>`, telefone formatado.
5. **Médio**: DNS sem deadline no ingest do toolchain; `ffuf` com query/fragmento incorreto.
   → Corrigido: deadline total 5s/cache/budget 64 no ingest; `ffuf` insere `/FUZZ` no path
   via `urllib.parse` antes de query/fragmento; testes.
6. **Médio/Baixo**: token em BashEnv/TTL 12h/sem redação no trace; fatos `confirmed` com
   marcador `untrusted` não consumido; skips de PG em fixtures; lock global do commit de recon
   durante lotes grandes; cópia/symlink de binários via script arbitrário.
   → Mitigado: TTL 2h, token redigido das atividades (`redactWorkerSecret`) e bloqueio do
   caminho da pasta de binários; fatos sanitizados/marcados `untrusted` (detecção semântica de
   prompt injection em texto livre permanece limitação documentada); skips de PG seguem o
   padrão do repositório (CI sempre usa PostgreSQL); custo do advisory lock documentado como
   limitação de performance; cópia/symlink/script arbitrário no mesmo UID/container permanece
   gate residual pré-campanha real (documentado em `LOTE_PROGRAM.md`).

## Rodada 3 — Veredito: APPROVE (com ressalvas não bloqueantes) — commit `65e44dc`
Confirmado: scanner fecha `$'`/`$"`, `env -S`, `export/declare/typeset/local/readonly`,
`awk/gawk/...`, `find -exec/-ok`, substituições aninhadas, menções em `xargs`/shell stdin,
concatenação entre aspas, bloqueio da pasta de binários e profundidade fail-closed; wrapper
sem qualquer override de ambiente de teste (API/bin/wordlist/templates fixos; testes patcham
constantes em processo); `ffuf` insere `/FUZZ` antes de query/fragmento; reserva de deep-dive
rejeita mesmo ID; PII ancorada preserva IDs comuns e redige cadeias; ingest DNS com
deadline/cache/budget; `upsertReconAsset` propaga erro de proveniência; token TTL 2h e
`redactWorkerSecret` nas atividades. Nenhum blocker/high novo.

Ressalvas baixas (registradas como dívida/gate residual, não bloqueiam o deploy):
- Branch de interpretadores inline ainda pode ser contornado por strings montadas
  dinamicamente/scripts no mesmo UID/container; `su -c`/`alias` não enumerados.
- Checagem por menção é fail-closed e pode bloquear comandos benignos que citam nomes de
  ferramentas em dados (`grep nuclei arquivo`, `awk ... nuclei.txt`).
- `ffuf` com URL malformada pode levantar `ValueError` no `urlsplit` antes de `fail` JSON.
- Alguns testes de scanner usam `/opt/artex-tools/bin/...` e são interceptados pelo check de
  pasta antes de exercitar branches específicos; harness de teste patchа todos os `PROD_*`;
  `check-toolchain.sh` valida apenas `PROD_BIN_DIR` estaticamente (demais constantes fixas no
  script/Dockerfile).
- PII não formatada em path/query de chave neutra (`/users/12345678909`, `?q=11999998888`) é
  preservada como tradeoff para não corromper IDs; chaves PII conhecidas e formatos
  formatados são redigidos.
- Token escopado (task/intent, TTL 2h) continua no ambiente Bash do worker e pode aparecer
  em transcript bruto se o modelo imprimir `env`; atividades persistidas são redigidas.
- Lock global de company scope mantido durante o lote transacional de import de recon
  (serializa mutações de assets durante lotes grandes; custo documentado).
