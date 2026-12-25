# P4 — Relatório de QA (TEST_REPORT)

## Rodada 1 — QA independente (commit `92127df`)
Veredito: **FAIL** (2 bloqueadores + lacunas de teste/baixo risco).
Ambiente: PostgreSQL 16 descartável próprio (porta 55477, removido ao final); Go 1.26 via
container; Node 22 local; sem acesso a `/opt/artex` nem a alvos reais/AUVP.

### Comandos/resultados
- `go build ./... && go vet ./...` — OK.
- `go test ./recon ./egress -count=1` — OK.
- `go test ./db ./agent -count=1` em PG fresco — OK (db 83s, agent 76s).
- `go test ./server -run TestP4 -count=1` — OK (5 testes).
- `go test ./server -count=1` em PG fresco — falhou apenas em flake preexistente de P3
  (`TestFindingVerificationNonReproducibleOutOfScopeIntermittentDuplicate`, `TempDir RemoveAll
  cleanup: directory not empty`), que passa isolado; não é regressão P4.
- `bash scripts/check-toolchain.sh` — OK (7 testes offline na época).
- `docker build --target bounty-tools` / `--target wayback-builder` — OK.
- Frontend: vitest 27/27, check:i18n 5 locales, tsc, biome 0 erros, build:static com
  `/function/recon` — OK.

### Achados da rodada 1
1. **[Alto/Bloqueador] Bypass do bloqueio de binários brutos em bounty Bash**
   (`server/egress_guard.go`): apenas o primeiro token "nu" por segmento era inspecionado;
   `bash -c`, `sh -c`, `timeout`, `nice`, `env -i`, `stdbuf`, `exec`, `python3 -c os.system`,
   `xargs`, `sudo`, atribuição indireta e `shell_send {"text":...}` passavam. Permitiria rodar
   `nuclei/ffuf/sqlmap` sem opt-in/proxy e `subfinder/dnsx` fora do wrapper/allowlist.
2. **[Médio/Bloqueador] PII em claro em query/path no recon** (`recon/recon.go`):
   CPF/cartão/telefone em query e path (`123.456.789-09`, `4111-1111-1111-1111`,
   `11999998888`, e-mail percent-encoded) não eram redigidos e chegavam a
   `ParsedItem.Value/URL`, `recon_targets`, `assets.url`, preview/fila/UI.
3. **[Baixo] Semântica de budget ilimitado no deep-dive**: base 0 vira cap 48/20m
   (deliberado); SPEC precisava refletir isso.
4. **[Informativo] Flake preexistente P3** no `./server` completo (fora do escopo P4).
5. **Lacunas de teste**: variantes de bypass acima, PII CPF/cartão/telefone, campanha off no
   toolchain, token vinculado, fatos fora de escopo/limite, `runDetachedIntent` deep-dive.

## Correções aplicadas após rodada 1 (commit de correções)
- **Bloqueio de binários brutos**: novo scanner de shell (`server/toolchain_guard.go`) que
  extrai `command` (Bash/shell_open) e `text` (shell_send), tokeniza operadores/quotes,
  resolve wrappers (`env`, `sudo`, `timeout`, `time`, `nice`, `ionice`, `stdbuf`, `exec`,
  `command`, `nohup`, `setsid`, `watch`, `strace/ltrace`, `xargs`), interpretadores
  (`sh/bash/dash/zsh/ash/ksh -c` recursivo, `eval`, `python/perl/ruby/node/php` inline,
  `find -exec`), keywords (`if/while/...`), atribuições/expansão `$var`, substituições
  `$(...)`/backticks inclusive dentro de aspas duplas, caminhos absolutos e referência
  explícita a `ARTEX_TOOL_TOKEN`. Binários brutos movidos para `/opt/artex-tools/bin`
  (fora do PATH) no Dockerfile; wrapper em `/usr/local/bin/artex-bounty-tool`; wordlist fixa;
  `check-toolchain.sh` valida cada checksum/artefato; testes de regressão para todos os casos
  relatados (incl. `shell_send`, `bash -c`, `timeout`, `env -i`, `xargs`, `python3 -c`,
  `$()`, backticks, wrapper permitido e casos benignos).
- **PII no recon**: `NormalizeURLAsset` passa a redigir e-mail/CPF/cartão/telefone em valores
  de query e segmentos de path (path decodificado, `%40` incluso), tokens/JWT/segmentos após
  palavras-chave sensíveis (`/invite/<token>`, `/api/key/<key>`), rejeita query malformada
  (sem manter `RawQuery` original), ordena valores repetidos para dedup determinística;
  snippets inválidos também são redigidos; contagem de entradas inclui duplicadas/inválidas;
  filename rejeita bidi/format chars; testes adicionados (incl. probe QA).
- **Toolchain/campanha/token**: `bountyToolchainEnabledBool` exige `campaign_enabled`;
  authorize/ingest negam com campanha off; tokens passam a ser HMAC por task+intent com
  expiração inicial 12h reduzida para 2h na rodada 3 (segredo global só como chave, nunca enviado); authorize/ingest validam o
  token contra `task_id`/`intent_id` do corpo (cross-task/cross-intent/segredo bruto → 401);
  authorize retorna `proxy_url` canônico do proxy pinado; wrapper compara com env e falha em
  mismatch; wrapper fixa API local/loopback (override só em `ARTEX_TOOL_TESTING=1`),
  bin dir/wordlist/templates fixos em produção (override só testing), wordlist com realpath
  confinado, `ARTEX_*` removidos do env dos filhos, timeout validado (erro JSON), saída
  sanitizada, `ffuf` recebe `/FUZZ`, testes novos (proxy canônico/mismatch, env leak,
  timeout, ffuf feliz, katana/gau/wayback/sqlmap, override de API ignorado em produção).
- **Ingest de fatos**: valida escopo de `target`; exige target em escopo ou ativo aceito para
  fatos; rejeita >20 fatos (400); sanitiza markup (`<`/`>`/backticks)/bidi/PII/segredos;
  marca `untrusted=true`/`trust=tool_output`; nunca cria findings.
- **Recon commit atômico**: `CommitReconImportWithAssets` cria lote, itens, fila, assets e
  vínculos `task_asset_links` na mesma transação com rollback total; teste de falha forçada
  comprova ausência de ativos/links/lote órfãos.
- **Deep-dive**: `runDetachedIntent` reserva/valida o limite de 1 deep-dive ativo por tarefa
  (helper `reserveDetachedDeepDive`), liberando em erro/CAS falho e ao fim do run; teste do
  caminho destacado (rejeita com outro ativo e mantém intenção `paused`).
- **Outros**: sanitização bidi/format em `hunter_state`/step note e truncamento do trace por
  runas (UTF-8 válido); resolução DNS de exclusões IP/CIDR com deadline total de 5s e cap 64
  hosts/lote; UI de upload usa `TextDecoder("utf-8",{fatal:true})` e rejeita UTF-8 inválido;
  `check-toolchain.sh` confere 14 pins SHA por arquitetura + sqlmap; SPEC alinhado sobre base
  ilimitada no deep-dive.

### Verificação do autor após correções
- `go build ./...`, `go vet ./...` — OK.
- `go test ./recon ./egress -count=1` — OK.
- `go test ./db -count=1` (PG fresco) — OK (91s).
- `go test ./agent -count=1` (PG fresco) — OK (13s).
- `go test ./server -run TestP4 -count=1` (PG fresco) — OK (5 testes, 5.3s).
- `go test ./server -count=1` (PG fresco) — OK (124s).
- `bash scripts/check-toolchain.sh` — OK (12 testes offline + pins por artefato).
- Docker build completo amd64 (`--build-arg TARGETARCH=amd64`) — OK; verificado no container
  que os binários estão em `/opt/artex-tools/bin`, `nuclei` não está no PATH, wrapper
  responde `--help` e wordlist está em `/usr/share/artex/wordlists`.
- Frontend: biome 0 erros, check:i18n 5 locales, tsc, vitest 27/27, build:static com
  `/function/recon` — OK.

## Rodada 2 — QA independente (commit `b0b89f9`)
Veredito: **FAIL** (2 bloqueadores da rodada 1 fechados; novo bypass residual de scanner).
- `go build/vet`, `recon/egress`, `db` focado, `agent`, `server` P4, `server` completo (125.9s,
  sem flake), `check-toolchain.sh` (12 testes), frontend (vitest 27, i18n, tsc, biome,
  build:static) — todos OK.
- PII do probe QA redigido corretamente; tokens HMAC/campanha/proxy canônico/env de filhos/
  ffuf/ingest/atomicidade/deep-dive destacado confirmados.
- Achado novo R2-1 **[Alto]**: bypass residual do scanner de binários brutos:
  `env -S "/opt/artex-tools/bin/nuclei ..."`, `export c=/opt/artex-tools/bin/nuclei; $c ...`,
  `awk 'BEGIN{system("/opt/artex-tools/bin/nuclei ...")}'`.
- Achado novo R2-2 **[Baixo]**: telefone formatado `+55 11 99999-8888` redigido parcialmente.
- Cosméticos: `phone=11999998888` rotulado como CPF (sem vazamento).

## Rodada 3 — correções adicionais (pós-QA/reviewer rodada 2, aguardando revalidação final)
- Scanner: `env -S`/`--split-string`/`-S...` escaneia o argumento; `export`/`declare`/
  `typeset`/`local`/`readonly` armazenam atribuições; `awk`/`gawk`/`mawk`/`nawk` e demais
  interpretadores inline bloqueados por menção; quotes ANSI-C/locale `$'...'`/`$"..."`;
  `stripShellQuotes` cobre concatenação `sub''finder` em `xargs`/shell stdin/interpretadores;
  `scan()` aplica substituições `$()`/backticks em todo comando aninhado; substituição como
  comando/argumento com nome banido falha fechado; `find -ok/-okdir`; profundidade de
  scanner/wrappers/substituições falha fechado; caminho `/opt/artex-tools/bin` bloqueado;
  testes ampliados com todos os casos QA/reviewer.
- Wrapper: removido o hook de ambiente `ARTEX_TOOL_TESTING` e todos os overrides por env do
  artefato de produção (API URL loopback fixa, bin dir/wordlist/templates fixos; testes
  offline carregam o módulo e patcham constantes em processo). Wordlist confinada por
  realpath; `ffuf` insere `/FUZZ` no path antes de query/fragmento (`urllib.parse`);
  `ARTEX_*` removidos do env dos filhos; timeout validado; saída sanitizada. 14 testes
  offline PASS.
- Deep-dive: `reserveDetachedDeepDive` rejeita também `active == node.ID` (duas retomadas
  concorrentes não podem ambas "adquirir"); teste de mesmo ID adicionado.
- Token: TTL reduzido para 2h; worker redige o token das atividades persistidas
  (`redactWorkerSecret`) antes do trace/UI; teste adicionado.
- Recon: padrões de PII ancorados ao valor/segmento inteiro (números comuns como
  `12345678901` preservados; chave de query com nome PII redige o valor inteiro); path
  sensível propaga a redação por cadeias (`/password/reset/<x>`, `/invite/activate/<x>`);
  telefone formatado redigido por inteiro; testes adicionados.
- Ingest toolchain: resolução DNS best-effort para exclusões IP/CIDR com deadline total 5s,
  cache por host e budget 64 hosts; `upsertReconAsset` propaga erro de vínculo de
  proveniência (rollback atômico garante ausência de órfãos).
- Docs atualizados; limitações residuais registradas (cópias/symlinks de binários via
  scripts arbitrários e leitura do env Bash pelo próprio agente dentro do mesmo UID/container
  permanecem gate pré-campanha real; token escopado/expirável e redigido do trace).

### Verificação do autor (pós-correções rodada 2)
- `go build ./...`, `go vet ./...` — OK.
- `go test ./recon ./egress`, `./server -run TestP4`, `./agent` focado, `./db` focado — OK.
- `bash scripts/check-toolchain.sh` — OK (14 testes offline + pins).
- Frontend (biome/i18n/tsc/vitest/build:static) — OK após alteração da UI.

## Rodada 3 — QA independente (commit `65e44dc`) — **PASS**
- `go build ./... && go vet ./...` — OK.
- `go test ./recon ./egress` — OK; `go test ./server -run TestP4` — OK (5 testes);
  `go test ./agent` focado (6 incluindo `TestRedactWorkerSecretScrubsActivity`) — OK;
  `go test ./db` focado (4 incluindo rollback atômico/bidi) — OK.
- `bash scripts/check-toolchain.sh` — OK (`Ran 14 tests OK`, pins por artefato).
- Frontend `check:i18n`, `tsc --noEmit`, vitest 27/27 — OK.
- Probe independente do scanner (22 casos): todos os bypasses da rodada 2 bloqueados
  (`env -S`/`--split-string`, `export`/`declare`, `awk`, `$'...'`/`$"..."`, `sub''finder`
  em `xargs`, `bash -c` com `$()`, `$(echo subfinder)` como comando, `find -ok`, cadeia de
  20 `env`, `/opt/artex-tools/bin`, `busybox sh -c`); wrapper e comandos benignos
  permitidos. Probe PII: query/path/cadeias/telefone formatado redigidos; IDs comuns
  preservados. Reserva de deep-dive rejeita dupla aquisição inclusive mesmo ID; intenção
  permanece `paused` na rejeição.
- Suíte completa `./server` também passou em PG fresco na rodada 2 (125.9s) e foi
  reexecutada pelo autor em `65e44dc` (164.6s; uma execução paralela sob carga falhou por
  cleanup/DB fechado e passou isolada, compatível com flake de teardown já conhecido).
- Veredito QA: **PASS**.

## Rodada 3 — Reviewer independente (commit `65e44dc`) — **APPROVE**
- Nenhum blocker/high novo; todos os achados da rodada 2 efetivamente endereçados.
- Ressalvas baixas não bloqueantes registradas em `REVIEW.md`/`LOTE_PROGRAM.md`
  (interpretadores dinâmicos/scripts residuais, falsos positivos conservadores de menção,
  parse de URL malformada em ffuf — tratado como gate residual, PII não formatada em
  chave/segmento neutro como tradeoff explícito, token escopado ainda presente no ambiente
  Bash/transcript potencial).
