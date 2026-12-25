# P4 — Deep-dive hunter + recon + toolchain (SUMMARY)

Data: 2026-12-25
Status: correções das rodadas 1 e 2 de QA/reviewer aplicadas; aguardando revalidação final e deploy incremental.
Commits: `92127df` (implementação + SPEC/PLAN) + commit de correções P4 (QA/reviewer rodada 1).

## Implementado (P4A–P4D)
- **P4A — Deep-dive hunter (flag `deep_dive_enabled`, default OFF):**
  - Planner continua sendo o único produtor de intenções; `add_intent` ganhou
    `deep_dive:true` (rejeitado se a flag estiver off) e bloco de prompt explicativo.
  - Worker executa a intenção `deep_dive` com orçamento estendido limitado
    (`DeepDivePolicy`: turns dobrados/+8 com teto duro 64, duração dobrada/+5m com teto
    duro 30m; defaults 48/20m; nunca reduz budget existente; deadline da tarefa continua
    clampando; `MaxTurns=0` vira teto limitado no deep-dive). Sem a flag/intenção, o
    caminho legado não muda (sem prompt/ferramenta/estado/budget extra).
  - Estado persistido em `hunter_intent_state` (scratchpad 8000, até 12 sub-todos com
    status, steps) via ferramenta `hunter_state` (somente em deep-dive; sanitizada/redigida
    por `SanitizeVerification*`), injetado novamente no prompt em retomada/restart; cada
    atualização com `add_step`/`step_note` emite atividade `hunter_step` no trace.
  - Engine limita a **1 deep-dive ativo por tarefa** (reserva em `claimNext`, liberação
    garantida por defer em `runWorkerStep`), sem subagentes/paralelismo adicional;
    pause/kill/steer usam o mesmo control plane do worker comum; writes de fatos/findings
    continuam imediatos e o settlement preserva o que já foi gravado.
  - Integrações: mesmo proxy pinado/guard/rate P1 e filtro P1.2 de bounty; `report_finding`
    continua passando por fingerprint/memória P2 e enfileirando verificação P3
    (`unverified→queued`, `report_final=false`, nunca auto-confirma) — testado com intenção
    deep-dive.
- **P4B — Ingestão de recon (flag `recon_ingest_enabled`, default OFF; exige campaign):**
  - Pacote puro `recon`: parsing de `text/auto`, `urls`, `subdomains`, `params`, `js`,
    `openapi` (JSON/YAML), `graphql` (JSON/SDL/endpoint) e `csv`; normalização determinística
    de domínios/IDN, IPs e URLs (query ordenada, credenciais removidas, redação de
    chaves/valores sensíveis, e-mail em path/query, fragmento removido); prioridade por tipo/
    parâmetros; detecção de duplicados dentro do lote.
  - Limites/segurança: 2 MiB, 10.000 entradas, 4.096 bytes/linha, 2.048 URL, 50 params,
    filename 120 sem separadores/`..`; rejeita ZIP/GZIP/BZ2/XZ/7z/RAR/ELF/PE/PDF/NUL/UTF-8
    inválido; remove caracteres de controle/bidi; nunca grava arquivo usando filename
    (multipart é neutralizado para basename pelo `net/http`; JSON com traversal → 400).
  - Escopo fail-closed: tarefa sem `task_campaign_state`/policy → todos os itens
    `out_of_scope`; `egress.Policy.CheckTargetScopeResolved` valida Company/Policy/exclusions
    (host, URL/url-path, IP literal, CIDR; resolução best-effort limitada a 128 hosts/lote
    quando há exclusões IP/CIDR); nada é adicionado a Company scope/task_scope/auto-scope;
    fora do escopo/excluído/inválido apenas auditado/contado, sem criar alvo/ativo.
  - Persistência: `recon_imports` (lote + contagens), `recon_import_items` (auditoria por
    item) e `recon_targets` (fila canônica com `UNIQUE(task_id,kind,dedup_key)`, prioridade,
    status queued/tested/dismissed, seen_count, proveniência da primeira origem, asset_id).
    Commit transacional em `db.CommitReconImport`; preview não escreve nada; assets via
    `AssetStore.Upsert*` com `task_asset_links` fonte `recon`; sanitização/redação de
    metadados/amostras sem aplicar regex de PII sobre hosts/URLs estruturados.
  - APIs em `/api/tasks/{id}/recon/{import,queue,imports}` e
    `PATCH .../recon/queue/{itemID}`; JSON ou multipart (`file`), `?preview=1`.
  - UI mínima `/function/recon` (importar/arquivo/textarea, preview com contagens e
    amostras, importar, fila com filtro e ações, histórico) e card P4 em Settings; sidebar
    condicionada às flags; i18n 5 locales.
- **P4C — Toolchain/imagem (flags `bounty_toolchain_enabled` e
  `bounty_active_tools_enabled`, default OFF; `bounty_passive_datasources` default vazio):**
  - Dockerfile multi-stage: stage `bounty-tools` baixa versões pinadas e verifica SHA-256
    (`subfinder v2.17.0`, `httpx v1.13.1`, `katana v1.9.0`, `dnsx v1.3.1`, `nuclei v3.11.1`,
    `ffuf v2.1.0`, `gau v2.2.4`, `sqlmap 1.10.12`) para amd64/arm64; `waybackurls v0.1.0`
    via `go install` pinado; runtime copia binários, wrapper `/usr/local/bin/artex-bounty-tool`
    e wordlist mínima `/usr/share/artex/wordlists`; sem segredos no build. Stage
    `bounty-tools` e `wayback-builder` buildadas localmente com sucesso.
  - CI ganhou job `toolchain` que valida pins/checksums (`scripts/check-toolchain.sh`),
    sintaxe do instalador/wrapper e roda testes Python offline (mock API + CLIs falsos).
  - Wrapper `scripts/toolchain/artex-bounty-tool`: CLI estruturada por ferramenta
    (`--target`, `--depth`, `--record`, `--wordlist`, `--param`), chama
    `/api/toolchain/authorize` com `X-ARTEX-Tool-Token` (chamada local direta ignorando proxy
    do ambiente), exige proxy pinado para httpx/katana/ffuf/nuclei/sqlmap (flag explícita +
    env), limpa proxy/CA para passivo/DNS permitidos, timeouts (5–300s), limites de saída,
    wordlist restrita ao diretório permitido, e envia ativos/fatos normalizados via
    `/api/toolchain/ingest`; saída final JSON. `nuclei`/`sqlmap`/`ffuf` produzem apenas
    leads/fatos (nunca findings); nuclei exige templates montados em
    `/opt/nuclei-templates`.
  - API interna (`/api/toolchain/authorize` e `/api/toolchain/ingest`) isenta de JWT mas
    exige token interno constante-tempo (`tool_api_token` gerado aleatório, persistido e
    nunca exposto em settings/logs); authorize valida flag, kill switch, tarefa bounty,
    política/escopo/exclusões, datasource passivo explicitamente configurado e opt-in de
    ativos; ingest revalida escopo, sanitiza/redige PII/segredos, faz upsert de ativos com
    proveniência `toolchain`, registra fatos no grafo de exploração (âncora no intent,
    `yields`, memória P2) e **nunca** cria findings.
  - Bloqueio em bounty no parser pré-tool (`server/egress_guard.go`): invocação direta dos
    binários bundlados (`subfinder/httpx/katana/gau/waybackurls/dnsx/ffuf/nuclei/sqlmap`)
    via Bash é negada antes do egress (somente wrapper permitido); browser/Playwright/MCP
    permanecem desabilitados em bounty pelo P1.2 (gate de proxy pinado pendente, não
    habilitados neste épico).
- **P4D — Testes:** novos testes em `recon/recon_test.go`, `db/p4_test.go`,
  `agent/hunter_test.go`, `egress/scope_test.go`, `server/p4_test.go` e
  `scripts/toolchain/test_artex_bounty_tool.py`; `db/campaign_schema_test.go` atualizado
  para o teste de migração legada incluir as tabelas P4. Ver `TEST_REPORT.md` (QA) e
  `REVIEW.md` (reviewer) após execução.

## Limitações/dívidas registradas (atualizar em `LOTE_PROGRAM.md`)
- Browser/Playwright/MCP continuam desabilitados em bounty; habilitar exige proxy pinado
  testado (gate P1.2).
- Templates do `nuclei` não são embutidos (repositório grande); montar
  `/opt/nuclei-templates` no container; wrapper falha com erro claro se ausente.
- Rate de DNS ativo é aplicado pelo wrapper via `-rate-limit` retornado pela autorização;
  não há contabilização por consulta no servidor. HTTP/ativos são limitados pelo proxy pinado.
- Wrapper passivo acessa datasources explicitamente permitidos de forma direta (sem proxy
  Company), pois são terceiros fora do escopo; allowlist vazia por default nega tudo.
- Residual P1.1/P1.2 permanece: scripts/sockets diretos via Bash que ignoram proxy; o
  bloqueio de binários bundlados cobre invocação direta, não scripts arbitrários (gate antes
  de campanha real).
- Fila de recon não gera intenções automaticamente; fica disponível via API/UI e no grafo.
- Redaction por regex pode ter falsos positivos (mitigado não aplicando PII genérica a
  hosts/URLs estruturados); triggers não-verifier do P3 seguem sem clamp temporal.
- Orçamento de tokens/custo em deep-dive continua dependendo do BudgetGuard existente
  (tarefas bounty/campanha); em pentest o deep-dive é limitado por turns/duração.


## Correções da rodada 1 de QA/reviewer (ver TEST_REPORT/REVIEW)
- Scanner de shell robusto para binários brutos em bounty (`server/toolchain_guard.go`),
  binários fora do PATH (`/opt/artex-tools/bin`), wordlist fixa e bloqueio de
  `ARTEX_TOOL_TOKEN` explícito.
- `bounty_toolchain_enabled` exige `campaign_enabled` no servidor; tokens de wrapper
  vinculados a task/intent via HMAC (TTL inicial 12h, reduzido para 2h na rodada 3 com redação do token nas atividades); authorize retorna proxy canônico e
  wrapper valida mismatch; overrides de env fixados em produção (testing explícito);
  `ARTEX_*` removidos do env dos filhos; `ffuf` com `/FUZZ`; saída sanitizada/timeout JSON.
- Recon: redação de PII (e-mail/CPF/cartão/telefone) e tokens em query/path, rejeição de
  query malformada, canonicalização de valores repetidos, sanitização de inválidos, limite
  de entradas com duplicadas; commit atômico com assets/links na mesma transação; DNS de
  exclusões com deadline total 5s/cap 64.
- Deep-dive: reserva também em `runDetachedIntent`; sanitização bidi/format no hunter state
  e trace truncado por runas; SPEC alinhado (base ilimitada vira caps default no deep-dive).
- Toolchain ingest: valida escopo do target, rejeita >20 fatos, exige âncora em escopo para
  fatos, sanitiza markup/bidi e marca fatos como não confiáveis; nunca cria findings.


## Correções adicionais pós-QA/reviewer rodada 2
- **Scanner de binários brutos (fail-closed):** `env -S/--split-string`, `export/declare/
  typeset/local/readonly`, `awk/gawk/mawk/nawk` e interpretadores inline, quotes ANSI-C/locale
  `$'...'`/`$"..."`, concatenação `sub''finder` em `xargs`/shell stdin, substituições `$()`/
  backticks em comandos aninhados (`bash -c`), substituição usada como comando/argumento com
  nome banido, `find -exec/-ok`, profundidade excessiva de wrappers/substituições e acesso ao
  caminho `/opt/artex-tools/bin` passam a ser bloqueados; testes cobrem todos os casos.
- **Wrapper sem hook de teste por ambiente:** removido `ARTEX_TOOL_TESTING` e qualquer
  override por env (API URL loopback fixa, `/opt/artex-tools/bin`, wordlist e templates
  fixos). Os testes offline carregam o módulo em processo de teste e patcham as constantes;
  override de API/wordlist via env é ignorado (testes). `ffuf` insere `/FUZZ` no path via
  `urllib.parse` antes de query/fragmento; wordlist confinada por realpath.
- **Deep-dive:** `reserveDetachedDeepDive` rejeita qualquer reserva ativa, inclusive o mesmo
  `node.ID` (evita dupla aquisição em retomadas concorrentes); teste adicionado.
- **Token/atividade:** TTL do token reduzido para 2h; worker redige o token das atividades
  (`redactWorkerSecret`) antes de persistir no trace/UI; teste adicionado.
- **Recon:** PII com padrões ancorados ao valor/segmento (números comuns preservados;
  chaves de query PII redigem o valor inteiro; telefone formatado redigido integralmente);
  redação de path propaga por cadeias de palavras sensíveis; testes adicionados.
- **Ingest toolchain:** resolução DNS para exclusões IP/CIDR com deadline total 5s, cache por
  host e budget 64; vínculo de proveniência falha reverte a transação (sem órfãos).
- **Artefatos/limitações atualizadas:** relatório QA/reviewer registra o que foi fechado e o
  que permanece residual (cópia/symlink de binário ou script arbitrário no mesmo UID/container;
  token escopado ainda presente no ambiente Bash do worker, porém sem vazamento no trace e
  com TTL curto; custo do advisory lock global em import grande).
