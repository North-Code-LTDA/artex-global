# P5 — Test report (autor + QA independente)

Data: 2026-12-26. Escopo: delta P5 em `/srv/work/dev/artex` (worktree isolado; nenhum alvo
AUVP/real, sem acesso a `/opt/artex` durante QA).

## Autor — validação local (fixtures isoladas)
- `go build ./... && go vet ./...` → OK.
- PostgreSQL 16 descartável local (container próprio `artex-p5-pg`, removido ao final):
  - `go test ./db -count=1` (DB fresco `p5full_db`) → **ok 97.4s** (suíte completa,
    incluindo migração legada e novo `TestSubmissionAuditAndVerifiedGate`).
  - `go test ./server -count=1` (DBs frescos; rodada inicial detectou 2 regressões de
    idioma em testes legados — mensagens inglesas pass-through sob `ARTEX_LANG=ko` —
    corrigidas removendo tradução `ko` das chaves inglesas extras; rodada final em
    `p5full_server3` → **ver seção QA/resultado final**).
  - `go test ./agent -count=1` (DB fresco) → **ok 13.4s** (inclui `TestPtBRDirectiveAndAliases`).
  - `go test ./config ./report ./notify ./evidence ./traffic ./egress ./guard ./intercept -count=1`
    → **todos ok** (evidence suíte completa 10.1s em DB fresco `p5full_ev2`; report/notify/
    config testes P5 inclusos).
- Testes P5 dedicados (todos verdes):
  - `config/p5_language_test.go`: aliases pt/pt-BR/pt_BR/PT-BR, legados/desconhecidos
    rejeitados com fallback seguro (config/env/ARTEX_LANG), hook `ActiveLanguage`.
  - `agent/p5_language_test.go`: `langDirective` pt-BR, aliases, prompt interno chinês
    preservado, fallback de locale desconhecido.
  - `notify/p5_language_test.go`: labels/status/títulos/corpos markdown/HTML/Telegram/Feishu
    em pt-BR sem coreano/chinês, aliases, fallback coreano.
  - `report/p5_test.go`: golden pt-BR e locales não-coreanos sem vazamento CJK; templates
    default válidos nas 6 plataformas; validação de placeholders desconhecidos/tamanho/
    sintaxe; watermark de rascunho não removível por template custom; BugPay com vídeo
    opcional; agregado task/campanha final/draft.
  - `evidence/p5_test.go`: redação de headers/cookies/auth/PII/segredos/URLs, curl com
    shell-quote e sem segredos, filename seguro, binário; auto-bind por host+path+janela
    (verificação e descoberta), exclusão de host/path/janela errados, cap 5/dedup, edição/
    ordenação; anexos (tipo/tamanho/traversal, texto redigido, PNG íntegro); preview
    redigido sem segredos; bundle ZIP com manifesto/hashes/arquivos ordenados/curl/
    anexos, anti zip-slip, versões incrementais, hash/tamanho validados; gates de
    confirmação de redação e template inválido.
  - `db/p5_test.go`: auditoria create/update/transition/delete; gate `verified` para ready/
    submitted (rollback sem auditoria; legado flag-off permitido); transições válidas/
    inválidas; payout/ID/URL/feedback; listagem campanha.
  - `server/p5_i18n_test.go` + `server/p5_api_test.go`: catálogo pt-BR/fallback sem CJK
    (inclusive todos os erros catalogados), settings `output_language` alias `pt` →
    `pt-BR`/erro inválido localizado, templates CRUD/validação/reset, relatórios
    finding/task/campanha draft vs verified, BugPay/vídeo, preview/evidência/redação,
    download ZIP autenticado (401 sem JWT), anexos multipart com rejeição de traversal/
    HTML e redação de texto, ledger gate/transições/auditoria/endpoints campanha,
    prompts/config preservados.
- Frontend (`web/`):
  - `npx tsc --noEmit` → OK; `npx biome check --diagnostic-level=error` → 0 erros;
    `npm run test -- --run` → **9 arquivos / 32 testes ok** (inclui
    `src/i18n/pt-br.test.ts` com paridade e sem CJK);
    `npm run check:i18n` → **6 locales em sincronia (3510 chaves)**;
    `npm run build:static` → OK (32 rotas); `python3 -I scripts/check-web-cjk.py web/out`
    → 0 vazamentos Han; `python3 scripts/check-doc-links.py` → 0 links quebrados.
  - `npm run check` completo → 0 erros (warnings/infos pré-existentes).

## QA independente
- A ser preenchido após execução do subagente QA (timebox 20–30 min, fixtures locais).

## Observações/limitações conhecidas
- Redação por regex (falsos positivos/negativos possíveis); anexos de imagem/PDF não são
  redigidos no conteúdo (revisão humana obrigatória); anexos texto (.txt/.log/.json/.csv)
  são redigidos no upload.
- Auto-bind usa host+path exatos + janela temporal (sem atribuição de tráfego por tarefa),
  cap 5 vínculos/finding; revisável/editável/removível.
- Bundles no store de evidência do container sem GC próprio por versão.
- Nenhuma campanha real executada; gates P4.1/P1.3 registrados em `LOTE_PROGRAM.md`.
