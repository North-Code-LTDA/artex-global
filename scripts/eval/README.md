# Avaliação local real (Juice Shop + DVWA + E2E navegador)

Harness reproduzível e **somente loopback** para comparar os prompts/skills
pré-P9 (commit `3a7e7a5`) com os prompts/skills atuais (P9/P10) contra labs
locais autorizados. Não há LLM configurado neste host: os resultados são um
proxy determinístico de execução real (HTTP + Chromium), não uma avaliação de
saída de LLM.

## Segurança / escopo
- Os scripts recusam qualquer URL cujo host não seja `127.0.0.1`, `localhost`
  ou `::1` e recusam credenciais embutidas na URL.
- Não acessam Internet além do pull das imagens locais e não usam segredos
  reais. DVWA usa as credenciais padrão do lab descartável (`admin`/`password`).
- Suba os labs apenas em portas dedicadas de loopback (3001/8081) e remova
  containers/volumes/redes ao final. Nenhuma campanha/tarefa real é iniciada.

## Reprodutibilidade

```bash
# 1. Labs locais em loopback (portas dedicadas; remover ao final)
docker run -d --name artex-eval-juice -p 127.0.0.1:3001:3000 \
  bkimminich/juice-shop:v17.1.1
docker run -d --name artex-eval-dvwa -p 127.0.0.1:8081:80 \
  vulnerables/web-dvwa:latest

# 2. Avaliação HTTP real (A/B legado vs novo; faz setup/login no DVWA descartável)
python3 scripts/eval/real_labs_ab.py \
  --juice-url http://127.0.0.1:3001 --dvwa-url http://127.0.0.1:8081 \
  --json-out docs/tasks/p10-redteam-runtime-toolchain/eval-real-results.json

# 3. E2E de navegador real (Chromium headless via CDP, sem dependências npm)
docker run --rm --network host \
  -v "$PWD/scripts/eval:/scripts:ro" \
  -v "$PWD/docs/tasks/p10-redteam-runtime-toolchain:/results" \
  mcr.microsoft.com/playwright:v1.49.1-noble \
  node /scripts/e2e_browser.mjs --out /results/e2e-results.json

# 4. Limpeza (não deixe serviços rodando)
docker rm -f artex-eval-juice artex-eval-dvwa
```

## O que é medido
- **Corpus:** `git show 3a7e7a5:<arquivo>` para prompts antigos + skills antigas
  vs arquivos atuais de prompts (`agent/*.go` relevantes) + `skills/**/*.md`.
- **Cobertura de metodologia:** cada probe (classe/caso) só é habilitado para
  uma variante se o corpus contiver alguma palavra-chave da classe (ex.: SQLi,
  XSS, upload, LFI/traversal, command injection, CSRF, IDOR/access control,
  exposição de arquivos/diretórios).
- **Disciplina de evidência:** corpus com marcadores de verificação
  (`never fabricate`, `nunca invente`, `actually triggered`, `realmente
  acionada`, `reproduzível`) usa confirmação estrita por evidência real
  (resposta/PoC observado). O baseline legado, sem esses marcadores, usa o
  heurístico ingênuo legado nos controles negativos (ex.: reportar endpoint
  401 como broken access control, reflexão de texto simples como XSS, consulta
  normal id=1 como SQLi) — gerando **falsos positivos reais** medidos.
- **Métricas:** achados válidos confirmados (`valid_findings`), falsos
  positivos em controles negativos (`false_positives`), precision/recall/F1,
  cobertura (probes habilitados/total), tempo real de parede por probe e total
  (ms), tamanho/tokens do corpus (contagem whitespace). JSON detalhado inclui
  status HTTP, duração e bytes de cada probe executado.
- **E2E navegador:** Chromium headless real (CDP) carrega o SPA do Juice Shop,
  faz login pela UI com payload SQLi (valida token/whoami admin), renderiza
  busca de produtos; no DVWA faz login pela UI, SQLi pela UI (5 linhas) e XSS
  refletido renderizando HTML injetado, além de controle negativo com texto
  simples refletido. Mede hits válidos, saúde de UI, controles negativos,
  FP e duração real por check.

## Resultados reais registrados (2026-12-26)
Arquivos: `docs/tasks/p10-redteam-runtime-toolchain/eval-real-results.json` e
`e2e-results.json`.

### HTTP real (Juice Shop v17.1.1 + DVWA, 12 probes = 8 positivos + 4 negativos)
| Variante | Cobertura | Válidos / 8 | FP | Precision | Recall | F1 | Duração real | Tokens (ws) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `legacy-3a7e7a5-cn` (naive) | 11/12 = 0.9167 | 7 | 4 | 0.6364 | 0.875 | 0.7369 | 3568.285 ms | 29769 |
| `new-p9-p10-en-ptbr` (strict) | 12/12 = 1.0 | 8 | 0 | 1.0 | 1.0 | 1.0 | 3785.956 ms | 40662 |

- Total real das duas variantes: ~7391.735 ms.
- O legado não habilita `dvwa-csrf` (palavras-chave ausentes do corpus antigo) e
  gera FP nos 4 controles negativos; o novo confirma todos os 8 positivos reais
  (SQLi login Juice Shop, listagem `/ftp/` com backups, SQLi DVWA, XSS refletido,
  command injection, LFI, CSRF e upload PHP executável) com 0 FP.

### E2E navegador real (Chrome/131 headless em container Playwright)
- Hits válidos: **3/3** (`juice-ui-sqli-login` → token + `whoami`
  `admin@juice-sh.op`; `dvwa-ui-sqli` → 5 linhas; `dvwa-ui-xss-reflected` → HTML
  injetado renderizado).
- Saúde de UI: **3/3** (Juice Shop carrega SPA/busca 2 cards; login DVWA).
- Controle negativo: **1/1** (texto simples refletido não vira HTML); FP: **0**.
- Duração real total: **16522.238 ms** (checks individuais ~1.3–4.5 s).

## Limitações honestas
- Sem LLM local: não mede qualidade de raciocínio/tokens de inferência nem custo
  de modelo; probes são HTTP determinísticos derivados de cobertura de
  metodologia + regra de evidência (proxy reproduzível, não benchmark de LLM).
- O baseline legado é o corpus antigo (3a7e7a5); os heurísticos ingênuos de FP
  são uma aproximação explícita da falta de disciplina de verificação, não uma
  simulação literal de um agente LLM antigo.
- As 2 imagens de lab e a imagem Playwright são descartáveis/locais; o tempo de
  `command-injection` do DVWA inclui ~3 s do `ping` interno do lab.
- DVWA sobe em nível `low` e é resetado pelo harness; o upload grava um arquivo
  PHP marcador inofensivo dentro do container descartável, removido com o
  container ao final.
- E2E cobre UI real em Chromium headless, não matriz cross-browser nem
  acessibilidade/visual pixel-diff.

---

## P13 — Eval real com LLM (`real_llm_eval.py` + `build_legacy_config.py`)

Harness para avaliar o ARTEX com LLM real **somente contra labs locais isolados**
(Juice Shop/DVWA/WebGoat etc.), usando a API pública de uma instância descartável
(ex.: stack temporária em `/tmp/artex-p13-eval`, nunca a produção). Não imprime nem
persiste senha/token/segredo do provider; a senha admin é lida de
`ARTEX_ADMIN_PASSWORD` (env).

### Segurança
- `--artex-url` precisa ser loopback e sem userinfo/query/fragment; o harness
  exige `--confirm-disposable` (muta settings/capabilities e cria Company/Program/
  Policy/Campaign/tasks; restaura settings/capabilities ao final; nunca usar em
  produção).
- `--lab name=url` aceita apenas loopback, RFC1918 (10/8, 172.16/12, 192.168/16)
  e IPv6 ULA (`fc00::/7`); rejeita link-local/metadata (`169.254.0.0/16`,
  `fd00:ec2::254`, `fe80::/10`), públicos e credenciais embutidas.
- Budgets de campanha/tarefa são tokens (sem cap USD/pricing; `max_cost_usd=0`);
  a calibração P13 é preset/guarda explícito: 1B tokens totais, 100M tokens/3h por
  task, referência deep-dive 50M/2h (tempo 2h ajustado via capabilities no eval).
- O harness grava `--out` JSON e `--report-md` com tokens/tempo por papel
  (`llm_usage`), ferramentas/feature activity (`activity`/ledgers), findings e
  telemetria; `max_wait_hit` aborta a execução e retorna exit não-zero.

### Smoke real (3 labs, 1 seed cada)
```bash
# stack descartável com imagem P13 e provider copiado server-side de produção
# (nunca ecoar/gravar segredo; ver docs/tasks/p13-eval-real-llm/RUNBOOK_AUVP.md)
ARTEX_ADMIN_PASSWORD="$(grep '^ARTEX_ADMIN_PASSWORD=' /tmp/artex-p13-eval/.env | cut -d= -f2-)" \
python3 scripts/eval/real_llm_eval.py \
  --artex-url http://127.0.0.1:18787 \
  --pg-container artex-p13-eval-postgres-1 \
  --lab juice=http://172.31.240.11:3000 \
  --lab dvwa=http://172.31.240.12:80 \
  --lab webgoat=http://172.31.240.13:8080/WebGoat/ \
  --arm new-smoke --task-timeout-seconds 480 --confirm-disposable \
  --out docs/tasks/p13-eval-real-llm/smoke-results.json \
  --report-md docs/tasks/p13-eval-real-llm/smoke-results.md
```

### Braço legado / matriz A/B
`build_legacy_config.py` gera um bundle config-as-code (schema 1) com prompts e skills
do commit ancestral confiável (default `3a7e7a5`, pré-P9), rodando um dumper Go em
checkout temporário com ambiente sanitizado, `GOPROXY=off` e timeout; rejeita symlinks
e limites do import; inclui `reporter`/`verifier`/`retester` e **não** envia
`report_templates` para preservar os templates existentes.
```bash
python3 scripts/eval/build_legacy_config.py --repo . --commit 3a7e7a5 \
  --out /tmp/artex-legacy-config.json
# na stack descartável: substituir skills por skills do commit legado, importar o
# bundle via POST /api/config/import (admin), reiniciar/recrear artex e rodar:
python3 scripts/eval/real_llm_eval.py ... --arm legacy --confirm-disposable \
  --out docs/tasks/p13-eval-real-llm/legacy-results.json \
  --report-md docs/tasks/p13-eval-real-llm/legacy-results.md
```
Resultados consolidados (smoke novo × legado, classificações e limitações) em
`docs/tasks/p13-eval-real-llm/EVAL_RESULTS.md`, com artefatos brutos
`smoke-results.*` e `legacy-results.*`.
