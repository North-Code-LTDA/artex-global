# P4 — Deep-dive hunter + ingestão de recon + toolchain (SPEC)

Status: em validação (QA/reviewer) — 2026-12-25. Depende de P0/P1/P1.1/P2/P3.

## Objetivo
Aumentar a capacidade de caça do ARTEX mantendo os gates de segurança existentes:
- **P4A — Deep-dive hunter:** permitir que o planner marque uma hipótese promissora como
  `deep_dive` e que o worker a persiga em múltiplos passos na mesma intenção, com orçamento
  estendido e limitado, scratchpad/sub-todos persistidos em PostgreSQL (retomada após
  pausa/restart) e subpassos auditáveis no trace. O planner continua sendo o único produtor
  de intenções; subpassos são internos ao worker. Feature flag `deep_dive_enabled` default
  **false** (comportamento legado preservado quando off). Integrações obrigatórias: proxy
  pinado/guard P1, default-deny P1.2 a ferramentas não-proxiadas em bounty, memória/fingerprint
  P2 e verificação independente P3 (finding candidato vai para fila de verificação, nunca
  auto-confirma).
- **P4B — Ingestão de recon:** importar em lote subdomínios, URLs, IPs, JS, OpenAPI, GraphQL
  e parâmetros, normalizando para o grafo de ativos com proveniência, deduplicação, diff
  novo/duplicado e fila priorizada de não testados. Nunca expande escopo automaticamente:
  itens fora de Company/Policy/exclusions são rejeitados e contados, sem virar alvo/ativo.
  Conteúdo importado é não confiável: sanitização/truncação, redação de PII/segredos, sem
  credenciais em claro, limites de bytes/itens/linha, rejeição de binários/arquivos
  compactados, UTF-8 inválido e filename com path traversal. API + UI mínima (importar,
  preview novos/duplicados/fora do escopo/inválidos e fila). Feature flag
  `recon_ingest_enabled` default **false** (dependente de `campaign_enabled`).
- **P4C — Toolchain/imagem:** instalar no Dockerfile, em versões pinadas e verificadas por
  SHA-256 (ou módulo Go pinado), `subfinder`, `httpx`, `katana`, `gau`, `waybackurls`, `dnsx`,
  `ffuf`, `nuclei` e `sqlmap`; wrapper único `artex-bounty-tool` com CLI estruturada e saída
  JSON que autoriza no servidor (escopo/exclusões/política/datasources/opt-in de ativos/kill
  switch), executa a ferramenta com timeout/limites e envia ativos/fatos normalizados via API
  interna autenticada por token (nunca cria findings confirmados). Ferramentas HTTP/ativas
  exigem proxy pinado; ferramentas que ignoram proxy não podem ser executadas diretamente em
  bounty (bloqueio no parser pré-tool do Bash + wrapper). Recon passivo a terceiros só por
  datasources explicitamente configurados (`bounty_passive_datasources`, default vazio);
  DNS/recon ativo só em escopo autorizado e com rate; ativos (`ffuf`/`nuclei`/`sqlmap`)
  default desligados (`bounty_active_tools_enabled=false`). Browser/Playwright/MCP continuam
  desabilitados em bounty (gate P1.2) — não habilitados neste épico. CI ganha job de
  verificação de pins + testes offline do wrapper.
- **P4D — Testes/validação:** testes unitários/integração isolados (PostgreSQL temporário,
  CLIs falsos, servidor HTTP mock local — nunca alvos AUVP): parsing/normalização/limites,
  path traversal, zip/binary/UTF-8 inválido, prompt injection como dado inerte, PII/segredos,
  escopo/exclusões, preview/commit/dedup/fila, wrapper/authorize/ingest, bloqueio de binário
  bruto, deep-dive flag/budget/estado/claim único, integração com verificador P3; QA
  independente + reviewer antes do deploy incremental; dívidas registradas em
  `LOTE_PROGRAM.md`.

## Modelo de dados (aditivo/idempotente em `db/schema.sql`)
- `hunter_intent_state`: `intent_id` PK/FK `exploration_nodes` cascade, `exploration_id`,
  `scratchpad` (texto sanitizado/truncado 8000), `subtodos` JSONB (até 12; status
  pending/in_progress/completed), `steps`, timestamps.
- `recon_imports`: lote (task_id, program_id, campaign_id, source_type, filename, bytes,
  total/new/duplicate/out_of_scope/invalid/rejected, actor, created_at).
- `recon_targets`: fila canônica por tarefa; `UNIQUE(task_id, kind, dedup_key)`; kind
  (`subdomain|service|endpoint|ip`), value sanitizado, asset_id, priority 0–100, status
  (`queued|tested|dismissed`), source_type, import_id, provenance JSONB (primeira origem),
  seen_count, first/last seen.
- `recon_import_items`: auditoria por item do lote (status new/duplicate/out_of_scope/
  invalid/rejected, reason, target_id, asset_id, priority).
- Todas com FK `ON DELETE CASCADE` para tasks/explorations (e SET NULL para assets/imports
  opcionais), sem alterar dados existentes.

## Settings/feature flags (default OFF)
- `deep_dive_enabled` (default false).
- `recon_ingest_enabled` (default false; exige `campaign_enabled`).
- `bounty_toolchain_enabled` (default false; exige `campaign_enabled` — verificado também no
  servidor em authorize/ingest/prompt/env).
- `bounty_active_tools_enabled` (default false; exige toolchain; libera `ffuf`/`nuclei`/`sqlmap`).
- `bounty_passive_datasources` (default vazio; lista explícita normalizada/validada de
  datasources permitidos: `crtsh`, `hackertarget`, `alienvault`, `certspotter`, `github`,
  `wayback`, `commoncrawl`, `otx`, `urlscan`, `virustotal`, `threatbook`, `fofa`, `shodan`,
  `quake`, `passivedns`, `bufferover`, `dnsdumpster`, `riddler`).
- Segredo interno `tool_api_token` (32 bytes aleatórios, persistido em settings, nunca exposto
  em `/api/settings`/logs) usado apenas como chave HMAC. Cada execução de worker recebe um
  token curto derivado `v1.<task>.<intent>.<exp>.<hmac>` (validade 2h, vinculado a
  task_id+intent_id do corpo; o worker redige o token das atividades persistidas) enviado em `X-ARTEX-Tool-Token`; token de outra tarefa/intenção
  ou o segredo bruto são rejeitados (401). O wrapper remove `ARTEX_*` do ambiente dos
  binários filhos; comandos Bash que referenciam explicitamente `ARTEX_TOOL_TOKEN` são
  bloqueados em bounty.

## APIs
### Recon (JWT; exigem `campaign_enabled` + `recon_ingest_enabled`)
- `POST /api/tasks/{id}/recon/import` (JSON `{source_type, content, filename?, base_url?,
  endpoint?, preview?}` ou multipart `file` + campos; `?preview=1`): preview retorna
  `{preview:true, counts:{total,new,duplicate,out_of_scope,invalid,rejected}, scope_available,
  scope_error, samples:{new,duplicate,out_of_scope,invalid}}` sem gravar nada; commit grava
  lote/itens/ativos/fila e retorna `{import, queue_counts}`.
- `GET /api/tasks/{id}/recon/queue?status=queued|tested|dismissed|all&limit=&offset=` →
  `{items, total, counts}` ativos com prioridade DESC.
- `GET /api/tasks/{id}/recon/imports?limit=` → histórico de lotes.
- `PATCH /api/tasks/{id}/recon/queue/{itemID}` `{status}` → atualiza fila.
### Toolchain (token interno `X-ARTEX-Tool-Token`; não usa JWT)
- `POST /api/toolchain/authorize` `{task_id, intent_id?, tool, target, datasource?}` →
  `{allowed, reason?, action, datasources?, rate_limit?, proxy_required?, proxy_url?}`.
  Exige token vinculado, `campaign_enabled`+`bounty_toolchain_enabled`, kill switch
  desligado, tarefa bounty, política/escopo; ativos exigem `bounty_active_tools_enabled`;
  passivos exigem datasource configurado e compatível; HTTP/ativos retornam o `proxy_url`
  canônico do proxy pinado (wrapper usa esse valor e falha se o env divergir).
- `POST /api/toolchain/ingest` `{task_id, intent_id?, tool, target?, assets:[...], facts:[...]}`
  (máx. 2 MiB, 2000 ativos, 20 fatos; >20 → 400) → valida escopo do `target` e dos ativos,
  exige target em escopo ou ativo aceito para registrar fatos, sanitiza/redige markup/bidi/
  PII/segredos e marca fatos como não confiáveis (`untrusted=true`), upsert de ativos com
  proveniência `toolchain`, registra fatos no grafo de exploração (âncora no intent quando
  válido, com elo `yields`; `RememberExplorationFactTx`/P2) e **nunca** cria findings.
  Retorna contagens `{assets_accepted, assets_out_of_scope, assets_invalid, facts_recorded}`.

## Requisitos de UI mínima
- Página `/function/recon` (sidebar visível só com campaign+recon flags): seleção de tarefa,
  tipo de fonte, base URL/endpoint, upload de arquivo (até 2 MiB) ou textarea, Preview com
  contagens e amostras (novos/duplicados/fora do escopo/inválidos), Importar, fila com
  filtro/status/ações (testado/ignorar/reenfileirar) e histórico de lotes.
- Settings: card P4 com switches das 4 flags, input de datasources passivos e aviso do gate
  browser/Playwright/binários brutos; i18n nas 5 locales.

## Critérios de aceite
- Flag default off: com `deep_dive_enabled=false`, payload `deep_dive` é rejeitado no
  `add_intent` e o worker não injeta prompt/ferramenta/estado de deep-dive nem altera budget.
- Com flags on: planner cria intenção `deep_dive`; worker recebe orçamento estendido limitado
  (turns/duration hard caps; nunca reduz budget existente; tarefa deadline continua
  clampando), `hunter_state` persiste scratchpad/sub-todos sanitizados, incrementa steps,
  emite atividade `hunter_step`, retoma estado após nova execução/pausa; no máximo 1 deep-dive
  ativo por tarefa (claim reserva e libera em qualquer saída); pause/kill/steer seguem o
  mesmo caminho do worker comum; writes de fatos/findings continuam imediatos e P3 enfileira
  verificação sem auto-confirmar.
- Recon: parsing dos tipos suportados; normalização/dedup determinística; preview sem
  escrita; commit idempotente (new vs duplicate/seen_count); ativos e proveniência criados
  apenas para itens dentro de Company/Policy e fora de exclusions; itens fora/inválidos
  apenas auditados/contados; sem auto-scope; PII/segredos/credenciais nunca em claro nos
  ativos/fila; limites e rejeições de upload; fila priorizada e status.
- Toolchain: pins/checksums verificados no build; wrapper recusa execução sem proxy pinado
  para HTTP/ativos, sem autorização do servidor, sem datasource passivo configurado, com
  wordlist fora do diretório permitido, timeout; bloqueio de invocação direta dos binários
  bundlados via Bash em bounty; ingest valida escopo/sanitiza e não cria findings; runner
  offline de testes do wrapper + job CI.
- Build/vet/testes backend e frontend verdes; QA independente PASS; reviewer APPROVE; deploy
  incremental com backup/smoke/rollback (flags permanecem default off em produção).

## Fora de escopo / dívidas registradas
- Habilitar browser/Playwright em bounty (exige roteamento pelo proxy pinado + teste; gate
  P1.2 permanece). Templates do nuclei não são embutidos na imagem (montar
  `/opt/nuclei-templates`); wrapper falha com erro claro se ausentes.
- Contabilização por requisição individual de DNS (rate é passado ao `dnsx` via `-rate-limit`
  após autorização; HTTP/ativos são tarifados/limitados pelo proxy pinado).
- Fila de recon não é convertida automaticamente em intenções do planner; fica disponível
  via API/UI e no grafo de ativos para o planejamento.
- Residual de sockets/scripts diretos em Bash que ignora proxy (gate pré-campanha real),
  redaction regex com falsos positivos e triggers não-verifier sem clamp temporal (P3).
