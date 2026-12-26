---
name: api-recon
description: Reconhecimento autorizado de APIs e SPAs em pt-BR/EN: bundles JS, manifests, rotas, parâmetros, GraphQL/WebSocket/SSE e mapeamento de superfície (somente escopo autorizado).
---

# API Recon — Frontend & API Surface Mapping (pt-BR / EN)

> **Escopo:** somente alvos autorizados. Respeite autorização, escopo, exclusões, rate limits e janela de tempo. Não contorne autenticação, guard, proxy ou sandbox. Recon é mapeamento de superfície, não exploração destrutiva.

## pt-BR
### Objetivo
Descobrir o máximo da superfície de API **dentro do escopo**: endpoints (path/método), parâmetros (query/body/headers), tipos de transporte, rotas SPA/MPA, WebSocket/SSE, GraphQL, source maps e pontos de entrada de UI.

### Fases
1. **Classificação (Phase 0)**: identifique SPA vs MPA, framework, CDN/WAF e crie `OUTDIR` dentro do diretório de trabalho da tarefa (nunca `/tmp`). Para SPA, baixe o HTML e os bundles referenciados; para MPA, colete forms/links.
2. **Estático (Phase 1)**: rode os scripts de referência copiados para `OUTDIR` (`scripts/harvest_static.py` ou `scripts/spider_mpa.py`), adaptando regex/manifest ao alvo. Gere `api_static.txt`, `routes.txt` e `js/`.
3. **Parâmetros (Phase 1b)**: para cada endpoint relevante, correlacione rota → chamada → objeto de payload → validação (zod/yup/Form.Item/OpenAPI/GraphQL). Registre campos candidatos, transporte (query/json/form/graphql/multipart/encrypted) e confiança.
4. **Autenticação e sessão (Phase 2)**: identifique cookies/localStorage, headers de auth/tenant, interceptores, guards de rota e endpoints de bootstrap/permissão. Use somente credenciais fornecidas/contexto autorizado; nunca tente burlar login real.
5. **Runtime (Phase 3)**, quando autorizado e aplicável: use `scripts/runtime_harvest.js`/`preload.js` copiados para `OUTDIR` para registrar depth/coverage; acione navegação, abas, filtros, tabelas e formulários **sem operações irreversíveis** (delete/bulk/export destrutivo). Registre WS/SSE e chamadas dinâmicas.
6. **Permissões e consolidação (Phases 4–5)**: se os módulos não renderizarem, reconstrua a árvore de permissões a partir dos bundles; consolide `apis_merged.json`, `params_merged.json` e `site_map.json`; registre ativos/endpoints via `insert_assets` e conclusões via `record_fact`.

### Regras práticas
- Preserve evidência real (URL, método, parâmetros, resposta relevante) e não invente endpoints.
- Evite repetir `grep`/download do mesmo bundle grande; processe em `OUTDIR` com scripts e limites.
- Diferencie o que veio do estático, do runtime e de inferência; marque hipóteses como `inferred`.
- GraphQL: introspecção/schema, operações, variáveis e autorização por campo (se autorizado).
- Mobile/API: endpoints de app/APK e APIs de parceiros somente no escopo aprovado.
- Vulnerabilidades candidatas (IDOR/BOLA/BFLA, injeção, SSRF, lógica, JWT/OAuth) devem ser verificadas em skill própria e reportadas só com PoC reproduzível.

Detalhes de receitas, regex, templates de `config.json` e exemplos: [reference.md](reference.md). Scripts de referência em `scripts/` devem ser copiados para `OUTDIR` e adaptados ao alvo; nunca rode o original sem revisar.

## EN
### Goal
Map as much of the API surface **inside scope** as possible: endpoints (path/method), parameters (query/body/headers), transports, SPA/MPA routes, WebSocket/SSE, GraphQL, source maps and UI entry points.

### Phases
1. **Classification (Phase 0)**: identify SPA vs MPA, framework, CDN/WAF and create `OUTDIR` inside the task working directory (never `/tmp`). For SPA, fetch HTML and referenced bundles; for MPA, collect forms/links.
2. **Static (Phase 1)**: run the reference scripts copied into `OUTDIR` (`scripts/harvest_static.py` or `scripts/spider_mpa.py`), adapting regex/manifest to the target. Produce `api_static.txt`, `routes.txt` and `js/`.
3. **Parameters (Phase 1b)**: for each relevant endpoint correlate route → call site → payload object → validation (zod/yup/Form.Item/OpenAPI/GraphQL). Record candidate fields, transport (query/json/form/graphql/multipart/encrypted) and confidence.
4. **Auth and session (Phase 2)**: identify cookies/localStorage, auth/tenant headers, interceptors, route guards and bootstrap/permission endpoints. Use only supplied credentials/authorized context; never try to bypass real login.
5. **Runtime (Phase 3)**, when authorized and applicable: use `scripts/runtime_harvest.js`/`preload.js` copied into `OUTDIR` to record depth/coverage; exercise navigation, tabs, filters, tables and forms **without irreversible actions** (delete/bulk/destructive export). Record WS/SSE and dynamic calls.
6. **Permissions & consolidation (Phases 4–5)**: if modules fail to render, reconstruct the permission tree from bundles; consolidate `apis_merged.json`, `params_merged.json` and `site_map.json`; write assets/endpoints via `insert_assets` and conclusions via `record_fact`.

### Practical rules
- Preserve real evidence (URL, method, parameters, relevant response) and never invent endpoints.
- Avoid repeating large bundle downloads/`grep`; process in `OUTDIR` with scripts and limits.
- Distinguish static, runtime and inferred results; mark hypotheses `inferred`.
- GraphQL: introspection/schema, operations, variables and field-level authz (when authorized).
- Mobile/API: app/APK endpoints and partner APIs only within approved scope.
- Candidate vulnerabilities (IDOR/BOLA/BFLA, injection, SSRF, logic, JWT/OAuth) belong to dedicated skills and require reproducible PoC before reporting.

Recipes, regex, `config.json` templates and examples: [reference.md](reference.md). Copy `scripts/` reference scripts into `OUTDIR` and adapt them; never run originals unmodified.
