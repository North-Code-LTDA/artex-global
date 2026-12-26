---
name: scopesentry
description: Guia bilíngue (pt-BR/EN) do ScopeSentry MCP: projetos, tarefas de scan, templates, ativos e consultas. Use apenas em instâncias e escopos autorizados.
---

# ScopeSentry MCP — Guide (pt-BR / EN)

Escopo: use somente em instâncias ScopeSentry autorizadas e dentro do escopo aprovado.
Scope: use only against authorized ScopeSentry instances and within the approved scope.

## 1. Preparação / Setup

**pt-BR**
- Web UI padrão: `http://<host>`; endpoint MCP: `http://<host>/mcp` (ou o `/mcp` real atrás do proxy).
- Crie uma API Key na página **API Key** (ou via admin). Ela aparece uma única vez no formato `ssk_...` — trate como segredo, nunca exponha em logs/respostas.
- Cliente MCP (ex.: Cursor): `url: "http://<host>:8082/mcp"` e header `X-API-Key: ssk_...` (ou `Authorization: Bearer ssk_...`). Confirme que ferramentas como `list_projects` e `list_assets` aparecem.

**EN**
- Default Web UI: `http://<host>`; MCP endpoint: `http://<host>/mcp` (or the actual `/mcp` behind a proxy).
- Create an API Key on the **API Key** page (or via admin). Plaintext `ssk_...` is shown once — treat it as a secret and never expose it in logs or replies.
- MCP client (e.g. Cursor): `url: "http://<host>:8082/mcp"` and header `X-API-Key: ssk_...` (or `Authorization: Bearer ssk_...`). Verify tools like `list_projects` and `list_assets` are listed.

## 2. Ferramentas / Tools

| Tool | Purpose / Finalidade |
|---|---|
| `list_projects`, `list_projects_data`, `get_project`, `create_project` | Project tree/paging/details/create — projetos |
| `list_tasks`, `get_task`, `create_scan_task` | Scan tasks — tarefas de scan |
| `list_scan_templates`, `get_scan_template`, `create_scan_template` | Scan templates — templates |
| `list_plugin_modules`, `list_plugins` | Pipeline modules and plugin hashes/default params — módulos/plugins |
| `list_assets`, `count_assets`, `get_asset_detail`, `add_asset_tag` | Asset queries/count/detail/tags — ativos |
| `list_nodes` | Online scan nodes — nós online |

Use each tool's MCP schema as the source of truth. IDs are ObjectIDs (never invent them).

## 3. Fluxos / Workflows

### 3.1 Consultar ativos / Query assets
1. Obtenha o ObjectID do projeto via `list_projects`/`list_projects_data`.
2. Chame `list_assets` com `filter.project` (array de ObjectIDs, nunca o nome do projeto), `search` opcional e paginação `pageIndex`/`pageSize`.
3. Use `count_assets` para o total em vez de paginar tudo. Exemplo:
```json
{"asset_type":"asset","pageIndex":1,"pageSize":20,"search":"domain=^example.com","filter":{"project":["<ProjectObjectID>"]}}
```

### 3.2 Criar tarefa / Create scan task
1. `list_nodes` → nomes de nós online.
2. `list_scan_templates` (ou `create_scan_template`) → ObjectID do template.
3. `create_scan_task` com `name`, `node` (lista de nomes), `template` (ObjectID), `targetSource` e campos correspondentes.

| targetSource | Origem / Source | Campos / Fields |
|---|---|---|
| `general` | Targets digitados — direct targets | `target` (um por linha) |
| `project` | Projetos — projects | `project` (ObjectIDs) |
| `asset` | Busca em ativos — asset search | `search`, opcional `project`, `filter`, `targetNumber` |
| `RootDomain` / `subdomain` / `UrlScan` | Bases específicas — specific stores | `search`, opcional `project`, `filter`, `targetNumber` |
| `*Source` | Seleção/busca em telas de ativo — asset-page source | `targetTp=search` + `search` ou `targetTp=select` + `targetIds` |

Exemplo geral / direct root domain:
```json
{"name":"example-subdomains","node":["node-1"],"template":"<TemplateObjectID>","targetSource":"general","target":"example.com\nfoo.com","project":["<ProjectObjectID>"]}
```
Exemplo de continuação / continuation from subdomains:
```json
{"name":"example-ports-vulns","node":["node-1"],"template":"<TemplateObjectID>","targetSource":"subdomain","search":"task==\"example-subdomains\"","project":["<ProjectObjectID>"]}
```

### 3.3 Coleta completa de domínio raiz / Full root-domain recon (recommended two phases)
Distributed tasks are dispatched per target; scanning a root domain and its newly found subdomains on the same node causes uneven load/slower execution. Prefer:
1. **Phase 1:** `targetSource: "general"`, root domains in `target`, template enabling only `SubdomainScan` + `SubdomainSecurity`. Track with `get_task`.
2. **Phase 2:** `targetSource: "subdomain"`, `search: "task==\"<phase1 task name>\""`, optional `project`, template with port/asset/vuln modules (without SubdomainScan). Subdomains dispatch independently per node.

### 3.4 Criar template / Create template
1. `list_plugin_modules` → module names.
2. `list_plugins` (optional `module` filter) → plugin `hash` and default `parameter`.
3. `create_scan_template` with `modules`: `{ "<Module>": ["<pluginHash>", ...] }`.

## 4. Consulta de ativos / Asset queries

### 4.1 Tipos / `asset_type`
`asset`, `RootDomain`, `subdomain`, `app`, `mp`, `UrlScan`, `SensitiveResult`, `DirScanResult`, `crawler`, `vulnerability`, `PageMonitoring`, `IPAsset`, `SubdomainTakerResult`. Aliases: `web`→asset, `vuln`→vulnerability, `ip`→IPAsset, `url`→UrlScan.

### 4.2 Parâmetros / Parameters
`pageIndex`/`pageSize` (default 1/20), `search` (DSL), `filter` (exact JSON), `sort` (only UrlScan/DirScanResult by `length`), `sid` (SensitiveResult rule). `search` and `filter` combine with AND.

### 4.3 Busca `search` (DSL, não SQL)
| Op | Meaning | Index | Example |
|---|---|---|---|
| `=` | regex/fuzzy (no index) | no | `domain=example` |
| `==` | exact match | yes | `port==443` |
| `^` prefix | starts-with (with `=`/`==` syntax shown as `domain=^example.com`) | yes | `domain=^example.com` |
| `!=` | exclude | — | `port!="80"` |
| `&&` / `||` | AND / OR | — | `domain==example.com && port==443` |

Prefer `==` and `^` prefixes for indexed fields (`domain`, `ip`, `port`, `title`, etc.) on large tables; `=` becomes regex and can be slow. Common search fields: `tag`, `task`, `rootDomain`. Project filtering belongs in `filter.project`, never in `search`.

Common per-type fields: `asset` (domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header); `subdomain` (domain, ip, type, value); `UrlScan` (url, input, source, resultId, type); `SensitiveResult` (url, sname, body, info, md5); `DirScanResult` (url, statuscode, redirect, length); `vulnerability` (url, vulname, matched, request, response, level); `crawler` (url, method, body, resultId); `IPAsset` (ip, domain, port, service, webServer, app).

### 4.4 Filtro `filter`
JSON object: multiple values under the same key are OR; different keys are AND. Use `filter.project` (ObjectID array) when project context is known. Common keys: `project`, `task`, `port`, `service`, `app`, `icon`, `statuscode`, `status`, `level`, `type`, `color`, `sname`, `tags`.
Example: `{"filter":{"project":["<ProjectObjectID>"],"port":["443"]},"search":"domain==example.com && port==443"}`.

## 5. Módulos de template / Template modules
`TargetHandler`, `SubdomainScan`, `SubdomainSecurity`, `PortScanPreparation`, `PortScan`, `PortFingerprint`, `AssetMapping`, `AssetHandle`, `URLScan`, `WebCrawler`, `URLSecurity`, `DirScan`, `VulnerabilityScan`, `PassiveScan`.

## 6. Solução de problemas / Troubleshooting
| Sintoma / Symptom | Ação / Action |
|---|---|
| MCP sem ferramentas / no tools | Verifique URL, API Key e se o ScopeSentry está ativo |
| 401/403 | Recrie ou troque a API Key; confirme o header |
| Ativo não encontrado / asset missing | Confirme `filter.project` como ObjectID; não use `project` em `search` |
| Template/tarefa falha / task fails | `template` deve ser ObjectID; `node` deve ser nome de nó online |
| Consulta lenta / slow query | Adicione `filter.project`; use `==`/`^` em campos indexados; reduza `pageSize` |

Segurança: nunca invente IDs, não execute scans fora do escopo autorizado e não exponha API keys.
Security: never invent IDs, never scan outside authorized scope, never expose API keys.
