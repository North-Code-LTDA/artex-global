# api-recon — Reference (pt-BR / EN)

Grep recipes, `config.json` template and troubleshooting. Run grammars against `js/`. For single-line bundles, `js-beautify` or splitting with `sed` helps, but raw grep with context windows is usually enough.

## Scripts (reference templates)
All files in `scripts/` are reference templates — adapt them to the target before running. Put adapted copies in the task `OUTDIR` (e.g. `recon/`) and document changes in `CHANGES.md`/report.

| Script | Typical changes / Ajustes típicos |
|---|---|
| `harvest_static.py` | endpoint regex, webpack/Vite manifest parsing, micro-frontend publicPath, retry/concurrency |
| `runtime_harvest.js` | neutralize fields/success value, stub matching/body, routes source, WS capture, `waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`, L1 stubs, `neutralize.fields`, `apiPattern`, L3 toggle, `recordDetail`, `observe.*`, `neutralizeVueRouter` |
| `spider_mpa.py` | `--exclude` destructive links, cookie, depth/max, same-origin filter |
| `extract_route_map.py` | `routeMap`/`routeLink` regex, KEY naming pattern |
| `build_perm_tree.py` | `userRouteAuth` parsing, `ROOTS`/`PREFIX_PARENT` heuristics, stub outer field names |
| `config.json` | central place for all site-specific parameters |

---

## A. Reverse the three client-side gates

### A1. Render gate — "how does it know I'm logged in?"
```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```
Trace the chain `isLogin = f(getUser())` → `getUser = decode(storage.read(KEY))` to identify the storage key, container (cookie vs localStorage) and encoding:

| Encoding | config forgery |
|---|---|
| plain string / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | unsigned/`alg:none` with matching claims, or bundle key signing |
| Crypto (SM2/AES/RSA) | look for hardcoded keys; forge only if render gate can decode; otherwise static fallback |

Write result into `cookies` / `localStorage`.

### A2. Interceptor gate — "what triggers redirect to /login?"
```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```
Identify field name, success value and failure/redirect value. Verify with a junk session against an authorized endpoint:
```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```
Write into `neutralize.fields` + `neutralize.success`.

### A3. Content gate — "where do menu/permissions come from?"
```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
```
Typical layers:

| API / bundle data | Payload | Consumer |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | route guard / button ACL |
| `.../permissions/all` | `tree[{ code, position, children }]` | sidebar menu rendering |
| bundle `userRouteAuth` | `{ CODE: { url, name? } }` | code → frontend path |
| bundle `routeMap` | `{ KEY: { name, link } }` | alias resolution |

Read consumer code to confirm how `getResultTree` filters and which field `v-if`/`hasAuth(code)` checks. For small apps, forge a permissive stub payload; for large apps use the permission-tree reconstruction flow (section G).

---

## B. `config.json` template
```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "/usr/bin/chromium",
  "cookies": [
    {"name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"permissions\":[\"*\"]}"}
  ],
  "localStorage": {"token": "faketoken", "isLogin": "1"},
  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": {"success": true, "message": "ok"}
  },
  "forward": true,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",
  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {"storageReads": false, "cookieReads": false, "xhrHeaders": true},
  "neutralizeVueRouter": true,
  "stubs": [
    {"match": "permissions/all|/menu|role_permissions", "body": {"response_code": 0, "code": 0, "data": {"permissions": ["*"], "menus": [{"name": "dashboard", "path": "/dashboard", "show": true, "children": []}]}}}
  ],
  "explore": {"clickTabs": true, "clickTables": true, "pushStateFallback": true, "maxMenuItems": 50},
  "routes": ["/dashboard", "/alert", "/asset", "/report", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded", "routeTimeout": 12000, "proxy": "",
  "captureResponses": true, "recordWs": true, "respMax": 600
}
```
Field notes:
- `runtimeMode`: `depth` (Puppeteer), `coverage` (browser preload), `both`.
- `cookies[].value` prefixes: `b64json:` base64(JSON), `json:` raw JSON, none = literal.
- `forward: true` forwards real requests and rewrites code fields; `false` = full offline stub.
- `mockTier`: preload layers enabled in coverage (`L1+L2`, `L1+L2+L3`).
- `routes` from `routes.txt`; after forging menu, the harness appends `<a href>` entries.
- `captureResponses`/`recordWs` apply to depth mode.
- `waitUntil`: use `domcontentloaded` on large SPAs to avoid `networkidle2` hangs.
- `routeTimeout`: per-route `page.goto` timeout (ms).
- `proxy`: Puppeteer `--proxy-server`; `HTTP_PROXY`/`HTTPS_PROXY` also work.

### B1. Dual stub example (role_permissions + permissions/all)
```json
"stubs": [
  {"match": "role_permissions", "body": {"response_code": 0, "data": {"permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"], "role_type": "SUPER_ADMIN"}}},
  {"match": "permissions/all", "body": {"response_code": 0, "data": [{"code": "MONITOR", "position": 1, "children": [{"code": "MONITOR_ALERT", "position": 1, "children": []}]}]}}
]
```
Outer field names (`response_code`/`code`/`data`) must match the interceptor gate (A2); `permissions` must cover every leaf code in the tree.

---

## C. Coverage mode: preload configuration
Edit the `CONFIG` object at the top of `scripts/preload.js` (or replace via CDP before injecting):
```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: true,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* same as config.json stubs */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```
Verify `window.__API_RECON_PRELOAD__ === true` and the pathname stays stable. Export:
```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

## D. Hook capabilities
| Hook | Discovery value | Coverage |
|---|---|---|
| fetch / XHR.open | record request URL/method | ✅ `recordDetail` + `__API_RECON_LOG__` |
| XHR.setRequestHeader | discover Authorization and custom headers | ✅ `observe.xhrHeaders` |
| localStorage/cookie reads | confirm session key names | ⚠️ optional `observe.storageReads/cookieReads` |
| Vue router capture | complete frontendRoutes | ✅ `__API_RECON_ROUTES__` |
| Vue guard neutralization / login redirect block | open modules to trigger APIs | ✅ `neutralizeVueRouter` + native redirect neutralization |
| React router capture | complete routes | ⚠️ static + clicking; no dedicated hook |
| Page redirect blocking (login path) | stay on page | ⚠️ only blocks login path |
| Crypto hooks (CryptoJS/SM etc.) | encrypted params → plaintext API body | ❌ manually hook crypto function inputs and record in config |
| Anti-debug bypass | otherwise runtime misses APIs | ❌ manual; static still works |

## E. Endpoint extraction regex (when static output is too small)
Loosen `extract_endpoints` in `harvest_static.py` or run:
```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

## F. Parameter reverse engineering
1. Static: anchor on path, expand window to find request payload objects and validation (zod/yup/Form.Item/Swagger).
2. Identify transport: query, JSON body, form-urlencoded, multipart, GraphQL variables, path params, encrypted envelope.
3. Runtime: record multiple samples per operation (list/search/advanced filter/create/edit/bulk/export) and diff bodies to infer required vs optional fields.
4. Error-driven: in authorized scope, send incomplete requests and read 400 validation messages (parameter recon, not exploitation).
5. Record transport, fields, confidence (high/medium/low/pending) in `param_samples.json`/`params_merged.json`.

## G. Route map / permission tree
```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```
Outputs: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`. Check stub outer fields match interceptor gate; flat codes cover tree; `routes` cover all `route_map` links. Update config and rerun Phase 3 if needed.

## H. Troubleshooting
| Symptom | Action |
|---|---|
| Static endpoint list empty/too small | Check manifest/chunk download, 404s; loosen endpoint regex; retry with matching publicPath |
| Runtime app stays on /login | Verify loginPathRe, neutralize fields/success, cookies/localStorage encoding; confirm preload ran |
| Modules render blank | Content gate: fix menu/permission stubs; check permission tree coverage |
| Only bootstrap APIs recorded | Permission tree incomplete or route guard blocks; use A3/G and rerun |
| Slow/hanging crawl | Prefer `domcontentloaded`, reduce routes, set `routeTimeout`, limit clicks |
| Huge bundle in context | Never dump >100 KB bundle into context; grep with `head`/`-m` and process in OUTDIR |
| Encrypted/signed payloads | Document limitation; hook crypto functions or mark pending; don't claim full coverage |
| JSVMP/WASM/HMAC/mTLS | Document blind spot; static still available, mark limitations |

## I. `site_map.json` template
```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{"method": "POST", "path": "/api/user/list", "transport": "json", "fields": []}],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```
Deliverables: `api_static.txt`, `routes.txt`, `js/`, `config.json`, `runtime_api.json`, `param_samples.json`, `params_merged.json`, `apis_merged.txt`, `site_map.json`; write discovered services/endpoints via `insert_assets` and conclusions via `record_fact`.

## J. General notes
- Framework-agnostic (webpack/Vite/Angular lazy load behave similarly).
- Transports: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web out of scope.
- SSR: client fetches can be recorded; RSC/Server Actions may not fully enumerate.
- Blind spots: JSVMP, WASM, HMAC/mTLS strong checks → static + explicit limitation.
- Conditional hidden params or WASM-built payloads → mark pending/unreachable.
- Static is the safety net when runtime is blocked.
