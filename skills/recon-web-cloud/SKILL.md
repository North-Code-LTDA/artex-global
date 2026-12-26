---
name: recon-web-cloud
description: Reconhecimento web e cloud autorizado (pt-BR/EN): subdomínios, portas, fingerprint, JS/APIs, storage cloud, vazamentos e priorização de superfície.
---

# Web & Cloud Recon (pt-BR / EN)

Somente ativos autorizados. Respeite escopo mínimo, exclusões, rate limits e janela de tempo; nunca escaneie a plataforma/guard ou terceiros.

## pt-BR
### Ativos e superfície
- Subdomínios e DNS: fontes passivas autorizadas, certificados, registros, virtual hosts; valide resolução antes de testar.
- Portas/serviços: descoberta limitada ao escopo aprovado; fingerprint de servidor, framework, CDN/WAF e TLS.
- Web: rotas, robots/sitemap, docs/OpenAPI/GraphQL, source maps, JS bundles (endpoints, parâmetros, chaves públicas), backups e arquivos expostos.
- Cloud: buckets/storage com nomes derivados do escopo, permissões públicas e metadados; somente contas/ativos autorizados.
- Vazamentos: repos/CI, credenciais em URLs/logs, mensagens de erro e stack traces.
### Saída
- Assets estruturados com host, tipo, tech, fonte e confiança; endpoints e parâmetros mapeados; hipóteses priorizadas para o planejador.
- Não reporte achado sem evidência reproduzível; achados de recon vão para `insert_assets`/`record_fact`.

## EN
### Assets & surface
- Subdomains/DNS: authorized passive sources, certificates, records, virtual hosts; validate resolution before testing.
- Ports/services: discovery limited to approved scope; fingerprint server, framework, CDN/WAF and TLS.
- Web: routes, robots/sitemap, docs/OpenAPI/GraphQL, source maps, JS bundles (endpoints, params, public keys), backups and exposed files.
- Cloud: buckets/storage derived from scope names, public permissions and metadata; authorized accounts/assets only.
- Leaks: repos/CI, credentials in URLs/logs, error messages and stack traces.
### Output
- Structured assets with host, type, tech, source and confidence; mapped endpoints and parameters; prioritized hypotheses for the planner.
- Never report a finding without reproducible evidence; recon facts go to `insert_assets`/`record_fact`.


## P11 — browser/MCP/web_search no recon (pt-BR / EN)
- **pt-BR:** para SPAs/JS e fluxos autenticados dentro do escopo, prefira as ferramentas MCP/browser/Playwright (sandbox rootless + proxy fixado) e `web_search` (proxy controlado) quando campanha/escopo/RoE/perfil permitirem; colete requests/snapshots como evidência. Use WebFetch/Bash sandbox para conteúdo estático/API; nunca contorne proxy/guard/escopo.
- **EN:** for in-scope SPAs/JS and authenticated flows, prefer MCP/browser/Playwright tools (rootless sandbox + pinned proxy) and `web_search` (controlled proxy) when campaign/scope/RoE/profile allow; collect requests/snapshots as evidence. Use sandboxed WebFetch/Bash for static/API content; never bypass proxy/guard/scope.
