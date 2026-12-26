---
name: web-security
description: Guia bilíngue (pt-BR/EN) de testes de segurança web autorizados: XSS, SQLi/NoSQLi, upload, traversal, SSRF, cache, smuggling, lógica e cadeias de exploração.
---

# Web Security Playbook (pt-BR / EN)

Escopo: somente alvos autorizados. Únicos limites: autorização/escopo/RoE e proteção da plataforma/host. Registre apenas evidências reais; PoC reproduzível ou não é achado.

## pt-BR
### Metodologia
1. Recon: mapeie rotas, parâmetros (query/body/JSON/headers), fluxos de auth, endpoints de upload, APIs internas e renderização client-side.
2. Injeção: teste SQLi (booleana, temporal, erro, stacked, OOB), NoSQLi, LDAP/XPath, SSTI, command injection e XXE com payloads mínimos e controle negativo.
3. Client-side: XSS refletido/armazenado/DOM, bypass de CSP, postMessage, CORS, CSRF, open redirect, clickjacking e vazamento de tokens.
4. Arquivos e paths: upload (extensão, MIME, magic bytes, polyglot, zip-slip, race), path traversal/LFI/RFI, inclusão e leitura de arquivos.
5. Servidor e proxy: SSRF (metadados cloud, serviços internos, DNS rebinding, bypass por redirect/filtro), request smuggling/desync (CL.TE, TE.CL, H2), cache poisoning/deception, host header injection.
6. Lógica e corrida: manipulação de preço/quantidade/estado, bypass de aprovação/cota, race conditions (TOCTOU, double-spend, resgate concorrente).
7. Cadeias: parta de vazamentos (IDs, paths, tokens) para impacto (ATO, dados, RCE) validando cada elo com saída observada.
### Critérios de evidência
- Requisição + resposta reais, status, corpo relevante e passos de reprodução.
- Nada de "parece injetável" ou match de versão/CVE como achado confirmado; registre como fato inferred.
- Sem segredos/PII em texto claro nos relatórios (apenas tipo/localização).

## EN
### Methodology
1. Recon: map routes, parameters (query/body/JSON/headers), auth flows, upload endpoints, internal APIs and client-side rendering.
2. Injection: test SQLi (boolean, time, error, stacked, OOB), NoSQLi, LDAP/XPath, SSTI, command injection and XXE with minimal payloads and negative controls.
3. Client-side: reflected/stored/DOM XSS, CSP bypass, postMessage, CORS, CSRF, open redirect, clickjacking and token leakage.
4. Files & paths: upload (extension, MIME, magic bytes, polyglot, zip-slip, race), path traversal/LFI/RFI, inclusion and file read.
5. Server & proxy: SSRF (cloud metadata, internal services, DNS rebinding, redirect/filter bypass), request smuggling/desync (CL.TE, TE.CL, H2), cache poisoning/deception, host header injection.
6. Logic & race: price/quantity/state manipulation, approval/quota bypass, race conditions (TOCTOU, double-spend, concurrent redemption).
7. Chains: pivot from leaks (IDs, paths, tokens) to impact (ATO, data access, RCE) validating each link with observed output.
### Evidence criteria
- Real request + response, status, relevant body and reproduction steps.
- Never report "looks injectable" or version/CVE matches as confirmed; record as inferred fact.
- Keep secrets/PII out of reports (type/location only).


## P11 — uso de MCP/browser/web_search (pt-BR / EN)
- **pt-BR:** para validar XSS/DOM, fluxos de auth, CSRF/CORS e lógica client-side, use browser/Playwright/MCP no sandbox (proxy fixado/guard) e web_search controlado para pesquisa de contexto; todo tráfego de alvo permanece no escopo/janela/rate. Não tente sockets crus nem bypass de proxy; registre evidência reproduzível (request/response, snapshot, PoC).
- **EN:** to validate XSS/DOM, auth flows, CSRF/CORS and client-side logic, use browser/Playwright/MCP in the sandbox (pinned proxy/guard) and controlled web_search for context research; all target traffic stays within scope/window/rate. Do not attempt raw sockets or proxy bypass; record reproducible evidence (request/response, snapshot, PoC).
