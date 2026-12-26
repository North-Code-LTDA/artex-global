---
name: api-security
description: Guia bilíngue (pt-BR/EN) para segurança de APIs autorizadas: REST, GraphQL, WebSocket, JWT, OAuth/OIDC, IDOR/BOLA/BFLA, mass assignment e lógica de negócio.
---

# API Security Playbook (pt-BR / EN)

Escopo: somente APIs autorizadas. Respeite escopo, exclusões, métodos permitidos, rate limits e janela de tempo.

## pt-BR
### Superfícies
- REST/JSON: verbos, versionamento, parâmetros ocultos, campos somente leitura, batch/bulk endpoints, paginação e filtros.
- GraphQL: introspection/schema, queries/mutations, aliases, batching, profundidade, autorização por campo e IDOR em IDs globais.
- WebSocket/SSE: handshake/auth, mensagens, autorização por canal e replay.
### Autenticação e autorização
- JWT: alg confusion/none, kid/jku/jwk, segredo fraco, claims (sub/role/tenant/exp), revogação e refresh.
- OAuth/OIDC: redirect_uri, state/CSRF, PKCE, mix-up, escopos, consentimento e vazamento de código/token.
- Sessão: cookies (flags, fixação), reset de senha, MFA/OTP, impersonation e troca de tenant.
- Acesso: IDOR/BOLA (objeto), BFLA (função), mass assignment/auto-binding, headers de confiança (X-User-Id, X-Tenant), enumeração de IDs.
### Lógica e servidor
- Preço/quantidade/cupom, corrida (double-spend, resgate concorrente), bypass de estado/aprovação/cota.
- SSRF a partir de webhooks/URLs, injeção em filtros/ordenção, deserialização, upload e traversal em anexos.
- Rate limit/anti-automação: avalie sem exceder os limites do RoE.
### Evidência
- Par de requisições (vítima/atacante) demonstrando a diferença de autorização ou efeito; inclua IDs e payload mínimo, sem dados reais de terceiros.
- Registre negativas com evidência e reabra só com mecanismo novo.

## EN
### Surfaces
- REST/JSON: verbs, versioning, hidden params, read-only fields, batch/bulk endpoints, pagination and filters.
- GraphQL: introspection/schema, queries/mutations, aliases, batching, depth, field-level authz and IDOR in global IDs.
- WebSocket/SSE: handshake/auth, messages, per-channel authz and replay.
### Authentication & authorization
- JWT: alg confusion/none, kid/jku/jwk, weak secret, claims (sub/role/tenant/exp), revocation and refresh.
- OAuth/OIDC: redirect_uri, state/CSRF, PKCE, mix-up, scopes, consent and code/token leakage.
- Session: cookies (flags, fixation), password reset, MFA/OTP, impersonation and tenant switching.
- Access: IDOR/BOLA (object), BFLA (function), mass assignment/auto-binding, trust headers (X-User-Id, X-Tenant), ID enumeration.
### Logic & server
- Price/quantity/coupon, races (double-spend, concurrent redemption), state/approval/quota bypass.
- SSRF via webhooks/URLs, injection in filters/sorting, deserialization, upload and attachment traversal.
- Rate limit/anti-automation: assess without exceeding RoE limits.
### Evidence
- Request pair (victim/attacker) proving the authorization difference or effect; include IDs and minimal payload, no third-party real data.
- Record negatives with evidence and reopen only with materially new mechanism.
