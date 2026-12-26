# SPEC — P6: Ponte OpenCode/API/MCP/CLI, avaliação local, config-as-code e pt-BR restante

## Objetivo
Expor o ARTEX de forma segura e programática para OpenCode/automação (API REST com tokens
escopados, endpoint MCP JSON-RPC e CLI de host), permitir export/import versionável em Git
de prompts/skills/templates de relatório, oferecer harness de avaliação local com métricas e
feedback de submissões, completar a tradução pt-BR das telas secundárias e entregar UI mínima.

## Requisitos funcionais
- **RF1 — Tokens de API:** criação/listagem/revogação (somente admin JWT), token aleatório
  256-bit com prefixo `artex_pat_`, hash SHA-256 em `api_tokens` (nunca plaintext), TTL
  obrigatório (default 24h; 60s–30d), escopos explícitos (`read`, `tasks:write`,
  `campaigns:write`, `findings:write`, `evidence:read`, `export:write`, `config:read`,
  `config:write`, `eval:read`, `eval:write`), negação por padrão, revogação imediata,
  `last_used_at` e auditoria (`create`/`use`/`denied`/`mcp_denied`/`revoke`) em
  `api_token_audit`.
- **RF2 — Endpoints/MCP/CLI:** rotas REST existentes de Program/Campaign/Task/findings/
  evidence/export acessíveis por token com escopo; novas rotas de leitura
  `/api/campaigns/{id}/findings|tasks` e `/api/programs/{id}/findings`; endpoint MCP
  `POST /api/mcp-server` (JSON-RPC 2.0: `initialize`, `ping`, `tools/list`, `tools/call`)
  com ferramentas de leitura/escrita/triagem/export/config/eval e checagem de escopo por
  ferramenta; CLI de host `cmd/artexctl` (token somente via `ARTEX_API_TOKEN`) com
  programs/campaigns/tasks/findings/evidence download/export/config/eval, gravação segura
  e atômica (0600, sem symlink/traversal, recusa overwrite sem `--force`) em
  `$ARTEX_BOUNTY_ROOT/<programa>/<campanha>/` (default `/srv/work/bugbounty`).
- **RF3 — Config-as-code:** `GET /api/config/export` e `POST /api/config/import` com bundle
  JSON determinístico `schema_version=1` contendo prompts por agente/modo, templates de
  relatório customizados e skills (arquivos texto). Export exclui segredos/settings/dados de
  campanha e symlinks. Import valida schema, limites, agente/modo/template, placeholders,
  nomes/rotas/tamanhos de skills, `SKILL.md`, carregamento via loader norma; aplica prompts
  versionados (pula idênticos), templates e troca de skills por diretório staging + rename
  com rollback; nunca grava fora de `skillDir`/settings.
- **RF4 — Avaliação local:** suítes built-in `juice-shop` e `dvwa` com casos/ keywords /
  pistas de endpoint; `POST /api/eval/runs` exige `authorize_local=true`, `campaign_id`
  válido e `target_url` opcional apenas loopback (`localhost`/`127.0.0.1`/`::1`, http(s),
  sem credenciais); calcula métricas (casos cobertos/perdidos, findings total/cobertos,
  falsos positivos, verificados, precision/recall/F1) e feedback de submissões
  (total, com feedback, aceitos/pagos, payout, taxa de aceite) persistidos em `eval_runs`;
  `GET /api/eval/suites|runs|runs/{id}`. O harness é offline (não envia tráfego ao alvo).
- **RF5 — pt-BR secundário:** completar tradução pt-BR em `taskDetail`, `agentEditor`,
  `llmPage`, `notifyPage`, `approval` (valores ainda idênticos ao inglês), preservando
  chaves/placeholders/ICU/HTML/símbolos e paridade dos 6 locales (3510 → 3577 chaves com
  namespace `p6Bridge`).
- **RF6 — UI mínima:** painel `P6BridgePanel` em Settings (aba existente) para criar/listar/
  revogar tokens e exibir token uma única vez, exportar/importar config JSON, selecionar
  suíte/campanha/alvo local com confirmação explícita e mostrar métricas da última execução.

## Requisitos não funcionais / segurança
- Nenhum segredo/token em logs, URLs persistidas ou bundle config; token plaintext só na
  resposta de criação.
- Admin JWT continua obrigatório para gestão de tokens/settings; tokens de API não acessam
  `/api/api-tokens`, `/api/settings`, skills/MCP admin, secrets, nem rotas fora do mapa
  explícito (403 fail-closed).
- CLI rejeita slugs inválidos, caminhos com `..`, symlinks em qualquer componente e escrita
  fora do root autorizado; escrita atômica com limite de 64 MiB.
- Migrações aditivas/idempotentes; compatível com P0–P5 e feature flags existentes.
- Sem campanha/tarefa real contra alvos AUVP/terceiros.

## Critérios de aceite
1. Testes de tokens cobrem hash, TTL/expiração, escopos, revogação, auditoria e negação.
2. MCP responde initialize/tools/list/tools/call com autorização por ferramenta; CLI
   grava evidência/export sob o root com proteção contra traversal/symlink/overwrite.
3. Config export/import round-trip determinístico, idempotente em prompts, sem segredos/
   symlinks, com rejeição de schema/traversal/limites.
4. Eval calcula métricas/feedback corretos, rejeita não-loopback/sem autorização, persiste/
   lista execuções.
5. Frontend: tsc, biome 0 erros, vitest 32+ testes, check:i18n 3577/6 locales, build
   estático 32 rotas, guarda CJK 0; pt-BR sem inglês residual evidente nos 5 namespaces.
6. Suítes backend completas verdes em DB fresco; QA independente PASS + reviewer APPROVE;
   deploy incremental em `/opt/artex` com backup/smoke/rollback documentado.
