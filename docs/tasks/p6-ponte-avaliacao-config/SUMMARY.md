# SUMMARY — P6: Ponte OpenCode/API/MCP/CLI, avaliação local, config-as-code e pt-BR

Status: **concluído, validado (QA independente PASS + reviewer APPROVE) e deployado**
em `/opt/artex` em 2026-12-26 (commit de código `25fe71140586`, imagem
`ghcr.io/north-code-ltda/artex-global:sha-25fe71140586`, backup
`/opt/artex/backups/20261226T040451Z`, anterior `sha-65b2621dfa58`).

## Entregue
- **Tokens de API escopados (`api_tokens`/`api_token_audit`):**
  - `POST /api/api-tokens` (admin JWT) cria token `artex_pat_<base64url 256-bit>`, guarda
    apenas SHA-256 hex + prefixo, TTL obrigatório (default 24h; faixa 60s–30 dias), escopos
    explícitos (`read`, `tasks:write`, `campaigns:write`, `findings:write`, `evidence:read`,
    `export:write`, `config:read`, `config:write`, `eval:read`, `eval:write`); plaintext
    retornado só na criação.
  - `GET /api/api-tokens` lista metadados (sem hash/plaintext); `DELETE /api/api-tokens/{id}`
    revoga (idempotente); `GET /api/api-tokens/{id}/audit` lista eventos (`create`, `use`,
    `denied`, `mcp_denied`, `revoke`). `AuthenticateAPIToken` atualiza `last_used_at`
    atomicamente só para token não revogado e não expirado.
  - `requireAuth` aceita JWT admin ou token de API; PAT (`artex_pat_`) é aceito **somente**
    no header `Authorization: Bearer` (nunca query/cookie); requisições com token passam
    por mapa default-deny `apiTokenScopeForRequest` (403 sem escopo; endpoints admin/
    settings/api-tokens nunca expostos a token de API; o export legado de findings/
    evidências `GET /api/exploration/findings/export` exige `evidence:read`). TTL validado
    em segundos antes da multiplicação; `handleAPITokenAuth` registra auditoria.
- **API/MCP/CLI:**
  - Novas rotas de leitura `GET /api/campaigns/{id}/findings`, `/api/campaigns/{id}/tasks`
    e `/api/programs/{id}/findings`.
  - `POST /api/mcp-server` JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`,
    notificações 202): ferramentas `list_programs`, `get_program`, `list_campaigns`,
    `get_campaign`, `list_tasks`, `get_task`, `list_findings`, `get_finding`,
    `set_finding_status` (findings:write), `get_campaign_export` (evidence:read),
    `get_config_bundle` (config:read), `list_eval_suites` (eval:read), com checagem de
    escopo por ferramenta para tokens de API.
  - CLI `cmd/artexctl` (token apenas em `ARTEX_API_TOKEN`, nunca em argv): `programs`,
    `campaigns`, `tasks`, `findings` (`list`/`get`), `evidence download`,
    `export campaign|finding` (`json|md`), `config export|import`, `eval suites|runs|run`.
    Downloads/exportações gravam de forma atômica (0600, limite 64 MiB) sob
    `$ARTEX_BOUNTY_ROOT/<programa>/<campanha>/` (default `/srv/work/bugbounty`), validando
    slugs, rejeitando `..`/symlinks em qualquer componente e recusando overwrite sem
    `--force`. `config export --file` também é atômico (temp 0600+fsync+link/rename),
    recusa existente sem `--force` e recusa symlink mesmo com `--force`.
- **Config-as-code:** `GET /api/config/export` (JSON determinístico, sem timestamp)
  contendo `schema_version=1`, prompts ativos por agente/modo, templates de relatório
  customizados e skills (arquivos texto regulares; nunca symlinks/segredos/settings/dados
  de campanha). `POST /api/config/import` com decoder estrito, limites e validações
  (agente/modo/template/placeholders; skill name/`SKILL.md`/rotas relativas/tamanho/UTF-8/
  loader norma), aplica prompts via `SavePromptForMode` (pula idênticos), templates e troca
  atômica de skills com staging dentro de `skillDir` + rename e rollback. Quotas:
  bundle até 100 skills/4 MiB e `skillDir` global até 100 skills/16 MiB (validado antes
  de aplicar); export ignora arquivos >256 KiB/não-UTF8/symlink com log e exige `SKILL.md`.
- **Avaliação local:** suítes `juice-shop` e `dvwa` (casos/keywords/endpoint), execução
  `POST /api/eval/runs` exige `authorize_local=true`, campanha existente e alvo opcional
  apenas loopback http(s) sem credenciais; calcula/persiste em `eval_runs`: casos cobertos/
  perdidos, findings total/cobertos, falsos positivos, verificados, precision/recall/F1 e
  feedback de submissões (total, com feedback, aceitos/pagos, payout apenas de
  accepted/paid, taxa de aceite).
  `GET /api/eval/suites`, `/api/eval/runs?campaign_id=`, `/api/eval/runs/{id}`. Harness
  offline: não envia tráfego ao alvo; `target_url` é metadado validado.
- **pt-BR e UI:** tradução pt-BR completa de `taskDetail`, `agentEditor`, `llmPage`,
  `notifyPage` e `approval` (821 strings traduzidas; 28 remanescentes idênticos ao inglês
  são termos técnicos/marcas), mantendo 3510 chaves e paridade/placeholders dos 6 locales.
  Novo namespace `p6Bridge` (3577 chaves/locale) e painel `P6BridgePanel` em System →
  Settings para tokens (criar/copiar uma vez/listar/revogar), config export/import e
  avaliação local (suíte/campanha/alvo/autorização/métricas).
- **Testes:** `server/p6_test.go` (tokens/escopos/revogação/expiração/auditoria/MCP/config/
  eval), `cmd/artexctl/main_test.go` (download/export seguro/CLI/config/eval/traversal/
  symlink), `web/src/i18n/pt-br.test.ts` atualizado.

## Validação local
- `go build ./...` e `go vet ./...` OK.
- Backend em DBs frescos (`artex-p6-pg`): `./db` **ok 158.4s** (após ajustar teste de
  migração legada para remover as novas tabelas P6 antes de simular baseline pré-T1),
  `./evidence` **ok 17.5s**, `./agent` **ok 13.4s**, `./server` **ok 237.3s**, e
  `./config ./report ./notify ./traffic ./egress ./guard ./intercept ./sandbox
  ./cmd/artexctl` todos **ok**.
- `go test ./server -run '^TestP6'` PASS e `go test ./cmd/artexctl` PASS.
- Frontend: `npx tsc --noEmit` OK; `npm run check` 0 erros (warnings/infos
  pré-existentes); `npm run check:i18n` 3577 chaves em 6 locales OK; `vitest` 9 arquivos/
  33 testes PASS (inclui paridade de placeholders/ICU/tags nos 5 namespaces + p6Bridge);
  `npm run build:static` 32 rotas OK; `check-web-cjk.py` 0 Han.
- Rodadas QA/reviewer: QA inicial `c7e0c46` PASS; reviewer `c7e0c46` REQUEST_CHANGES
  (bypass de escopo no export legado, PAT por query/cookie, config export CLI, quotas
  de skills, payout/TTL) → `44d9643` → QA PASS; reviewer `44d9643` REQUEST_CHANGES
  (nome de skill não validado antes de Lstat/WalkDir na quota) → `25fe711` → QA delta
  PASS + reviewer final **APPROVE**. Suíte completa final `./server` **ok 249.5s**
  (`p6v3_server`).

## Deploy incremental (2026-12-26)
- Comando: `./scripts/deploy-prod.sh deploy sha-25fe71140586`.
- Backup: `/opt/artex/backups/20261226T040451Z` (anterior `sha-65b2621dfa58`).
- Rollback: `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T040451Z`.
- Smoke: health=`sha-25fe71140586`; `/` 200; rotas novas/existentes sem auth 401
  (`/api/api-tokens`, `/api/config/export`, `/api/eval/suites`, `/api/campaigns/1/findings`,
  `POST /api/mcp-server`); DB `agent_prompts=12`, `findings=0`, `campaign_enabled=true`,
  tabelas P6 `api_tokens`/`api_token_audit`/`eval_runs` presentes (3); `artex` +
  `artex-sandbox-1` running na imagem nova, sockets 600, caps/rede/tmpfs preservados,
  postgres/`artex_pgdata` não recriados, logs limpos; nenhuma campanha real iniciada.

## Limitações / residuais
- Tokens de API têm escopos funcionais globais (sem vínculo por programa/campanha);
  `read` lê metadados de todos os programas/campanhas (token é credencial de automação
  administrativa escopada, não isolamento multi-tenant). Auditoria sem GC/retenção
  automática. TTL default 24h se omitido, faixa 60s–30 dias.
- MCP é JSON-RPC 2.0 sobre `POST /api/mcp-server` (sem SSE/streaming); `tools/call`
  retorna texto JSON; `set_finding_status` reutiliza a atualização com notificação do DB.
- CLI `artexctl` é binário de host (`go build ./cmd/artexctl`), não embutido na imagem de
  produção; grava somente sob `$ARTEX_BOUNTY_ROOT/<programa>/<campanha>/` (default
  `/srv/work/bugbounty`), recusa symlinks/traversal/overwrite sem `--force` e limita
  downloads a 64 MiB.
- Config-as-code versiona via arquivo JSON exportado para Git (sem commit/push
  automático); import de skills valida/staging/rollback por skill, mas operações de DB
  (prompts/templates) e troca de skills não formam uma transação única (tudo é validado
  antes de aplicar). Export inclui apenas skills texto UTF-8 (arquivos >256 KiB, binários
  e symlinks são excluídos); import exige `SKILL.md` e nome válido.
- Harness de avaliação é offline: compara findings da campanha com casos das suítes
  `juice-shop`/`dvwa` e resume submissões; não sobe containers Juice Shop/DVWA nem envia
  tráfego ao `target_url` (apenas valida e registra URL loopback + autorização explícita).
- pt-BR completo nos 5 namespaces secundários pedidos (termos técnicos/marcas mantidos);
  outros namespaces da UI ainda têm strings idênticas ao inglês (dívida residual de
  localização, fora do escopo deste bloco).
- Nenhuma campanha/tarefa real contra alvos AUVP/terceiros foi iniciada; escopo e
  autorização formais continuam obrigatórios.
