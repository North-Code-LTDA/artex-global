# P13 — Runbook de pré-voo AUVP (NÃO iniciar campanha real)

Objetivo: checklist operacional antes da primeira campanha real AUVP. **Nenhuma campanha,
tarefa ou tráfego real contra alvo externo/AUVP foi iniciado pelo P13.** O escopo/autorização
formais permanecem gate obrigatório em `/srv/work/bugbounty/<programa>/<campanha>/` e a
aprovação é humana. Este runbook apenas prepara/verifica a instância.

## 0. Segurança da execução
- Nunca colar/gravar segredos em prompts, tickets, logs ou comandos com eco. Tokens de API
  (`artex_pat_...`) são lidos apenas de `ARTEX_API_TOKEN` por `artexctl` (nunca argv).
- Senha admin do ARTEX e chave do provider nunca aparecem no transcript; para testes de
  conexão use `POST /api/llm/test` com `profile_id` (a chave fica no servidor).
- Produção atual: `/opt/artex`, imagem `ghcr.io/north-code-ltda/artex-global sha-0d05de9217e9`
  (atualizar após deploy P13), postgres/`artex_pgdata` preservados, Tailscale `:8443 ->
  127.0.0.1:49374` intocado. Backup pré-deploy em `/opt/artex/backups/<ts>`; rollback:
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/<ts>`.
- Provider fixo ativo: **OpenCode Go — DeepSeek V4.1 Flash (Max)** com
  `session_header_key=x-opencode-session`; não trocar de modelo/provider sem decisão do
  usuário. `max_cost_usd`/pricing da Campaign ficam vazios (sem teto USD); monitorar o
  painel do provider.

## 1. Autorização/escopo (gate externo — obrigatório antes de qualquer alvo AUVP)
1. Confirmar autorização formal do programa/campanha em
   `/srv/work/bugbounty/<programa>/<campanha>/` (regras, escopo, exclusões, janela, contatos).
2. Não iniciar tarefa/campanha real até que todos os itens deste runbook estejam ✅.
3. Para o primeiro teste, usar somente labs locais isolados (Juice Shop/DVWA/WebGoat/Vulhub
   selecionado/AD local); nenhum alvo externo.

## 2. Instância e saúde
```bash
curl -fsS http://127.0.0.1:8787/api/health
docker ps --format '{{.Names}} {{.Image}} {{.Status}}'
# artex-artex-1 + artex-sandbox-1 saudáveis; postgres/artex_pgdata preservados
curl -fsS http://127.0.0.1:8787/api/capabilities   # (autenticado) perfil + budget_estimates
```
- Conferir versão/imagem ativa, logs recentes sem panic/fatal, sockets 0600 em
  `/opt/artex/run/sandbox/` e perfil AppArmor `artex-p11-sandbox` carregado no sandbox.
- Conferir `/api/budget/estimates` responde 200 com `calibration_preset` (1B/100M/3h,
  referência deep-dive 50M/2h com tempo configurável, `max_cost_usd=0`, `pricing_required=false`).

## 3. Flags de settings (`PUT /api/settings`, admin JWT)
Checklist mínimo:
- `campaign_enabled=true` (gate mestre de campanhas/programas/políticas).
- Capacidades default-ON (sem override restritivo): `deep_dive_enabled`,
  `recon_ingest_enabled`, `bounty_toolchain_enabled`, `bounty_active_tools_enabled`,
  `finding_verification_enabled`, `web_search_enabled`.
- `egress_guard_enabled=true`, `egress_kill_switch=false` (validar kill switch antes de
  campanha real; ver §6).
- `task_concurrency_enabled=false` (ou limite explícito ≥ tasks planejadas), `workers`
  conforme carga planejada (default 3; mais workers = mais paralelismo/consumo).
- `output_language=pt-BR` (ou idioma desejado); `traffic_capture` conforme necessidade.
- `task_timeout_seconds` padrão é 0 (sem timeout); tasks de campanha usam budget de
  campanha/tarefa.

## 4. Capabilities (`GET/PUT /api/capabilities`)
- Conferir `features`: `deep_dive`, `recon_ingest`, `toolchain`, `active_tools`,
  `finding_verification`, `non_proxy_tools`, `web_search`, `mcp_tools` = true nos 3 modos.
- `raw_sockets`: false em bounty (proxy-only por RoE); em pentest/redteam só habilitar se
  o RoE permitir sockets diretos e com escopo explícito. `network_sessions`: ON em
  pentest/redteam requer raw_sockets opt-in; OFF em bounty.
- `interactive_shell`/`background_tasks`: OFF (sem caminho no sandbox rootless; alternativa
  documentada em `AUDIT_ZERO_LIMIT.md`).
- Limites: revisar `deep_dive_max_duration_sec`/`turns`, `toolchain_*`,
  `sandbox_max_timeout_sec`, `network_session_*`, `redteam_*`; valores são configuráveis e
  não há cap baixo hardcoded.
- `budget_estimates`: usar estimativa por modo/papel para dimensionar budgets (sem cap USD).

## 5. Provider/LLM (sem imprimir segredo)
- Confirmar profile ativo (id/name/model/base_url) via `GET /api/llm/profiles`; o perfil de
  produção é `OpenCode Go — DeepSeek V4.1 Flash (Max)`, modelo `deepseek-v4.1-flash`,
  `session_header_key=x-opencode-session`, `max_tokens=65536`, streaming on.
- Testar conexão: `POST /api/llm/test` com `{"profile_id": <id>}` (o servidor completa
  provider/model/base_url/proxy/thinking/reasoning/streaming/session_header_key/chave a
  partir do perfil armazenado; campos explícitos no corpo sobrescrevem; nunca enviar
  segredo no corpo). Resultado esperado: `ok` com resposta curta. Alternativamente enviar
  o payload completo como a UI (`provider`, `model`, `base_url`, `profile_id`, etc.).
- Confirmar `llm_pool_enabled`/failover conforme desejado; chamadas são metradas em
  `llm_usage` (tokens por papel/task) e visíveis em `/api/tokens/usage`.

## 6. Kill switch e contenção
1. Antes de qualquer campanha real, testar o kill switch em instância/lab local:
   - `PUT /api/settings {"egress_kill_switch": true}`.
   - Verificar sandbox lockdown/iptables sticky (P11/P12), que egresso/proxy/toolchain/
     MCP/browser/web_search/network sessions ficam bloqueados e execuções ativas param
     (respostas/erros `kill switch is active`).
   - `PUT /api/settings {"egress_kill_switch": false}` e confirmar recuperação do proxy/
     sandbox (se o runner ficou em lockdown sticky, reiniciar somente o sidecar via
     compose/deploy incremental, sem tocar postgres/volumes).
2. Pausar/parar tasks: `POST /api/tasks/control/batch {"task_ids":[...], "action":"pause"}`
   (retomar com `action:"resume"`); campanhas com budget estourado/stagnação param via
   CampaignEvaluator; conferir `GET /api/tasks/{id}/campaign-state` (`stop_reason`,
   `history`, `usage`).
3. Verificar que `GET /api/budget/estimates` e `GET /api/capabilities` refletem overrides
   de limites/features e que cada alteração gera auditoria (`capability_audit`).

## 7. Program/Policy/Campaign (UI ou API)
1. Criar/reutilizar **Company** com escopo positivo (domínios/IPs/CIDRs autorizados) e
   exclusões; conferir atribuição de ativos.
2. Criar **Program** vinculado à Company e **Policy** com:
   - `exclusions` (root_domain/subdomain/wildcard/url/ip/cidr), janela (`window.timezone` +
     `start_at/end_at`/dias/horário), `rate_limits` (global/host/path_prefix; req/s,
     req/min, max_concurrent), `allowed_methods` (ou `null` = não especificado), `known_issues`,
     `test_accounts` (sem senhas/segredos), `severity_rubric`, `submission_template`.
3. Criar **Campaign** ativa:
   - `budget`: para AUVP, definir budget de tokens/tempo conforme autorização; **não**
     preencher `max_cost_usd`/pricing sem tarifas reais do provider; tudo zero = ilimitado
     (não recomendado sem budget autorizado);
   - `default_task_budget`: caps por task (ex.: tokens/tempo definidos pelo operador);
   - `default_stagnation`: habilitar com janela adequada se quiser parada por estagnação.
4. Conferir `GET /api/campaigns/{id}/usage` e `GET /api/budget/estimates`.

## 8. Tasks (somente após 1–7 aprovados)
- Criar tasks em `engagement_mode=bounty` vinculadas à Campaign (ou pentest/redteam com
  escopo/RoE próprio) com descrição/alvo explícitos, `seed_first_intent` conforme estratégia;
  conferir Company scope/site criado pelo `seed` e `GET /api/tasks/{id}/campaign-state`.
- Monitorar tokens em `GET /api/tokens/usage` / `llm_usage` e consumo/provider; se atingir o
  envelope de calibração (1B total / 100M task / 3h; referência deep-dive 50M/2h com teto
  de tempo configurado em `deep_dive_default_duration_sec`/`deep_dive_max_duration_sec`),
  **parar** e pedir autorização ao usuário com consumo/resultados normalizados.
- Verificar pipeline: findings no `GET /api/campaigns/{id}/findings`, verificação
  independente (`finding_verifications`), evidência/bundles, relatórios.

## 9. Exportação CLI (`artexctl`, host)
```bash
# `artexctl` é o CLI Go do host (ex.: go run ./cmd/artexctl ou binário instalado).
# criar API token com escopos `read` + `evidence:read` (+ `config:read` para config export)
# na UI/API e exportar sem echo/histórico; use tokens separados por finalidade se preferir:
read -rs ARTEX_API_TOKEN && export ARTEX_API_TOKEN
export ARTEX_URL=http://127.0.0.1:8787
# (opcional) export ARTEX_BOUNTY_ROOT=/srv/work/bugbounty
artexctl programs list
artexctl campaigns list --program <program_id>
artexctl findings list --campaign <campaign_id>
artexctl export campaign --id <campaign_id> --program <program_slug> --campaign <campaign_slug> --format json
artexctl evidence download --finding <finding_id> --bundle <version> --program <program_slug> --campaign <campaign_slug>
artexctl config export --file /tmp/artex-config.json
unset ARTEX_API_TOKEN
```
- Escopos do API token por comando: `programs/campaigns/findings list|get` → `read`;
  `export campaign|finding` e `evidence download` → `read` + `evidence:read`;
  `config export|import` → `config:read`/`config:write`; `eval suites|runs|run` →
  `eval:read`/`eval:write`; mutações de tasks/redteam → `tasks:write`/`redteam:write`.
- Downloads são atômicos `0600` sob `ARTEX_BOUNTY_ROOT/<programa>/<campanha>/` (64 MiB,
  anti-traversal/symlink); nunca sobrescreve sem `--force`.
- Exportações/relatórios exigem revisão humana antes de submeter (PII/segredos redigidos,
  findings apenas `verified` para relatório final).

## 10. Rollback/fechamento e sinais de aprovação
- Deploy/rollback: `cd /opt/artex && ./scripts/deploy-prod.sh rollback <backup_dir>` restaura
  compose/.env/imagem anterior e sobe artex/sandbox sem tocar postgres; verificar
  `/api/health`, `/api/capabilities`, logs e sockets.
- Critérios de GO para campanha real: todos os itens acima ✅; escopo/autorização externos
  registrados; kill switch testado; provider testado sem vazamento de segredo; budgets
  definidos monitorados; nenhuma pendência de QA/reviewer P13; aprovação humana explícita.
- Status P13: **pré-voo apenas — nenhuma campanha real AUVP iniciada.**
