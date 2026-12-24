# P1 — Guard determinístico de RoE/escopo/rate limit (SPEC)

Status: em execução no Lote 1 (fallback manual autorizado). Escopo: tarefas `bounty`
com `task_campaign_state` (pentest/redteam preservam comportamento atual).

## Requisitos
- **RF-P1-01 Escopo positivo:** allowlist derivada da Company do Program
  (`company_scope`: domínios com subdomínios, IPs, CIDRs) + ativos da Company (host/IP),
  sem lista positiva duplicada na Policy.
- **RF-P1-02 Exclusões:** alvos que casem `policy_snapshot.exclusions` são sempre negados
  (root_domain/subdomain/wildcard/url/ip/cidr/other).
- **RF-P1-03 IPs perigosos:** loopback/private/link-local/multicast/unspecified e
  metadata (169.254.169.254) negados por padrão, salvo se explicitamente cobertos pelo
  escopo positivo (IP/CIDR da Company). Resolução DNS com timeout: todos os IPs
  resolvidos precisam ser permitidos; se algum for proibido/fora do escopo, nega.
- **RF-P1-04 Métodos HTTP:** `allowed_methods` (nil = não especificado; [] = nenhum; lista
  = allowlist) aplicado a alvos HTTP extraídos de WebFetch e comandos curl/wget (`-X`).
- **RF-P1-05 Janela:** `window` (IANA timezone, start_at/end_at RFC3339, days_of_week,
  daily_start/daily_end HH:MM) bloqueia fora da janela.
- **RF-P1-06 Rate limit/concorrência:** regras `rate_limits` (global/host/path_prefix;
  rps, rpm, max_concurrent) aplicadas por tarefa+host no guard (token bucket/janela
  deslizante + semáforo em memória); bloqueio com motivo e auditoria.
- **RF-P1-07 Ferramentas cobertas:** hooks `PreToolUse` para `WebFetch/web_fetch`, `Bash`,
  `shell_open`, `shell_send`, `mcp__*` e ferramentas custom HTTP relevantes. Extrai URLs,
  hostnames e IPs de JSON/string; para Bash/shell extrai URLs, alvos após curl/wget/nc/
  ssh/nmap etc. Bloqueia bypass conhecido (desabilitar proxy via `--noproxy`, `unset
  HTTP_PROXY/HTTPS_PROXY/ALL_PROXY`, `NO_PROXY=*`, `env -u` de proxy) em bounty.
  Comandos de rede sem alvo determinável são negados (fail-closed) em bounty, exceto
  binários locais/ferramentas sem egresso.
- **RF-P1-08 Kill switch:** setting `egress_kill_switch` (default false) bloqueia todo
  egresso de tarefas bounty imediatamente; `egress_guard_enabled` (default true) permite
  desligar o guard para diagnóstico; ambos expostos em `GET/PUT /api/settings`.
- **RF-P1-09 Auditoria:** toda decisão deny/allow do guard (escopo/rate/window/method/
  private/kill switch) registrada no audit do Guard (`/api/audit` por tarefa) e em log
  estruturado sem segredos.
- **RF-P1-10 Compatibilidade:** pentest/redteam e sessões sem task bounty não são
  afetados. Tarefa bounty sem escopo positivo configurado → fail-closed (nega egresso)
  com motivo claro. Erros de lookup/parse → fail-closed em bounty.

## Fora do escopo/P1.1
- Gateway de rede/namespace por tarefa (iptables/roteamento) e proxy com identidade por
  requisição; medição real de requisições HTTP no proxy (P1 tem rate limit por chamada de
  ferramenta; gateway fica registrado como evolução).
- Redirecionamentos HTTP dentro do cliente (o guard valida o alvo inicial e comandos;
  proteção de redirect fica no proxy/gateway futuro).

## Critérios de aceite
- Testes unitários de scope/exclusions/private/DNS/window/methods/rate/concurrency e
  extração de alvos/bypass.
- Testes de integração do callback do Server com DB (campanha bounty com company scope e
  exclusions; pentest ignorado; kill switch; sem escopo nega; audit preenchido).
- `go build/vet/test` sem DB + DB + QA/reviewer verdes; deploy incremental com backup,
  smoke e rollback documentado.
