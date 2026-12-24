# P1 — PLAN técnico (guard determinístico)

## Arquitetura
1. `egress/` (novo pacote puro, sem dependência de server):
   - `Policy` construída a partir do snapshot da Policy + regras `company_scope` +
     ativos da Company; `Decision{Allowed, Reason, Rule}`.
   - `Evaluate(target, method, now, hostKey)` com allowlist/exclusions/private/DNS
     resolver injetável/janela/métodos/rate/concurrency (limiter por task+host).
   - `Inspect(toolName, input)` extrai alvos HTTP/hosts/IPs/métodos e detecta bypass de
     proxy em Bash/shell; retorna `[]Target` ou `Violation`.
   - Rate limiter stateful por instância de guard (mapa taskID→host→janela/semáforo com
     mutex; limpeza lazy).
2. `server/egress_guard.go`:
   - Provider DB `loadEgressPolicy(taskID)` lê `task_campaign_state.policy_snapshot`,
     `campaigns/programs/company_id`, `company_scope`, ativos da company.
   - `Server` mantém cache curto/limpo por tarefa (ou lê por chamada com cache TTL curto) e
     expõe `checkEgress(ctx, toolName, input)`; usa `agent.RunInfoFrom(ctx)` para taskID.
   - Settings `egress_guard_enabled` (default true) e `egress_kill_switch` (default false).
3. `guard/guard.go`:
   - Adicionar `SetEgressCheck(fn func(ctx, tool string, input []byte) (bool, string))`;
     em `preToolUse`, para qualquer tool (inclui MCP), antes do intercept, executar check
     quando fn != nil; em deny registrar AuditEntry{Action:"block", Reason, Command} e
     retornar `g.block(...)` com mensagem de governança. Allow continua registrado.
   - Wiring: `Server` injeta `egressCheck` em `task.Guard` (manager cria Guard; ponto de
     criação em `manager.taskFromPG`/New — usar callback global do server ou setter no
     manager; evitar import cycle: guard não importa agent/server).
4. Extração:
   - JSON: campos `url`, `uri`, `endpoint`, `host`, `target`, `domain`, `command`, `text`,
     `query` (strings/arrays), mais varredura regex de URLs `https?://...`.
   - Shell: regex URLs; tokens após `curl/wget/nc/ncat/socat/ssh/scp/nmap/dig/host/ping`;
     detectar bypass (`--noproxy`, `NO_PROXY=`, `unset` de PROXY, `env -u ...PROXY`);
     métodos curl/wget (`-X`, `--request`, `--method`; default GET).
   - Ferramentas sem alvo e sem bypass: WebFetch exige URL; Bash sem alvo de rede segue
     permitido (comandos locais); ferramentas de rede reconhecidas sem alvo → deny
     fail-closed em bounty. MCP: JSON varrido; se nada extraído, permite (não é
     necessariamente rede); `mcp__` sem alvo não é bloqueado para não quebrar ferramentas
     locais, documentado.
5. Testes e validação: `egress/*_test.go` (unitários), `guard/egress_*_test.go`,
   `server/egress_guard_test.go` (integração DB), regressão pentest; frontend sem mudanças
   obrigatórias (settings API apenas; UI toggle opcional se simples).
6. Rollout: deploy incremental em `/opt/artex` após QA/reviewer; backup, tag imutável
   `sha-<12>`, smoke, rollback. Guard atua somente em bounty; `egress_guard_enabled`
   default true é seguro para tarefas novas e não altera pentest.
