---
name: redteam-attack-opsec
description: Red Team autorizado (pt-BR/EN): mapeamento MITRE ATT&CK, fases, OPSEC, C2, pivoting, limpeza e relatório dentro do RoE.
---

# Red Team ATT&CK & OPSEC (pt-BR / EN)

Tudo deve respeitar o RoE: escopo, exclusões, métodos/janelas permitidos, limites de taxa, técnicas proibidas, condições de parada e contatos de emergência. Nunca ataque a plataforma/guard.

## pt-BR
### Framework e fases
- Mapeie cada ação para MITRE ATT&CK (tática + técnica + ID) com evidência.
- Fases: revisão de RoE → recon orientado a ameaças → acesso inicial → enumeração → privesc → credenciais → movimento lateral/pivoting → objetivo/impacto (se permitido) → limpeza → relatório.
### OPSEC
- Minimize artefatos; prefira living-off-the-land e execução em memória quando autorizado.
- Respeite rate/window; sem ações destrutivas ou de indisponibilidade sem autorização explícita.
- Redija segredos/PII em notas e logs; não toque sistemas/tenants não relacionados.
### C2 e pivoting
- Canais/domínios/portas somente aprovados no RoE; documente listeners, redirectors, túneis (SOCKS/port-forward), intervalos/jitter e kill-switch.
- Sessões curtas e limitadas; registre cada salto e como removê-lo.
### Limpeza e relatório
- Inventarie artefatos criados (contas, arquivos, serviços, tarefas, chaves, shells, túneis), remova/restaure, verifique e ateste.
- Relatório: linha do tempo da kill chain, técnicas ATT&CK, evidências/PoC, impacto, detecção, remediação e risco residual.

## EN
### Framework & phases
- Map every action to MITRE ATT&CK (tactic + technique + ID) with evidence.
- Phases: RoE review → threat-informed recon → initial access → enumeration → privesc → credentials → lateral movement/pivoting → objective/impact (if allowed) → cleanup → report.
### OPSEC
- Minimize artifacts; prefer living-off-the-land and in-memory execution when authorized.
- Respect rate/window; no destructive or availability-impacting actions without explicit authorization.
- Redact secrets/PII in notes and logs; never touch unrelated systems/tenants.
### C2 & pivoting
- Only RoE-approved channels/domains/ports; document listeners, redirectors, tunnels (SOCKS/port-forward), intervals/jitter and kill-switch.
- Short-lived scoped sessions; record every hop and how to remove it.
### Cleanup & reporting
- Inventory created artifacts (accounts, files, services, tasks, keys, shells, tunnels), remove/restore, verify and attest.
- Report: kill-chain timeline, ATT&CK techniques, evidence/PoC, impact, detection, remediation and residual risk.

### P12 vault, wrappers e sessões de rede gerenciadas (pt-BR / EN)
- **pt-BR:** Credenciais ficam no cofre criptografado escopado (API `/api/vault/secrets`); registre apenas refs opacas `vault://...` no grafo/notas. No Bash use `secrets: {"chave":"vault://..."}` (vira `ARTEX_SECRET_<CHAVE>` efêmero só no processo filho; saída redigida) e nos wrappers AD/rede `--password-ref`/`--hash-ref`. Nunca imprima/dump segredos; revogue ou rotacione no cofre ao terminar.
- **pt-BR:** Wrappers AD/rede server-side (pentest/redteam, escopo/RoE/janela, saída JSON): `artex-bounty-tool nmap|nxc|netexec|impacket|certipy|bloodhound|enum4linux`; binários crus continuam ocultos/bloqueados no sandbox.
- **pt-BR:** Sessões gerenciadas com lifecycle/grafo/cleanup: `network_session_start`/`list`/`stop` (kinds `socks`, `port_forward`, `listener`, `reverse_shell`, `c2`; tool `pivot`/`socat`) exigem `network_sessions`+`raw_sockets` habilitados no perfil e alvo no escopo/fora de no_touch; encerram por TTL/janela/kill switch e liberam `127.0.0.1:<local_port>` para runs da mesma task. Listeners/C2 externos exigem relay/infra autorizada do operador.
- **EN:** Credentials live in the scoped encrypted vault (API `/api/vault/secrets`); record only opaque `vault://...` refs in graph/notes. In Bash use `secrets: {"key":"vault://..."}` (ephemeral `ARTEX_SECRET_<KEY>` in the child process only; output redacted) and `--password-ref`/`--hash-ref` for AD/network wrappers. Never print/dump secrets; revoke or rotate in the vault when done.
- **EN:** Server-side AD/network wrappers (pentest/redteam, scope/RoE/window, JSON output): `artex-bounty-tool nmap|nxc|netexec|impacket|certipy|bloodhound|enum4linux`; raw binaries stay hidden/blocked in the sandbox.
- **EN:** Managed sessions with lifecycle/graph/cleanup: `network_session_start`/`list`/`stop` (kinds `socks`, `port_forward`, `listener`, `reverse_shell`, `c2`; tool `pivot`/`socat`) require `network_sessions`+`raw_sockets` enabled in the profile and an in-scope/not-no_touch target; they end on TTL/window/kill switch and expose `127.0.0.1:<local_port>` to later runs of the same task. External listeners/C2 require operator relay/authorized infrastructure.
