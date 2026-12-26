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
