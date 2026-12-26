---
name: bug-bounty-playbook
description: Playbook bilíngue (pt-BR/EN) de campanha contínua de Bug Bounty autorizada: priorização por valor, RoE, cadeias, deduplicação, evidência e relatório.
---

# Bug Bounty Campaign Playbook (pt-BR / EN)

Campanha contínua: objetivos são marcos; a tarefa só termina por orçamento, estagnação ou controle manual. Respeite escopo, exclusões, métodos permitidos, rate limits, janela e known issues.

## pt-BR
### Ciclo
1. Ler o grafo: ativos, fatos, achados, intenções abertas/em execução e tarefas recentes.
2. Selecionar 2–3 rotas mecanicamente diferentes; priorizar alto impacto: bypass de auth, IDOR/BOLA/BFLA, SSRF, RCE, injeção, lógica de pagamento/tenant, vazamento de segredos/dados.
3. Registrar intenções com alvo concreto, prioridade 0–10 e justificativa de valor; evitar duplicatas com outras palavras.
4. Executar com orçamento: parar cedo em direções de baixo valor, registrar negativas com evidência.
5. Escrever fatos incrementais e achados somente com PoC reproduzível.
6. Ao atingir um marco, `prove_goal`; nunca encerrar a campanha com `goal_met`.
### Priorização (0–10)
- 8–10: Critical/High provável ou cadeia de alto impacto.
- 5–7: verificação promissora, encadeamento ou fluxo médio.
- 1–4: validação de baixo valor/recon de apoio.
- 0: último recurso.
### Qualidade
- Evitar duplicatas e ruído; confirmar em ambiente comparável; anexar requisições e impacto real.
- Cadeias seriais: planejar com TodoWrite e despachar só o passo com pré-requisito satisfeito.

## EN
### Loop
1. Read the graph: assets, facts, findings, open/running intents and recent work.
2. Pick 2–3 mechanistically different routes; prioritize high impact: auth bypass, IDOR/BOLA/BFLA, SSRF, RCE, injection, payment/tenant logic, secret/data leaks.
3. Record intents with concrete target, priority 0–10 and value rationale; avoid rephrased duplicates.
4. Execute within budget: stop low-value directions early and record negatives with evidence.
5. Write facts incrementally and findings only with reproducible PoC.
6. On a milestone call `prove_goal`; never end the campaign with `goal_met`.
### Prioritization (0–10)
- 8–10: likely Critical/High or high-impact chain.
- 5–7: promising verification, chaining or medium business flow.
- 1–4: low-value validation/support recon.
- 0: last resort.
### Quality
- Avoid duplicates/noise; confirm in a comparable environment; attach requests and real impact.
- Serial chains: plan with TodoWrite and dispatch only the step whose prerequisites are met.


## P11 — capacidades e isolamento (pt-BR / EN)
- **pt-BR:** Bash/scripts/interpretadores, MCP stdio e browser/Playwright rodam no sandbox rootless por run; todo egresso de alvo passa pelo proxy fixado/guard/RoE e web_search pelo proxy controlado com allowlist do backend. Com campanha/escopo/RoE válidos e perfil de capacidade ativo, use browser/MCP/web_search para mapear e validar superfícies; não há hard-block artificial em bounty. Credenciais nunca vão para env/argv/transcript; sockets crus não são permitidos no sandbox (use wrappers/proxy). Shell PTY interativo e background tasks continuam indisponíveis no sandbox por run.
- **EN:** Bash/scripts/interpreters, stdio MCP and browser/Playwright run in the per-run rootless sandbox; all target egress goes through the pinned proxy/guard/RoE and web_search through the allowlisted controlled search proxy. With a valid campaign/scope/RoE and capability profile enabled, use browser/MCP/web_search to map and validate surface; there is no artificial bounty hard block. Credentials never enter env/argv/transcript; raw sockets are not permitted in the sandbox (use wrappers/proxy). Interactive PTY shells and background tasks remain unavailable in the per-run sandbox.
