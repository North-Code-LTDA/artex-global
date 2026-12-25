# Programação de lotes — execução autônoma aprovada (2026-12-24)

## Lotes (≤3 épicos por lote, em ordem)
- **Lote 1 — Núcleo Bug Bounty:** P0 → P1 → P2 (aprovado no gate, condicionado aos 9
  ajustes já incorporados em SPEC/PLAN/deploy-pipeline v2).
- **Lote 2 — Caça e conversão:** P3 → P4 → P5.
- **Lote 3 — Ecossistema:** P6 → P7 (se P6 for grande, separar avaliação/métricas antes
  de P7 e registrar o ajuste de ordem aqui).

## Regras de execução
- Sem gate entre épicos do lote; só parar em blocker técnico sem solução segura, decisão
  de produto irreversível, risco a dados/segurança ou conflito com diretriz.
- Um épico por vez: branch/commits por épico, testes unitários/integração, QA independente
  + review. Não avançar com teste/QA/review vermelhos; até 3 ciclos de correção.
- Deploy incremental direto em `/opt/artex` ao final de cada épico validado: backup
  (`pg_dump` + `data/` + tag anterior), imagem do fork com tag imutável `sha-<12>`,
  migrações aditivas/idempotentes, feature flags default off, restart só do necessário,
  smoke (`/api/health`, login/UI, fluxo afetado), rollback documentado. Falha de
  deploy/smoke → reverter e parar o lote avisando o usuário.
- Antes do primeiro deploy do Lote 1: neutralizar selfupdate/upstream, origin de
  `/opt/artex` e compose de produção para a imagem do fork com tag imutável.
- **Exceção registrada (2026-12-24):** o `agy-run` atingiu cota (`RESOURCE_EXHAUSTED`)
  durante T9; o usuário autorizou fallback de implementação manual direta no workspace
  `/srv/work/dev/artex`, mantendo SPEC/PLAN, branch, commits por tarefa, testes
  unitários/integração, QA independente + reviewer, backup/migração/smoke/rollback no
  deploy e registro em docs. Quando a cota voltar, reavaliar o uso do `agy-run` para os
  épicos maiores; se a implementação direta for mais produtiva, registrar a decisão.
- Ao final de cada épico: atualizar `docs/` e resumir (mudanças, arquivos, testes/resultado,
  tag/imagem em produção, como testar na UI, limitações/riscos). Ao final do lote: resumo
  consolidado.
- Preservar compatibilidade, mudanças modulares, sem segredos em arquivos versionados.
- Não tocar Tailscale `:8443 -> 127.0.0.1:49374`; não remover `artex_pgdata`.

## Estado de execução
- [x] P0 — Fundação de campanha (P0a backend/API/engine/prompts + P0b UI) + deploy — concluído em 2026-12-24 (tag `sha-754124a488a4`; ver `docs/tasks/p0-fundacao-campanha/SUMMARY.md`)
- [x] P1 — Guard determinístico de RoE/escopo/rate limit + deploy — concluído em 2026-12-24 (tag `sha-5be30a35e852`; ver `docs/tasks/p1-guard-deterministico/SUMMARY.md`)
- [x] P2 — Memória de Programa + fingerprint/dedup + ledger de submissões + deploy — concluído em 2026-12-24/25 (tag final `sha-d033df133615`, backup `20261224T235618Z`; commits `328f8d8`, `475462a`, `4b32012`, `d033df1`; QA independente PASS e reviewer APPROVE; ver `docs/tasks/p2-memoria-dedup-submissoes/SUMMARY.md`)
- [x] P1.1 — Fechamento do guard (IP pinado via proxy dedicado + redirects fora do escopo, flake `server -race`, status/toggles/status do guard) — concluído e deployado em 2026-12-25 (tag `sha-211169ceb0c1`, backup `20261225T172114Z`; commits `e5d1947`, `f051cb4`, `2cd9c86`, `211169c`; QA independente PASS, reviewer APPROVE; ver `docs/tasks/p1-1-fechamento-guard/SUMMARY.md`). 
- **Nota de barreira:** com P1.1 em produção, o proxy pinado é a barreira para clientes HTTP(S) suportados (Bash/shell/WebFetch via proxy) com validação de escopo/exclusões/IPs proibidos/método/janela/rate/redirects; sockets diretos/MCP/browser fora do proxy seguem sob parser pré-tool (ver limitações na SPEC/SUMMARY). Ainda assim, nenhuma campanha/tarefa real contra alvos AUVP deve iniciar até escopo/autorização serem registrados em `/srv/work/bugbounty/`.
- [ ] P3 — Verificação/triagem independente (próximo épico do Lote 2): agente verificador reproduz PoC em contexto limpo, checa escopo/evidência/impacto/severidade/duplicata; ciclo candidate→verified/false_positive etc; relatório final só após verificação; feedback alimenta prompts/skills/avaliação.
- **Lote 1 concluído (2026-12-24/25):** resumo consolidado em `docs/tasks/LOTE1_SUMMARY.md`; imagem ativa `ghcr.io/north-code-ltda/artex-global:sha-d033df133615`; backup `20261224T235618Z`. P1.1 (Lote 2) pode iniciar.
- **Incidente de processo (QA):** a primeira QA independente da rodada 2 do P2 rodou >1h20 em suítes completas no commit antigo `475462a`; sessão foi interrompida, container/processo limpos e uma QA fresca, independente e com timebox de 25 min validou `d033df1` em ~15 min (PASS). Regra operacional: QA sempre com escopo focado no delta, `timeout` explícito e limite de 20–30 min; se estourar, parar e reportar diagnóstico.
