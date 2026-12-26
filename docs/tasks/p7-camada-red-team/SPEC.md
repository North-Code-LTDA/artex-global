# SPEC — P7: Camada Red Team

## Objetivo
Tornar o modo `redteam` funcional no ARTEX (reaproveitando P0–P6 sem enfraquecer gates):
plano de engajamento com fases ordenadas, mapeamento ATT&CK, RoE/no-touch/deconfliction/
janela, OPSEC, orçamento, grafo de credenciais/pivôs/loot (sem segredo bruto), limpeza
obrigatória antes da conclusão, relatório e UI mínima na tarefa.

## Requisitos funcionais
- **RF1 — Modo redteam:** `engagement_mode=redteam` já aceito na criação de task;
  UI de criação de tarefa passa a habilitar a opção; painel red team aparece no detalhe
  da task somente para tasks redteam; endpoints exigem task existente e modo `redteam`.
- **RF2 — Plano/fases:** `redteam_plans` por task com fase ordenada
  `recon → initial_access → pivot → objective` (transição só avança; nunca retrocede),
  status `active|paused|completed|stopped`, objetivos, deconfliction único (case-insensitive
  entre planos), RoE (no_touch, janela RFC3339 início/fim, timezone IANA, notas), OPSEC
  (`low|medium|high`, evidence_redaction, cleanup_required, notas) e orçamento
  (`max_actions`, `max_techniques`, `max_findings`).
- **RF3 — ATT&CK:** catálogo embutido de técnicas (`Txxxx`/`Txxxx.yyy`) com tática/fase
  default; técnica desconhecida bem formada exige tática explícita; fase deve corresponder
  à tática; técnicas persistidas em `redteam_techniques` com alvo/notas/status
  (`planned|executed|detected|failed|rolled_back`) e vínculo opcional a finding da task.
- **RF4 — No-touch/RoE:** alvos de técnica (URL/host/IP/CIDR) são checados contra
  `roe.no_touch` (CIDR, IP exato, domínio/subdomínio/curinga `*.dominio`); match rejeita 400.
- **RF5 — Grafo:** `redteam_graph_nodes` (`credential|pivot|loot|target|identity`,
  label, parent_id, confidence, secret_ref opaco, attributes) com prevenção de ciclo e
  parent da mesma task; credencial exige `secret_ref` no formato de referência opaca
  (sem espaços); atributos com chaves sensíveis (password/secret/token/cookie/auth/
  api_key/private_key/credential/session) são rejeitados; segredos brutos nunca são
  aceitos/armazenados.
- **RF6 — Limpeza/conclusão/orçamento:** `redteam_cleanup_items` (`pending|done|verified`);
  conclusão (`status=completed`) exige fase `objective`; com `cleanup_required=true`,
  técnicas existentes exigem ao menos um item de limpeza e todos precisam estar
  `verified`; orçamento máximo é checado em criação/atualização de técnicas e redução
  de plano abaixo do uso retorna 409.
- **RF7 — Relatório:** `GET /api/tasks/{id}/redteam/report?format=json|md` retorna
  sumário estruturado (fase, deconfliction, uso/orçamento, OPSEC/RoE, contagens por
  tática/status, cleanup_ready) e Markdown com objetivos, tabela de técnicas, grafo,
  limpeza e total de findings.
- **RF8 — API tokens:** novo escopo mínimo `redteam:write`; GET do plano/catálogo/relatório
  exige `read`; mutações em `/api/tasks/{id}/redteam*` exigem `redteam:write`.
- **RF9 — UI mínima:** `RedTeamPanel` no detalhe da task redteam: edição do plano/RoE/
  OPSEC/orçamento, inclusão/remoção/status de técnicas, grafo (pai/confiança/secret_ref),
  limpeza, download do relatório Markdown; opção Red Team habilitada na criação de task.

## Critérios de aceite
1. Testes unitários `redteam` (no-touch, ATT&CK, fases, grafo, limpeza, orçamento,
   relatório) e teste de API `server/p7_test.go` (plano, deconfliction duplicada, fase
   reversa, técnicas/budget/no-touch/tática-fase, grafo/segredo bruto/ciclo, cleanup gate,
   relatório, escopos de token) passam.
2. Migração aditiva/idempotente; teste de baseline legado cobre as novas tabelas; nenhuma
   regressão P0–P6 (suítes completas verdes).
3. Frontend: tsc/biome 0 erros, vitest, check:i18n (6 locales), build estático, CJK 0.
4. QA independente PASS + reviewer APPROVE; deploy incremental em `/opt/artex` com
   backup/smoke/rollback documentados; sem campanha real/AUVP iniciada.
