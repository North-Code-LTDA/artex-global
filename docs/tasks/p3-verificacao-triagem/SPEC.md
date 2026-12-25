# P3 — Verificação/triagem independente + carry-over P1.2 (SPEC)

Status: concluído, validado (QA PASS + reviewer APPROVE) e deployado em `/opt/artex` em 2026-12-25 (tag `sha-5dd77df38efa`, backup `20261225T205147Z`); ver `SUMMARY.md`/`TEST_REPORT.md`/`REVIEW.md`. Depende de P0/P1/P1.1/P2.

## Objetivo
Transformar o achado candidato em um finding com verificação independente em contexto limpo, auditável e segura por padrão:
- agente verificador dedicado (`verifier`) reproduz o PoC com o mínimo de requisições em uma **conversa/sessão nova**, recebendo apenas snapshot sanitizado do finding/ativos/constraints/policy e nunca o histórico do agente descobridor;
- todo egresso HTTP(S) do verificador passa pelo **proxy pinado da tarefa** (mesma Company/Policy/campanha/constraints, rate/concorrência, janela, métodos, exclusões, IPs proibidos) e pelo guard determinístico; ferramentas fora do proxy são bloqueadas por default em bounty;
- o verificador checa: `scope_ok`, `reproducible`, `evidence_ok`, `impact_ok`, `severity_ok` (rubrica da Policy), `duplicate_checked` (fingerprint/link P2) e `pii_checked` (PII/segredos, sem persistir valores crus);
- ciclo de vida: candidato → `queued` → `verifying` → `verified` / `needs_evidence` / `rejected` / `duplicate` / `error`; duplicata é vínculo (`duplicate_of_id`), sem apagar findings; histórico imutável de tentativas/decisões;
- somente `verified` torna relatório final (`report_final=true`) e permite `submission-ready` (ledger de submissões continua manual; nenhuma submissão automática; decisão final humana);
- o reporter não roda antes da verificação quando a flag está ativa para finding de campanha; rascunho anterior à verificação fica explicitamente marcado como rascunho na UI/API; após `verified`, o reporter é acionado para o relatório final quando ainda vazio/desatualizado;
- contabilidade: tokens/custo do verificador são reservados/liquidados no orçamento compartilhado da tarefa/campanha via `BudgetGuardProvider`; duração/tempo respeitam o saldo temporal e um teto duro (5 min/8 turnos); chamadas de rede do verificador entram no ledger `tool_usage` (métrica soft de requisições da tarefa/campanha) e no `usage` da verificação;
- idempotência/falha segura: uma linha ativa (`queued/running`) por finding é deduplicada; claim atômico; conclusão/erro/stop terminal é imutável; LLM/agente/ferramenta/proxy indisponível, erro de provider, timeout, cancelamento ou ausência de veredito selam `failed/stopped` e deixam o finding em `error` — **nunca** confirmam automaticamente;
- feature flag `finding_verification_enabled` (default **false**) e dependência de `campaign_enabled` (default false); dispatcher só processa com ambas ativas; desligar durante a execução impede confirmação;
- ações humanas auditadas (`kind=decision`, `agent_key=human`, `usage.manual_decision=true`) para necessidades pontuais, bloqueadas enquanto há verificação ativa e registradas no histórico;
- auditoria exposta na UI mínima obrigatória no detalhe do finding (estado, checks/evidência/justificativa, vínculo de duplicata, PII/segredos, uso e histórico) com ações de solicitar/retentar verificação e decisão manual;
- APIs autenticadas + testes de backend/frontend + i18n nas 5 locales (en/es/ja/ko/zh);
- carry-over **P1.2**: em bounty, ferramentas não roteadas pelo proxy pinado (MCP/browser/Playwright/web_search) são removidas por default das listas de ferramentas, inclusive de listas deferred/globais; existe opt-in diagnóstico (`bounty_nonproxy_tools_enabled`, default false); runs disparados por gatilho para tarefa bounty (reporter/retester/custom) também recebem proxy/guard pinados, RunInfo de bounty e orçamento; browser/Playwright do P4 deverão usar o proxy pinado quando habilitados. Residual de sockets diretos via Bash/scripts permanece documentado e é gate para a primeira campanha real.

## Modelo de dados (aditivo/idempotente)
- `findings.verification_status` (default `unverified`), `verified_at`, `report_final` (default false).
- `finding_verifications`: id, finding_id, task_id, program_id, campaign_id, conversation_id (única), kind (`auto|manual|retry|decision`), status (`queued|running|completed|failed|stopped`), verdict, summary/rationale/evidence sanitizados, checks JSONB, severity_verdict, duplicate_of_id, pii_secrets JSONB, usage JSONB, snapshot JSONB (sanitizado, nunca exposto na API), agent_key, error, timestamps.
- Índice único parcial impedindo duas verificações ativas por finding.
- Trigger em `conversations` antes de DELETE: sela `queued/running` como `stopped` e coloca o finding em `error` (histórico preservado; sem apagar finding).
- `usage` registra tokens, chamadas LLM, tool calls/network tool calls, duração, `budget_accounted` e `manual_decision`.
- Snapshot: finding/ativos/constraints/policy (sem `submission_template`/`test_accounts`); textos livres do finding são sanitizados (redação de segredos/PII) antes de persistir.

## APIs (autenticadas; `campaign_enabled` obrigatório)
- `GET /api/exploration/findings/{id}/verifications` → `{enabled, finding_id, verification_status, verified_at, report_final, report_is_draft, latest, history, verification_checks}`.
- `POST /api/exploration/findings/{id}/verifications` body opcional `{kind:"manual"|"retry"}` (default manual) → 202 criado / 200 reutilizando ativo; 403 se flag desligada; 409 sem vínculo de campanha; 503 agente/ferramenta/LLM indisponível.
- `POST /api/exploration/findings/{id}/verifications/decision` body `{verdict, summary, rationale, severity_verdict?, duplicate_of_id?}` → 200; auditado; 409 se ativo ou duplicata inválida/outro programa.
- Sessões de verificação são system-owned: criação manual de conversa `verifier` e envio de mensagem manual retornam 403 (stop/delete continuam permitidos e selam com segurança).
- Gate de submissão: com a flag de verificação ativa, `ready`/`submitted` no ledger de submissões exigem `verification_status=verified` (409 caso contrário); transições de feedback pós-submissão permanecem permitidas. Nenhuma submissão externa automática.
- Rotas listadas também em `/api/exploration/findings/...`; UI usa `finding.finding_id`.
- Settings: `finding_verification_enabled` e `bounty_nonproxy_tools_enabled` expostas em `/api/settings` (default false).

## Requisitos de UI mínima
- `FindingVerificationPanel` no detalhe do finding: estado atual, badge de rascunho/final no card de relatório, status de verificação no painel lateral, botões Solicitar/Retentar verificação, link para sessão de verificação, checks (7), severidade, vínculo de duplicata, PII/segredos, uso, evidência/justificativa e histórico; formulário de decisão manual auditada (verdict/severidade/dup/summary/rationale).
- Settings: card de ativação de verificação independente + toggle diagnóstico de ferramentas não-proxiadas em bounty com aviso.
- i18n completo nas 5 locales; build estático preservado.

## Critérios de aceite/testes
- Testes unitários/integração com PostgreSQL local e servidores HTTP locais autorizados/isolados (NUNCA alvos AUVP):
  - reproduzível (Bash/curl e WebFetch via proxy pinado, Host/CA, 1 requisição mínima) → verified;
  - não reproduzível/intermitente → needs_evidence/rejected, nunca verified;
  - fora do escopo/exclusão bloqueado pelo guard antes de atingir o servidor;
  - duplicata via veredito e via decisão manual cria vínculo sem apagar;
  - PII/segredos detectados, redigidos em snapshot/atividades/verification record e marcados em `pii_secrets`;
  - contabilidade: tokens/custo debitados de task/campaign, tool_usage/observed_requests_approx, usage da verificação, teto de turnos/tempo;
  - falhas: LLM indisponível, erro de provider, ausência de veredito, cancelamento com veredito staged, restart/recovery, conversa deletada — sempre estado seguro sem confirmar;
  - feature flag default off/on gating, idempotência/deduplicação de requests ativos, APIs de decisão e gate de submission-ready;
  - reporter adiado antes de verified e acionado após verified com contexto; rascunho marcado;
  - P1.2: filtro default de MCP/browser/web_search em bounty, opt-in diagnóstico, deferred names filtrados, triggers bounty sem merge entre tarefas e runs triggered com proxy/guard;
  - frontend vitest/i18n/tsc/biome/build:static verdes;
  - QA independente + reviewer antes do deploy incremental (backup/smoke/rollback).

## Limitações/riscos residuais registrados
- Sockets diretos/scripts em Bash que ignoram `HTTP(S)_PROXY` (ex.: Python `socket` puro) continuam cobertos apenas pelo parser pré-tool determinístico; é residual do P1.1/P1.2 e **gate obrigatório antes da primeira campanha real** (documentado em `LOTE_PROGRAM.md`).
- MCP/browser/Playwright e web_search ficam desabilitados em bounty por default; o opt-in diagnóstico (`bounty_nonproxy_tools_enabled`) não deve ser usado em campanha real. O browser/Playwright do P4 deverá ser implementado sobre o proxy pinado antes de ser habilitado em bounty.
- A redação de PII/segredos é por padrões (regex) para emails, CPF, cartão, telefone, chaves/tokens/headers comuns; revisão humana continua recomendada antes de compartilhar relatórios/evidências. Auditoria de interceptação existente pode reter contexto cru quando regras de interceptação disparam, como nos demais agentes.
- O verificador usa a mesma conta de SO do container (residual de filesystem/shell já conhecido da plataforma).
- O snapshot inclui evidência/rascunho existentes já redigidos; se o finding original não tinha evidência suficiente, o esperado é `needs_evidence`.
- O orçamento de tempo usa o relógio da tarefa/campanha e um timeout adicional de execução; quando a tarefa já está terminal, o `BudgetGuardProvider` nega novas chamadas LLM (falha segura), ficando a decisão manual auditada como caminho humano.
