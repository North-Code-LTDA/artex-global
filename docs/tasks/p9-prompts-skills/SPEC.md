# SPEC — P9: Reescrita total de prompts, diretrizes e skills

## Filosofia
Potência máxima dentro do escopo/RoE autorizado: prompts completos, específicos por modo e
papel, sem viés CTF/flag, sem herança chinesa/genérica, sem proibições artificiais; únicos
limites são escopo/autorização/RoE e proteção do host/segredos. Editáveis/versionados no
DB, UI de edição/preview/reset para modos/papéis; skills amplas em pt-BR/EN; eval/A-B
local registrando achados válidos/tempo/tokens/falsos positivos; UI 6 locales dos perfis P8.

## Requisitos
- RF1 prompts code-owned pt-BR/EN para goals, planner, worker, mainagent, verifier,
  reporter, retester, hunter/deep-dive, redteam, auto, pentest, chat/bounty e wrap-up/
  compaction; metodologias/catálogos amplos (web/API/JS/GraphQL/mobile/cloud/rede/AD,
  auth/JWT/OAuth/IDOR/BOLA/BFLA/lógica/race/cache/injeções/SSRF/upload/deserialização/
  smuggling/traversal, exploração/bypass/privesc/pivoting/pós-exploração/C2/OPSEC conforme
  modo), sem diretivas "não teste X" genéricas.
- RF2 prompts continuam editáveis/versionados no DB por agente e modo (pentest/bounty/
  redteam), reset para default, preview; UI de edição/preview cobre todos os papéis/modos.
- RF3 skills reescritas/expandidas em pt-BR/EN (api-recon, playwright-cli, scopesentry +
  acervo web/API/bug bounty/pentest/redteam), descrições de ferramentas e wrap-up.
- RF4 eval/A-B local (harness local isolado/sintético ou labs locais autorizados se
  disponíveis) com métricas comparativas prompts antigos vs novos; documentar limites
  físicos (sem imagens Juice Shop/DVWA locais) e alternativa reproduzível.
- RF5 UI 6 locales para perfis/controles de capacidade P8 (GET/PUT /api/capabilities),
  e i18n pt-BR/EN das novas telas.
- RF6 testes/QA/reviewer/deploy incremental com backup/smoke/rollback; sem campanha real.
