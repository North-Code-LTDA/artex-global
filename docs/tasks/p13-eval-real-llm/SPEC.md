# SPEC — P13: Eval real com LLM + auditoria zero-limite + fechamento

## Diretriz atualizada (2026-12-26)
- **Provider/modelo:** manter o perfil ativo OpenCode Go — DeepSeek V4.1 Flash (Max). Não trocar.
- **Custo USD:** `max_cost_usd`/pricing do Campaign ficam VAZIOS (sem teto USD) até o usuário
  fornecer tarifas reais; `max_cost_usd` do ARTEX é guard interno calculado pelo pricing,
  não a cobrança do OpenCode Go. Monitorar consumo real no painel do provider e registrar
  tokens/custo reais quando disponíveis. Token budget é o guard operacional interno.
- **Números iniciais revogados:** 10M tokens totais, US$25, 500k tokens/task e 30min NÃO
  valem mais.
- **Orçamento de calibração P13 (não é limite final):** total até **1.000.000.000 tokens**
  para o eval; sem teto USD; por task/run **100.000.000 tokens e 3h** (deep-dive até
  **50.000.000 tokens / 2h**), configuráveis/override. Se 1B não bastar, PARAR e trazer
  consumo normalizado/resultados para autorização adicional.
- **Estimador/calibração dinâmica de orçamento:** medir/estimar tokens por papel/recurso a
  partir do panorama real P0–P11/P12 (prompts/tool schemas base; rodadas do planner por
  mudança/estagnação; worker por intenção; deep-dive 160/320 turnos; recon; toolchain;
  verifier; reporter/retester; compaction/cache) usando BudgetGuard/llm_usage/telemetria.
  Produzir fórmula + presets generosos por modo/perfil de capacidade (bounty/pentest/redteam
  + deep-dive/recon/toolchain/verify), com estimativa exibida na UI/capabilities. Sem caps
  baixos hardcoded: budget configurável/opcional, avisos/soft/hard só quando operador
  definir; nunca impedir capacidade autorizada por default.
- **Smoke inicial:** 3 tasks completas (Juice Shop, DVWA, WebGoat — 1 seed cada) com todas
  as capacidades ligadas; coletar tokens/tempo por papel/feature e recalibrar antes da
  matriz old/new × seeds × labs.
- **Labs locais isolados aprovados:** Juice Shop v17.1.1, DVWA, WebGoat, Vulhub selecionado
  e lab AD local (Samba/OpenLDAP/Windows eval se viável offline); sem alvo externo/AUVP;
  múltiplas seeds/repetições; arms prompts/skills antigos vs atuais; métricas de achados
  válidos, FP, duplicatas, verificação, tempo, tokens, custo real, cobertura e exploit.
- **Dependência:** P13 só começa após P11/P12 validados. Manter escopo/autorização/RoE/
  auditoria; nenhuma campanha real AUVP.
- **Auditoria zero-limite e fechamento:** checklist de cada feature/ferramenta/limite;
  remover defaults/bloqueios artificiais restantes; limites só de escopo/RoE/auditoria/
  orçamento configurado; documentar o física/legalmente impossível com alternativa;
  corrigir flakes de testes; runbook de pré-voo AUVP (Program/Policy/Campaign/escopo,
  flags, kill switch, rollback, exportação CLI), sem iniciar campanha real.
