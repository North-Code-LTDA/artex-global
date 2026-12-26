# P13 — Notas de calibração dinâmica de orçamento (pendente de implementação)
- Fórmula/presets a construir após P11/P12, usando telemetria real (BudgetGuard/
  llm_usage por papel/feature, tokens de prompts/schemas, planner por mudança/estagnação,
  worker por intenção, deep-dive 160/320 turnos, recon/toolchain/verifier/reporter/retester,
  compaction/cache).
- Exibir estimativa em capabilities/UI (6 locales), sem hard caps baixos; operador define
  avisos/soft/hard; default não pode bloquear capacidade autorizada.
- Calibração inicial P13: total 1B tokens, sem USD cap; 100M/3h por task/run; deep-dive
  50M/2h; smoke de 3 tasks completas (Juice Shop, DVWA, WebGoat) antes da matriz.
- Provider ativo: OpenCode Go — DeepSeek V4.1 Flash (Max). Sem trocar; monitorar painel do
  provider para consumo real.
