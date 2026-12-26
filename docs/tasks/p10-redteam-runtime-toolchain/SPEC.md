# SPEC — P10: Red team runtime real, expansão máxima de toolchain e fechamento de resíduos

## Prioridades
1) Resíduos P9: descrições/schema de ferramentas e `tool_call_message` de triggers em pt-BR/EN
   (inclui migração DB legado), prompts persistidos não perderem idioma/regras ao trocar
   output_language, migração `prompts_p9_rewrite_v1` transacional/retry seguro sem sobrescrever
   customizações.
2) Avaliação real local autorizada (Juice Shop/DVWA em loopback + E2E navegador quando
   disponível) comparando prompts/skills antigos vs novos com achados válidos, FP, tempo, tokens,
   custo e cobertura; registrar resultados reais (sintético não substitui).
3) P10/P7.1 redteam runtime real: agentes redteam executam ATT&CK/fases/múltiplos hosts,
   credenciais/vault refs resolvíveis com segurança, pivôs/SOCKS/port forwarding, listeners/
   reverse shells/C2 quando RoE permitir, privesc/lateral/persistence/cleanup, no_touch com DNS
   e IPv4/IPv6, janelas/deconfliction, evidência/relatório, guard/RoE próprios; UI 6 locales.
4) Expansão máxima de toolchain/imagem pinada (web/API/JS/GraphQL/mobile/cloud/AD/rede/recon/
   exploração/pós-exploração, browser/Playwright/MCP, wordlists, nuclei templates, exploitdb/
   metasploit, impacket/netexec/evil-winrm, pivoting, JWT/sqlmap/dalfox/arjun etc.) com wrappers
   JSON/proxy/sandbox; nenhuma ferramenta legítima bloqueada por default.
5) Fechar resíduos P4.1/P8/P9: browser/Playwright/MCP/web_search em bounty roteados proxy/sandbox
   e reabilitados por default com pré-requisito; retirar token toolchain do BashEnv (broker 0600
   por run/intent); no_touch URL host-wide vs path-prefix; margens TTL; knobs/limites; cache
   LoadTaskEgressPolicy; anexos/templates/API token TTL; documentar impossibilidades físicas e
   alternativas.
6) Qualidade: testes locais/isolados (nunca AUVP/terceiros), QA independente + reviewer, deploy
   incremental backup/smoke/rollback, commits/push no fork, docs LOTE_PROGRAM/PROJECT_CONTEXT.
