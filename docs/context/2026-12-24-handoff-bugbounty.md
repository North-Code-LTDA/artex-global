# Handoff — bug bounty / red team (2026-12-24)

Resumo do contexto recebido do chat de bug bounty para iniciar o desenvolvimento no
workspace `/srv/work/dev/artex`. Sem segredos.

## Estado do repositório
- Fork público criado: `https://github.com/North-Code-LTDA/artex-global` (a partir de
  `jiwoochris/artex-global`, AGPL-3.0).
- Clone em `/srv/work/dev/artex` com `origin` = fork e `upstream` = `jiwoochris/artex-global`.
- Autorizações do usuário: trabalhar em `/srv/work/dev/artex`; usar branches + commits +
  push no fork; sem PR para o upstream sem pedido explícito.
- Produção existente em `/opt/artex` não deve ser alterada.

## Diagnóstico do código já levantado
- ARTEX v0.3.15-global.1: Go + Next.js embutido + PostgreSQL; multiagentes (goals,
  planner, worker x3, mainagent, reporter, retester, auto, pentest); grafo duplo (ativos
  global + exploração por tarefa); prompts editáveis no DB; perfil LLM por agente e por
  tarefa; skills em `/opt/artex/skills`; MCP cliente; proxy de captura 8788.
- Tarefa termina quando todas as metas são provadas (lógica CTF/pentest); falta modo
  campanha contínua de bug bounty com orçamento/estagnação e modo red team.
- Regras de asset allow/block só são checadas em `insert_assets` e âncoras de intenção;
  Bash/curl/WebFetch não têm allowlist determinística de escopo/rate limit no egresso;
  bloqueio de comandos é por regex/juiz.
- Não há entidade Programa/Campanha com política, memória persistente entre tarefas
  (além do grafo de ativos), fingerprint/dedup de findings, ledger de submissões, nem
  verificação independente antes do relatório.
- Relatório agregado do backend (`report/report.go`) tem strings fixas em coreano;
  pt-BR não é idioma suportado (en/ko/zh/es/ja).
- Sem API token/MCP server para o OpenCode controlar o ARTEX; sem exportação automática
  para `/srv/work/bugbounty/<programa>/<campanha>/`.

## Roadmap acordado (alto nível)
- **Fase 0:** intake, `PROJECT_CONTEXT.md`, mapa do repo, baseline de build/testes,
  benchmark local e SPEC/PLAN via pipeline dev.
- **Fase 1 (fundação):**
  1. modos bounty/redteam/pentest + objetivos contínuos/orçamento/estagnação;
  2. guard determinístico de RoE/escopo/rate limit/egresso com auditoria e kill switch;
  3. Programa/Campanha + política + memória persistente + fingerprint/dedup + ledger de
     submissões;
  4. verificador/triagem independente e ciclo de vida de finding.
- **Fase 2:** deep-dive hunter + ingestão de recon + toolchain/imagem customizada;
  evidência/relatórios/templates de submissão/exportação/pt-BR; API/MCP para OpenCode +
  config-as-code + avaliação/feedback.
- **Fase 3:** camada red team (ATT&CK, fases, credenciais/pivôs, deconfliction, OPSEC,
  relatório) e calibração de prompts/skills via benchmark.

## Verificação nesta intake (2026-12-24)
- Confirmado no código: idiomas suportados `en/ko/zh/es/ja` (`config/config.go`),
  strings fixas em coreano em `report/report.go` e `report/findings.go`, guard sem RoE
  determinístico (`guard/guard.go`), encerramento por metas (`server/engine.go`),
  ausência de rotas de API token/MCP server e de tabelas de campanha/submissão no schema.
- Ambiente dev: Node 22.24.0, npm 10.9.9, Docker 29.10.2 ativo; **Go e psql ausentes do
  PATH** — baseline de build/testes precisará de contêiner Go 1.26 ou instalação
  autorizada.
