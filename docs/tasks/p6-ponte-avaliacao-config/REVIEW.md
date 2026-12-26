# REVIEW — P6: Ponte OpenCode/API/MCP/CLI, avaliação local, config-as-code e pt-BR

## Rodada 1 (`c7e0c46`) — REQUEST_CHANGES
- **Alto:** bypass de escopo — token `read` acessava `GET /api/exploration/findings/export`
  (que gera ZIP/relatórios com evidências); deveria exigir `evidence:read`.
- **Médios:** PAT (`artex_pat_`) aceito via `?token=`/cookie herdados de `extractToken`
  (risco de vazamento em logs/URLs); `artexctl config export --file` sobrescrevia sem
  `--force`, não atômico e com TOCTOU de symlink; skills sem quota global e export
  falhando 500 em arquivo >256KiB/não-UTF8 (divergindo da doc de exclusão).
- **Baixos:** `total_payout` do eval somava `amount` de submissões não aceitas; docs/
  testes i18n pendentes; teste de placeholders/ICU/tags ausente.

## Rodada 2 (`44d9643`) — REQUEST_CHANGES
- **Médio:** o pré-cálculo de quota de skills em `importConfigAsCode` fazia
  `Lstat`/`WalkDir(filepath.Join(skillDir, sk.Name))` antes de validar `validSkillName`,
  permitindo caminho fora de `skillDir` (ex.: `../../etc`) com token `config:write`.
- Demais achados da rodada 1 confirmados resolvidos: export legado → `evidence:read`;
  PAT só por `Authorization: Bearer`; `writeFileAtomic` com `--force`/symlink/0600;
  quotas 100/16 MiB + bundle 100/4 MiB + skip robusto; payout accepted/paid; TTL em
  segundos; teste vitest de placeholders/ICU/tags.

## Rodada 3/final (`25fe711`) — APPROVE
- Nome/duplicidade e contenção `filepath.Rel(skillDir, live)` validados antes de
  qualquer `Lstat`/`WalkDir`; quota só checada quando há skills no bundle; teste com
  `../../etc`, `/etc`, `..`, `a/b` → 400.
- QA independente: `c7e0c46` PASS, delta `44d9643` PASS, delta final `25fe711` PASS;
  reviewer final APPROVE. Suíte completa `./server` ok 249.5s no commit final de código
  (`p6v3_server`); `db` ok 158.4s, `evidence` 17.5s, `agent` 13.4s, demais pacotes ok,
  frontend 33 testes/6 locales/32 rotas/0 Han.
- Deploy em `/opt/artex` em 2026-12-26: tag `sha-25fe71140586`, backup
  `/opt/artex/backups/20261226T040451Z`, smoke verde (health, 401 sem auth, tabelas P6,
  sandbox ativo, logs limpos). Nenhuma campanha real iniciada.

## Riscos residuais aceitos
- Escopos de API são globais (sem vínculo por programa/campanha); `read` vê metadados de
  todos os recursos, tokens não são multi-tenant; auditoria sem GC/retenção automática.
- Config-as-code não é transação única entre DB (prompts/templates) e filesystem
  (skills), embora tudo seja validado antes de aplicar; export de skills ignora arquivos
  >256 KiB/não-UTF8/symlink com log e respeita quotas; import aplica prompts versionados
  (pula idênticos).
- MCP é JSON-RPC 2.0 sobre `POST /api/mcp-server` sem SSE/streaming; ferramentas
  `initialize`/`tools/list` acessíveis a qualquer token válido (metadados), `tools/call`
  checa escopo por ferramenta.
- CLI `artexctl` é binário de host fora da imagem; `config export --file` mantém apenas
  TOCTOU local se o diretório pai for trocado por outro processo local (destino/symlink
  diretos protegidos por `writeFileAtomic`/Link/Rename).
- Harness de avaliação é offline: não sobe Juice Shop/DVWA nem envia tráfego ao
  `target_url` (apenas valida loopback/autorização e calcula métricas/feedback sobre
  findings/submissões persistidos).
- pt-BR completo nos 5 namespaces secundários exigidos (termos técnicos/marcas mantidos);
  outros namespaces da UI ainda têm strings idênticas ao inglês; teste vitest cobre
  placeholders simples/`{{}}`/tags HTML (não expressões ICU `plural/select`).
- Nenhuma campanha/tarefa real contra alvos AUVP/terceiros foi iniciada.
