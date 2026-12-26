# REVIEW — P4.1/P1.3: hardening de egresso, broker de tokens e toolchain

## Rodada 1 (`fb487b7`) — REQUEST_CHANGES
- **Alto:** bypass de escopo/exclusões no `dnsx` via `target` com múltiplas linhas
  (`evil.example\nx.in-scope`), aceito pelo authorize/exec e enviado por stdin ao `dnsx`
  rodando no servidor (rede direta).
- **Médios:** TOCTOU de symlink em `prepareWorkDir` (`os.Chmod` por caminho); `umask 0002`
  + `/tmp` compartilhado entre tarefas; comando completo no `/proc/<pid>/cmdline`.
- **Baixos:** remoção de regra iptables ignorada/reciclagem de UID; rollback não subia
  `sandbox` quando o compose restaurado o continha; `loadSandboxRuntimeConfig` só-socket
  sem egress/secure roots; tmpfs sem `noexec`; docs.
- Riscos residuais aceitos na rodada: modos legado/admin test, scanner em profundidade,
  `dnsx` server-side com escopo/rate (após corrigir host), IPv6 best-effort, sidecar
  compartilha kernel sem Docker socket/segredos.

## Rodada 2 (`5e8affe`) — REQUEST_CHANGES
- **Alto:** escape do confinamento do file tool via symlink no componente `WorkingDir`
  (`tasks/<id>/i<n>` renomeado para symlink `/`/`/app/data`; `os.OpenRoot(WorkingDir)`
  segue symlink no nome do diretório).
- **Médios:** validação de host ainda aceitava `:`/`[]`/`_`/portas; `Read`/`Edit` liam
  arquivo inteiro sem limite (OOM).
- **Baixos:** `runTmp` sem sticky + `chmod` por caminho em `writeFileExclusive`/`cmd.sh`;
  `removeRunLocked` só removia uma regra por porta (duplicatas); `/tmp/artex-run-*`
  remanescente de crash/restart; docs.

## Rodada 3 (`7330c24`) — REQUEST_CHANGES
- **Médio:** expansão de `Edit` (`replace_all`/`old_string=""`) sem limite de saída
  (OOM no ARTEX); FIFO no workspace bloqueando `Read`/`Write`/`Edit` em ARTEX.
- **Baixos:** limpeza de grants stale removida do `NewRunner`; FQDN com ponto final em
  URL rejeitado; docs.
- Verificado sem achados adicionais: anchor task/session + `os.Root`, limites de
  entrada 8MiB, `validateHostnameOrIP`, grants, broker/forwarders/revogação.

## Rodada 4 (`252e4e7`) — REQUEST_CHANGES
- **Médio:** FIFO ainda bloqueava via `LS` (`root.Open` bloqueante antes de `IsDir`).
- Verificado sem achados adicionais: Edit bound int64/old vazio, FIFO Read/Write/Edit,
  limpeza de grants no `NewRunner`, FQDN trailing dot normalizado, regressões de
  isolamento.

## Rodada 5/final (`04c4b76`) — APPROVE
- `LS` corrigido para `root.OpenFile(rel, O_RDONLY|O_NONBLOCK)` antes de `f.Stat`/
  `IsDir`/`ReadDir`; teste `LS FIFO` com timeout 2s adicionado.
- Nenhum achado bloqueante; sem regressão de permissões, anchor, limites do Edit,
  grants stale, validação host/FQDN, compose/deploy ou broker.

## Riscos residuais aceitos (finais)
- Confinamento de file tools é por task/sessão (anchor): symlink dentro do anchor para
  outra área da mesma task/sessão é permitido (mesmo GID/workspace); saídas para `/`,
  outra task, `/app/data` e `/proc` bloqueadas por `os.Root` + checagem de âncora/pai.
- `prepareWorkDir` com `WalkDir` por caminho para descendentes: TOCTOU teórico de
  symlink intermediário em corrida da mesma task (componente final protegido por
  `O_NOFOLLOW`+fd).
- Modos legado pentest/chat e `POST /api/tools/custom/test` admin continuam locais por
  design; scanner pré-tool é defesa em profundidade; binários raw ausentes do sidecar e
  egresso proxy-only.
- `dnsx` ativo no servidor confiável com escopo/allowlist/rate fixo (sem contabilização
  por consulta); IPv6 depende da rede interna sem rota (iptables IPv6 best-effort).
- Sidecar compartilha kernel/PID namespace; argv de processos filhos do comando do
  agente ainda é visível via `/proc` a outras tarefas (sem tokens do broker); `/tmp`
  compartilhado com umask 0007; sem `mem_limit`/`cpus` explícitos; pools UID/GID em
  memória (30k/20k por processo).
- Sem campanha real/AUVP; escopo/autorização e gates P4.1/P1.3 atendidos para campanha
  real no que diz respeito a egresso/tokens/toolchain, com os residuais acima.

## Follow-ups test-only (`cf2b2c3`, `65b2621`) — sem alteração de produção
- Código de produção inalterado desde `04c4b76` (aprovado). Ajustes apenas em
  `server/p5_api_test.go`, `server/finding_verifications_test.go` e novo
  `server/test_tmpdir_test.go`: cancelar verificação `queued/running` no `markVerified`
  (evita o dispatcher reivindicar e resetar para `verifying`) e `testTempDir` com retry
  de remoção para workers residuais. Suíte completa do `server` passou (`ok 243.9s`,
  DB fresco `p41v6_server`). Imagem final de produção: `sha-65b2621dfa58` (binário igual
  ao de `04c4b76` exceto a string de versão).

## Fechamento
- QA delta final (`65b2621`/docs `2b000b3`) **PASS**; deploy incremental em
  `/opt/artex` em 2026-12-26 com imagem `sha-65b2621dfa58`, backup
  `/opt/artex/backups/20261226T030914Z`, smoke verde (health, `/`, 401 sem auth,
  `artex-sandbox-1` na rede interna com caps exatas/tmpfs/sockets 600, postgres e
  `artex_pgdata` preservados, logs limpos). Nenhuma campanha real iniciada.
