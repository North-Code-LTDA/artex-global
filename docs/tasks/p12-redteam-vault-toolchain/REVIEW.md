# REVIEW — P12 (QA independente + revisão de código/segurança + deploy)

## Rodada 1 — `2849f8be3a9d` (imagem `sha-2849f8be3a9d`)
- **QA independente:** **PASS** — build/vet; testes `vault/agent/egress/sandbox/mcphttp/redteam/evidence/report/config/db`; focados P12 11/11; suíte completa `./server` em DB limpo **170.146s**; integração rootless real **44.95s** (P12 9e grants/redação e 9f LoopbackPorts/ESTABLISHED); `check-toolchain.sh` OK (locks Python 109/1794 hashes, npm 7, gems 29, SBOM 195 fixture; 21 wrapper tests; 5 pivot tests); frontend tsc/vitest 42/check:i18n 3797/lint/build 32 rotas; imagem 4.459.715.935 B (~4,46 GB), `/app/artex` revision `2849f8be3a9d`, SBOM 694 componentes, pivot 755, smoke de ferramentas.
  - Achados baixos: SBOM `version=dev` (build sem `ARTEX_VERSION`); revoke/delete do vault ignoravam erro de auditoria; `ensurePrivateDir` fazia chmod silencioso em diretório frouxo; SPEC top mencionava `socks+chisel` vs pivot.
- **Reviewer:** **REQUEST_CHANGES** (revisão estática, shell indisponível):
  - **Bloqueante:** `DirectScopeCIDRs` não aplicava `isForbiddenIP` a IPs resolvidos de hosts/domínios do escopo (raw/sessões poderiam liberar loopback/privado/metadados sem escopo explícito).
  - **Bloqueante:** `checkToolchainScope` só resolvia DNS com IP exclusions; wrappers AD/rede server-side podiam contatar hostname in-scope resolvendo para IP proibido.
  - **Bloqueante:** cleanup/stop/expiração/kill switch marcavam `verified` mesmo com falha de cancelamento; `CancelSession` retornava antes de `finalize` (porta liberada com processo vivo).
  - **Importante:** lockdown iptables fazia flush da chain antes de restaurar REJECT (janela fail-open); nmap NSE aceitava categorias/broadcast/brute; revoke/delete sem auditoria fail-closed.
  - **Sugestões:** senha Impacket com `@ : / \`/espaços no target spec; artefatos BloodHound copiando arquivos não-zip/possíveis logs; vault dir sem owner/0700 fail-closed; `network_session_max_active` 64 > 16 LoopbackPorts; `ARTEX_VERSION` no build.

## Rodada 2 — `7c1ed4376176` (imagem `sha-7c1ed4376176`)
- Correções: `DirectScopeCIDRs` rejeita IP proibido resolvido sem IP/CIDR explícito (+ testes loopback/metadados/mixed/exceções); `checkDirectToolchainHost` resolve DNS sempre (3s+`CheckTargetScopeResolved`) em authorize/argv AD/rede e network sessions (+ teste); `handleSessionCancel` aguarda `s.done`/finalize (200/404/410/504), stop/expiração/kill switch mantêm ativo/pending em falha (testes expiração/kill switch/stop), `ListExpiredNetworkSessions` sem mutação prévia, `EmergencyStop` ok antes de closeAll; lockdown com shield `ARTEX_SANDBOX_LOCK` antes do rebuild/resume fail-closed (+ teste de ordem); nmap NSE allowlist host-scoped; audit fail-closed em revoke/delete; senha Impacket sem delimitadores; artefatos `.zip` via openat O_NOFOLLOW/O_EXCL; vault owner/0700/0600 fail-closed sem chmod; `network_session_max_active` bounds 1..16; deploy `--build-arg ARTEX_VERSION=<tag>`.
- **QA delta:** **PASS** — focados P12/P11Raw/P11Toolchain/P8 28.811s; suíte completa `./server` **182.226s** DB limpo `qap12d`; integração rootless **44.53s** (perfil AppArmor mantido carregado); `check-toolchain.sh` OK; imagem `sha-7c1ed4376176` metadata/SBOM `version=sha-...`, 694 componentes, pivot 755, 4,46 GB; observou follow-up concorrente (não commitado à época).
- **Reviewer:** **APPROVE** — todos os 3 bloqueantes/3 importantes e sugestões fechados; 2 sugestões novas: remover NSE `http-xssed` (lookup em terceiros) e reconciliar sessões `starting` órfãs por `RunID`.

## Rodada 3 — `0d05de9217e9` (imagem `sha-0d05de9217e9`)
- Follow-up: removido `http-xssed` da allowlist NSE; reconciliação de linhas `starting` sem `runner_session_id` por `SessionInfo.RunID` (se presente: cancelamento confirmado e close/verify; se ausente: `failed`+audit; falha de cancel mantém retry/pending) + teste (órfão vivo/ausente); docs.
- **QA delta final:** **PASS** — build/vet; focados P12/P11Raw/P11Toolchain/P8 **20.077s**; suíte completa `./server` **138.202s** em DB limpo `qap12e`; `check-toolchain.sh` OK; imagem `sha-0d05de9217e9` (4.459.738.367 B, `/app/artex` `vcs.revision=0d05de9217e9... modified=false`, SBOM `version=sha-0d05de9217e9` 694 componentes, pivot 755); worktree limpo durante todo o QA; sem achados. Integração rootless/frontend não repetidos por inalterados desde `7c1ed43` (integração 44.53s/42.76s).
- **Reviewer delta final:** **APPROVE** — allowlist sem lookup externo e reconciliação de órfãos corretas, sem regressões; nenhum achado bloqueante/importante; residuais aceitos mantidos.

## Deploy incremental — produção `/opt/artex`
- Comando: `./scripts/deploy-prod.sh deploy sha-0d05de9217e9` → **rc=0**.
- Backup/rollback P11: **`/opt/artex/backups/20261226T202605Z`** (previous image
  `ghcr.io/north-code-ltda/artex-global:sha-063fdc52b6b7`); rollback:
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T202605Z`.
  O backup é pré-upgrade (`data.tar.gz` inclui `data/runtime` existente, ainda
  sem o `master.key` P12; a chave nova foi criada no boot P12 — futuros backups
  a incluem; perder a chave exige recriar segredos).
- Smoke: `/api/health`=`sha-0d05de9217e9`; `/` 200; `/api/capabilities`,
  `/api/vault/{status,secrets,audit}`, `/api/eval/ab`, `/api/redteam/attack-catalog`,
  `/api/mcp` 401 sem auth; containers artex+sandbox running na imagem nova;
  postgres/`artex_pgdata` preservados (3 dias, healthy); sandbox
  `security_opt=[no-new-privileges:true,seccomp=unconfined,apparmor=artex-p11-sandbox]`,
  `MaskedPaths=[]`, `ReadonlyPaths=[]`, `/proc/self/attr/current=artex-p11-sandbox
  (enforce)`, PATH sem `/opt/artex-tools/bin`, `artex-pivot`/`playwright-mcp`/
  `artex-bounty-tool` presentes; sockets runner/egress 600, dirs 700; logs
  limpos/self-test rootless OK; `/opt/artex/data/runtime/vault/master.key` 600
  root:root em dir 700; DB: `campaign_enabled=true`,
  `p11_default_capabilities_v1=true`, `prompts_p9_rewrite_v1=true`,
  `agent_prompts=23`, browser MCP `/usr/local/bin/playwright-mcp|["--headless"]|true`,
  6 builtins `web_search=true`, 4 tabelas P12 (`vault_secrets`, `vault_audit`,
  `network_sessions`, `network_session_audit`), `findings=0`, `tasks=0`;
  imagem/SBOM `version=sha-0d05de9217e9`, 694 componentes, tamanho 4.459.738.367 B.
- Nenhuma campanha/tarefa real AUVP/terceiros executada.

## Residuais aceitos (ver SPEC/SUMMARY/SUPPLY_CHAIN)
- Metasploit não empacotado; listeners/reverse shells/C2 externos dependem de
  relay/infra autorizada; `artex-pivot` é helper confiável visível no sandbox
  (egresso continua barrado por iptables/escopo/RoE); PTY/background de agente
  seguem desabilitados; segredo server-side em argv de wrappers AD é root-only/
  efêmero/redigido por valor exato (transformações como base64 não detectadas);
  Impacket rejeita senhas com `@ : / \`/espaços (usar hash/outra credencial);
  artefatos BloodHound apenas `.zip`; chave do vault dependente de backup;
  `ESTABLISHED,RELATED` por UID só para replies de listeners loopback;
  apt transitivo/Playwright sem pin por pacote, Gemfile.lock sem checksums por
  gem, build/validação em amd64; imagem ~4,46 GB.
