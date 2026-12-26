# SUMMARY — P12: Redteam runtime pleno + vault/pivôs + toolchain confiável

## 1. Vault criptografado escopado
- Novo pacote `vault/`: AES-256-GCM com nonce 96-bit aleatório e AAD vinculando
  `scope_kind/scope_id/name/version`; chave-mestra de 32 bytes em
  `data/runtime/vault/master.key` (0600/0700, fora do sidecar/agente) ou
  override `ARTEX_VAULT_KEY`; geração atômica no boot; permissões frouxas/
  corrupção falham fechado; parse de refs `vault://name`,
  `vault://<kind>/<id>/<name>` (global/company/program/campaign/task), validação
  de nome/escopo/env key e redação exata.
- DB (`db/schema.sql`, `db/vault.go`): `vault_secrets` (ciphertext/nonce,
  versão, expiração, revoked_at, last_used_at, unique scope/name) e
  `vault_audit` (append-only, nunca plaintext); `TaskVaultScopes` resolve a
  linhagem efetiva task→campaign→program→companies→global.
- API administrativa (`server/vault_api.go`): `GET /api/vault/status`,
  `GET/POST /api/vault/secrets`, `PATCH/DELETE /api/vault/secrets/{id}`,
  `POST /api/vault/secrets/{id}/revoke`, `GET /api/vault/audit`; nenhum endpoint
  retorna valor; PAT default-deny; auditoria de CRUD/rotação/revogação/remoção e
  tentativas de injeção; resolução/decrypt/expiração/revogação/escopo/auditoria
  falham fechado (`server/vault_resolve.go`).
- Injeção efêmera:
  - **Toolchain AD/rede server-side:** `POST /api/toolchain/exec` aceita
    `secrets` (mapa chave→`vault://`, máx. 8) apenas para ações `ad`/`network`;
    resolve no escopo da task, injeta `ARTEX_SECRET_<KEY>` e
    `ARTEX_SECRET_<KEY>_FILE` (0600 no temp dir) e, quando o wrapper exige
    senha/hash em flag, usa o valor apenas no processo filho server-side;
    stdout/stderr são redigidos por valor exato antes do retorno; auditoria de
    cada injeção.
  - **Bash sandbox:** campo opcional `secrets` no schema da ferramenta
    (`agent/sandbox.go`); servidor resolve via vault, grava valores no grant
    `0600` (nunca no corpo RPC), runner injeta `ARTEX_SECRET_<KEY>` apenas no
    env do filho e redige a saída; servidor redige novamente antes de devolver
    ao agente; grant consumido/removido; auditoria.
- UI: `web/src/components/vault-panel.tsx` no Settings (metadados, criar,
  rotacionar, revogar, remover, auditoria; valores write-only/nunca exibidos)
  nos 6 locales; tipos/API client em `web/src/lib/{types,api}.ts`.

## 2. Sessões de rede gerenciadas (pivôs/SOCKS/port-forward/listeners/C2)
- Features/limites: `network_sessions` default ON em pentest/redteam, OFF e
  vedado em bounty; limites configuráveis `network_session_max_active` (8,
  1..16) e `network_session_max_ttl_sec` (3600, 30..7200) em
  `GET/PUT /api/capabilities`, UI e 6 locales.
- Gate: pentest/redteam, `network_sessions` + `raw_sockets` explícitos,
  campanha/escopo/RoE/janela, kill switch inativo, escopo/`no_touch` por host,
  TTL limitado ao máximo do perfil e ao fim da janela, limite de sessões ativas
  por task e porta local única (auto 20000..60000 ou explícita 1024..65535).
- Execução: sessão stdio no runner rootless (P11) com grant `0600`, tokens de
  proxy por run (revogados no stop/expiração/kill switch), `DirectCIDRs`
  derivados do escopo e argv fixo sem shell. Kinds/tools:
  `socks` (pivot), `port_forward` (pivot/socat), `listener` (pivot/socat),
  `reverse_shell`/`c2` (pivot/socat). Novo helper confiável
  `scripts/toolchain/artex-pivot` (instalado em `/usr/local/bin/artex-pivot`):
  SOCKS5 no-auth, port-forward, listener, reverse-shell e C2 com reconnect;
  testes loopback offline em `scripts/toolchain/test_artex_pivot.py`.
- Runner: `SessionStartRequest` ganhou `DirectCIDRs`/`LoopbackPorts`;
  `ExecRequest` ganhou `LoopbackPorts`; iptables owner-match aceita portas
  loopback da própria task e, por UID, `ESTABLISHED,RELATED` para respostas de
  conexões inbound autorizadas (NEW continua restrito); cleanup remove tudo;
  `GET /v1/sessions` + `Client.ListSessions` para reconciliação;
  `Grant.Secrets` validado (≥8/64KiB) e saída redigida no runner.
- Lifecycle/DB/API: `network_sessions` + `network_session_audit`
  (`db/network_sessions.go`, `server/network_sessions.go`):
  `GET/POST /api/tasks/{id}/network-sessions`,
  `POST /api/tasks/{id}/network-sessions/{sid}/stop`,
  `GET /api/tasks/{id}/network-sessions/audit`. Stop/cancel com falha retorna
  502 e mantém a sessão ativa para retry; 404/410 do runner conta como limpo;
  expiração/reconciliação com sessões mortas fecham e verificam cleanup;
  kill switch/emergency stop encerra todas as sessões abertas e revoga tokens.
- Redteam: start cria nó de grafo `pivot` (atributos escalares sem chaves
  sensíveis) e item de cleanup `pending`; encerramento/expiração/kill switch
  marca cleanup `verified` e audita. Ferramentas de agente
  `network_session_start`/`list`/`stop` (`agent/tools_network.go`) disponíveis
  em pentest/redteam com validação de RunInfo/task; runs Bash subsequentes da
  mesma task recebem `LoopbackPorts` das sessões ativas da própria task.

## 3. Wrappers first-class AD/rede/web em JSON
- `server/toolchain_api.go`/`toolchain_exec.go` + novo
  `server/toolchain_ad.go`: ações `network`/`ad` (pentest/redteam +
  `active_tools`; nunca bounty), validação estrita de host/escopo/RoE/janela,
  argv fixo e saída JSON (`ok`, `tool`, `exit_code`, `timed_out`, `stdout`,
  `stderr`, `parsed`, `artifacts`).
- Ferramentas: `nmap` (`-Pn -n -oX -`, portas/top-ports, `-sV`, NSE scripts
  limitados; XML parseado para hosts/portas/serviços JSON), `nxc`/`netexec`
  (protocolos allowlist, usuário/domínio/DC/comando, password/hash refs),
  `impacket` (scripts allowlist secretsdump/psexec/smbexec/wmiexec/atexec/
  dcomexec/lookupsid/GetADUsers/GetUserSPNs/GetNPUsers/findDelegation/
  GetLAPSPassword/getTGT/smbclient; password/hash refs; comando obrigatório em
  scripts exec), `certipy` (find/req com CA/template/refs), `bloodhound`
  (coleta AD; artefatos zip salvos em `artifacts/` da task com SHA-256 e modo
  0640, excluindo arquivos de segredo), `enum4linux`/`enum4linux-ng`.
- `scripts/toolchain/artex-bounty-tool` ganhou subcomandos JSON para essas
  ferramentas com `--password-ref`/`--hash-ref` obrigatoriamente `vault://`
  (nunca senha plaintext); testes Python passaram de 19 para 21.

## 4. Supply chain, SBOM e otimização de imagem
- Detalhes completos em `SUPPLY_CHAIN.md`: `requirements-python.lock.txt` (109
  pacotes/1.794 hashes SHA-256, `--require-hashes`), npm `package-lock.json`
  v3 com integrities SHA-512 e `npm ci --ignore-scripts`, `Gemfile.lock` do
  evil-winrm 4.1 + 29 specs, SBOM CycloneDX 1.5 determinístico
  (`/usr/share/artex/sbom.json`, 693 componentes na imagem), verificador
  `verify_supply_chain.py` no `check-toolchain.sh`.
- Imagem otimizada de **4,93 GB → 4,46 GB (~468 MB / -9,5%)** mantendo todas
  as ferramentas/browsers/locks; smoke de ferramentas e SBOM reproduzível.

## 5. UI, prompts, skills e docs
- Capability panel com `network_sessions`/limites; VaultPanel; prompts
  (`server/toolchain_prompt.go`, `agent/redteam_runtime.go`), skills
  (`skills/ad-network-pentest`, `skills/redteam-attack-opsec`) e docs P11/P12
  atualizados.
- Testes: `vault/vault_test.go`, `sandbox/p12_sandbox_test.go`,
  `server/p12_vault_test.go`, `server/p12_network_sessions_test.go`,
  `server/p12_capabilities_test.go`, `server/p12_toolchain_ad_test.go`,
  `server/p12_sandbox_hook_test.go`, integração rootless P12
  (9e/9f: segredos/redação e LoopbackPorts), wrapper Python + pivot helper;
  frontend i18n (`vault-i18n.test.ts`) e 42 testes vitest.

## Residuais honestos
- Metasploit Framework não empacotado; listeners/reverse shells/C2 externos
  continuam dependendo de relay/infra autorizada do operador (sidecar é rede
  interna sem IP público); `artex-pivot` é utilitário confiável visível no
  sandbox, com egresso ainda barrado por iptables/escopo/RoE.
- Segredo em argv de ferramenta server-side (nxc/impacket/certipy/bloodhound/
  enum4linux) é efêmero e root-only, não vai para agente/log/transcript; saída
  é redigida por valor exato (transformações como base64 não são detectadas).
- Vault depende do backup de `data/runtime/vault/master.key` (incluído nos
  backups de deploy); perda da chave exige recriar segredos.
- PTY interativo/background tasks de agente continuam desabilitados no
  sandbox (P11); `ESTABLISHED,RELATED` por UID é necessário para replies de
  listeners loopback, sem liberar conexões NEW.
- Supply chain: transitivos apt/Playwright dependem do repositório Debian;
  Gemfile.lock sem checksums por gem; hashes Python cobrem todas as
  plataformas mas build real validado em amd64; imagem ~4,46 GB.
- Nenhuma campanha/tarefa real contra AUVP/terceiros foi iniciada.


## Correções pós-revisão
- `DirectScopeCIDRs` fail-closed para IPs proibidos resolvidos de hosts/domínios
  do escopo sem IP/CIDR explícito; `checkDirectToolchainHost` (DNS obrigatório
  com timeout + `CheckTargetScopeResolved`) aplicado aos wrappers AD/rede e
  sessões de rede; testes de rebinding loopback/metadados.
- Cancelamento de sessão no runner agora é síncrono/confirmado (200 só após
  finalize; 404/410 sessão ausente); stop/expiração/kill switch mantêm
  ativo/pending em falha de cancelamento e reconciliam depois; `EmergencyStop`
  bem-sucedido antecede closeAll.
- Lockdown iptables com chain shield `ARTEX_SANDBOX_LOCK` instalada antes do
  flush/rebuild da chain principal (sem janela fail-open); resume remove shield
  e só então destrava.
- Nmap NSE restrito a allowlist host-scoped (sem `http-xssed`/lookups externos);
  reconciliação de sessões órfãs `starting` por `RunID`; revoke/delete do vault propagam
  falha de auditoria; vault valida owner/0700/0600 sem chmod silencioso;
  artefatos BloodHound apenas `.zip` via openat seguro; senha Impacket rejeita
  delimitadores; `network_session_max_active` máximo 16; build de deploy envia
  `ARTEX_VERSION=<tag>` ao SBOM.


## Deploy e fechamento (2026-12-26)
- **Código/imagem:** `0d05de9217e9` → imagem ativa
  `ghcr.io/north-code-ltda/artex-global:sha-0d05de9217e9` (4.459.738.367 B;
  SBOM `version=sha-0d05de9217e9`, 694 componentes).
- **Produção `/opt/artex`:** deploy incremental **rc=0**; backup/rollback P11
  `/opt/artex/backups/20261226T202605Z` (previous `sha-063fdc52b6b7`,
  `./scripts/deploy-prod.sh rollback /opt/artex/backups/20261226T202605Z`).
  Containers artex+sandbox na imagem nova; postgres/`artex_pgdata` preservados;
  health=`sha-0d05de9217e9`; `/` 200; rotas vault/capabilities/eval/redteam/mcp
  401 sem auth; AppArmor `artex-p11-sandbox (enforce)`, seccomp/systempaths,
  sockets 600; `/opt/artex/data/runtime/vault/master.key` 0600 root:root em dir
  0700; DB com 4 tabelas P12, prompts 23, browser MCP e 6 builtins web_search,
  findings/tasks de produção inalterados (0); logs limpos/self-test rootless OK.
- **QA/reviewer finais:** QA delta **PASS** (`0d05de9`: suíte completa `./server`
  138.202s DB limpo, focados 20.077s, check-toolchain OK, imagem/SBOM OK) +
  reviewer **APPROVE** (revisão `7c1ed43` APPROVE + delta final APPROVE);
  detalhes em `REVIEW.md`/`TEST_REPORT.md`.
- **Nenhuma campanha/tarefa real AUVP/terceiros executada.**
