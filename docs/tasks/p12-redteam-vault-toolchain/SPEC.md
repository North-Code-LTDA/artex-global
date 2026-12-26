# SPEC — P12: Redteam runtime pleno + vault/pivôs + toolchain confiável

## Objetivo
Fechar o runtime red team/pentest com: (1) cofre criptografado escopado com chave
fora do agente e injeção efêmera/auditada/revogável; (2) sessões de rede
gerenciadas (SOCKS/port forwarding/listeners/reverse shell/C2) com lifecycle,
escopo/RoE/janela, grafo/cleanup e kill switch; (3) wrappers first-class
server-side para ferramentas AD/rede/web com JSON e integração; (4) supply chain
com locks/hashes/SBOM e otimização da imagem sem perder ferramentas. Manter a
fronteira de autorização/escopo/RoE/auditoria e proteção do host/segredos; nunca
expor segredo bruto ao agente/transcript/logs; nenhuma campanha/tarefa real.

## Requisitos funcionais

### 1. Vault criptografado escopado
- AES-256-GCM em repouso (nonce aleatório 96-bit; AAD vincula `scope_kind`,
  `scope_id`, `name` e `version`, impedindo troca/realocação de ciphertext).
- Chave-mestra de 32 bytes fora do sandbox/agente: arquivo `0600` em diretório
  `0700` (`<dataDir>/runtime/vault/master.key`, não montado no sidecar) ou
  override explícito `ARTEX_VAULT_KEY` (hex/base64 de 32 bytes). Geração atômica
  no boot; permissões frouxas/corrupção falham fechado (vault indisponível).
- Escopos: `global`, `company:<id>`, `program:<id>`, `campaign:<id>`,
  `task:<id>`. Nome normalizado (`[a-z0-9][a-z0-9._-]{0,63}`), único por escopo;
  metadados (`kind`, `description`, `metadata` JSON <=4 KiB), `version`,
  `expires_at`, `revoked_at`. Valor nunca é retornado por nenhuma API depois de
  gravado (somente escrita/rotação/revogação/remoção e metadados/auditoria).
- Resolução de `secret_ref`: `vault://<name>` (busca escopos efetivos da task:
  task → campaign → program → company → global) e
  `vault://<kind>/<id>/<name>` (explícito; escopo precisa pertencer à linhagem
  efetiva da task). Outros esquemas (`secret://`, `ref://`, ...) permanecem
  referências opacas externas e não são resolvidos pelo cofre. Revogado/expirado/
  escopo divergente/valor ausente falham fechado.
- Auditoria `vault_audit` (append-only): create/update/rotate/revoke/delete,
  `resolve`/`inject` ok/negado, com task/ator/ação/resultado/detalhe sanitizado
  (nunca plaintext). Falha ao gravar auditoria em resolução falha fechado.
- APIs administrativas autenticadas: `GET/POST /api/vault/secrets`,
  `PATCH/DELETE /api/vault/secrets/{id}`, `POST /api/vault/secrets/{id}/revoke`,
  `GET /api/vault/audit`, `GET /api/vault/status` (nunca expõe chave/valor).
  API tokens PAT continuam default-deny para rotas administrativas do vault.
- Injeção efêmera:
  - **Toolchain server-side** (`POST /api/toolchain/exec`): campo `secrets`
    (mapa `chave → secret_ref`, chaves `[a-z][a-z0-9_]{0,31}`, máx. 8) resolvido
    no servidor e injetado apenas no processo filho (env `ARTEX_SECRET_<CHAVE>`
    e/ou placeholder server-side em argv quando o wrapper exige); saída/stdout/
    stderr são redigidos (valor exato → `[REDACTED]`) antes de voltar ao agente;
    auditoria por injeção. Segredo nunca é logado/persistido no transcript.
  - **Sandbox Bash** (`agent.SandboxExecRequest`): campo opcional `secrets`
    (mapa `chave → vault://...`) no input da ferramenta Bash; servidor resolve
    no escopo da task, grava no grant `0600` (consumido/removido pelo runner) e o
    runner injeta somente no env do processo filho (`ARTEX_SECRET_<CHAVE>`);
    runner e servidor redigem os valores da saída retornada; auditoria.
    Nomes de env restritos; nenhum segredo em argv do agente/transcript.
- Revogação/expiração: efeito imediato para novas resoluções/injeções; sessões
  já iniciadas com segredo injetado são efêmeras e terminam no TTL/timeout.

### 2. Sessões de rede gerenciadas (pivôs/SOCKS/port forwarding/listeners/reverse shell/C2)
- Nova capability/feature `network_sessions` (ON default em pentest/redteam
  quando há campanha/escopo/RoE; OFF em bounty, configurável/override) e
  limites `network_session_max_active` (default 8, bounds 1..16, alinhado ao
  teto de 16 portas loopback por run) e `network_session_max_ttl_sec`
  (default 3600, bounds 30..7200), expostos em
  `GET/PUT /api/capabilities` e UI 6 locales.
- Exige também `raw_sockets` explicitamente habilitado no modo/task (para
  egresso direto ao alvo), tarefa em `pentest`/`redteam`, política/escopo
  existente, janela RoE válida, kill switch inativo e `sandbox` configurado.
  Alvos validados server-side (host DNS/IP + porta 1..65535) contra escopo/
  exclusões/no_touch; hosts fora do escopo ou regras `no_touch` negam.
- Sessões rodam como sessão stdio do runner rootless (mesmo isolamento P11) com
  grant `0600` por run, TTL limitado ao `window_end` e ao máximo configurado,
  `DirectCIDRs` derivados do escopo (`DirectScopeCIDRs`) e portas loopback
  próprias. Kinds/tools estruturados (argv fixo, sem shell):
  - `socks` + `pivot`: helper `artex-pivot socks --listen 127.0.0.1:<local>`
    (SOCKS5 no-auth; egress limitado aos `DirectCIDRs` do escopo/RoE).
  - `port_forward` + `socat`: `socat TCP-LISTEN:<local>,bind=127.0.0.1,... TCP:<target>:<port>`.
  - `listener` + `socat`: listener loopback (mantido vivo para sessões locais do
    mesmo task).
  - `reverse_shell`/`c2` + `socat`: canal outbound estruturado ao alvo autorizado
    (`TCP:<target>:<port> EXEC:/bin/sh,pty,stderr`), explicitamente registrado
    como técnica/cleanup; somente pentest/redteam com raw_sockets+RoE.
  - Sem payloads embutidos/arbitrários; sem listener público (sidecar é rede
    interna; callbacks externos exigem relay do operador — residual documentado).
- Lifecycle em DB `network_sessions` + `network_session_audit`: `starting/
  active/closed/expired/failed`; endpoints
  `GET/POST /api/tasks/{id}/network-sessions`,
  `POST /api/tasks/{id}/network-sessions/{sid}/stop`,
  `GET /api/tasks/{id}/network-sessions/audit`.
- Integração redteam: ao iniciar em task redteam, cria nó de grafo `pivot`
  (atributos escalares sem segredo) e item de cleanup `pending`; ao encerrar/
  expirar/emergency stop, cancela a sessão no runner e marca o cleanup
  `verified` (best-effort com auditoria); kill switch/emergency stop encerra
  todas as sessões ativas e marca cleanup/estado. Listagem reconcilia com o
  runner (sessões mortas→closed) e nunca expõe segredos.
- Uso pelo agente: ferramentas `network_session_start`, `network_session_list`,
  `network_session_stop` (pentest/redteam, validação server-side; falham
  fechado sem hook/em bounty) e portas loopback das sessões ativas liberadas
  por task nos runs Bash subsequentes (`AllowedLoopbackPorts` no iptables
  owner-match; nunca entre tasks). Prompt/skills documentam uso e limites.

### 3. Wrappers first-class AD/rede/web (JSON/integração)
- Novos wrappers server-side estruturados (argv fixo validado, sem shell,
  modo pentest/redteam + `active_tools`, escopo/exclusões/no_touch/janela,
  timeout/output bounds, `secrets` do vault):
  - `nmap` (TCP/portas/serviço/scripts NSE limitados; saída XML parseada para
    JSON com hosts/portas/serviços).
  - `nxc`/`netexec` (protocolos allowlist smb/ldap/winrm/mssql/ssh/ftp/rdp/wmi/
    nfs/vnc; usuário/domínio/target/DC; password/hash refs; comando opcional).
  - `impacket` (scripts allowlist: secretsdump, psexec, smbexec, wmiexec,
    atexec, dcomexec, lookupsid, GetADUsers, GetUserSPNs, GetNPUsers,
    findDelegation, GetLAPSPassword, getTGT; target/user/domain/hash refs/DC/
    comando opcional).
  - `certipy` (ações find/req/ca com parâmetros estruturados e refs).
  - `bloodhound`/`bloodhound-python` (coleta AD; domínio/usuário/ref/DC/coleção;
    artefatos gerados gravados de forma segura no workspace da task com
    metadados/hash, sem vazar segredo).
  - `enum4linux-ng` (alvo/usuário/refs) e `socat`/`chisel` via sessões de rede
    (acima); `proxychains4` disponível no sandbox para usar SOCKS local das
    sessões gerenciadas (porta loopback liberada por task).
- Resposta JSON única (`ok`, `tool`, `exit_code`, `timed_out`, `stdout`,
  `stderr`, `parsed`), redação de segredos e limites de saída. Wrapper CLI
  `artex-bounty-tool` ganha subcomandos para essas ferramentas (JSON) e
  continua sendo o caminho estruturado no sandbox; binários crus continuam
  ocultos/bloqueados. Metasploit não é empacotado (sem pacote Debian
  pinado/checksum viável; documentado como residual com alternativa de
  operador/infra autorizada).

### 4. Supply chain confiável + SBOM + otimização de imagem
- Lockfiles verificáveis para Python (hashes SHA-256 de wheels/sdists via
  `requirements-python.lock.txt` + `--require-hashes`), npm (`package-lock.json`
  com integrities + `npm ci --ignore-scripts`) e Ruby gems (`Gemfile.lock`
  gerado/pinado com versões exatas; instalação via bundler/lock ou verificação
  equivalente), mantendo todos os pins SHA-256 existentes de binários/tarballs.
- `scripts/toolchain/generate-sbom.sh`: gera SBOM determinístico
  (`/usr/share/artex/sbom.json`, CycloneDX-like JSON com componentes/versões/
  hashes de artefatos e imagem base) no build e script de verificação em
  `scripts/check-toolchain.sh` (pins/locks/SBOM/hashes).
- Otimização da imagem (~4,93 GB): remover caches/docs/manpages/locales não
  usados, `__pycache__`/testes/pip/setuptools desnecessários do venv, arquivos
  temporários/fontes não usadas, preservando TODAS as ferramentas/binários/
  wordlists/templates/Chromium/MCP e funcionalidade (verificação de presença
  e smoke pós-build). Meta: redução mensurável sem perder ferramentas.

### 5. UI/prompts/docs/testes
- UI Settings: painel `VaultPanel` (listar metadados, criar/rotacionar/revogar/
  remover, auditoria; nunca exibe valores) nos 6 locales; perfis de capacidade
  com `network_sessions`/limites nos 6 locales.
- Prompts/toolchain/redteam runtime e skills atualizados para vault (`secrets`
  no Bash/toolchain, `vault://` refs), network sessions e wrappers AD/rede.
- Testes unitários/integração: criptografia/AAD/troca de ciphertext, escopo/
  linha efetiva, revogação/expiração/auditoria fail-closed, redação/injeção
  toolchain+sandbox, sessões de rede (escopo/no_touch/raw_sockets/mode/kill
  switch, argv, TTL/janela, cleanup/grafo, stop/reconcile/runner loopback ports),
  wrappers AD/rede (validação/argv/segredos/JSON/limites), SBOM/locks/scripts,
  frontend/i18n/build, suíte completa `./server` em DB limpo, QA independente +
  reviewer + deploy incremental backup/smoke/rollback.

## Fora de escopo / residuais honestos
- Metasploit Framework não empacotado (tamanho/pacote não pinado); documentado.
- Listeners/reverse shells/C2 públicos fora do sidecar: sidecar é rede interna
  sem IP público; sessões gerenciadas cobrem túneis/portas loopback/targets
  autorizados a partir do sandbox; C2/infra persistente externa permanece
  responsabilidade do operador em infraestrutura autorizada.
- PTY interativo/background tasks do agente continuam desabilitados no sandbox
  (P11); sessões gerenciadas são controladas por API/tools, não shell PTY.
- Injeção em ferramentas de terceiros que só aceitam senha em argv ocorre no
  processo filho server-side (root-only, efêmera, redigida); nunca no
  argv/env do agente/transcript/logs.
- Segredos já injetados em processo/sessão ativa não podem ser "desinjetados"
  por revogação (efêmeros até TTL/fim); revogação bloqueia novas resoluções.
- Wrappers AD/rede executam no container do servidor (fora do sandbox rootless)
  sob validação estrita de modo/escopo/RoE/janela/limites; não são expostos em
  bounty; ferramentas HTTP continuam pelo proxy pinado.

## Notas de implementação e residuais adicionais (P12)
- **Resposta a loopback:** o iptables owner-match do sandbox é OUTPUT-only; para
  listeners/pivôs gerenciados responderem conexões inbound já autorizadas foi
  adicionada, por UID de run, a regra `ESTABLISHED,RELATED` antes do catch-all
  (conexões `NEW` continuam restritas a proxy/API + `LoopbackPorts` por task +
  `DirectCIDRs`). A regra é removida no cleanup e no lockdown.
- **Helper de pivot:** `scripts/toolchain/artex-pivot` (instalado em
  `/usr/local/bin/artex-pivot`) implementa SOCKS5 no-auth, port-forward,
  listener, reverse-shell e C2 (reconnect loop) com argv fixo; ele é visível
  no sandbox como utilitário confiável, mas o egresso continua limitado pelo
  iptables/escopo/RoE. `socks` usa apenas `pivot`; `port_forward`/`listener`/
  `reverse_shell`/`c2` aceitam `pivot` ou `socat` (`listener` socat ecoa via
  `/bin/cat`; reverse shell usa `/bin/sh` sem PTY).
- **Sessões de rede:** exigem `network_sessions` (default ON em pentest/redteam,
  OFF/vedado em bounty) **e** `raw_sockets` explícito; limites
  `network_session_max_active` (8, 1..16) e `network_session_max_ttl_sec`
  (3600, 30..7200). `POST` start revalida o limite sob lock; stop com falha de
  cancelamento no runner retorna 502 e mantém a sessão ativa para retry; 404/410
  do runner (sessão já ausente) é tratado como limpo. Auditoria em
  `network_session_audit`; redteam cria nó `pivot` (atributos `pivot_id`, etc.,
  sem chaves sensíveis) e cleanup automático verificado no encerramento.
- **Injeção de segredo:** toolchain server-side aceita `secrets` só para ações
  `ad`/`network` (máx. 8, chaves `[a-z][a-z0-9_]{0,31}`), injeta
  `ARTEX_SECRET_<KEY>`/`_FILE` no processo filho e, quando o wrapper exige,
  substitui o valor diretamente no argv do binário filho server-side (root-only,
  efêmero); saída/erros são redigidos por valor exato. Bash sandbox aceita
  `secrets` (grant `0600` consumido, env apenas no filho, redação no runner e no
  servidor). Segredos transformados pelo binário (ex.: base64/URL-encoded) não
  são detectados pela redação por valor exato; nunca devem ser impressos pelo
  agente.
- **Chave do cofre:** `data/runtime/vault/master.key` (0600/0700) ou
  `ARTEX_VAULT_KEY`; fica fora do sidecar/volume de tasks. Backups de deploy
  incluem `data/` (logo, a chave); perder a chave torna os segredos
  irrecuperáveis (rotacionar/recriar). Rollback para release pré-P12 mantém o
  arquivo no volume sem efeito.
- **Metasploit:** não empacotado (sem pacote Debian pinado/checksum viável);
  wrappers first-class cobrem nmap, NetExec/nxc, Impacket, Certipy, BloodHound
  collector e enum4linux-ng; `chisel`/`ligolo`/`socat`/`proxychains4` ficam
  disponíveis no host/sandbox conforme P10 (sessões gerenciadas usam
  `artex-pivot`/`socat`; `proxychains4` visível no sandbox para SOCKS local das
  sessões).
- **Supply chain:** `requirements-python.lock.txt` com 1.794 hashes SHA-256,
  npm lockfile com integrities, Gemfile.lock (sem checksums por gem no bundler
  2.3.15), SBOM CycloneDX 1.5 determinístico em `/usr/share/artex/sbom.json` e
  imagem reduzida de ~4,93 GB para ~4,46 GB (~468 MB) sem remover ferramentas;
  detalhes em `SUPPLY_CHAIN.md`.

## Correções pós-revisão (P12)
- **Escopo/IPTables (raw/AD/rede):** `egress.DirectScopeCIDRs` rejeita fail-closed
  qualquer IP resolvido de host/domínio do escopo que seja proibido
  (loopback/privado/link-local/metadados/forbiddenCIDRs) fora de IP/CIDR
  explícito no escopo; wrappers server-side AD/rede e sessões de rede usam
  `checkDirectToolchainHost`, que resolve DNS com timeout e chama
  `CheckTargetScopeResolved` sempre (falha fechado em erro de resolução ou IP
  proibido); wrappers HTTP continuam protegidos pelo proxy pinado.
- **Cleanup confirmado:** `POST /v1/session/cancel` só responde 200 após
  `session.finalize` (kill/limpeza/regras/run dir/sessão removida) ou 404/410
  para sessão ausente; stop/expiração/kill switch só fecham o registro,
  revogam token e marcam cleanup `verified` após confirmação do runner. Falha de
  cancelamento mantém sessão ativa/cleanup pending para retry e reconcile.
  `closeAllNetworkSessions` só roda após `EmergencyStop` bem-sucedido.
  Linhas órfãs em `starting` sem `runner_session_id` são reconciliadas por
  `RunID` (`SessionInfo.RunID`): se a sessão existe no runner é cancelada e
  fechada; se ausente é marcada `failed`, com auditoria/cleanup coerentes.
- **Lockdown atômico:** `iptablesManager.lockdown` instala primeiro a chain
  shield `ARTEX_SANDBOX_LOCK` (root RETURN + REJECT) com jump em `OUTPUT 1`,
  e só então reconstrói a chain principal (sem janela de chain vazia); resume
  remove o shield e só então limpa `locked` (falha mantém locked).
- **Nmap NSE:** allowlist explícita host-scoped (`nmapAllowedScripts` +
  prefixos `http-vuln-`/`smb-vuln-`); categorias, `broadcast-*`, `dns-*`,
  `brute`, scripts com lookup externo (ex.: `http-xssed`) e desconhecidos são
  rejeitados.
- **Vault/artefatos:** revoke/delete propagam erro explícito se a auditoria
  falhar; diretório/chave do vault exigem owner do processo e permissões
  0700/0600 (sem chmod silencioso); BloodHound só copia `.zip` do temp dir
  (exclui `secret_*`/dotfiles/outros), via openat O_NOFOLLOW/O_EXCL; senha de
  Impacket rejeita `@ : / \` e espaços/controles no target spec; limite máximo
  de `network_session_max_active` é 16 (teto de 16 LoopbackPorts por run);
  build de deploy passa `--build-arg ARTEX_VERSION=<tag>` para o SBOM.
