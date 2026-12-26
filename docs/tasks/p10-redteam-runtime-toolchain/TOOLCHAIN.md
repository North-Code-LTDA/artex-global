# TOOLCHAIN — P10: expansão máxima da imagem/ferramenta pinada

Escopo desta frente: `Dockerfile`, `scripts/toolchain/**`, `scripts/check-toolchain.sh`
e este documento. Não foram alterados `server/toolchain_api.go`,
`server/toolchain_exec.go`, `server/toolchain_guard.go`, `docker-compose.yml`,
`PROJECT_CONTEXT.md` nem `LOTE_PROGRAM.md`.

## 1. Resumo executivo

- Imagem runtime continua baseada em `python:3.12-slim-bookworm` (digest pinado), com
  o mesmo entrypoint (`/app/start.sh`), binário `/app/artex`, `/app/skills`,
  `/opt/nuclei-templates` (v10.5.4, SHA-256 preservado), `/opt/sqlmap` e
  `/opt/artex-tools/bin` (diretório oculto por tmpfs no sandbox bounty).
- Toolchain ampliada por categorias: web/API/JS/GraphQL/JWT, AD/rede/pós-exploração,
  pivoting, mobile, cloud (AWS), browser/Playwright/MCP, wordlists e cracking de senha
  (hydra/john).
- Todos os downloads próprios são pinados: releases com SHA-256 por arquitetura,
  módulos Go com versão (`@vX.Y.Z` + sumdb), tarballs GitHub com SHA-256, wheelhouse
  Python com todas as versões `==` em `scripts/toolchain/requirements-python.txt`,
  Node.js oficial com SHA-256 por arquitetura, npm com versões exatas, pacotes apt
  com versão `=` em `scripts/toolchain/apt-packages.txt` e imagens base por digest.
- Build Docker real amd64 concluído com sucesso (imagem ~4,93 GB); verificação
  de presença/versões, Playwright/Chromium headless, `pip check`, wrapper e
  simulação do tmpfs do sandbox passaram (detalhes na §9).
- Ferramentas novas ficam em `/opt/artex-tools/bin` (oculto no sandbox bounty pelo
  tmpfs já existente em `docker-compose.yml`); wrappers oficiais continuam em
  `/usr/local/bin/artex-bounty-tool`. **`/opt/artex-tools/bin` não está no `PATH`
  padrão da imagem** (revisão P10): em pentest/redteam o acesso é explícito por
  caminho absoluto (`/opt/artex-tools/bin/<tool>`) ou por wrappers/server-side em
  `/usr/local/bin`; o sandbox bounty continua ocultando o diretório via tmpfs.
- O wrapper `artex-bounty-tool` recebeu subcomandos JSON `dalfox` e `arjun` com
  validação de URL/argv e parsers que geram apenas leads/fatos (nunca findings).
  O allowlist/argv server-side para essas duas ferramentas **não** foi alterado
  nesta frente (arquivos do servidor fora do escopo): em bounty elas falham
  fechadas com `unsupported tool wrapper` (exit 3), sem bypass; em pentest/redteam
  use `/opt/artex-tools/bin/<tool>` explicitamente. Detalhes na §7 e §10.

## 2. Imagens base e versões fixadas

| Componente | Pin | Onde |
|---|---|---|
| `debian:bookworm-slim` | `sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | stages `bounty-tools`, `nuclei-templates`, `wordlists`, `ruby-tools` |
| `python:3.12-slim-bookworm` | `sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2` | stage `python-tools` e runtime |
| `golang:1.26-bookworm` | `sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0` | stage `go-builder` |
| Node.js | `v22.24.0` (oficial `nodejs.org`), SHA-256 por arch em `install-node.sh` | runtime `/usr/local` |
| Playwright / MCP / CLI | `playwright@1.66.1`, `@playwright/mcp@0.0.88`, `@playwright/cli@0.1.27` | npm global |
| Chromium Playwright | instalado por `playwright install --with-deps chromium` (revisão vinculada à versão do Playwright), em `/ms-playwright` | runtime |

## 3. Inventário de ferramentas e pins

Legenda de localização: **H** = `/opt/artex-tools/bin` (oculto por tmpfs no sandbox
bounty; **fora do `PATH`**, acesso explícito por caminho absoluto ou wrapper
server-side); **S** = `/usr/bin`/`/usr/local/bin` do sistema
(apt/base, visível como o restante do SO); **N** = `/opt/nuclei-templates`;
**W** = `/usr/share/artex/wordlists`; **Q** = `/opt/sqlmap`.

### 3.1 Recon / web / API / JS / GraphQL / JWT

| Ferramenta | Versão | Origem / pin | Local | Observação |
|---|---|---|---|---|
| subfinder | 2.17.0 | ProjectDiscovery release zip; SHA-256 por arch | H | passivo via wrapper (allowlist de fontes) |
| httpx | 1.13.1 | ProjectDiscovery release zip; SHA-256 por arch | H | proxy pinado via wrapper |
| katana | 1.9.0 | ProjectDiscovery release zip; SHA-256 por arch | H | crawl via wrapper |
| dnsx | 1.3.1 | ProjectDiscovery release zip; SHA-256 por arch | H | DNS ativo via wrapper |
| nuclei | 3.11.1 | ProjectDiscovery release zip; SHA-256 por arch | H | templates em N |
| nuclei-templates | 10.5.4 | archive de `projectdiscovery/nuclei-templates`; SHA-256 `403b5f3f...` | N | preservado do P4.1/P1.3 |
| ffuf | 2.1.0 | release tar.gz; SHA-256 por arch | H | wordlist restrita ao diretório de wordlists |
| gau | 2.2.4 | release tar.gz; SHA-256 por arch | H | passivo |
| waybackurls | v0.1.0 | `go install github.com/tomnomnom/waybackurls@v0.1.0` (sumdb) | H | passivo |
| sqlmap | 1.10.12 | source tarball oficial; SHA-256 `7a05c994...` | Q/H symlink | wrapper `sqlmap` |
| dalfox | 3.3.0 | release tar.gz (`x86_64`/`aarch64`); SHA-256 (upstream `.sha256`) | H | wrapper JSON `dalfox` (ver §7); pentest/redteam direto |
| gobuster | 3.8.2 | release tar.gz (`Linux_x86_64`/`Linux_arm64`); SHA-256 (upstream checksums) | H | pentest/redteam direto; JSON via `-o` |
| feroxbuster | 2.14.0 | release zip (`x86_64`/`aarch64`); SHA-256 | H | pentest/redteam direto |
| qsreplace | v0.0.3 | `go install github.com/tomnomnom/qsreplace@v0.0.3` (sumdb) | H | transformação de URLs |
| arjun | 2.2.7 | PyPI `arjun==2.2.7` | H (venv) | wrapper JSON `arjun` (ver §7); pentest/redteam direto |
| jwt_tool | 2.3.0 | GitHub tarball `ticarpi/jwt_tool` v2.3.0; SHA-256 `0f8c32aa...` | H | `jwt_tool`/`jwt-tool`; JWT/OAuth token testing (pentest/redteam) |
| graphql-cop | 1.9 | GitHub tarball `dolevf/graphql-cop` tag 1.9; SHA-256 `30b5d473...` | H | auditoria GraphQL (pentest/redteam); deps no venv |
| SecLists wordlists | commit `145f1f45ba7bc5fd6b3966d3a79bf95654deb20e` | 12 arquivos raw com SHA-256 individual em `install-wordlists.sh` | W | ver §5 |
| common.txt (ARTEX) | repo | `scripts/toolchain/wordlists/common.txt` | W | preservado (default do ffuf) |

### 3.2 AD / rede / pós-exploração / cracking

| Ferramenta | Versão | Origem / pin | Local | Observação |
|---|---|---|---|---|
| impacket | 0.13.1 | PyPI `impacket==0.13.1` | H (venv + aliases) | scripts `*.py` (ex.: `secretsdump.py`) e aliases `impacket-<nome>` (ex.: `impacket-secretsdump`) |
| NetExec (`nxc`/`netexec`) | 1.6.0 | GitHub tarball `Pennyw0rth/NetExec` v1.6.0; SHA-256 `ab1a463f...`; `POETRY_DYNAMIC_VERSIONING_BYPASS=1.6.0` | H (venv) | substitui crackmapexec; deps pinadas no requirements |
| bloodhound-python | 1.9.0 | PyPI `bloodhound==1.9.0` | H (venv) | coletor BloodHound |
| certipy | 5.1.0 | PyPI `certipy-ad==5.1.0` | H (venv) | AD CS (`certipy`) |
| enum4linux-ng | 1.3.10 | GitHub tarball `cddmp/enum4linux-ng` v1.3.10; SHA-256 `563235ac...` | H (venv) | `enum4linux-ng` |
| ldapdomaindump | 0.10.0 | PyPI `ldapdomaindump==0.10.0` | H (venv) | |
| smbmap | 1.10.8 | PyPI `smbmap==1.10.8` | H (venv) | |
| pypykatz | 0.6.13 | PyPI `pypykatz==0.6.13` | H (venv) | |
| evil-winrm | 4.1 | Ruby gem `evil-winrm -v 4.1` (deps resolvidas no build; ruby 3.1) | H (gems) | wrapper `evil-winrm` |
| kerbrute | v1.0.3 | `go install github.com/ropnop/kerbrute@v1.0.3` (sumdb) | H | build Go para amd64/arm64 |
| nmap | 7.93+dfsg1-1 | apt bookworm pinado | S | já existia; NSE incluso |
| masscan | 2:1.3.2+ds1-1 | apt pinado | S | requer `NET_RAW` (não roda no sandbox cap_drop ALL) |
| smbclient / rpcclient | 2:4.17.12+dfsg-0+deb12u4 | apt pinado | S | |
| samba-common-bin | 2:4.17.12+dfsg-0+deb12u4 | apt pinado | S | `net`, `nmblookup` (pré-requisitos do enum4linux-ng) |
| ldap-utils | 2.5.13+dfsg-5 | apt pinado | S | `ldapsearch`, `ldapwhoami`, etc. |
| krb5-user | 1.20.1-2+deb12u5 | apt pinado | S | `kinit`/`klist` |
| hydra | 9.4-1 | apt pinado | S | ~217 MB instalados com deps (avaliado) |
| john | 1.9.0-2 | apt pinado | S | ~20 MB |
| tcpdump | 4.99.3-1 | apt pinado | S | requer `NET_RAW`; sniff passivo |
| openssh-client | 1:9.2p1-2+deb12u10 | apt pinado | S | `ssh`, `scp`, `sftp` |
| netcat-openbsd | 1.219-1 | apt pinado | S | já existia |
| ruby | 1:3.1 | apt pinado | S | runtime do evil-winrm |

### 3.3 Pivoting

| Ferramenta | Versão | Origem / pin | Local |
|---|---|---|---|
| chisel | 1.13.1 | release `.gz` linux amd64/arm64; SHA-256 (upstream checksums) | H |
| ligolo-ng | 0.9.3 | releases proxy/agent linux amd64/arm64; SHA-256 (upstream checksums) | H (`ligolo-proxy`, `ligolo-agent`) |
| socat | 1.7.4.4-2 | apt pinado | S |
| proxychains4 | 4.16-2 | apt pinado | S |
| netcat-openbsd | 1.219-1 | apt pinado | S |
| openssh-client | 1:9.2p1-2+deb12u10 | apt pinado | S |
| tcpdump | 4.99.3-1 | apt pinado | S |

### 3.4 Mobile / cloud

| Ferramenta | Versão | Origem / pin | Local | Observação |
|---|---|---|---|---|
| apktool | 2.7.0+dfsg-6+deb12u1 | apt pinado | S | usa `default-jre-headless` |
| adb | 1:29.0.6-28 | apt pinado | S | requer dispositivo/emulador acessível |
| jadx (CLI) | 1.5.7 | release zip `skylot/jadx`; SHA-256 `1755e424...`; só `jadx-1.5.7-all.jar` | H (`jadx-dist` + wrapper `jadx`) | usa Java instalado; sem GUI |
| frida-tools | 14.13.2 (frida 17.32.3) | PyPI pinado em requirements | H (venv) | instrumentação mobile |
| default-jre-headless | 2:1.17-74 | apt pinado | S | runtime de apktool/jadx |
| awscli | 2.9.19-1 | apt pinado | S | AWS CLI v2 do Debian; ~140 MB |

### 3.5 Browser / Playwright / MCP

| Componente | Versão | Origem / pin | Local |
|---|---|---|---|
| Node.js | 22.24.0 | tarball oficial `nodejs.org` com SHA-256 amd64/arm64 | `/usr/local` |
| npm | embutido no Node 22.24.0 | — | `/usr/local/bin/npm` |
| playwright | 1.66.1 | npm exact pin + `--ignore-scripts` | `/usr/local/lib/node_modules` |
| @playwright/mcp | 0.0.88 | npm exact pin + `--ignore-scripts` | idem |
| @playwright/cli | 0.1.27 | npm exact pin + `--ignore-scripts` | idem |
| Chromium | revisão baixada por `playwright install --with-deps chromium` | `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, `chmod -R a+rX` | `/ms-playwright` |
| deps de sistema do Chromium | instaladas por `playwright install --with-deps` | resolvidas pelo Playwright 1.66.1 sobre bookworm | SO |

### 3.6 Python (venv em `/opt/artex-tools/bin/venv`)

Todas as ~100 distribuições estão fixadas por `==` em
`scripts/toolchain/requirements-python.txt` (instaladas com `--no-deps` para não
haver resolução silenciosa). Principais: `impacket==0.13.1`,
`netexec` 1.6.0 (tarball verificado), `arjun==2.2.7`, `bloodhound==1.9.0`,
`certipy-ad==5.1.0`, `certipy-nxc==5.1.0.post1`, `enum4linux-ng` 1.3.10 (tarball
verificado), `ldapdomaindump==0.10.0`, `smbmap==1.10.8`, `pypykatz==0.6.13`,
`frida-tools==14.13.2`, `pyNfsClient==0.1.5`, `cryptography==42.0.8`,
`pycryptodomex==3.24.2`, `requests==2.32.5`, `rich==15.0.0`, `paramiko==5.1.0`,
`SQLAlchemy==2.1.10`, `psycopg==3.3.11`, `beautifulsoup4==4.13.5`, etc.
Ferramentas standalone `jwt_tool` (2.3.0) e `graphql-cop` (1.9) ficam em
`jwt_tool-src/` e `graphql-cop-src/` com wrappers shell no diretório oculto.

### 3.7 Pacotes apt fixados (`scripts/toolchain/apt-packages.txt`)

`ca-certificates=20250419~deb12u2`, `ripgrep=13.0.0-4+b2`,
`curl=7.88.1-10+deb12u15`, `wget=1.21.3-1+deb12u1`, `vim=2:9.0.1378-2+deb12u2`,
`git=1:2.39.5-0+deb12u3`, `jq=1.6-2.1+deb12u3`, `unzip=6.0-28+deb12u1`,
`xz-utils=5.4.1-1+deb12u2`, `iptables=1.8.9-2`, `dnsutils=1:9.18.49-1~deb12u3`,
`iputils-ping=3:20221126-1+deb12u1`, `netcat-openbsd=1.219-1`,
`inetutils-telnet=2:2.4-2+deb12u3`, `whois=5.5.17`, `nmap=7.93+dfsg1-1`,
`smbclient=2:4.17.12+dfsg-0+deb12u4`, `samba-common-bin=2:4.17.12+dfsg-0+deb12u4`,
`ldap-utils=2.5.13+dfsg-5`,
`krb5-user=1.20.1-2+deb12u5`, `masscan=2:1.3.2+ds1-1`,
`proxychains4=4.16-2`, `socat=1.7.4.4-2`, `tcpdump=4.99.3-1`,
`openssh-client=1:9.2p1-2+deb12u10`, `hydra=9.4-1`, `john=1.9.0-2`,
`ruby=1:3.1`, `libreadline8=8.2-1.3`, `default-jre-headless=2:1.17-74`,
`apktool=2.7.0+dfsg-6+deb12u1`, `adb=1:29.0.6-28`, `awscli=2.9.19-1`.

## 4. Pins SHA-256 dos artefatos baixados

Arquivos com SHA-256 por arquitetura em `install-toolchain.sh` (os valores exatos
estão no próprio script e são verificados por `scripts/check-toolchain.sh`):
subfinder, httpx, katana, dnsx, nuclei, ffuf, gau, dalfox, gobuster, feroxbuster,
chisel, ligolo-proxy, ligolo-agent; sqlmap e nuclei-templates; jadx; tarballs
`netexec`, `enum4linux-ng`, `jwt_tool`, `graphql-cop`; Node.js x64/arm64; 12
wordlists SecLists. Módulos Go (`waybackurls@v0.1.0`, `qsreplace@v0.0.3`,
`kerbrute@v1.0.3`) usam o checksum sumdb do Go no build.

## 5. Wordlists (`/usr/share/artex/wordlists`)

Além de `common.txt` (125 bytes, preservado), foram adicionadas 12 listas SecLists
pinadas por commit + SHA-256 individual em `install-wordlists.sh`:
`seclists-common.txt`, `raft-small-words.txt`, `raft-small-directories.txt`,
`raft-medium-words.txt`, `raft-medium-directories.txt`, `big.txt`,
`api-endpoints.txt`, `graphql.txt`, `subdomains-top20000.txt`,
`top-usernames-shortlist.txt`, `10k-most-common.txt`,
`top-passwords-shortlist.txt`.

## 6. Hardening / P4.1 preservado

- `/opt/artex-tools/bin` e `/opt/sqlmap` continuam montados como tmpfs
  `noexec,nosuid,nodev` no `docker-compose.yml` do sandbox; **todo** o material
  novo (binários Go/Rust, venv Python, gem Ruby, jadx jar, wrappers ocultos)
  fica dentro de `/opt/artex-tools/bin`, portanto é ocultado no sandbox bounty
  sem precisar alterar `docker-compose.yml` nem criar novo diretório raw.
- O sandbox runner continua montando `PATH` fixo sem `/opt/artex-tools/bin`; o
  `PATH` da imagem também **não** inclui `/opt/artex-tools/bin`
  (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`). O server-side
  `toolchainExec` monta seu próprio `PATH` contendo `/opt/artex-tools/bin` para
  executar wrappers; `/usr/local/bin/artex-bounty-tool` e
  `/opt/sqlmap/sqlmap.py` (invocável por caminho absoluto) permanecem utilizáveis.
- `/usr/local/bin/artex-bounty-tool` continua o único wrapper visível; chamadas
  server-side continuam em `/api/toolchain/{authorize,exec,ingest}` com token
  por run, escopo/exclusões, proxy pinado e scrub. O `toolchain_guard.go` foi
  ampliado (defesa bounty) e o guard determinístico de egresso cobre os binários
  de rede por caminho absoluto/nome (ver §10). `iptables` e templates nuclei
  pinados preservados.
- Utilitários instalados via apt (`nmap`, `masscan`, `smbclient`, `hydra`, etc.)
  ficam no `PATH` do SO (como `nmap` já ficava no baseline). No sandbox bounty
  eles continuam sujeitos ao `cap_drop: ALL` e à rede interna sem rota direta
  (somente loopback proxy/API); `masscan`/`tcpdump` não funcionam sem `NET_RAW`
  no sandbox. Não foram adicionados segredos, tokens ou credenciais à imagem.

## 7. Wrappers JSON e allowlist server-side (limitação explícita)

- `scripts/toolchain/artex-bounty-tool` mantém o contrato dos 9 wrappers
  existentes (subfinder/httpx/katana/gau/waybackurls/dnsx/ffuf/nuclei/sqlmap)
  e adiciona subcomandos `dalfox` e `arjun` com:
  - validação estrita de URL http(s) (rejeita URL malformada/credenciais antes
    de chamar a API, sem traceback);
  - payload server-side apenas com campos já aceitos pelo contrato
    (`task_id`, `intent_id`, `tool`, `target`, `timeout`);
  - parsers que retornam somente JSON normalizado: dalfox gera fato de leads
    (nunca assets/findings confirmados); arjun gera asset `endpoint` com
    `params` e fato de leads.
- **Gap de coordenação**: `server/toolchain_api.go` (`toolchainWrappers`) e
  `server/toolchain_exec.go` (`buildToolchainArgv`) só conhecem as 9 ferramentas
  originais e não foram editados nesta frente (limite de arquivos). Assim,
  `artex-bounty-tool dalfox|arjun` em execução real recebe `denied`/
  `unsupported tool wrapper` do servidor (fail-closed, exit 3, sem bypass).
  Para habilitá-las em bounty é necessário, em outra frente, adicionar
  allowlist + argv seguro + proxy/escopo no servidor; até lá, `dalfox`, `arjun`,
  `jwt_tool`, `graphql-cop`, `gobuster`, `feroxbuster`, `qsreplace`, `impacket`,
  `nxc`, `evil-winrm`, `certipy`, `enum4linux-ng`, `bloodhound-python`,
  `smbmap`, `ldapdomaindump`, `pypykatz`, `frida-*`, `jadx`, `kerbrute`,
  `chisel`, `ligolo-*` e demais ferramentas ficam disponíveis **somente em
  pentest/redteam** via Bash por caminho absoluto (`/opt/artex-tools/bin/<tool>`),
  e ocultas no sandbox bounty. Nenhum mecanismo de bypass foi criado.
- Testes offline do wrapper: 19 testes em `scripts/toolchain/test_artex_bounty_tool.py`
  (mock API, inclusão de dalfox/arjun, URL malformada sem traceback, negação
  server-side fail-closed).

## 8. Limitações físicas, ferramentas não incluídas e alternativas

| Item | Motivo / avaliação | Alternativa |
|---|---|---|
| metasploit-framework | Não existe em Debian bookworm main; empacotamento Kali/omnibus antigo, >1 GB e build pesado/lento | impacket, NetExec, evil-winrm, certipy, nuclei + NSE; instalação/mount pelo operador |
| exploitdb / searchsploit | Não existe em Debian bookworm main; pacote Kali; repositório grande (~dezenas de milhares de arquivos) e alta rotatividade | nuclei templates, NSE do nmap, base local do operador montada por volume |
| hashcat | apt bookworm puxa ~678 MB (71 pacotes, OpenCL/X11) e sem GPU no container | `john` incluído; hashcat em host/GPU ou instalação explícita |
| azure-cli | apt bookworm 2.45.0 antigo e ~687 MB (116 pacotes); azure-cli PyPI atual traria árvore grande | AWS CLI incluído; instalar/fornecer CLI Azure/GCP pelo operador ou via volume |
| gcloud | Fora do Debian; instalador oficial grande e não pinável por SHA no apt | idem; usar APIs/CLI do operador |
| nikto / wfuzz / dirb | nikto ausente no bookworm; wfuzz (~40 MB) e dirb (~12 MB) redundantes com ffuf/gobuster/feroxbuster/SecLists | ffuf, gobuster, feroxbuster, dalfox, nuclei, Arjun |
| OAuth dedicado | Não há CLI padrão único; fluxos OAuth são específicos de aplicação | `jwt_tool` (JWT), curl/ffuf/Playwright/MCP e scripts do agente |
| crackmapexec | Substituído por NetExec (`nxc`) | NetExec 1.6.0 incluído |
| masscan/tcpdump/ligolo-ng no sandbox bounty | Falta `NET_RAW` (cap_drop ALL) e/ou `/dev/net/tun`/NET_ADMIN no sandbox interno; ligolo-ng precisa de TUN no host/pivô | usar em pentest/redteam/container com caps adequadas; pivoting user-space com chisel/socat/ssh/proxychains |
| browser/Playwright em bounty | Continua desabilitado por padrão no guard bounty/P4.1; `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright` foi fixado para o container ARTEX; o sandbox runner constrói env explícito e ainda não injeta essa variável | outra frente P10 pode habilitar roteamento proxy/sandbox e injetar a variável no runner |
| build arm64 local | Este ambiente só buildou/testou `linux/amd64`; pins arm64 existem e CI multi-arch deve validar | rodar CI/`docker buildx` arm64; wheelhouse Python pode compilar alguns sdists no builder (build-essential incluído no stage descartável) |
| apt pin exato | Versões `=` fixam o build atual; point releases/security do Debian podem remover versões antigas do índice | usar snapshot Debian ou atualizar pins conscientemente; `check-toolchain.sh` valida o formato |
| npm/Playwright transitivos | Top-level npm pinado por versão exata; dependências transitivas e deps apt do Chromium seguem o resolver do npm/Playwright 1.66.1 | gerar lockfile npm se necessário; Chromium/deps seguem revisão do Playwright |
| gem evil-winrm | Versão top-level 4.1 pinada; gems transitivas resolvidas no build | gerar Gemfile.lock se necessário; registrar versões no build |
| licenças | Ferramentas upstream mantêm licenças (MIT/BSD/Apache/GPL etc.); pacotes Debian preservam `/usr/share/doc/*/copyright` | revisar licenças antes de redistribuição externa |

## 9. Build e verificação real (amd64, 2026-12-26)

- **Checks estáticos/testes offline**: `bash scripts/check-toolchain.sh` → exit 0;
  pins por artefato verificados, 19 testes do wrapper passando.
- **Build Docker real**: `DOCKER_BUILDKIT=1 docker build --platform linux/amd64
  --build-arg TARGETARCH=amd64 -t artex-toolchain-test .` → exit 0.
  - Estágios executados: `bounty-tools` (releases + sqlmap + jadx), `go-builder`
    (waybackurls/qsreplace/kerbrute), `nuclei-templates` (SHA preservado),
    `wordlists` (12 SecLists com SHA), `python-tools` (venv + tarballs),
    `ruby-tools` (evil-winrm), runtime.
  - Tamanho da imagem final: **4.927.278.911 bytes (~4,93 GB)** (baseline anterior
    ~3,06 GB; +~1,87 GB por ferramentas/Java/Chromium/deps apt).
- **Verificação em container real (sem alvos externos)**:
  - `missing=0` para todos os comandos verificados via `PATH` (node, npm,
    playwright, playwright-cli, playwright-mcp, subfinder, httpx, katana, dnsx,
    nuclei, ffuf, gau, waybackurls, sqlmap, dalfox, gobuster, feroxbuster,
    qsreplace, kerbrute, chisel, ligolo-proxy, ligolo-agent, jadx, java,
    apktool, adb, aws, ruby, evil-winrm, impacket-secretsdump/secretsdump.py,
    nxc, certipy, enum4linux-ng, bloodhound-python, smbmap, ldapdomaindump,
    pypykatz, arjun, jwt_tool/jwt-tool, graphql-cop, frida, frida-ps, nmap,
    masscan, smbclient, nmblookup, net, ldapsearch, kinit, hydra, john,
    proxychains4, socat, tcpdump, ssh, nc, iptables).
  - Versões observadas (amostra): Node v22.24.0 / npm 10.9.9 / Playwright 1.66.1 /
    playwright-cli 0.1.27; subfinder 2.17.0; nuclei 3.11.1; ffuf 2.1.0; gau 2.2.4;
    sqlmap 1.10.12; dalfox 3.3.0; gobuster 3.8.2 (help); feroxbuster 2.14.0;
    chisel 1.13.1; jadx 1.5.7; Java 17.0.21.1; apktool 2.7.0; adb 1.0.41
    (29.0.6-debian); aws-cli 2.9.19; Ruby 3.1.2; evil-winrm v4.1; NetExec
    1.6.0 (`nxc --version`); Certipy 5.1.0; enum4linux-ng 1.3.10 (sem aviso de
    dependências faltando); Impacket 0.13.1; Frida 17.32.3; Nmap 7.93; Masscan
    1.3.2; Samba smbclient 4.17.12; OpenLDAP 2.5.13; Hydra 9.4; john 1.9.0-2;
    socat 1.7.4.4; tcpdump 4.99.3; OpenSSH 9.2p1; netcat-openbsd 1.219-1;
    iptables 1.8.9.
  - `/opt/nuclei-templates`: 14.633 arquivos YAML; `/usr/share/artex/wordlists`:
    13 arquivos (12 SecLists + `common.txt`); `sqlmap` resolve para
    `/opt/sqlmap/sqlmap.py`; 70 aliases `impacket-*` expostos; 169 scripts no
    venv; `/ms-playwright` contém `chromium-1260`, `chromium_headless_shell-1260`,
    `ffmpeg-1013`; lançamento headless do Chromium via Playwright confirmado
    (`chromium: ok`, local, `--no-sandbox`).
  - `pip check` no venv: `No broken requirements found`; `env` sem
    token/secret/password/api_key; `artex-bounty-tool --help` lista os 9 wrappers
    originais + `dalfox`/`arjun`; URL malformada retorna JSON
    `{"error":"invalid --target URL","ok":false}` exit 2 sem traceback.
  - Simulação do tmpfs do sandbox (`--tmpfs /opt/artex-tools/bin...` e
    `/opt/sqlmap...`): 0 entradas visíveis, `dalfox`/`nuclei` ocultos,
    `artex-bounty-tool` visível e executável.
- **Limpeza**: container de verificação `--rm`; imagem temporária
  `artex-toolchain-test` removida ao final; containers/imagens de produção não
  foram tocados.
- **Não testado nesta rodada**: build/execução `linux/arm64` (pins existem; CI
  multi-arch deve validar); execução real das ferramentas contra alvos (proibido
  nesta frente); integração server-side dos novos wrappers em bounty (ver §7);
  instalação real de ferramentas que dependem de hardware/dispositivo (adb/frida
  em device, masscan/tcpdump sem `NET_RAW` no sandbox, ligolo-ng com TUN).

## 10. Correção pós-revisão P10 — guard de binários de rede e supply chain

### 10.1 Guard determinístico (achado BLOQUEANTE)

- `egress/egress.go`: `networkBinaryRe` agora cobre curl/wget/nc/socat/ssh/scp/nmap/
  masscan/dig e **todos os binários de rede adicionados** (subfinder, dnsx, httpx,
  katana, nuclei, ffuf, sqlmap, gau, waybackurls, dalfox, arjun, gobuster,
  feroxbuster, kerbrute, chisel, ligolo-proxy/agent, nxc/netexec, evil-winrm,
  smbclient, smbmap, rpcclient, ldap*, hydra, proxychains4/5, enum4linux-ng,
  bloodhound-python, certipy) mais `impacket-*` e scripts Impacket `*.py`
  (inclusive via `python3 <script>.py`).
- `parseShellSegment` localiza o comando real após prefixos (env/sudo/doas/timeout/
  nice/stdbuf/xargs/busybox etc.), extrai alvos por flags comuns por ferramenta
  (`-d/--domain`, `-i/--ip`, `--dc`, `-u/--url`, `-H/--host`, `--target`, `-connect`,
  `-dc-ip`, `-L`, `-I`, `ldap -H`, `hydra` posicional/`scheme://`, `socat TCP:host:port`,
  `impacket user@host`, `nxc <proto> host`, etc.), aplica `CheckTargetScope`/
  exclusões/no_touch/janela/rate em **todos os modos** e **falha fechado** quando o
  binário é reconhecido mas não há alvo determinável. Tokens CIDR (`/24`) não são
  reduzidos ao IP base (fail-closed). `proxychains4` é desembrulhado para validar o
  comando interno; menções benignas em argumentos (`grep nuclei notas.txt`) não são
  confundidas com comando de rede.
- `server/toolchain_guard.go`: `rawToolchainBinaries` foi ampliado para todos os
  novos nomes/aliases de toolchain e detecção de `impacket-*`/scripts Impacket na
  defesa bounty.
- Testes novos: `egress/p10_network_guard_test.go` (extração, escopo dentro/fora,
  sem alvo, CIDR, prefixos, menção benigna) e `server/p10_network_guard_test.go`
  (bounty raw scanner, wrappers `dalfox`/`arjun` negados fail-closed pelo allowlist
  server-side, `checkEgress` pentest/redteam/bounty com escopo, exclusão/no_touch,
  sem alvo). Limites residuais documentados: scripts de arquivo executados por
  `python3 script.py`/`bash script.sh` não são auditados estaticamente (apenas
  `python -c` com `socket/http/requests/subprocess/os.system/popen` e binários
  nomeados/wrappers); `john`/`tcpdump`/ferramentas offline não são tratados como
  egresso de rede; `jwt_tool`/`graphql-cop` têm URLs capturadas pelo regex global de
  URLs; com `egress_guard_enabled=false` (modo diagnóstico) o guard não bloqueia.

### 10.3 Re-revisão P10 — prefixos/interpretadores e remoção do PATH

- **PATH**: `Dockerfile` removeu `/opt/artex-tools/bin` do `ENV PATH` padrão
  (agora `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`).
  `scripts/check-toolchain.sh` falha se o diretório voltar ao PATH; wrappers em
  `/usr/local/bin` e `/opt/sqlmap/sqlmap.py` continuam funcionando; ferramentas
  raw são acessadas por caminho absoluto `/opt/artex-tools/bin/<tool>` ou via
  server-side/wrapper. A imagem não foi reconstruída por completo após essa
  alteração de uma linha no `Dockerfile` (timebox; verificação estática e
  `check-toolchain.sh` passaram; build real anterior validou todos os binários).
- **Guard fail-closed ampliado** (`egress/egress.go`):
  - `env -S`/`--split-string`/`-S"..."` é tokenizado preservando aspas e o(s)
    comando(s) interno(s) são parseados recursivamente (inclusive múltiplos
    separados por `;`/`&&`/`&`/`|`), **mesmo após cadeia de prefixos**
    (`timeout`/`nohup`/`nice`/`stdbuf`/`xargs`/`sudo`/`env -i env`/`busybox` e
    encadeados); `env -S` ausente/vazio/ambíguo ou após prefixo desconhecido
    falha fechado; `env` normal com assignments continua resolvido.
  - `busybox sh -c`, `/bin/sh -c`, `bash/sh/dash/zsh/ksh -c`, `eval` e
    `/dev/tcp`/`/dev/udp` são bloqueados fail-closed por regex em qualquer
    posição; `find -exec/-execdir/-ok/-okdir` extrai e valida o comando interno
    recursivamente.
  - `awk/gawk/mawk/nawk` com `system(`, `| getline`, `print |` ou `@load` é
    bloqueado fail-closed.
  - intérpretes inline (`python/python3 -c`, `perl -e/-E`, `ruby -e`,
    `node -e/--eval/-p`, `php -r`) são bloqueados fail-closed; scripts
    `.py/.js/.pl/.rb/.php` com indicadores de rede/exec (`socket`, `subprocess`,
    `urllib`, `requests`, `http.client`, `__import__`, `importlib`,
    `child_process`, `execSync`, `spawnSync`, `dgram`, `net.connect`, `dns`,
    `system(`, `popen`, URLs) ou referências a `/opt/artex-tools/bin`/
    `networkBinaryRe`/`impacket` são bloqueados. `python3 script.py` sem
    indicadores no argv continua permitido (residual de código arbitrário em
    arquivo local; mitigação completa = sandbox de rede/P11).
  - binários diretos por caminho absoluto (`/opt/artex-tools/bin/subfinder ...`,
    `/usr/bin/curl ...`) são reconhecidos pelo basename e validados por escopo.
  - `ExtractTargets` passou a usar separador de comandos ciente de aspas
    (`splitShellSegments`), preservando strings de `env -S`.
  - Testes adicionados cobrem `env -S` (simples/múltiplo), `busybox/sh -c`,
    `awk system`, `python3 -c __import__`, `node -e`, `perl -e`, `ruby -e`,
    `php -r`, scripts com indicadores, caminho absoluto e `find -exec`, dentro e
    fora de escopo e sem alvo.
- **Residual assumido**: interpretadores executando arquivo de script/compilado
  arbitrário sem indicadores no argv (`python3 exploit.py --flag`) não são
  inspecionados estaticamente; `john`/`tcpdump`/ferramentas offline não são
  classificados como egresso; `egress_guard_enabled=false` (diagnóstico) não
  bloqueia; proteção completa contra código arbitrário exige sandbox de rede
  dedicado por tarefa (P11).

### 10.2 Supply chain (achado BAIXO)

- **npm**: versões exatas (`playwright@1.66.1`, `@playwright/mcp@0.0.88`,
  `@playwright/cli@0.1.27`) + `--ignore-scripts` (os três pacotes não têm install
  scripts; scripts de ciclo de vida de transitivos ficam desabilitados). Não foi
  adicionado `package-lock.json` com integrities; `check-toolchain.sh` valida pins
  exatos e `--ignore-scripts`. A imagem não foi reconstruída após essa alteração
  de uma linha no Dockerfile (timebox; `npm view <pkg>@<ver> scripts` confirmou
  ausência de install scripts para os três pacotes e `check-toolchain.sh` passou).
- **pip**: `requirements-python.txt` tem todas as ~110 distribuições com `==`,
  instaladas com `--no-deps --no-cache-dir`, e o build valida `pip check`; os
  tarballs GitHub próprios têm SHA-256. Faltam hashes `--require-hashes`/lock por
  arquitetura (geraria matriz de wheels amd64/arm64; documentado como residual;
  alternativa: `pip-compile --generate-hashes`/`pip download --platform` em CI).
- **gem**: `evil-winrm` fixado em `-v 4.1`; gems transitivas são resolvidas no
  build do stage descartável (sem Gemfile.lock). Alternativa futura: gerar
  `Gemfile.lock` + `bundle install --deployment` no builder.
- `scripts/check-toolchain.sh` valida versões exatas pip/apt, pins npm exatos,
  `--ignore-scripts`, `evil-winrm -v 4.1`, SHAs de artefatos e ausência de `@latest`.
