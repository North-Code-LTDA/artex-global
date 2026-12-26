# P12 — Supply chain, SBOM e otimização de imagem

Escopo desta frente: apenas `Dockerfile`, `scripts/toolchain/**` (exceto
`artex-bounty-tool` / `test_artex_bounty_tool.py`), `scripts/check-toolchain.sh`
e este documento. Nenhum commit/push/deploy foi feito, nenhuma tag de produção
foi alterada e `/opt/artex` / `/srv/work/bugbounty` não foram tocados.

## 1. Python — hash lock completo

- Arquivo novo: `scripts/toolchain/requirements-python.lock.txt`.
- Fonte: as 109 linhas exatas de `scripts/toolchain/requirements-python.txt`
  (mesma ordem/versões), consultando a API JSON do PyPI
  (`https://pypi.org/pypi/<pkg>/<versão>/json`) para cada versão.
- Cobertura: todos os arquivos publicados da versão (wheels + sdist),
  1.794 hashes SHA-256 únicos no total, ordenados por pacote (ordem de
  `requirements-python.txt`) e hashes em ordem crescente dentro de cada pacote.
- Instalação (`scripts/toolchain/install-python-tools.sh`):
  `pip install --require-hashes --no-deps --no-cache-dir --disable-pip-version-check -r requirements-python.lock.txt`.
  A verificação SHA-256 dos tarballs GitHub (NetExec, enum4linux-ng, jwt_tool,
  graphql-cop) foi mantida antes da instalação local com `--no-deps`; o
  `pip check` continua sendo executado no stage de build.
- Validação: `scripts/toolchain/verify_supply_chain.py` (chamado por
  `scripts/check-toolchain.sh`) confere cobertura 1:1 de pacote/versão,
  formato `--hash=sha256:<64 hex>`, ausência de duplicatas, ordenação e volume
  mínimo de hashes. O stage `python-tools` foi construído em container
  descartável (`docker build --target python-tools ...`): instalação completa,
  `pip check` = `No broken requirements found.`, imports de `nxc`, `impacket`,
  `certipy`, `aiosmb` e `frida` OK.

## 2. npm — lockfile com integrities

- Arquivos novos: `scripts/toolchain/npm/package.json` e
  `scripts/toolchain/npm/package-lock.json` (`lockfileVersion: 3`).
- Dependências diretas exatas: `playwright@1.66.1`,
  `@playwright/mcp@0.0.88`, `@playwright/cli@0.1.27`.
- O lock contém as dependências transitivas resolvidas com `resolved`
  exclusivamente em `https://registry.npmjs.org/` e `integrity`
  `sha512-...` (inclusive o `playwright@1.67.0-alpha-2026-12-17` /
  `playwright-core@1.67.0-alpha-2026-12-17` que `@playwright/cli` e
  `@playwright/mcp` fixam upstream, aninhado ao lado do `playwright@1.66.1`
  de topo).
- Dockerfile: instala Node fixado (`install-node.sh`, SHA-256 por arch) e roda
  `npm ci --ignore-scripts --no-fund --no-audit --omit=dev` a partir do lock;
  copia `node_modules/` para `/usr/local/lib/node_modules/` (mantém
  `NODE_PATH=/usr/local/lib/node_modules` e `require("playwright")` usados pelo
  runner/sandbox) e cria os symlinks
  `/usr/local/bin/playwright`, `/usr/local/bin/playwright-cli`,
  `/usr/local/bin/playwright-mcp`. Depois executa
  `playwright install --with-deps chromium`.
- Validação: `verify_supply_chain.py` confere versões diretas, todas as
  entradas do lock com integrity sha512 válida (decodificada e com 64 bytes) e
  URLs do registry; build real da imagem temporária validou
  `playwright-mcp --help`, `playwright-cli --help` e lançamento headless do
  Chromium com Playwright (`BROWSER_OK ok p12`).

## 3. Ruby — Gemfile.lock para evil-winrm 4.1

- Arquivos novos: `scripts/toolchain/ruby/Gemfile` e
  `scripts/toolchain/ruby/Gemfile.lock`.
- `Gemfile`: `gem "evil-winrm", "4.1"`.
- `Gemfile.lock`: 29 specs de gems com versões exatas (transitivas incluindo
  `winrm 2.3.9`, `winrm-fs 1.3.7`, `ffi 1.17.4`, `gssapi 1.3.1`,
  `httpclient 2.11.0`, `logging 2.4.0`, etc.), sem fontes `GIT`/`PATH`;
  plataformas `ruby`, `x86_64-linux` e `aarch64-linux` (ffi compila da fonte
  quando necessário, como no stage anterior).
- Dockerfile: stage `ruby-tools` instala `ruby-bundler=2.3.15-2+deb12u1`
  (pinado no apt), roda
  `GEM_HOME=/out/gems GEM_PATH=/out/gems BUNDLE_FROZEN=true bundle install --frozen --no-cache`
  e valida `/out/gems/bin/evil-winrm`. O layout clássico do RubyGems foi
  preservado (`gems/bin/evil-winrm`), então o wrapper
  `scripts/toolchain/wrappers/evil-winrm` continua com
  `GEM_HOME=/opt/artex-tools/bin/gems` e executa
  `/opt/artex-tools/bin/gems/bin/evil-winrm`.
- Validação: `verify_supply_chain.py` valida o conteúdo do Gemfile/lock e o
  wiring do Dockerfile; stage `ruby-tools` e imagem final executaram
  `evil-winrm -h` (Evil-WinRM shell v4.1).

## 4. SBOM determinístico

- Script novo: `scripts/toolchain/generate-sbom.sh` (executável, testado com
  `bash -n`). Gera JSON estilo CycloneDX 1.5 (`bomFormat`, `specVersion: 1.5`,
  `serialNumber` determinístico via UUIDv5 do hash do conteúdo, `version: 1`,
  `metadata.component`, `components` ordenados; sem timestamp).
- Entradas configuráveis por variáveis: `ROOTFS` (default `/`),
  `TOOLCHAIN_DIR` (default diretório do script), `DOCKERFILE` (default
  `../../Dockerfile`), `SBOM_OUTPUT`/argumento posicional, `ARTEX_VERSION`,
  `SBOM_STRICT`.
- Componentes incluídos no `/usr/share/artex/sbom.json` da imagem final
  (693 componentes na build validada):
  - imagens base pinadas por digest extraídas do `Dockerfile` (3 containers:
    `debian:bookworm-slim`, `golang:1.26-bookworm`,
    `python:3.12-slim-bookworm`) + SO (`debian` 12);
  - 499 pacotes apt instalados, com versão real obtida via `dpkg-query
    --admindir=...` (inclui os 33 pins de `apt-packages.txt` marcados com
    `artex:pinned-version` e eventuais transitivos; divergência de pin é
    registrada e alertada em modo estrito);
  - Python: 111 componentes `pkg:pypi` (109 do lock com todos os hashes
    SHA-256 + 2 pacotes de fonte instalados no venv, `enum4linux-ng` e
    `netexec`), conferindo versão instalada no venv contra o lock;
  - npm: 7 componentes do lock com hash SHA-512 decodificado da integrity;
    Node 22.24.0 com hashes dos tarballs x64/arm64; componente do npm do
    runtime;
  - Ruby: 29 gems do `Gemfile.lock`;
  - binários/wrappers da toolchain em `/opt/artex-tools/bin`, jar do jadx,
    `sqlmap.py`, `artex-bounty-tool` e `/app/artex`, todos com SHA-256 e versão
    extraída dos pins/scripts (quando conhecida);
  - pins de `nuclei-templates` (v10.5.4 + SHA-256 do arquivo) e SecLists
    (commit + 12 hashes por arquivo nas properties, além do SHA-256 real dos
    13 arquivos instalados);
  - revisões do Playwright/Chromium presentes em `/ms-playwright` com SHA-256
    do executável principal.
- Dockerfile: gera `/usr/share/artex/sbom.json` no estágio final (cópia
  temporária dos metadados/locks/scripts em `/tmp/sbom`, removida na mesma
  layer) após todos os `COPY`s; `chmod 0644`.
- Testes: `verify_supply_chain.py` monta um rootfs fixture com dpkg status
  sintético para todos os pins apt, dist-info de todos os pacotes do lock
  Python, arquivos de binaries/wordlists/Chromium falsos e locks reais;
  executa o gerador duas vezes e exige bytes idênticos (determinismo), JSON
  válido, CycloneDX 1.5, imagens base, apt/transitivos, cobertura Python,
  npm/gem, versões/hashes de binários, templates, wordlists e Chromium.
  Também foi reexecutado dentro da imagem final com os metadados montados:
  `cmp` byte-a-byte contra `/usr/share/artex/sbom.json` = OK.

## 5. Otimização da imagem

Medições em imagem local (container `--rm`, sem tocar na produção):

| imagem | `docker image inspect .Size` / `docker images` | `du -sx -B1 /` no rootfs |
|---|---:|---:|
| antes: `ghcr.io/north-code-ltda/artex-global:sha-063fdc52b6b7` | 4.927.757.769 bytes (4,93 GB) | 3.606.986.752 bytes |
| depois: `artex-p12-supply-test` (temporária, removida) | 4.459.240.999 bytes (4,46 GB) | 3.216.785.408 bytes |
| redução | **468.516.770 bytes (~468,5 MB / -9,5%)** | **390.201.344 bytes (~390 MB / -10,8%)** |

Principais remoções (todas dentro do stage/layer que criou os arquivos, antes
de `COPY` ou na mesma layer `RUN`, para não deixar lixo em camadas anteriores):

- `/opt/artex-tools/bin/venv`: `__pycache__`/`*.pyc` (~92,4 MB), `pip` e
  `pip-*.dist-info`/`bin/pip*` (~13 MB), diretórios `tests` de pacotes
  (~1,5 MB) — feitos em `install-python-tools.sh` após `pip check`.
- `/opt/sqlmap`: `tests/`, `doc/`, `.github/` (~2,3 MB) removidos no stage
  `bounty-tools`.
- Ruby gems: `cache/`, `doc/`, `build_info/` removidos no stage `ruby-tools`.
- Final (mesma layer do apt/Node/Playwright): `/usr/local/include` (headers
  Node/Python ~69,5 MB), `/usr/share/doc`, `/usr/share/man`, `/usr/share/info`
  (~10 MB), `/usr/local/share/doc|man`, docs/man do npm (~2,7 MB), docs/tutor
  do Vim (~12,3 MB), `awscli/examples` (~22 MB), testes de
  `/usr/lib/python3/dist-packages` (~10 MB), `__pycache__`/`*.pyc`/`*.pyo` de
  `/usr` e `/usr/local` (~30 MB), `pip` global (6,8 MB), locales não usados do
  Chromium/headless shell (~93 MB — mantidos `en-US`, `pt-BR`, `es*`,
  `zh-CN`, `ja`, `ko`), caches apt/npm/logs, `PYTHONDONTWRITEBYTECODE=1` no
  ambiente final.
- Preservados e verificados: todos os binários Go/Rust das ferramentas
  (subfinder/httpx/katana/dnsx/nuclei/ffuf/gau/dalfox/gobuster/feroxbuster/
  chisel/ligolo/kerbrute/waybackurls/qsreplace), jadx 1.5.7 + Java 17,
  sqlmap 1.10.12, venv Python 3.12 (impacket 0.13.1, nxc/netexec 1.6.0,
  certipy 5.1.0, enum4linux-ng 1.3.10, frida etc.), evil-winrm 4.1 + Ruby
  3.1.2, Playwright/Node/npm, `/usr/local/lib/node_modules/playwright`,
  `/ms-playwright` (Chromium 1260, chromium_headless_shell 1260, ffmpeg),
  wordlists (13 arquivos), nuclei-templates (14.633 YAML), `/opt/artex-tools/bin`
  oculto no sandbox e ausente do `PATH` padrão.

Validações executadas:

- `./scripts/check-toolchain.sh` → `check-toolchain: OK (... locks/SBOM
  verified, ... wrapper tests passed)`; na execução final foram 21 testes
  Python do wrapper (os 19 originais + 2 adicionados por fluxo concorrente em
  `artex-bounty-tool`/`test_artex_bounty_tool.py`, arquivos não editados por
  esta frente).
- `docker build --target python-tools -t artex-p12-python-test .` → OK.
- `docker build --target ruby-tools -t artex-p12-ruby-test .` → OK.
- `docker build -t artex-p12-supply-test .` → OK (stage final gera SBOM).
- Smoke na imagem final: presença de todas as ferramentas/wrappers, versões
  (`node v22.24.0`, `npm 10.9.9`, Python 3.12.16, Ruby 3.1.2, nuclei 3.11.1,
  subfinder 2.17.0, jadx 1.5.7, sqlmap 1.10.12, nxc 1.6.0, impacket 0.13.1,
  certipy 5.1.0, enum4linux-ng 1.3.10, evil-winrm 4.1, feroxbuster 2.14.0,
  nmap 7.93, aws-cli 2.9.19, Java 17), `/usr/local/bin/playwright-mcp` e
  `playwright-cli` no PATH, lançamento headless do Chromium, zero
  `*.pyc`/`__pycache__`, SBOM reprodutível.

## 6. Verificação em `scripts/check-toolchain.sh`

Além dos checks pré-existentes (pins/SHA-256 dos artefatos, pins Go/Node/
wordlists/jadx, apt pinado, wrappers, base images digest-pinned, `bash -n`,
testes Python do wrapper `artex-bounty-tool` — arquivo não editado por esta
frente), foram adicionados:

- existência de `requirements-python.lock.txt`, `npm/package.json`,
  `npm/package-lock.json`, `ruby/Gemfile`, `ruby/Gemfile.lock`,
  `generate-sbom.sh`, `verify_supply_chain.py`;
- exigência no Dockerfile de `--require-hashes`, `--no-deps`,
  `--disable-pip-version-check`, `pip check`, lock pip/npm/Gemfile.lock,
  `bundle install`, `GEM_HOME=/out/gems`, `generate-sbom.sh` e
  `/usr/share/artex/sbom.json`, além do wrapper `evil-winrm`;
- `verify_supply_chain.py` rodando as checagens profundas de locks, integrities
  npm, Gemfile.lock, wiring do Dockerfile/installer e fixture determinística do
  SBOM.

## 7. Riscos e residuais honestos

- **Apt transitivo**: apenas os 33 pacotes de topo em `apt-packages.txt` têm
  versão fixada; dependências transitivas do Debian e as instaladas por
  `playwright install --with-deps` não têm versão fixada no arquivo (o SBOM
  registra a versão instalada real de todos os 499 pacotes, mas a
  reprodutibilidade bit-a-bit do apt depende do snapshot/assinatura do
  repositório Debian).
- **Ruby**: o `Gemfile.lock` fixa versões exatas das 29 gems e o Bundler 2.3.15
  do Debian é pinado por apt, mas esse lockfile não possui checksums por gem
  (limitação da versão do Bundler empacotada no bookworm); a verificação usa
  TLS/assinatura do rubygems.org. Atualização de lock requer rede.
- **npm**: o lock tem integrities SHA-512 para todos os tarballs; os pacotes
  `@playwright/cli@0.1.27` e `@playwright/mcp@0.0.88` fixam upstream um
  `playwright@1.67.0-alpha-2026-12-17` (transitivo pinado no lock, não é o
  `playwright@1.66.1` de topo); qualquer atualização deve ser regenerada com
  `npm install --package-lock-only` e revisão.
- **Chromium/Playwright**: a revisão do browser é baixada por
  `playwright install --with-deps chromium` (não há checksum no lock npm);
  o SBOM registra a revisão instalada e o SHA-256 do executável principal.
  Locales removidos (ficaram 6 idiomas) fazem fallback para `en-US` em locales
  não mantidos; Chromium completo e headless shell foram preservados.
- **Python**: o lock cobre todos os wheels/sdists da versão no PyPI, mas
  pacotes instalados de tarballs GitHub (`netexec`, `enum4linux-ng`) e fontes
  `jwt_tool`/`graphql-cop` continuam verificados por SHA-256 próprio do
  tarball, não por hash de wheel no lock. O lock não inclui `pip` (removido do
  venv após `pip check`); reinstalação/atualização exige rede.
- **Otimização**: a imagem ainda é grande (~4,46 GB reportados / ~3,22 GB no
  rootfs) devido a Chromium+headless shell (~663 MB), binários Go (~433 MB),
  jadx/Java, Frida (~143 MB), wordlists/templates e bibliotecas apt; não
  foram removidos WidevineCdm, fontes, drivers Mesa/dri, Android framework-res
  nem ferramentas para evitar quebrar funcionalidades. A remoção de
  `/usr/share/doc` reduz copyrights no runtime (licenças seguem no repositório
  upstream).
- **Multi-arch**: o lock Ruby inclui `aarch64-linux` (ffi por fonte) e os
  hashes Python cobrem wheels de todas as plataformas, mas a build completa
  validada e o smoke foram em `linux/amd64`; arm64 não foi executado nesta
  frente. A build completa temporária foi removida ao final.
