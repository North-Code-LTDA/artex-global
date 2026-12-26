# syntax=docker/dockerfile:1
#
# 실행 전용 이미지(이미지 안에서 컴파일하지 않음): 상용 도구만 설치하고, **미리 컴파일한 Linux 단일 바이너리**를 넣는다.
# 바이너리는 CI 의 binaries job 이 크로스 컴파일하며(순수 Go, QEMU 없음), 목표 아키텍처별로
# 빌드 컨텍스트의 dist/<TARGETARCH>/artex 에 둔다. 이렇게 하면 다중 아키텍처 빌드에서 arm64 는 apt 계층만
# 에뮬레이션하면 되고, Next/Go 컴파일은 더 이상 에뮬레이션하지 않아 훨씬 빠르다.
#
# 로컬에서 이미지를 수동으로 빌드할 때는 먼저 바이너리를 직접 준비한다:
#   cd web && npm run build:static && cd ..
#   mkdir -p server/webui && cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
# P4C/P10: pinned, checksum-verified toolchain (recon, web/API, AD/network,
# pivoting, mobile, cloud, browser, wordlists). Base images are pinned by
# digest; apt top-level packages are version-pinned via apt-packages.txt.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS bounty-tools
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 curl=7.88.1-10+deb12u15 unzip=6.0-28+deb12u1 \
      tar=1.34+dfsg-1.2+deb12u1 gzip=1.12-1 coreutils=9.1-1 \
    && rm -rf /var/lib/apt/lists/*
ARG TARGETARCH
COPY scripts/toolchain/install-toolchain.sh scripts/toolchain/install-jadx.sh /tmp/
RUN chmod +x /tmp/install-toolchain.sh /tmp/install-jadx.sh \
    && /tmp/install-toolchain.sh "${TARGETARCH:-amd64}" /out \
    && /tmp/install-jadx.sh /out

# waybackurls, qsreplace and kerbrute have no official arm64 release binary
# (or are pure Go modules); build pinned modules for the target arch.
FROM golang:1.26-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS go-builder
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" GOBIN=/out \
      go install github.com/tomnomnom/waybackurls@v0.1.0 \
    && CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" GOBIN=/out \
      go install github.com/tomnomnom/qsreplace@v0.0.3 \
    && CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" GOBIN=/out \
      go install github.com/ropnop/kerbrute@v1.0.3 \
    && chmod 0755 /out/waybackurls /out/qsreplace /out/kerbrute

# P4.1/P1.3: pinned nuclei templates embedded at build time (hash-verified).
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS nuclei-templates
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 curl=7.88.1-10+deb12u15 \
      tar=1.34+dfsg-1.2+deb12u1 gzip=1.12-1 \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/toolchain/install-nuclei-templates.sh /tmp/install-nuclei-templates.sh
RUN chmod +x /tmp/install-nuclei-templates.sh && /tmp/install-nuclei-templates.sh /out

# P10: pinned SecLists wordlists (per-file SHA-256 at a fixed commit).
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS wordlists
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 curl=7.88.1-10+deb12u15 coreutils=9.1-1 \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/toolchain/install-wordlists.sh /tmp/install-wordlists.sh
RUN chmod +x /tmp/install-wordlists.sh && /tmp/install-wordlists.sh /out

# P10: pinned Python venv (web/AD/cloud/mobile tools). The whole tool tree
# lives under /opt/artex-tools/bin so the sandbox tmpfs hides it in bounty.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS python-tools
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 curl=7.88.1-10+deb12u15 \
      tar=1.34+dfsg-1.2+deb12u1 gzip=1.12-1 build-essential=12.9 \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/toolchain/install-python-tools.sh scripts/toolchain/requirements-python.txt /tmp/tc/
RUN chmod +x /tmp/tc/install-python-tools.sh \
    && /tmp/tc/install-python-tools.sh /opt/artex-tools/bin \
    && rm -rf /root/.cache /tmp/tc

# P10: evil-winrm Ruby gem (pinned top-level version) in a discarded builder
# that matches the Debian bookworm Ruby runtime exactly.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS ruby-tools
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates=20250419~deb12u2 ruby=1:3.1 ruby-dev=1:3.1 build-essential=12.9 \
      libreadline-dev=8.2-1.3 \
    && rm -rf /var/lib/apt/lists/*
RUN gem install --no-document --install-dir /out/gems evil-winrm -v 4.1 \
    && rm -rf /out/gems/cache \
    && test -x /out/gems/bin/evil-winrm

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
# 상용 도구: ripgrep / curl / vim 에 더해 recon·AD·pivoting·mobile·cloud 묶음.
# 버전은 scripts/toolchain/apt-packages.txt 에 고정(pinned)되어 있다.
COPY scripts/toolchain/apt-packages.txt /tmp/apt-packages.txt
COPY scripts/toolchain/install-node.sh /tmp/install-node.sh
RUN apt-get update \
    && xargs -r -a /tmp/apt-packages.txt apt-get install -y --no-install-recommends \
    && chmod +x /tmp/install-node.sh \
    && /tmp/install-node.sh "${TARGETARCH:-amd64}" /usr/local \
    && rm -f /tmp/apt-packages.txt /tmp/install-node.sh \
    && npm install -g --no-fund --no-audit --ignore-scripts \
         playwright@1.66.1 @playwright/mcp@0.0.88 @playwright/cli@0.1.27 \
    && playwright-cli --help >/dev/null \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && npm cache clean --force \
    && rm -rf /root/.cache /root/.npm /var/lib/apt/lists/*
# P4C/P10: pinned offline wordlists + hidden raw tool binaries/wrappers. The
# raw binaries live outside PATH (/opt/artex-tools/bin) and are hidden by
# tmpfs in the bounty sandbox; the server executes them via its API. Raw
# binaries in /opt/artex-tools/bin are appended to PATH for pentest/redteam
# (the sandbox runner overrides PATH and tmpfs hides the directory in bounty).
RUN mkdir -p /opt/artex-tools/bin
COPY --from=bounty-tools /out/subfinder /out/httpx /out/katana /out/dnsx /out/nuclei \
     /out/ffuf /out/gau /out/dalfox /out/gobuster /out/feroxbuster /out/chisel \
     /out/ligolo-proxy /out/ligolo-agent /opt/artex-tools/bin/
COPY --from=bounty-tools /out/jadx-dist /opt/artex-tools/bin/jadx-dist
COPY --from=go-builder /out/waybackurls /out/qsreplace /out/kerbrute /opt/artex-tools/bin/
COPY --from=python-tools /opt/artex-tools/bin/ /opt/artex-tools/bin/
COPY --from=ruby-tools /out/gems /opt/artex-tools/bin/gems
COPY --from=bounty-tools /opt/sqlmap /opt/sqlmap
COPY scripts/toolchain/artex-bounty-tool /usr/local/bin/artex-bounty-tool
COPY scripts/toolchain/wrappers/jadx /opt/artex-tools/bin/jadx
COPY scripts/toolchain/wrappers/jwt_tool /opt/artex-tools/bin/jwt_tool
COPY scripts/toolchain/wrappers/graphql-cop /opt/artex-tools/bin/graphql-cop
COPY scripts/toolchain/wrappers/evil-winrm /opt/artex-tools/bin/evil-winrm
COPY scripts/toolchain/wordlists/ /usr/share/artex/wordlists/
COPY --from=wordlists /out/ /usr/share/artex/wordlists/
COPY --from=nuclei-templates /out /opt/nuclei-templates
RUN ln -sf /opt/sqlmap/sqlmap.py /opt/artex-tools/bin/sqlmap \
    && ln -sfn jwt_tool /opt/artex-tools/bin/jwt-tool \
    && for src in /opt/artex-tools/bin/venv/bin/*; do \
         base="${src##*/}"; \
         case "$base" in python*|pip*|activate|activate.*|Activate.ps1) continue ;; esac; \
         [ -e "/opt/artex-tools/bin/$base" ] || ln -sfn "venv/bin/$base" "/opt/artex-tools/bin/$base"; \
       done \
    && for src in /opt/artex-tools/bin/venv/bin/*.py; do \
         base="${src##*/}"; base="${base%.py}"; \
         [ -e "/opt/artex-tools/bin/impacket-$base" ] || ln -sfn "venv/bin/${src##*/}" "/opt/artex-tools/bin/impacket-$base"; \
       done \
    && chmod 0755 /usr/local/bin/artex-bounty-tool /opt/sqlmap/sqlmap.py \
    && chmod 0755 /opt/artex-tools/bin/* \
    && rm -rf /tmp/* /var/tmp/*
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/artex-tools/bin
WORKDIR /app
# 미리 컴파일한 해당 아키텍처 바이너리(dist/amd64/artex 또는 dist/arm64/artex)
COPY dist/${TARGETARCH}/artex /app/artex
# 감시 기동 스크립트: 프로세스 종료 후 종료 코드에 따라 다시 띄울지 결정하며, 화면의 원클릭 업데이트가 이 스크립트로 교체를 완료한다.
# 이 스크립트는 동시에 SIGTERM 을 artex 로 전달하는 일도 맡는다: docker stop 은 신호를 PID 1 에만 보내므로,
# 전달하지 않으면 artex 가 신호를 받지 못해 우아한 종료를 못 하고 10 초 뒤 SIGKILL 로 강제 종료된다.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/
# data/(SQLite + jwt.key) 영속화 지점
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
