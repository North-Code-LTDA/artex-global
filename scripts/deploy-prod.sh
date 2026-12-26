#!/usr/bin/env bash
# Deploy incremental do fork ARTEX em /opt/artex (produção na VPS).
# Uso:
#   scripts/deploy-prod.sh build [--tag sha-<12>]   # builda imagem local imutável a partir do checkout atual
#   scripts/deploy-prod.sh deploy <tag>             # backup + troca tag + up -d artex + smoke
#   scripts/deploy-prod.sh rollback <backup_dir>    # restaura tag anterior e sobe só o artex
# Requer: docker, docker compose, git, go, node/npm (para build local), acesso a /opt/artex.
# Nunca imprime segredos (.env) e nunca remove volumes/artex_pgdata.
set -euo pipefail

PROD_DIR="${ARTEX_PROD_DIR:-/opt/artex}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE_REPO="ghcr.io/north-code-ltda/artex-global"
COMPOSE_FILE="$PROD_DIR/docker-compose.yml"
OVERRIDE_FILE="$PROD_DIR/docker-compose.override.yml"
ENV_FILE="$PROD_DIR/.env"

die() { echo "[deploy] erro: $*" >&2; exit 1; }
info() { echo "[deploy] $*"; }

short_sha() {
  git -C "$REPO_DIR" rev-parse --short=12 HEAD
}

build_image() {
  local tag="${1:-}"
  if [ -z "$tag" ]; then
    tag="sha-$(short_sha)"
  fi
  case "$tag" in
    sha-*) ;;
    *) die "tag deve ser imutável sha-<12> (recebido: $tag)" ;;
  esac
  if [ -n "$(git -C "$REPO_DIR" status --porcelain)" ]; then
    die "árvore de trabalho suja em $REPO_DIR; faça commit antes do build"
  fi
  info "build local da imagem ${IMAGE_REPO}:${tag}"
  (
    cd "$REPO_DIR/web"
    if [ ! -d node_modules ]; then npm ci --no-audit --no-fund; fi
    npm run build:static
  )
  rm -rf "$REPO_DIR/server/webui/dist"
  mkdir -p "$REPO_DIR/server/webui/dist" "$REPO_DIR/dist/amd64"
  cp -a "$REPO_DIR/web/out/." "$REPO_DIR/server/webui/dist/"
  (
    cd "$REPO_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui \
      -ldflags "-s -w -X main.version=${tag}" \
      -o dist/amd64/artex ./cmd/artex
    docker build --platform linux/amd64 --build-arg TARGETARCH=amd64 \
      --build-arg ARTEX_VERSION="${tag}" \
      -t "${IMAGE_REPO}:${tag}" .
  )
  info "imagem local pronta: ${IMAGE_REPO}:${tag}"
}

prepare_runtime_dirs() {
  mkdir -p "$PROD_DIR/run/sandbox" "$PROD_DIR/data/tasks" "$PROD_DIR/data/sessions"
  chmod 700 "$PROD_DIR/run/sandbox"
  mkdir -p "$PROD_DIR/run/sandbox/grants"
  chmod 700 "$PROD_DIR/run/sandbox/grants"
}

sync_compose() {
  local src="$REPO_DIR/docker-compose.yml"
  [ -f "$src" ] || return 0
  local tmp="$PROD_DIR/docker-compose.yml.new"
  cp "$src" "$tmp"
  chmod 644 "$tmp"
  if [ -f "$ENV_FILE" ]; then
    docker compose --env-file "$ENV_FILE" -f "$tmp" -f "$OVERRIDE_FILE" config -q \
      || { rm -f "$tmp"; die "docker-compose.yml novo inválido (config falhou)"; }
  fi
  mv "$tmp" "$COMPOSE_FILE"
}

ensure_override() {
  local tag="$1"
  if [ ! -f "$OVERRIDE_FILE" ]; then
    cat > "$OVERRIDE_FILE" <<EOF
services:
  artex:
    image: ${IMAGE_REPO}:\${ARTEX_TAG:-${tag}}
EOF
  fi
}

set_env_tag() {
  local tag="$1"
  [ -f "$ENV_FILE" ] || die "não encontrado: $ENV_FILE"
  local tmp
  tmp="$(mktemp)"
  chmod 600 "$tmp"
  python3 - "$ENV_FILE" "$tmp" "$tag" <<'PY'
import sys, re
src, dst, tag = sys.argv[1], sys.argv[2], sys.argv[3]
out = []
found = False
for line in open(src, encoding="utf-8"):
    if re.match(r"^ARTEX_TAG=", line):
        out.append(f"ARTEX_TAG={tag}\n"); found = True
    else:
        out.append(line)
if not found:
    out.append(f"ARTEX_TAG={tag}\n")
open(dst, "w", encoding="utf-8").writelines(out)
PY
  mv "$tmp" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
}

ensure_selfupdate_disabled() {
  [ -f "$ENV_FILE" ] || die "não encontrado: $ENV_FILE"
  if ! grep -q '^ARTEX_SELFUPDATE_DISABLED=' "$ENV_FILE"; then
    printf '\nARTEX_SELFUPDATE_DISABLED=1\n' >> "$ENV_FILE"
  else
    sed -i 's/^ARTEX_SELFUPDATE_DISABLED=.*/ARTEX_SELFUPDATE_DISABLED=1/' "$ENV_FILE"
  fi
}

backup_prod() {
  local old_image="$1"
  umask 077
  local ts bk
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  bk="$PROD_DIR/backups/$ts"
  mkdir -p "$PROD_DIR/backups"
  install -d -m 700 "$bk"
  info "backup em $bk"
  docker exec artex-postgres-1 sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$bk/artex.dump"
  if [ -d "$PROD_DIR/data" ]; then tar -C "$PROD_DIR" -czf "$bk/data.tar.gz" data; fi
  if [ -d "$PROD_DIR/skills" ]; then tar -C "$PROD_DIR" -czf "$bk/skills.tar.gz" skills; fi
  cp -a "$COMPOSE_FILE" "$bk/docker-compose.yml"
  [ -f "$OVERRIDE_FILE" ] && cp -a "$OVERRIDE_FILE" "$bk/docker-compose.override.yml" || true
  install -m 600 "$ENV_FILE" "$bk/.env"
  printf '%s\n' "$old_image" > "$bk/previous-image.txt"
  (cd "$bk" && sha256sum artex.dump data.tar.gz skills.tar.gz > SHA256SUMS 2>/dev/null || true)
  echo "$bk"
}

smoke() {
  local expect_tag="$1"
  local tries=30
  while [ $tries -gt 0 ]; do
    if body="$(curl -fsS -m 3 http://127.0.0.1:8787/api/health 2>/dev/null)"; then
      echo "$body"
      case "$body" in
        *"$expect_tag"*) ;;
        *) echo "[deploy] aviso: versão em /api/health não corresponde a $expect_tag" >&2 ;;
      esac
      break
    fi
    tries=$((tries-1)); sleep 1
  done
  if [ $tries -eq 0 ]; then die "smoke: /api/health não respondeu"; fi
  docker compose -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" ps 2>/dev/null || docker compose -f "$COMPOSE_FILE" ps
  docker logs --since 5m artex-artex-1 2>&1 | grep -Ei 'panic|fatal|migration failed' && die "smoke: erro nos logs recentes do artex" || true
  if docker compose -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" config --services 2>/dev/null | grep -qx sandbox; then
    local tr=20
    while [ $tr -gt 0 ]; do
      if [ "$(docker inspect -f '{{.State.Running}}' artex-sandbox-1 2>/dev/null || true)" = "true" ] \
         && [ -S "$PROD_DIR/run/sandbox/runner.sock" ]; then
        break
      fi
      tr=$((tr-1)); sleep 1
    done
    if [ $tr -eq 0 ]; then die "smoke: sandbox sidecar não ficou pronto (container/socket)"; fi
    local sock_mode
    sock_mode="$(stat -c '%a' "$PROD_DIR/run/sandbox/runner.sock" 2>/dev/null || true)"
    [ "$sock_mode" = "600" ] || die "smoke: runner.sock com permissão inesperada ($sock_mode, esperado 600)"
    if [ -S "$PROD_DIR/run/sandbox/egress-proxy.sock" ]; then
      local egress_mode
      egress_mode="$(stat -c '%a' "$PROD_DIR/run/sandbox/egress-proxy.sock" 2>/dev/null || true)"
      [ "$egress_mode" = "600" ] || die "smoke: egress-proxy.sock com permissão inesperada ($egress_mode, esperado 600)"
    fi
    docker logs --since 5m artex-sandbox-1 2>&1 | grep -Ei 'panic|fatal|init failed|isolation setup failed|rootless self-test failed' && die "smoke: erro nos logs recentes do sandbox" || true
    # P11 security_opt/AppArmor checks apply only when the active compose is a
    # P11 compose (rollback restores pre-P11 compose files without the profile;
    # the same service name/sandbox socket checks above stay mandatory).
    if grep -q 'artex-p11-sandbox' "$COMPOSE_FILE" 2>/dev/null; then
      sopts="$(docker inspect -f '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}' artex-sandbox-1 2>/dev/null || true)"
      for opt in 'seccomp=unconfined' 'apparmor=artex-p11-sandbox'; do
        case "$sopts" in
          *"$opt"*) ;;
          *) die "smoke: sandbox sem security_opt P11 ($opt)" ;;
        esac
      done
      # systempaths=unconfined is consumed by Docker into empty masked/readonly
      # path lists (it is not a persisted SecurityOpt string).
      if [ "$(docker inspect -f '{{json .HostConfig.MaskedPaths}}' artex-sandbox-1 2>/dev/null || true)" != "[]" ]; then
        die "smoke: sandbox com maskedPaths default (systempaths=unconfined ausente)"
      fi
      aa="$(docker exec artex-sandbox-1 cat /proc/self/attr/current 2>/dev/null || true)"
      case "$aa" in
        *artex-p11-sandbox*) ;;
        *) die "smoke: AppArmor artex-p11-sandbox não ativo no sandbox ($aa)" ;;
      esac
    fi
  fi
}

# P11: the sandbox sidecar uses a host-loaded AppArmor profile (custom userns +
# mount allowance; docker-default blocks mount in unprivileged user namespaces
# on this host). Load/refresh it before recreating the sidecar; fail closed
# before touching production if the host cannot apply it.
ensure_sandbox_apparmor() {
  local profile_src="$REPO_DIR/sandbox/apparmor/artex-p11-sandbox"
  local profile_dst="/etc/apparmor.d/artex-p11-sandbox"
  local compose_src="${1:-$COMPOSE_FILE}"
  if [ ! -f "$compose_src" ] || ! grep -q 'artex-p11-sandbox' "$compose_src"; then
    return 0
  fi
  [ -f "$profile_src" ] || die "perfil AppArmor ausente: $profile_src"
  command -v apparmor_parser >/dev/null 2>&1 || die "apparmor_parser não encontrado (necessário para o sidecar P11)"
  install -m 644 "$profile_src" "$profile_dst"
  apparmor_parser -r -W "$profile_dst" || die "falha ao carregar perfil AppArmor artex-p11-sandbox"
  info "perfil AppArmor artex-p11-sandbox carregado"
}

deploy_tag() {
  local tag="$1"
  case "$tag" in sha-*) ;; *) die "tag deve ser imutável sha-<12>" ;; esac
  [ -f "$COMPOSE_FILE" ] || die "não encontrado: $COMPOSE_FILE"
  if ! docker image inspect "${IMAGE_REPO}:${tag}" >/dev/null 2>&1; then
    die "imagem ${IMAGE_REPO}:${tag} não existe localmente; rode build ou docker pull"
  fi
  local old_image
  old_image="$(docker inspect -f '{{.Config.Image}}' artex-artex-1 2>/dev/null || true)"
  # Load/validate the P11 AppArmor profile from the new compose BEFORE mutating
  # production compose/.env or restarting containers (fail closed early).
  ensure_sandbox_apparmor "$REPO_DIR/docker-compose.yml"
  local bk
  bk="$(backup_prod "$old_image")"
  ensure_override "$tag"
  sync_compose
  prepare_runtime_dirs
  set_env_tag "$tag"
  ensure_selfupdate_disabled
  info "subindo artex (+ sandbox sidecar) com ${IMAGE_REPO}:${tag} (backup: $bk)"
  # Keep postgres untouched (already healthy); start/recreate only artex and
  # the sandbox sidecar when present in the compose file.
  local services=(artex)
  if docker compose -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" config --services 2>/dev/null | grep -qx sandbox; then
    services+=(sandbox)
  fi
  docker compose -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" up -d --remove-orphans --no-deps "${services[@]}"
  smoke "$tag"
  info "deploy concluído: tag=${tag} backup=${bk}"
}

rollback() {
  local bk="$1"
  [ -d "$bk" ] || die "backup dir inválido: $bk"
  local old_image
  old_image="$(cat "$bk/previous-image.txt" 2>/dev/null || true)"
  [ -n "$old_image" ] || die "previous-image.txt vazio"
  local old_tag="${old_image##*:}"
  info "rollback para ${old_image}"
  # Restore the compose files captured in the backup (removes the sandbox
  # service when rolling back to a pre-P4.1 release) before bringing artex up.
  if [ -f "$bk/docker-compose.yml" ]; then cp -a "$bk/docker-compose.yml" "$COMPOSE_FILE"; fi
  if [ -f "$bk/docker-compose.override.yml" ]; then cp -a "$bk/docker-compose.override.yml" "$OVERRIDE_FILE"; fi
  set_env_tag "$old_tag"
  ensure_selfupdate_disabled
  local services=(artex)
  if docker compose -f "$COMPOSE_FILE" ${OVERRIDE_FILE:+-f "$OVERRIDE_FILE"} config --services 2>/dev/null | grep -qx sandbox; then
    services+=(sandbox)
  fi
  docker compose -f "$COMPOSE_FILE" ${OVERRIDE_FILE:+-f "$OVERRIDE_FILE"} up -d --remove-orphans --no-deps "${services[@]}"
  smoke "$old_tag"
  info "rollback concluído para ${old_tag}"
}

case "${1:-}" in
  build)
    shift
    tag=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --tag) shift; tag="${1:-}" ;;
        *) die "arg inválido: $1" ;;
      esac
      shift || true
    done
    build_image "$tag"
    ;;
  deploy)
    [ -n "${2:-}" ] || die "uso: deploy <tag>"
    deploy_tag "$2"
    ;;
  rollback)
    [ -n "${2:-}" ] || die "uso: rollback <backup_dir>"
    rollback "$2"
    ;;
  *)
    die "uso: $0 {build [--tag sha-<12>]|deploy <tag>|rollback <backup_dir>}"
    ;;
esac
