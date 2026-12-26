#!/usr/bin/env bash
# Reproducible P11 Option A prototype runner.
# Builds the static Go prototype helper on the host, loads a temporary
# AppArmor profile (removed on exit), and runs all checks in a disposable
# container named artex-p11-proto-* using the local production image as the
# toolchain rootfs baseline. It does NOT touch production containers, /opt/artex,
# compose files, existing runner code, or git state.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="${P11_PROTO_IMAGE:-ghcr.io/north-code-ltda/artex-global:sha-87d987ac77de}"
BIN="/tmp/p11proto"
PROFILE_SRC="$REPO/sandbox/prototype/apparmor/artex-p11-proto"
EVIDENCE="${P11_PROTO_EVIDENCE:-$REPO/docs/tasks/p11-isolamento-real/prototype-evidence.log}"
C_DEFAULT="artex-p11-proto-aa-default"
C_TEST="artex-p11-proto-test"

cleanup() {
  docker rm -f "$C_DEFAULT" "$C_TEST" >/dev/null 2>&1 || true
  apparmor_parser -R "$PROFILE_SRC" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cd "$REPO"
mkdir -p "$(dirname "$EVIDENCE")"
{
  echo "=== P11 Option A prototype evidence ==="
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  echo "repo=$REPO head=$(git rev-parse --short HEAD) branch=$(git rev-parse --abbrev-ref HEAD)"
  echo "image=$IMAGE"
  echo "host_kernel=$(uname -r) docker=$(docker version --format '{{.Server.Version}}')"
  echo "unprivileged_userns_clone=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo n/a) max_user_namespaces=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo n/a) apparmor_restrict_unprivileged_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
  echo

  echo "=== Build static prototype helper ==="
  CGO_ENABLED=0 go build -trimpath -o "$BIN" ./sandbox/prototype/cmd/p11proto
  sha256sum "$BIN" | sed "s#$BIN#p11proto#"
  /tmp/p11proto 2>&1 | head -1 || true
  echo

  echo "=== Probe 0: default Docker AppArmor (docker-default) blocks mount inside userns ==="
  docker run --rm --name "$C_DEFAULT" --user 65534:65534 --entrypoint /bin/bash \
    --cap-drop ALL --security-opt no-new-privileges:true --security-opt seccomp=unconfined \
    --network none "$IMAGE" -lc '
      set -u
      echo "profile=$(cat /proc/self/attr/current)"
      unshare -Ur true; echo "unshare_U_rc=$?"
      unshare -Ur -m --propagation unchanged sh -c "
        mkdir -p /tmp/r
        python3 -c '\''import ctypes,os; l=ctypes.CDLL(\"libc.so.6\",use_errno=True); r=l.mount(b\"tmpfs\",b\"/tmp/r\",b\"tmpfs\",0,b\"size=1m\"); print(\"mount_tmpfs_rc\",r,\"errno\",ctypes.get_errno(),os.strerror(ctypes.get_errno()))'\''
      " || echo "unshare_mount_rc=$?"
    ' 2>&1 || true
  echo

  echo "=== Probe 1: load temporary AppArmor profile (for userns+mount) ==="
  apparmor_parser -r -W "$PROFILE_SRC"
  echo "loaded profile artex-p11-proto"
  echo

  echo "=== Main disposable container: artex-p11-proto-test (sidecar-like caps, no network, pids_limit=512) ==="
  docker run --name "$C_TEST" \
    --entrypoint /tmp/p11proto \
    --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL \
    --cap-add NET_ADMIN --cap-add SETGID --cap-add SETUID \
    --security-opt no-new-privileges:true \
    --security-opt seccomp=unconfined \
    --security-opt apparmor=artex-p11-proto \
    --security-opt systempaths=unconfined \
    --network none \
    --pids-limit 512 \
    -v "$BIN:/tmp/p11proto:ro" \
    "$IMAGE" test 2>&1 || true
  echo
  echo "=== Done ==="
} | tee "$EVIDENCE"
