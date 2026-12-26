#!/usr/bin/env bash
# P10: downloads selected pinned SecLists wordlists (commit + per-file SHA-256)
# into the output directory. Used only at Docker image build time.
set -euo pipefail

OUT="${1:-/out}"
COMMIT="145f1f45ba7bc5fd6b3966d3a79bf95654deb20e"
BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/${COMMIT}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

fetch() { # relpath outname sha256
  local rel="$1" name="$2" sha="$3" dest="$OUT/$2"
  curl -fsSL --retry 3 --max-time 120 -o "$dest" "$BASE/$rel"
  echo "${sha}  ${dest}" | sha256sum -c - >/dev/null
  # Strip NULs/CR and make world-readable; reject empty lists.
  tr -d '\000\r' < "$dest" > "$TMP/list" && mv "$TMP/list" "$dest"
  [ -s "$dest" ] || { echo "wordlist $rel is empty" >&2; exit 1; }
  chmod 0644 "$dest"
}

fetch "Discovery/Web-Content/common.txt" "seclists-common.txt" "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a"
fetch "Discovery/Web-Content/raft-small-words.txt" "raft-small-words.txt" "1aadf7dafde5ca68f5e5160c9206f7be6f6fc701775cdea30ba01bbb6d8db8ad"
fetch "Discovery/Web-Content/raft-small-directories.txt" "raft-small-directories.txt" "06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f"
fetch "Discovery/Web-Content/raft-medium-words.txt" "raft-medium-words.txt" "47b14d909ddf6533bf5fd677e702f4056c5e2e975c89688f91312196ffac9c0a"
fetch "Discovery/Web-Content/raft-medium-directories.txt" "raft-medium-directories.txt" "a9626959f818d9e198259665c5a88053b7b061c538f46da215d172bcba305fe9"
fetch "Discovery/Web-Content/big.txt" "big.txt" "6ab91eeb559ffc90ab6f439bd29f1bf469b7cb2f3073053ad9b9465f9fff8185"
fetch "Discovery/Web-Content/api/api-endpoints.txt" "api-endpoints.txt" "7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46"
fetch "Discovery/Web-Content/graphql.txt" "graphql.txt" "38db856024fd1cd858ad9e695c443e09038d2e29737eedc321749d92fdf4accd"
fetch "Discovery/DNS/subdomains-top1million-20000.txt" "subdomains-top20000.txt" "685fad386d19c3b7ecbcd18645606bc5c47a3b2339fa3d79f44c46bd9e79c1ef"
fetch "Usernames/top-usernames-shortlist.txt" "top-usernames-shortlist.txt" "dc44775d12dcdb4027017623ffaa935a018944839ce4b204ccb0c6ef566db5dd"
fetch "Passwords/Common-Credentials/10k-most-common.txt" "10k-most-common.txt" "68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce"
fetch "Passwords/Common-Credentials/top-passwords-shortlist.txt" "top-passwords-shortlist.txt" "963fba2556fcec7ec1d8234c65dda3b7943c6b38d28146121ffa3562a5837966"

echo "installed pinned SecLists wordlists: $(find "$OUT" -type f | wc -l) files"
