#!/usr/bin/env bash
#
# scripts/tests/docker/cbom-check-matrix.sh — feature 0110 install matrix.
#
# Proves that a native install runs `vulture check --types cbom` on every
# supported distro, with NO network and NO system Python: the release tarball
# bundles CPython 3.12, so a bare image is the honest host.
#
# Per image, inside `docker run --network none`:
#   1. install.sh installs the tarball offline (VULTURE_OFFLINE_TARBALL +
#      VULTURE_VERSION + VULTURE_ALLOW_UNSIGNED, as pbs-bundle-smoke.sh does);
#   2. in a small repository that generates an RSA-2048 key, `vulture check
#      --types cbom` is started through the ~/.local/bin symlink (D18) and must
#      exit 0 (alert-only, D9) and print the RSA-2048 finding;
#   3. `--output json=… --output cyclonedx=… --output sarif=… --output csv=…`
#      must write a vulture-check/1 report with >= 1 finding, a CycloneDX 1.6
#      document, SARIF 2.1.0 and a CSV with a header and a row;
#   4. `--exit-on high` must exit 1.
#
# Usage: cbom-check-matrix.sh <tarball.tar.gz> [image ...]
#   Default images: ubuntu 22.04/24.04/26.04, debian stable/testing, fedora,
#   kali rolling. Exits non-zero when any image fails.
set -uo pipefail

TARBALL=${1:?usage: $0 <vulture-*.tar.gz> [image ...]}
shift
[ -f "$TARBALL" ] || { echo "FAIL tarball not found: $TARBALL" >&2; exit 2; }
IMAGES=("$@")
[ ${#IMAGES[@]} -gt 0 ] || IMAGES=(ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:stable
    debian:testing fedora:latest kalilinux/kali-rolling)

REPO=$(cd "$(dirname "$0")/../../.." && pwd)
FIXDIR=$(cd "$(dirname "$TARBALL")" && pwd)
TARNAME=$(basename "$TARBALL")
VER=$(printf '%s' "$TARNAME" | sed -E 's/^vulture-(.*)-(linux|darwin)-(amd64|arm64)\.tar\.gz$/\1/')

# The script run inside each container. POSIX sh: the bare images differ.
read -r -d '' INNER <<'SH'
set -eu
fail() { echo "FAIL $*" >&2; exit 1; }
if command -v python3 >/dev/null 2>&1; then echo "note: host python3 $(command -v python3)"; else echo "note: no host python3"; fi
mkdir -p /work && cp "/fix/$TARNAME" /work/
( cd /work && sha256sum "$TARNAME" > SHA256SUMS && : > "${TARNAME%.tar.gz}.sig" )
export HOME=/root VULTURE_HOME=/root/.vulture VULTURE_OFFLINE_TARBALL="/work/$TARNAME" \
    VULTURE_VERSION="$VER" VULTURE_ALLOW_UNSIGNED=true VULTURE_NO_UPDATE_CHECK=true
sh /repo/install.sh >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install.sh"; }
VUL="$HOME/.local/bin/vulture"
[ -L "$VUL" ] || fail "no ~/.local/bin/vulture symlink"
PY="$VULTURE_HOME/runtime/python/bin/python3.12"

mkdir -p /repo-under-test/app && cd /repo-under-test
cat > app/keys.py <<'PY'
from cryptography.hazmat.primitives.asymmetric import rsa


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
PY

rc=0; "$VUL" check --types cbom >/tmp/text.out 2>/tmp/text.err || rc=$?
[ "$rc" = 0 ] || { cat /tmp/text.out /tmp/text.err; fail "check exit $rc, want 0"; }
grep -q "RSA-2048" /tmp/text.out || { cat /tmp/text.out; fail "no RSA-2048 finding in text"; }
grep -q "REDACTED" /tmp/text.out && fail "finding text masked"

rc=0; "$VUL" check --types cbom --output json=/tmp/r.json --output cyclonedx=/tmp/bom.json \
    --output sarif=/tmp/r.sarif --output csv=/tmp/bom.csv >/dev/null 2>/tmp/files.err || rc=$?
[ "$rc" = 0 ] || { cat /tmp/files.err; fail "check with files exit $rc"; }
"$PY" -I - <<'PY' || fail "output files"
import csv, json
r = json.load(open("/tmp/r.json"))
assert r["schema"] == "vulture-check/1", r.get("schema")
assert any("RSA" in f["title"] for f in r["findings"]), r["findings"]
b = json.load(open("/tmp/bom.json"))
assert b["bomFormat"] == "CycloneDX" and b["specVersion"] == "1.6", b.get("specVersion")
s = json.load(open("/tmp/r.sarif"))
assert s["version"] == "2.1.0" and s["runs"][0]["results"], "sarif"
rows = list(csv.reader(open("/tmp/bom.csv", newline="")))
assert len(rows) >= 2, rows
print("files ok:", len(r["findings"]), "finding(s),", len(b.get("components", [])), "component(s)")
PY

rc=0; "$VUL" check --types cbom --exit-on high >/dev/null 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "--exit-on high exit $rc, want 1"
echo "PASS $(. /etc/os-release && echo "$PRETTY_NAME")"
SH

pass=0; failed=""
for img in "${IMAGES[@]}"; do
    echo "==> $img"
    if docker run --rm --network none -v "$FIXDIR":/fix:ro -v "$REPO":/repo:ro \
        -e "TARNAME=$TARNAME" -e "VER=$VER" "$img" sh -c "$INNER"; then
        pass=$((pass + 1))
    else
        failed="$failed $img"
    fi
done
echo "cbom check matrix: $pass/${#IMAGES[@]} passed"
[ -z "$failed" ] || { echo "FAILED:$failed"; exit 1; }
