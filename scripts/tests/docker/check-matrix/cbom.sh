#!/usr/bin/env sh
#
# scripts/tests/docker/check-matrix/cbom.sh — the cbom case of the install matrix.
#
# Run by check-matrix.sh inside a container, with the installed binary (its
# ~/.local/bin symlink) as the only argument and VULTURE_HOME set:
#   1. in a small repository that generates an RSA-2048 key, `vulture check
#      --types cbom` must exit 0 (alert-only) and print the RSA-2048 finding;
#   2. `--output json=… --output cyclonedx=… --output sarif=… --output csv=…`
#      must write a vulture-check/1 report with >= 1 finding, a CycloneDX 1.6
#      document, SARIF 2.1.0 and a CSV with a header and a row;
#   3. `--exit-on high` must exit 1.
set -eu

fail() { echo "FAIL $*" >&2; exit 1; }
VUL=${1:?usage: $0 <vulture>}
PY="${VULTURE_HOME:?}/runtime/python/bin/python3"   # the bundled interpreter

mkdir -p /repo-under-test/app && cd /repo-under-test
cat > app/keys.py <<'PY'
from cryptography.hazmat.primitives.asymmetric import rsa


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
PY

rc=0; "$VUL" check --types cbom >/tmp/text.out 2>/tmp/text.err || rc=$?
[ "$rc" = 0 ] || { cat /tmp/text.out /tmp/text.err; fail "check exit $rc, want 0"; }
grep -q "RSA-2048" /tmp/text.out || { cat /tmp/text.out; fail "no RSA-2048 finding in text"; }
! grep -q "REDACTED" /tmp/text.out || fail "finding text masked"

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
echo "cbom case ok"
