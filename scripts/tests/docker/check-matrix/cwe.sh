#!/usr/bin/env sh
#
# scripts/tests/docker/check-matrix/cwe.sh — the cwe case of the install matrix.
#
# Run by check-matrix.sh inside a container, with the installed binary (its
# ~/.local/bin symlink) as the only argument and VULTURE_HOME set. In a small
# repository with one high cwe finding (a TLS context that checks nothing):
#   1. `vulture check --types cwe` with no `--exit-on` must exit 1 (cwe's own
#      gate is high) and print the finding;
#   2. `--exit-on none` must exit 0;
#   3. `--output sarif=…` must write SARIF 2.1.0 with the finding.
set -eu

fail() { echo "FAIL $*" >&2; exit 1; }
VUL=${1:?usage: $0 <vulture>}
PY="${VULTURE_HOME:?}/runtime/python/bin/python3"   # the bundled interpreter

mkdir -p /repo-under-cwe/app && cd /repo-under-cwe
cat > app/tls.py <<'PY'
import ssl


def ctx():
    return ssl._create_unverified_context()
PY

rc=0; "$VUL" check --types cwe >/tmp/cwe.out 2>/tmp/cwe.err || rc=$?
[ "$rc" = 1 ] || { cat /tmp/cwe.out /tmp/cwe.err; fail "check exit $rc, want 1 (gate high)"; }
grep -q "app/tls.py" /tmp/cwe.out || { cat /tmp/cwe.out; fail "no finding in app/tls.py in text"; }

rc=0; "$VUL" check --types cwe --exit-on none >/dev/null 2>/tmp/cwe.err || rc=$?
[ "$rc" = 0 ] || { cat /tmp/cwe.err; fail "--exit-on none exit $rc, want 0"; }

rc=0; "$VUL" check --types cwe --exit-on none --output sarif=/tmp/cwe.sarif >/dev/null 2>/tmp/cwe.err || rc=$?
[ "$rc" = 0 ] || { cat /tmp/cwe.err; fail "check with sarif exit $rc"; }
"$PY" -I - <<'PY' || fail "sarif file"
import json
s = json.load(open("/tmp/cwe.sarif"))
assert s["version"] == "2.1.0", s.get("version")
results = s["runs"][0]["results"]
paths = {loc["physicalLocation"]["artifactLocation"]["uri"] for r in results for loc in r["locations"]}
assert "app/tls.py" in paths, paths
print("sarif ok:", len(results), "result(s)")
PY
echo "cwe case ok"
