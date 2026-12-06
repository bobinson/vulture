#!/usr/bin/env bash
#
# Live end-to-end check of feature 0110 D36: a CBOM key finding keeps its
# lineage row (same id and VLT ref, same triage) when a change in ANOTHER file
# changes what the agent infers about the key's use.
#
# Starts its own `vulture serve` (local mode, temp SQLite DB, temp VULTURE_HOME,
# empty config.ini) and its own cbom agent (uvicorn, agents/.venv-dev python),
# each on a free port, then audits a temp project through four states:
#
#   A  app/keys.go makes an RSA-2048 key, nothing signs (key establishment).
#      app/other.go makes a second RSA key, left OPEN. The keys.go row is
#      triaged accepted_risk through PATCH /api/lineage/{id}.
#   B  app/sign.go signs with rsa.SignPKCS1v15 (use inferred: signature).
#   C  app/sign.go signs AND encrypts with EncryptOAEP (mixed evidence).
#   D  app/sign.go removed.
#
# After every re-audit: the keys.go finding resolves to the SAME row (id and
# ref), still accepted_risk; the other.go row keeps its id and stays open;
# exactly one row per file (sign.go legitimately adds its own rows in B and C,
# so the check is per file, not a total); no `fixed` event on either timeline;
# GET /api/audits/{new}/lineage returns the triaged row; and the keys.go
# FINDING's severity follows the use (high in A, C, D; medium in B). The
# lineage row's own severity is printed, not checked here: since D37 it follows
# the rule-based finding and logs a severity_changed event per change (checked
# by backend/test/e2e/lineage_severity_0110_test.go).
#
# Usage: scripts/tests/cbom-lineage-e2e.sh
#   KEEP_WORKDIR=1   keep the temp dir (logs, DB) for debugging
#
# Exit 0 only if every check passes. Setup failures (a server that does not
# start, an audit that does not complete) exit 2.

set -euo pipefail

REPO_ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)"
PY="$REPO_ROOT/agents/.venv-dev/bin/python"
[ -x "$PY" ] || { echo "SETUP: $PY not found (run make build-agents-dev)" >&2; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/cbom-lineage-e2e.XXXXXX")"
PIDS=()

# shellcheck disable=SC2317,SC2329  # invoked through the trap below
cleanup() {
    local pid
    for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
    if [ "${KEEP_WORKDIR:-0}" = "1" ]; then
        echo "kept $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM

# free_port prints a free loopback port outside the ones another local stack
# holds (28080, 28001-28011).
free_port() {
    "$PY" -I -c '
import socket
while True:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    if p != 28080 and not 28001 <= p <= 28011:
        print(p)
        break
'
}

BACKEND_PORT="$(free_port)"
AGENT_PORT="$(free_port)"
while [ "$AGENT_PORT" = "$BACKEND_PORT" ]; do AGENT_PORT="$(free_port)"; done
TOKEN="$("$PY" -I -c 'import secrets; print(secrets.token_hex(24))')"

BIN="$WORK/vulture"
(cd "$REPO_ROOT/backend" && go build -o "$BIN" ./cmd/vulture) || { echo "SETUP: backend build failed" >&2; exit 2; }

# Plain prefix assignments, not `env`: a PATH that puts another `env` first
# (seen: a shell-history tool's shim) silently runs nothing.
mkdir -p "$WORK/home" "$WORK/project/app"
: > "$WORK/config.ini"

(
    cd "$REPO_ROOT/agents/cbom"
    VULTURE_AGENT_TOKEN="$TOKEN" VULTURE_AGENT_PORT="$AGENT_PORT" \
        VULTURE_BACKEND_URL="http://127.0.0.1:$BACKEND_PORT" VULTURE_USE_LLM=false \
        VULTURE_HOME="$WORK/home" VULTURE_CONFIG="$WORK/config.ini" \
        exec "$PY" -m uvicorn cbom_agent.main:app --host 127.0.0.1 --port "$AGENT_PORT"
) > "$WORK/agent.log" 2>&1 &
PIDS+=("$!")

VULTURE_LOCAL_MODE=true VULTURE_PORT="$BACKEND_PORT" VULTURE_DB_PATH="$WORK/vulture.db" \
    VULTURE_HOME="$WORK/home" VULTURE_CONFIG="$WORK/config.ini" \
    VULTURE_AGENT_CBOM_URL="http://127.0.0.1:$AGENT_PORT" VULTURE_AGENT_TOKEN="$TOKEN" \
    VULTURE_USE_LLM=false "$BIN" serve > "$WORK/backend.log" 2>&1 &
PIDS+=("$!")

echo "backend :$BACKEND_PORT  cbom agent :$AGENT_PORT  work $WORK"

status=0
WORK="$WORK" BACKEND_PORT="$BACKEND_PORT" AGENT_PORT="$AGENT_PORT" "$PY" -I - <<'PYEOF' || status=$?
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request

WORK = os.environ["WORK"]
BASE = f"http://127.0.0.1:{os.environ['BACKEND_PORT']}"
AGENT = f"http://127.0.0.1:{os.environ['AGENT_PORT']}"
DB = os.path.join(WORK, "vulture.db")
APP = os.path.join(WORK, "project", "app")
KEY_FILE, OTHER_FILE, SIGN_FILE = "app/keys.go", "app/other.go", "app/sign.go"

GO_KEYS = """package app

import (
\t"crypto/rand"
\t"crypto/rsa"
)

func NewKey() (*rsa.PrivateKey, error) {
\treturn rsa.GenerateKey(rand.Reader, 2048)
}
"""
GO_OTHER = GO_KEYS.replace("NewKey", "OtherKey").replace("2048", "3072")
GO_SIGN = """package app

import (
\t"crypto"
\t"crypto/rand"
\t"crypto/rsa"
\t"crypto/sha256"
)

func Sign(key *rsa.PrivateKey, msg []byte) ([]byte, error) {
\tsum := sha256.Sum256(msg)
\treturn rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
}
"""
GO_MIXED = GO_SIGN + """
func Seal(key *rsa.PrivateKey, msg []byte) ([]byte, error) {
\treturn rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, msg, nil)
}
"""

RESULTS: list[tuple[str, str, bool, str]] = []


class SetupError(Exception):
    pass


def check(state: str, name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((state, name, bool(ok), detail))


def call(method: str, path: str, body: dict | None = None) -> object:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read() or b"null")


def wait_up(url: str, what: str) -> None:
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2):
                return
        except (urllib.error.URLError, OSError):
            time.sleep(0.5)
    raise SetupError(f"{what} did not answer {url} within 90s")


def write(name: str, text: str | None) -> None:
    path = os.path.join(APP, name)
    if text is None:
        os.remove(path)
        return
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def rows_at(file: str) -> list[dict]:
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10) as db:
        db.row_factory = sqlite3.Row
        cur = db.execute(
            "SELECT id, ref_number, current_status, severity, title, latest_audit_id FROM finding_lineage "
            "WHERE agent_type = 'cbom' AND file_path LIKE ? ORDER BY ref_number", ("%" + file,))
        return [dict(r) for r in cur.fetchall()]


def cbom_rows_seen_by(audit_id: str) -> int:
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10) as db:
        return db.execute("SELECT COUNT(*) FROM finding_lineage WHERE agent_type = 'cbom' "
                          "AND latest_audit_id = ?", (audit_id,)).fetchone()[0]


def cbom_total() -> int:
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10) as db:
        return db.execute("SELECT COUNT(*) FROM finding_lineage WHERE agent_type = 'cbom'").fetchone()[0]


def audit(source_id: str) -> dict:
    created = call("POST", "/api/audits", {"source_id": source_id, "types": ["cbom"]})
    audit_id = created["id"]
    deadline = time.time() + 180
    while time.time() < deadline:
        a = call("GET", f"/api/audits/{audit_id}")
        if a.get("status") in ("completed", "failed", "cancelled"):
            break
        time.sleep(1)
    else:
        raise SetupError(f"audit {audit_id} did not finish within 180s")
    if a.get("status") != "completed":
        raise SetupError(f"audit {audit_id} ended {a.get('status')!r}")
    wait_lineage(a)
    return a


def wait_lineage(a: dict) -> None:
    """The lineage pass runs after completion, off the request path: wait until every
    finding's row was written by this audit, then give the closure pass a moment."""
    want = len({(f.get("title"), f.get("file_path")) for f in a.get("findings") or []})
    deadline = time.time() + 30
    while time.time() < deadline and cbom_rows_seen_by(a["id"]) < want:
        time.sleep(0.5)
    time.sleep(1.5)


def findings_at(a: dict, file: str) -> list[dict]:
    return [f for f in a.get("findings") or [] if (f.get("file_path") or "").endswith(file)]


def timeline(row_id: str) -> list[str]:
    return [f"{e.get('event_type')}@{e.get('audit_id')}" for e in call("GET", f"/api/lineage/{row_id}/timeline")]


def ref(row: dict) -> str:
    return f"VLT-{row['ref_number']:04d}" if row.get("ref_number") else "?"


def state_a(source_id: str) -> tuple[dict, dict, dict]:
    write("keys.go", GO_KEYS)
    write("other.go", GO_OTHER)
    a = audit(source_id)
    key_f = findings_at(a, KEY_FILE)
    check("A", "keys.go finding present", len(key_f) == 1, f"{len(key_f)} findings")
    if len(key_f) != 1 or not findings_at(a, OTHER_FILE):
        raise SetupError(f"state A: expected one keys.go and one other.go finding, got {a.get('findings')}")
    check("A", "keys.go finding severity high", key_f[0]["severity"] == "high", key_f[0]["severity"])
    key_rows, other_rows = rows_at(KEY_FILE), rows_at(OTHER_FILE)
    if len(key_rows) != 1 or len(other_rows) != 1:
        raise SetupError(f"state A: rows keys={key_rows} other={other_rows}")
    key_row, other_row = key_rows[0], other_rows[0]
    call("PATCH", f"/api/lineage/{key_row['id']}", {"status": "accepted_risk"})
    key_row = rows_at(KEY_FILE)[0]
    check("A", "keys.go row triaged accepted_risk", key_row["current_status"] == "accepted_risk",
          f"{ref(key_row)} {key_row['current_status']}")
    check("A", "other.go row open", other_row["current_status"] == "open", f"{ref(other_row)}")
    check("A", "audit lineage returns triaged row",
          any(r["id"] == key_row["id"] for r in call("GET", f"/api/audits/{a['id']}/lineage")))
    print(f"A  audit {a['id'][:8]}  key {ref(key_row)}  other {ref(other_row)}  cbom rows {cbom_total()}")
    return a, key_row, other_row


def same_row(state: str, label: str, file: str, was: dict, status: str) -> None:
    now = rows_at(file)
    ids = ", ".join(f"{ref(r)}/{r['current_status']}" for r in now)
    check(state, f"{label}: one row", len(now) == 1, ids)
    check(state, f"{label}: same ref", any(r["id"] == was["id"] and r["ref_number"] == was["ref_number"] for r in now)
          and len(now) == 1, f"want {ref(was)}, rows {ids}")
    mine = [r for r in now if r["id"] == was["id"]]
    check(state, f"{label}: status {status}", bool(mine) and mine[0]["current_status"] == status,
          mine[0]["current_status"] if mine else "row gone")
    events = timeline(was["id"])
    check(state, f"{label}: no fixed event", not any(e.startswith("fixed@") for e in events), " ".join(events))


def re_audit(state: str, source_id: str, prev: str, key_row: dict, other_row: dict, severity: str) -> str:
    a = audit(source_id)
    if a["id"] == prev:
        raise SetupError(f"state {state}: the re-audit returned the previous audit id")
    if state in ("B", "C") and not findings_at(a, SIGN_FILE):
        raise SetupError(f"state {state}: no finding in sign.go, the re-audit did not see the change")
    key_f = findings_at(a, KEY_FILE)
    sev = key_f[0]["severity"] if len(key_f) == 1 else f"{len(key_f)} findings"
    check(state, f"keys.go finding severity {severity}", sev == severity,
          f"{sev} ({key_f[0]['title'] if key_f else '-'})")
    same_row(state, "keys.go", KEY_FILE, key_row, "accepted_risk")
    same_row(state, "other.go", OTHER_FILE, other_row, "open")
    check(state, "audit lineage returns triaged row",
          any(r["id"] == key_row["id"] for r in call("GET", f"/api/audits/{a['id']}/lineage")))
    row_sev = [r["severity"] for r in rows_at(KEY_FILE) if r["id"] == key_row["id"]]
    print(f"{state}  audit {a['id'][:8]}  keys.go rows {[ref(r) for r in rows_at(KEY_FILE)]}  "
          f"other.go rows {[ref(r) for r in rows_at(OTHER_FILE)]}  cbom rows {cbom_total()}  "
          f"(info: triaged row severity {row_sev})")
    return a["id"]


def main() -> int:
    wait_up(f"{AGENT}/health", "cbom agent")
    wait_up(f"{BASE}/health", "backend")
    source = call("POST", "/api/sources", {"type": "local", "path": os.path.join(WORK, "project")})
    a, key_row, other_row = state_a(source["id"])
    prev = a["id"]
    for state, sign, severity in (("B", GO_SIGN, "medium"), ("C", GO_MIXED, "high"), ("D", None, "high")):
        write("sign.go", sign)
        prev = re_audit(state, source["id"], prev, key_row, other_row, severity)
    return 0


try:
    code = main()
except SetupError as exc:
    print(f"SETUP FAILURE: {exc}")
    code = 2
except urllib.error.HTTPError as exc:
    print(f"SETUP FAILURE: HTTP {exc.code} {exc.url}: {exc.read()[:300]!r}")
    code = 2

print()
print(f"{'state':5} {'result':6} check / detail")
for state, name, ok, detail in RESULTS:
    print(f"{state:5} {'PASS' if ok else 'FAIL':6} {name}" + (f"  [{detail}]" if detail else ""))
failed = sum(1 for r in RESULTS if not r[2])
print(f"\n{len(RESULTS) - failed} passed, {failed} failed")
if code == 0 and failed:
    code = 1
sys.exit(code)
PYEOF
if [ "$status" -eq 2 ]; then
    echo "--- backend.log (tail) ---"; tail -n 20 "$WORK/backend.log"
    echo "--- agent.log (tail) ---"; tail -n 20 "$WORK/agent.log"
fi
exit "$status"
