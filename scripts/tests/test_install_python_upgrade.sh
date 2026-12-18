#!/usr/bin/env sh
#
# Upgrading an install whose agents ran on Python 3.12, on a host that has no
# Python 3.14. The release binary looks for bin/python3.14 only, so the old
# runtime must not survive the upgrade (a leftover bin/pip would be taken for a
# bundled runtime), the install must still succeed as CLI-only, and the log must
# say which Python is needed.
#
# Runs the real install.sh offline against fixture tarballs. Prints PASS/FAIL,
# and exits non-zero on a FAIL.
set -u

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
FIXTURE="$REPO_ROOT/scripts/tests/docker/build-fixture-tarball.sh"
NAME="upgrade-drops-python-3.12-runtime"
SANDBOX=$(mktemp -d 2>/dev/null || mktemp -d -t vulture-pyupgrade)
trap 'rm -rf "$SANDBOX"' EXIT INT TERM
HOME_DIR="$SANDBOX/home"
PYDIR="$HOME_DIR/runtime/python/bin"
LOG="$SANDBOX/install.log"

fail() { printf 'FAIL [%s] %s\n' "$NAME" "$1"; exit 1; }

# fixture <variant> <version> — an offline release tarball, printed as a path.
fixture() {
    mkdir -p "$SANDBOX/$2"
    VERSION="$2" bash "$FIXTURE" "$1" "$SANDBOX/$2/vulture-$2-linux-amd64.tar.gz" >/dev/null 2>&1 || return 1
    printf '%s\n' "$SANDBOX/$2/vulture-$2-linux-amd64.tar.gz"
}

# install_release <tarball> — the host's only Python candidate is not a Python.
install_release() (
    HOME="$SANDBOX/user" VULTURE_HOME="$HOME_DIR" VULTURE_OFFLINE_TARBALL="$1"
    VULTURE_ALLOW_UNSIGNED=true VULTURE_PYTHON=/bin/false
    export HOME VULTURE_HOME VULTURE_OFFLINE_TARBALL VULTURE_ALLOW_UNSIGNED VULTURE_PYTHON
    unset VULTURE_USE_SYSTEM_PYTHON
    sh "$REPO_ROOT/install.sh" >"$LOG" 2>&1
)

OLD=$(fixture cli-only v0.1.0) || fail "old fixture tarball not built"
NEW=$(fixture agents-hashed v0.1.1) || fail "new fixture tarball not built"
install_release "$OLD" || fail "first install failed: $(tail -3 "$LOG")"
mkdir -p "$PYDIR"
for f in pip python3 python3.12; do
    printf '#!/bin/sh\nexit 0\n' > "$PYDIR/$f"
    chmod +x "$PYDIR/$f"
done

install_release "$NEW" || fail "upgrade failed: $(tail -3 "$LOG")"
[ ! -e "$PYDIR/python3.12" ] || fail "the 3.12 runtime survived the upgrade"
grep -q v0.1.1 "$HOME_DIR/VERSION" || fail "VERSION not upgraded"
grep -q 'need 3\.14' "$LOG" || fail "the log does not name Python 3.14"
printf 'PASS [%s]\n' "$NAME"
