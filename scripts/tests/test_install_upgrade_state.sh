#!/usr/bin/env sh
#
# 0110 (user, 2026-12-04): an upgrade keeps the user's state.
#
# Installing over an existing $VULTURE_HOME used to move the old folder aside,
# put the new release in its place and delete the old folder, so the database
# (data/), the settings and JWT secret (config/.env), the token, plugin choices
# (plugins/state.toml) and every other file the user's runs had written were
# lost. The release ships only what its tarball holds (bin/, runtime/,
# VERSION); everything else in the old folder is the user's and must survive.
#
# Unit cases call carry_user_state through the source-only seam. E2E cases run
# the real install.sh twice, offline, against the cli-only fixture tarball.
# Prints PASS/FAIL per case, a count, and exits non-zero on any FAIL.

set -u

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); printf 'PASS [%s]\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL [%s] %s\n' "$1" "$2"; }

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
INSTALL_SH="$REPO_ROOT/install.sh"
FIXTURE="$REPO_ROOT/scripts/tests/docker/build-fixture-tarball.sh"

SANDBOX=$(mktemp -d 2>/dev/null || mktemp -d -t vulture-upgrade)
trap 'rm -rf "$SANDBOX"' EXIT INT TERM

# same <a> <b>: identical bytes.
same() { cmp -s "$1" "$2"; }
# mode_of <path>: permission bits, portable across GNU and BSD stat.
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# user_state <home>: the user's files an install accumulates, each distinct.
user_state() {
    mkdir -p "$1/data/run" "$1/config" "$1/plugins" "$1/learnings" "$1/discovery"
    printf 'SQLITE-DB-BYTES\n' > "$1/data/vulture.db"
    printf 'WAL\n' > "$1/data/vulture.db-wal"
    printf 'VULTURE_JWT_SECRET=old-secret\nVULTURE_PORT=28080\n' > "$1/config/.env"
    chmod 600 "$1/config/.env" "$1/data/vulture.db"
    printf 'tok\n' > "$1/token"
    printf '[plugins.opengrep]\nenabled = false\n' > "$1/plugins/state.toml"
    printf 'note\n' > "$1/learnings/a.json"
    printf 'disc\n' > "$1/discovery/b.json"
    printf 'cache\n' > "$1/l5_cache.db"
    printf 'hidden\n' > "$1/.user-hidden"
    ln -s data/vulture.db "$1/db-link"
}

# want_user_state <name> <old> <new>: every user file of <old> is in <new>, same
# bytes, modes kept, the symlink still a symlink.
want_user_state() {
    for f in data/vulture.db data/vulture.db-wal config/.env token plugins/state.toml \
             learnings/a.json discovery/b.json l5_cache.db .user-hidden; do
        if ! same "$2/$f" "$3/$f"; then fail "$1" "$f not carried over"; return 1; fi
    done
    [ -d "$3/data/run" ] || { fail "$1" "empty data/run dir not carried over"; return 1; }
    [ "$(mode_of "$3/config/.env")" = 600 ] || { fail "$1" "config/.env mode $(mode_of "$3/config/.env"), want 600"; return 1; }
    [ -L "$3/db-link" ] || { fail "$1" "symlink followed instead of copied as a link"; return 1; }
    return 0
}

run_in_install() {
    (
        VULTURE_INSTALL_SOURCE_ONLY=1
        export VULTURE_INSTALL_SOURCE_ONLY
        # shellcheck disable=SC1090
        . "$INSTALL_SH" >/dev/null 2>&1
        eval "$1"
    )
}

# release_tree <home> <version>: what the extracted tarball holds.
release_tree() {
    mkdir -p "$1/bin" "$1/runtime"
    printf 'NEW-BIN\n' > "$1/bin/vulture"
    printf 'NEW-RUNTIME\n' > "$1/runtime/marker"
    printf '%s\n' "$2" > "$1/VERSION"
}

# ---------------------------------------------------------------------------
# U1 — every user entry of the old home reaches the new one, as it was.
# ---------------------------------------------------------------------------
u1() {
    name="U1-user-state-carried"
    old="$SANDBOX/u1-old"; new="$SANDBOX/u1-new"
    user_state "$old"; release_tree "$old" v0.0.1; release_tree "$new" v0.0.2
    # shellcheck disable=SC2016
    run_in_install 'VULTURE_HOME="'"$new"'"; OLD_HOME="'"$old"'"; carry_user_state' \
        || { fail "$name" "carry_user_state failed or is not defined"; return; }
    want_user_state "$name" "$old" "$new" && pass "$name"
}
u1

# ---------------------------------------------------------------------------
# U2 — what the release ships is the new release's, never the old one's.
# ---------------------------------------------------------------------------
u2() {
    name="U2-release-files-not-overwritten"
    old="$SANDBOX/u2-old"; new="$SANDBOX/u2-new"
    user_state "$old"; release_tree "$old" v0.0.1
    printf 'OLD-ONLY\n' > "$old/runtime/stale"
    release_tree "$new" v0.0.2
    # shellcheck disable=SC2016
    run_in_install 'VULTURE_HOME="'"$new"'"; OLD_HOME="'"$old"'"; carry_user_state' >/dev/null 2>&1
    if grep -q NEW-BIN "$new/bin/vulture" && grep -q v0.0.2 "$new/VERSION" \
       && grep -q NEW-RUNTIME "$new/runtime/marker" && [ ! -e "$new/runtime/stale" ]; then
        pass "$name"
    else
        fail "$name" "a release entry (bin/, runtime/, VERSION) was replaced or merged from the old home"
    fi
}
u2

# ---------------------------------------------------------------------------
# U3 — the old home is left whole, so a later abort can still restore it.
# ---------------------------------------------------------------------------
u3() {
    name="U3-old-home-untouched"
    old="$SANDBOX/u3-old"; new="$SANDBOX/u3-new"; ref="$SANDBOX/u3-ref"
    user_state "$old"; release_tree "$new" v0.0.2; user_state "$ref"
    # shellcheck disable=SC2016
    run_in_install 'VULTURE_HOME="'"$new"'"; OLD_HOME="'"$old"'"; carry_user_state' >/dev/null 2>&1
    want_user_state "$name" "$ref" "$old" && pass "$name"
}
u3

# ---------------------------------------------------------------------------
# U4 — a fresh install (no old home) carries nothing and succeeds.
# ---------------------------------------------------------------------------
u4() {
    name="U4-fresh-install-noop"
    new="$SANDBOX/u4-new"; release_tree "$new" v0.0.2
    before=$(cd "$new" && find . | sort)
    # shellcheck disable=SC2016
    if run_in_install 'VULTURE_HOME="'"$new"'"; OLD_HOME=""; carry_user_state' >/dev/null 2>&1 \
       && [ "$(cd "$new" && find . | sort)" = "$before" ]; then
        pass "$name"
    else
        fail "$name" "fresh install: carry_user_state failed or changed the new home"
    fi
}
u4

# ---------------------------------------------------------------------------
# E2E — the real installer, offline, twice over the same home.
# ---------------------------------------------------------------------------
build_fixture() {  # <version>
    _dir="$SANDBOX/dist-$1"; mkdir -p "$_dir"
    VERSION="$1" bash "$FIXTURE" cli-only "$_dir/vulture-$1-linux-amd64.tar.gz" >/dev/null 2>&1 \
        || return 1
    printf '%s\n' "$_dir/vulture-$1-linux-amd64.tar.gz"
}

# A subshell with exports, not `env VAR=x`: `env` may be shadowed on PATH (atuin
# ships an ~/.atuin/bin/env script), and the test must not depend on it.
install_into() {  # <home> <tarball> [extra NAME=value assignments...]
    _home=$1; _tb=$2; shift 2
    (
        HOME="$SANDBOX/user" VULTURE_HOME="$_home" VULTURE_OFFLINE_TARBALL="$_tb"
        VULTURE_ALLOW_UNSIGNED=true
        export HOME VULTURE_HOME VULTURE_OFFLINE_TARBALL VULTURE_ALLOW_UNSIGNED
        for _kv in "$@"; do export "${_kv?}"; done
        sh "$INSTALL_SH"
    ) >"$SANDBOX/install.log" 2>&1
}

TB1=$(build_fixture v0.1.0) || TB1=""
TB2=$(build_fixture v0.1.1) || TB2=""

e1() {
    name="E1-upgrade-keeps-user-state"
    if [ -z "$TB1" ] || [ -z "$TB2" ]; then fail "$name" "fixture tarballs not built"; return; fi
    home="$SANDBOX/e1-home"; ref="$SANDBOX/e1-ref"
    install_into "$home" "$TB1" || { fail "$name" "first install failed: $(tail -3 "$SANDBOX/install.log")"; return; }
    rm -rf "$home/config" "$home/plugins"; user_state "$home"; user_state "$ref"
    install_into "$home" "$TB2" || { fail "$name" "upgrade failed: $(tail -3 "$SANDBOX/install.log")"; return; }
    want_user_state "$name" "$ref" "$home" || return
    if ! grep -q v0.1.1 "$home/VERSION"; then fail "$name" "VERSION not upgraded"; return; fi
    if ls -d "$home".old.* >/dev/null 2>&1; then fail "$name" "old home left behind"; return; fi
    grep -q 'preserving existing' "$SANDBOX/install.log" \
        || { fail "$name" "a new config/.env was generated over the user's"; return; }
    pass "$name"
}
e1

e2() {
    name="E2-aborted-upgrade-restores-old-home"
    if [ -z "$TB1" ] || [ -z "$TB2" ]; then fail "$name" "fixture tarballs not built"; return; fi
    home="$SANDBOX/e2-home"; ref="$SANDBOX/e2-ref"
    install_into "$home" "$TB1" || { fail "$name" "first install failed"; return; }
    rm -rf "$home/config" "$home/plugins"; user_state "$home"; user_state "$ref"
    # An empty lockfile with VULTURE_USE_SYSTEM_PYTHON=1 aborts after the swap.
    if install_into "$home" "$TB2" VULTURE_USE_SYSTEM_PYTHON=1; then
        fail "$name" "the forced failure did not abort the install"; return
    fi
    want_user_state "$name" "$ref" "$home" || return
    if ! grep -q v0.1.0 "$home/VERSION"; then fail "$name" "old release not restored"; return; fi
    if ls -d "$home".old.* "$home".new.* >/dev/null 2>&1; then fail "$name" "staging dirs left behind"; return; fi
    pass "$name"
}
e2

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
