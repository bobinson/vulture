#!/usr/bin/env sh
#
# scripts/tests/docker/check-matrix.sh — install matrix of `vulture check`.
#
# Proves that a native install runs `vulture check` for every offline engine on
# every supported distro, with NO network and NO system Python: the release
# tarball bundles CPython, so a bare image is the honest host.
#
# Per image, inside `docker run --network none`:
#   1. install.sh installs the tarball offline (VULTURE_OFFLINE_TARBALL +
#      VULTURE_VERSION + VULTURE_ALLOW_UNSIGNED, as pbs-bundle-smoke.sh does);
#   2. the installed binary says which engine types it has, and each type's case
#      file, check-matrix/<type>.sh, runs on it (fixture and checks). A type with
#      no case file fails, so a new engine cannot be left out unseen.
#
# Usage:
#   check-matrix.sh <tarball.tar.gz> [image ...]   run the matrix
#       Default images: ubuntu 22.04/24.04/26.04, debian stable/testing, fedora,
#       kali rolling. Exits non-zero when any image fails.
#   check-matrix.sh --list-types <vulture>         print the types, check nothing
#   check-matrix.sh --run-cases <vulture>          run the case files here
#
# TYPES=a,b (environment) narrows the types.
#
# POSIX sh: the two --modes run inside the bare images.
set -uf

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
CASES="$HERE/check-matrix"

fail() { echo "FAIL $*" >&2; }

# listed_types <vulture> — the types in the usage line of a bare `check`
# ("... (available: a, b)"), separated by spaces.
listed_types() {
    "$1" check 2>&1 | sed -n 's/.*(available: \([^)]*\)).*/\1/p' | tr -s ', ' ' '
}

# in_list <word> <word>... — the first word is one of the others.
in_list() {
    word=$1
    shift
    for item; do [ "$item" != "$word" ] || return 0; done
    return 1
}

# select_types <vulture> — print the listed types, narrowed by TYPES, on one
# line. Fails when TYPES names another type, when a type has no case file and
# when no type is left.
# shellcheck disable=SC2086 # the type lists are split on purpose
select_types() {
    listed=$(listed_types "$1")
    wanted=$(printf '%s' "${TYPES:-}" | tr ',' ' ')
    selected=""
    for type in $wanted; do
        in_list "$type" $listed || { fail "$type: not a type of this binary (available: $listed)"; return 1; }
    done
    for type in $listed; do
        in_list "$type" ${wanted:-$listed} || continue
        [ -f "$CASES/$type.sh" ] || { fail "$type: no case file $CASES/$type.sh"; return 1; }
        selected="$selected $type"
    done
    [ -n "$selected" ] || { fail "no engine type to check: \`$1 check\` lists none"; return 1; }
    echo "${selected# }"
}

# run_cases <vulture> — run the case file of every selected type; all of them
# run, also after one has failed.
run_cases() {
    types=$(select_types "$1") || return 1
    rc=0
    for type in $types; do
        sh "$CASES/$type.sh" "$1" || { fail "$type: case failed"; rc=1; }
    done
    return "$rc"
}

# The script run inside each container.
# shellcheck disable=SC2016 # expanded in the container
INNER='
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
sh /repo/scripts/tests/docker/check-matrix.sh --run-cases "$VUL"
echo "PASS $(. /etc/os-release && echo "$PRETTY_NAME")"
'

# run_matrix <tarball> [image ...]
run_matrix() {
    tarball=$1
    shift
    [ -f "$tarball" ] || { fail "tarball not found: $tarball"; return 2; }
    [ $# -gt 0 ] || set -- ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:stable \
        debian:testing fedora:latest kalilinux/kali-rolling
    repo=$(CDPATH='' cd -- "$HERE/../../.." && pwd)
    fixdir=$(CDPATH='' cd -- "$(dirname -- "$tarball")" && pwd)
    tarname=$(basename -- "$tarball")
    version=$(printf '%s' "$tarname" | sed -E 's/^vulture-(.*)-(linux|darwin)-(amd64|arm64)\.tar\.gz$/\1/')
    passed=0
    for image; do
        echo "==> $image"
        if docker run --rm --network none -v "$fixdir":/fix:ro -v "$repo":/repo:ro \
            -e "TARNAME=$tarname" -e "VER=$version" -e "TYPES=${TYPES:-}" "$image" sh -c "$INNER"; then
            passed=$((passed + 1))
        else
            fail "$image"
        fi
    done
    echo "check matrix: $passed/$# passed"
    [ "$passed" -eq $# ]
}

case ${1:-} in
    --list-types) select_types "${2:?usage: $0 --list-types <vulture>}" ;;
    --run-cases) run_cases "${2:?usage: $0 --run-cases <vulture>}" ;;
    *) : "${1:?usage: $0 <vulture-*.tar.gz> [image ...]}"; run_matrix "$@" ;;
esac
