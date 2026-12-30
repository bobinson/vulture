#!/usr/bin/env sh
#
# The offline install of a release tarball inside a test container lives in
# one sourced file, scripts/tests/docker/offline-install.sh. check-matrix.sh,
# pbs-bundle-smoke.sh and plugin-smoke.sh each carried a copy of it (copy the
# tarball, write SHA256SUMS and an empty .sig, export the install settings,
# run install.sh) and of the tarball-name to version sed.
#
#   tarball_version   gives the version install.sh expects from the file name
#   the three users   source the file and keep no copy of their own
#
# Harness contract (scripts/tests/lib.sh): POSIX sh, set -u, pass()/fail()
# counters, a final "N passed, M failed" line, exit 1 on any FAIL.

set -u
# shellcheck source=scripts/tests/lib.sh
. "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/lib.sh"

ROOT=$(repo_root "$0")
DOCKER_DIR="$ROOT/scripts/tests/docker"
HELPER="$DOCKER_DIR/offline-install.sh"
require_file_or_bail offline-install.sh "$HELPER"
# shellcheck source=scripts/tests/docker/offline-install.sh
. "$HELPER"

detail=""
for pair in vulture-v1.2.3-linux-amd64.tar.gz=v1.2.3 \
    vulture-v0.0.0-matrix-linux-arm64.tar.gz=v0.0.0-matrix \
    vulture-v2.0.0-darwin-arm64.tar.gz=v2.0.0; do
    got=$(tarball_version "${pair%%=*}")
    [ "$got" = "${pair#*=}" ] || detail="$detail ${pair%%=*} gave '$got';"
done
verdict "tarball_version reads the version from the file name" "$detail"

detail=""
for script in check-matrix.sh pbs-bundle-smoke.sh plugin-smoke.sh; do
    text=$(sed -e '/^[[:space:]]*#/d' "$DOCKER_DIR/$script")
    printf '%s\n' "$text" | grep -q 'offline-install\.sh' || detail="$detail $script does not source it;"
    printf '%s\n' "$text" | grep -q 'offline_install ' || detail="$detail $script does not call offline_install;"
    printf '%s\n' "$text" | grep -q 'SHA256SUMS' && detail="$detail $script writes SHA256SUMS itself;"
    printf '%s\n' "$text" | grep -q '(linux|darwin)' && detail="$detail $script parses the version itself;"
done
verdict "the docker scripts use the one offline install" "$detail"

finish
