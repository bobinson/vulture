#!/usr/bin/env bash
#
# scripts/tests/docker/e2e-ui.sh — run Playwright browser specs inside the
# official Playwright image, so screenshots render with the same fonts on every
# machine and in CI. Visual snapshots are made and checked only this way.
#
# The frontend is copied into the container (node_modules left out), so the
# host's node_modules and files are never touched. With --update-snapshots the
# new images are copied back into frontend/e2e/*-snapshots/.
#
# Usage: e2e-ui.sh <image> [--update-snapshots=all] <spec> [spec ...]
#   e.g. e2e-ui.sh mcr.microsoft.com/playwright:v1.65.2-noble e2e/
# Exit code: Playwright's. Reports land in frontend/test-results-docker/.
set -euo pipefail

IMAGE=${1:?usage: $0 <image> [--update-snapshots] <spec> [spec ...]}
shift
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)

# The image's Playwright must be the one frontend/package-lock.json pins, or the
# browsers in the image do not match the test runner npm installs.
LOCKED=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["packages"]["node_modules/@playwright/test"]["version"])' "$ROOT/frontend/package-lock.json")
case "$IMAGE" in
    *":v$LOCKED-"*) ;;
    *) echo "e2e-ui: image $IMAGE does not match @playwright/test $LOCKED in frontend/package-lock.json" >&2; exit 2 ;;
esac
OUT="$ROOT/frontend/test-results-docker"
rm -rf "$OUT"
mkdir -p "$OUT"

# Google Chrome is installed in the container too, so the "chrome" project of
# playwright.config.ts runs as it does on a host that has Chrome.
rc=0
docker run --rm --ipc=host \
    -v "$ROOT/frontend:/src:ro" -v "$OUT:/out" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    "$IMAGE" bash -c '
        set -uo pipefail
        mkdir /work && cd /src && tar --exclude=./node_modules --exclude=./test-results-docker -cf - . | tar -xf - -C /work
        cd /work
        npm ci --no-audit --no-fund >/dev/null && npx playwright install --with-deps chrome >/dev/null 2>&1
        npx playwright test --reporter=line "$@"; rc=$?
        cp -r e2e/*-snapshots test-results /out/ 2>/dev/null
        chown -R "$HOST_UID:$HOST_GID" /out
        exit $rc' e2e-ui "$@" || rc=$?

if [[ "${1:-}" == --update-snapshots* ]]; then
    for dir in "$OUT"/*-snapshots; do
        # A spec's first snapshot has no folder in the checkout yet.
        [ -d "$dir" ] && mkdir -p "$ROOT/frontend/e2e/$(basename "$dir")" \
            && cp "$dir"/*.png "$ROOT/frontend/e2e/$(basename "$dir")/"
    done
fi
exit "$rc"
