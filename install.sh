#!/usr/bin/env sh
#
# Vulture native installer — feature 0044 (hardened in 0055).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/bobinson/vulture/main/install.sh | sh
#
# Environment:
#   VULTURE_HOME            Install root (default: ~/.vulture)
#   VULTURE_VERSION         Pin a specific tag (CANNOT downgrade below the
#                           hardcoded FALLBACK_TAG below — see plan H2)
#   VULTURE_OFFLINE_TARBALL Pre-downloaded tarball; companion .sig and
#                           SHA256SUMS must sit at the same path
#   VULTURE_REQUIRE_COSIGN  If true, refuse to install without cosign
#   VULTURE_ALLOW_UNSIGNED  If true (and cosign unavailable), allow
#                           SHA-only verification
#   VULTURE_PIP_INDEX_URL   Alternate PyPI mirror. https:// is verified;
#                           a plaintext http:// mirror is accepted but
#                           disables TLS verification for that host.
#   VULTURE_ALLOW_DOWNGRADE  Allow VULTURE_VERSION older than fallback
#   VULTURE_USE_SYSTEM_PYTHON  (1|true) When no bundled Python runtime is
#                           present, locate a host Python 3.14 and build a
#                           venv at $VULTURE_HOME/runtime/python, then install
#                           the shipped HASHED requirements-frozen.txt with
#                           --require-hashes. Off by default; a missing/hashless
#                           lockfile or no interpreter fails closed (never a
#                           silent drop to CLI-only). Only the interpreter's
#                           provenance is relaxed vs the bundled runtime; deps
#                           stay hash-verified.
#   VULTURE_PYTHON          Explicit interpreter path/name to use instead of
#                           PATH auto-detection. Honored only when
#                           VULTURE_USE_SYSTEM_PYTHON is truthy.
#   VULTURE_PY_MIN_MINOR    Minimum acceptable 3.x minor (default 14: the
#                           lockfile is resolved for Python 3.14). Major is
#                           always pinned to 3.
#   VULTURE_PY_MAX_MINOR    Maximum acceptable 3.x minor (default 14). The agent
#                           dependency closure caps here (litellm requires
#                           Python <3.15); a newer host Python is rejected so
#                           the hashed lockfile stays installable. Bump when the
#                           closure gains support for a newer minor.
#
# This script is shellcheck-clean and POSIX-sh (no bashisms).

# Fallback tag bumped on every release per plan H2 (enforced by
# scripts/check-fallback-tag.sh). MUST be a real PUBLISHED release: install.sh
# downloads it when the GitHub API is unreachable, and refuses any older
# VULTURE_VERSION (see resolve_version). v0.0.0 was never released.
FALLBACK_TAG="v0.0.22"
REPO_OWNER="bobinson"
REPO_NAME="vulture"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}"
RELEASES_API="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
# glibc floor for the Python agents on Linux: their wheels (tiktoken, hf-xet,
# the tree-sitter grammars) are published only as manylinux_2_28, so neither pip
# nor a bundled runtime can load them on an older glibc. The Go CLI has no such
# floor, so it binds only an install that brings the agents. See check_glibc.
GLIBC_MIN="2.28"
# The interpreter the release binary looks for in runtime/python/bin: python
# plus backend/pkg/vhome.PythonVersion. Change the two together.
PY_BIN="python3.14"

log()  { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
err()  { printf 'error: %s\n' "$*" >&2; exit 1; }

# resolve_path PATH — canonicalise symlinks where possible; echo the result.
resolve_path() {
    if command -v readlink >/dev/null 2>&1; then
        readlink -f "$1" 2>/dev/null || printf '%s' "$1"
    else
        printf '%s' "$1"
    fi
}

# reject_if_system_dir PATH — err() if PATH is a system directory or a child of
# one. /root is rejected only as an exact target (so /root/.vulture is allowed).
# macOS firmlinks /etc->/private/etc and /var->/private/var. BSD readlink has
# no -f, so resolve_path may NOT canonicalise to those; the /private/* forms
# are therefore blacklisted explicitly below (not relied upon to resolve).
# Exception: /var/folders (macOS per-user $TMPDIR, and its /private/var/folders
# form) is user-writable scratch, not a system dir — allowed first.
reject_if_system_dir() {
    _p=$1
    case "$_p" in
        /var/folders/*|/private/var/folders/*) : ;;
        /|/bin|/sbin|/lib|/lib64|/boot|/sys|/proc|/dev|/root|/etc|/usr|/var|/private/etc|/private/var)
            err "refusing system directory: $_p" ;;
        /bin/*|/sbin/*|/lib/*|/lib64/*|/boot/*|/sys/*|/proc/*|/dev/*|/etc/*|/usr/*|/var/*|/private/etc/*|/private/var/*)
            err "refusing system directory: $_p" ;;
    esac
}

# version_lt A B — true (exit 0) if version A is strictly older than B.
# Pure awk, so it is portable: avoids `sort -V`, which is GNU-only and behaves
# differently / is absent on BSD/macOS and BusyBox (where the downgrade guard
# would otherwise be silently bypassed).
version_lt() {
    [ "$1" = "$2" ] && return 1
    awk -v a="$1" -v b="$2" 'BEGIN {
        sub(/^v/, "", a); sub(/^v/, "", b);
        na = split(a, av, "."); nb = split(b, bv, ".");
        n = (na > nb) ? na : nb;
        for (i = 1; i <= n; i++) {
            x = (i <= na) ? av[i] + 0 : 0;
            y = (i <= nb) ? bv[i] + 0 : 0;
            if (x < y) exit 0;
            if (x > y) exit 1;
        }
        exit 1;
    }'
}

# ─── 1. detect_platform ────────────────────────────────────────────────────
detect_platform() {
    UNAME_S=$(uname -s 2>/dev/null || echo unknown)
    UNAME_M=$(uname -m 2>/dev/null || echo unknown)
    case "$UNAME_S" in
        Linux)  OS=linux ;;
        Darwin) OS=darwin ;;
        *) err "unsupported OS: $UNAME_S (Linux/macOS only)" ;;
    esac
    case "$UNAME_M" in
        x86_64|amd64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) err "unsupported architecture: $UNAME_M" ;;
    esac
    [ "$OS-$ARCH" != darwin-amd64 ] || require_apple_silicon
    log "detected platform: ${OS}-${ARCH}"
}

# require_apple_silicon — an x86_64 shell on a Mac is Rosetta on Apple Silicon,
# which runs the arm64 build natively, or an Intel Mac, which no release supports.
require_apple_silicon() {
    [ "$(sysctl -in sysctl.proc_translated 2>/dev/null)" = 1 ] \
        || err "Intel Macs are not supported: releases ship for Apple Silicon (arm64) Macs only. v0.0.21 is the last release with an Intel Mac build."
    ARCH=arm64
}

# glibc_version — echo the host glibc version (e.g. 2.35), or return non-zero
# when it cannot be read (musl or another non-glibc libc). getconf answers only
# on glibc; the ldd fallback is trusted only when its banner names glibc, since
# musl's `ldd --version` prints "musl libc (x86_64)" and exits non-zero.
glibc_version() {
    _gv=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $NF}')
    [ -n "$_gv" ] || _gv=$(ldd --version 2>&1 | awk 'NR == 1 && /GLIBC|GNU libc/ {print $NF}')
    case "$_gv" in
        [0-9]*.[0-9]*) printf '%s\n' "$_gv" ;;
        *) return 1 ;;
    esac
}

# _glibc_below_floor VERSION — a glibc below GLIBC_MIN cannot load the agent
# wheels: refuse when this run installs the agents (agents_planned), otherwise
# warn and let the CLI-only install continue.
_glibc_below_floor() {
    agents_planned && err "glibc $1 is too old for the Python agents, which require glibc >= $GLIBC_MIN (Ubuntu 20.04+, Debian 10+, RHEL/Alma/Rocky 8+, Amazon Linux 2023+); use Docker (Mode A/B) on this host"
    warn "glibc $1 is below $GLIBC_MIN, the floor for the Python agents; continuing with a CLI-only install"
}

# check_glibc — Linux only: hold the host to GLIBC_MIN when the agents are
# being installed. It runs after extraction because that decision needs the
# extracted tree (a bundled runtime, the lockfile). A libc whose version cannot
# be read (musl, ...) is not verifiable, so warn and continue. macOS has no
# glibc and is skipped.
check_glibc() {
    [ "${OS:-}" = linux ] || return 0
    _glibc=$(glibc_version) || {
        warn "cannot verify the C library version (non-glibc libc such as musl?); the Python agents require glibc >= $GLIBC_MIN"
        return 0
    }
    if version_lt "$_glibc" "$GLIBC_MIN"; then
        _glibc_below_floor "$_glibc"
        return 0
    fi
    log "detected glibc $_glibc (>= $GLIBC_MIN)"
}

# ─── 2. validate_home ──────────────────────────────────────────────────────
validate_home() {
    : "${VULTURE_HOME:=$HOME/.vulture}"
    case "$VULTURE_HOME" in
        */../*|*..)     err "VULTURE_HOME contains '..': $VULTURE_HOME" ;;
    esac
    case "$VULTURE_HOME" in
        *[!A-Za-z0-9_./-]*)
            err "VULTURE_HOME contains unsafe characters: $VULTURE_HOME" ;;
    esac
    # Resolve symlinks before checking blacklist.
    RESOLVED=$(resolve_path "$VULTURE_HOME")
    reject_if_system_dir "$RESOLVED"
    if [ -e "$VULTURE_HOME" ]; then
        # shellcheck disable=SC2012  # single validated path; ls -ldn is fine here
        OWNER=$(ls -ldn "$VULTURE_HOME" 2>/dev/null | awk '{print $3}')
        ME=$(id -u 2>/dev/null || echo 0)
        if [ -n "$OWNER" ] && [ "$OWNER" != "$ME" ]; then
            err "$VULTURE_HOME is owned by uid $OWNER, not $ME"
        fi
    fi
    log "VULTURE_HOME validated: $VULTURE_HOME"
}

# Version as named by the offline tarball itself: vulture-<version>-<os>-<arch>.tar.gz.
# Falls back to a literal rather than guessing, so the log never claims a
# version the artifact does not carry.
offline_tarball_version() {
    _base=$(basename "$VULTURE_OFFLINE_TARBALL")
    _v=$(printf '%s' "$_base" | sed -n 's/^vulture-\(.*\)-[^-]*-[^-]*\.tar\.gz$/\1/p')
    if [ -n "$_v" ]; then printf '%s' "$_v"; else printf '%s' "(offline tarball)"; fi
}

# ─── 3. resolve_version ────────────────────────────────────────────────────
resolve_version() {
    # An offline install takes its bits from the tarball on disk, so the
    # published release list is irrelevant to it. Resolving anyway made the log
    # announce "installing version: v0.0.17" while installing a locally built
    # v0.0.0-dev — misleading in exactly the situation where an operator most
    # needs to know what they are running. It also made an air-gapped install
    # wait on a doomed GitHub call and then warn about it.
    if [ -n "${VULTURE_OFFLINE_TARBALL:-}" ]; then
        VERSION=${VULTURE_VERSION:-$(offline_tarball_version)}
        log "installing from offline tarball: $VERSION"
        return
    fi
    if [ -n "${VULTURE_VERSION:-}" ]; then
        VERSION=$VULTURE_VERSION
    elif command -v curl >/dev/null 2>&1; then
        VERSION=$(curl -fsSL --connect-timeout 10 --max-time 30 --retry 2 --retry-delay 2 \
            "$RELEASES_API" 2>/dev/null \
            | grep -E '"tag_name"' | head -1 \
            | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' \
            || true)
    fi
    if [ -z "${VERSION:-}" ]; then
        warn "GitHub API unreachable; falling back to $FALLBACK_TAG"
        VERSION=$FALLBACK_TAG
    fi
    # Fail closed: refuse to install older than the fallback unless explicitly
    # allowed (portable version compare — see version_lt).
    if [ "$VERSION" != "$FALLBACK_TAG" ] \
       && [ "${VULTURE_ALLOW_DOWNGRADE:-}" != "true" ] \
       && version_lt "$VERSION" "$FALLBACK_TAG"; then
        err "refusing to downgrade to $VERSION (fallback=$FALLBACK_TAG); set VULTURE_ALLOW_DOWNGRADE=true to override"
    fi
    log "installing version: $VERSION"
}

# ─── 4. download_artifacts ─────────────────────────────────────────────────
download_artifacts() {
    if [ -n "${VULTURE_OFFLINE_TARBALL:-}" ]; then
        TARBALL=$VULTURE_OFFLINE_TARBALL
        # Prefer a per-tarball sidecar (vulture-<ver>-<os>-<arch>.SHA256SUMS),
        # else fall back to an aggregate SHA256SUMS in the tarball's dir — which
        # is what releases actually publish. verify_checksum greps this
        # tarball's basename out of whichever file is found.
        SHASUM_FILE=${VULTURE_OFFLINE_TARBALL%.tar.gz}.SHA256SUMS
        if [ ! -f "$SHASUM_FILE" ]; then
            SHASUM_FILE="$(dirname "$VULTURE_OFFLINE_TARBALL")/SHA256SUMS"
        fi
        # Companions must track whichever SHASUM_FILE layout resolved above:
        # the <stem>.SHA256SUMS sidecar (what build-fixture-tarball.sh emits) or
        # a plain SHA256SUMS beside the tarball (what you get by downloading the
        # release assets into one folder). Previously SIG_FILE only ever used the
        # sidecar name while the cert used the directory name, so the two
        # disagreed and the second layout could never find its signature.
        SIG_FILE=${VULTURE_OFFLINE_TARBALL%.tar.gz}.sig
        [ -s "$SIG_FILE" ] || SIG_FILE="${SHASUM_FILE}.sig"
        BUNDLE_FILE=${VULTURE_OFFLINE_TARBALL%.tar.gz}.bundle
        [ -s "$BUNDLE_FILE" ] || BUNDLE_FILE="${SHASUM_FILE}.bundle"
        log "using offline tarball: $TARBALL"
        return
    fi
    DOWNLOAD_DIR=$(mktemp -d)
    chmod 700 "$DOWNLOAD_DIR"
    TARBALL_NAME="vulture-${VERSION}-${OS}-${ARCH}.tar.gz"
    URL_BASE="${REPO_URL}/releases/download/${VERSION}"
    log "downloading $TARBALL_NAME"
    fetch "$DOWNLOAD_DIR/$TARBALL_NAME" "${URL_BASE}/${TARBALL_NAME}" \
        || err "tarball download failed"
    fetch "$DOWNLOAD_DIR/SHA256SUMS" "${URL_BASE}/SHA256SUMS" \
        || err "SHA256SUMS download failed"
    fetch "$DOWNLOAD_DIR/SHA256SUMS.sig" "${URL_BASE}/SHA256SUMS.sig" \
        2>/dev/null || warn "no cosign signature published"
    fetch "$DOWNLOAD_DIR/SHA256SUMS.pem" "${URL_BASE}/SHA256SUMS.pem" \
        2>/dev/null || true
    # Sigstore bundle (sig + cert + Rekor proof in one file). Releases up to and
    # including v0.0.17 do not publish it, so its absence is normal, not a
    # downgrade — verify_signature falls back to the detached .sig/.pem pair.
    fetch "$DOWNLOAD_DIR/SHA256SUMS.bundle" "${URL_BASE}/SHA256SUMS.bundle" \
        2>/dev/null || true
    TARBALL=$DOWNLOAD_DIR/$TARBALL_NAME
    SHASUM_FILE=$DOWNLOAD_DIR/SHA256SUMS
    SIG_FILE=$DOWNLOAD_DIR/SHA256SUMS.sig
    BUNDLE_FILE=$DOWNLOAD_DIR/SHA256SUMS.bundle
}

# fetch DEST URL — download URL to DEST with a timeout and bounded retries.
fetch() {
    _dest=$1
    _url=$2
    curl -fsSL --connect-timeout 30 --max-time 300 --retry 3 --retry-delay 2 \
        -o "$_dest" "$_url"
}

# ─── 5. verify_signature ──────────────────────────────────────────────────
verify_signature() {
    if ! command -v cosign >/dev/null 2>&1; then
        if [ "${VULTURE_ALLOW_UNSIGNED:-}" = "true" ]; then
            warn "cosign not on PATH; VULTURE_ALLOW_UNSIGNED=true; proceeding with SHA-only verification"
            return
        fi
        if [ "${VULTURE_REQUIRE_COSIGN:-}" = "true" ]; then
            err "cosign is required but not installed; install from https://github.com/sigstore/cosign"
        fi
        warn "cosign not on PATH; install for stronger supply-chain integrity (or set VULTURE_ALLOW_UNSIGNED=true to suppress)"
        warn "proceeding with SHA-only verification"
        return
    fi
    # Bundle first when the release ships one. cosign v3 REMOVED
    # --output-signature/--output-certificate on the producer side and
    # deprecated --signature/--certificate/--rekor-url here, so the bundle is
    # the path that survives; the detached branch below stays for every release
    # up to v0.0.17, which published only .sig/.pem.
    #
    # Selection is on FILE PRESENCE, never on a verification FAILURE: falling
    # back after a failed check would let a tampered artifact retry down another
    # path until one passed.
    if [ -s "${BUNDLE_FILE:-}" ]; then
        log "verifying release signature (cosign, bundle)"
        cosign verify-blob \
            --certificate-identity-regexp "^https://github.com/${REPO_OWNER}/${REPO_NAME}/" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            --bundle "$BUNDLE_FILE" \
            "$SHASUM_FILE" || err "cosign verification failed"
        return
    fi
    # cosign IS installed: a published release must carry sig + cert. A missing
    # one is a downgrade signal (e.g. a mirror that dropped them), so refuse it
    # rather than silently falling back to SHA-only — unless explicitly allowed.
    if [ ! -s "${SIG_FILE:-}" ]; then
        if [ "${VULTURE_ALLOW_UNSIGNED:-}" = "true" ]; then
            warn "no signature file present; VULTURE_ALLOW_UNSIGNED=true; SHA-only verification"
            return
        fi
        err "cosign is installed but no signature was published for this release; refusing silent downgrade to SHA-only (set VULTURE_ALLOW_UNSIGNED=true to override)"
    fi
    # Same rule as SIG_FILE: derive from SHASUM_FILE, not from a fixed name.
    PEM="${SHASUM_FILE}.pem"
    [ -s "$PEM" ] || PEM="${SHASUM_FILE%/*}/SHA256SUMS.pem"
    if [ ! -s "$PEM" ]; then
        if [ "${VULTURE_ALLOW_UNSIGNED:-}" = "true" ]; then
            warn "no certificate published; VULTURE_ALLOW_UNSIGNED=true; SHA-only verification"
            return
        fi
        err "cosign is installed but no certificate was published for this release; refusing silent downgrade to SHA-only (set VULTURE_ALLOW_UNSIGNED=true to override)"
    fi
    log "verifying release signature (cosign + Rekor, detached)"
    cosign verify-blob \
        --certificate-identity-regexp "^https://github.com/${REPO_OWNER}/${REPO_NAME}/" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --rekor-url https://rekor.sigstore.dev \
        --certificate "$PEM" \
        --signature "$SIG_FILE" \
        "$SHASUM_FILE" || err "cosign verification failed"
}

# ─── 6. verify_checksum ───────────────────────────────────────────────────
verify_checksum() {
    if command -v sha256sum >/dev/null 2>&1; then
        ( cd "$(dirname "$TARBALL")" && \
          grep " $(basename "$TARBALL")$" "$SHASUM_FILE" | sha256sum -c - ) \
        || err "SHA256 verification failed"
    elif command -v shasum >/dev/null 2>&1; then
        EXPECTED=$(grep " $(basename "$TARBALL")$" "$SHASUM_FILE" | awk '{print $1}')
        ACTUAL=$(shasum -a 256 "$TARBALL" | awk '{print $1}')
        [ "$EXPECTED" = "$ACTUAL" ] || err "SHA256 mismatch: $ACTUAL != $EXPECTED"
    else
        err "neither sha256sum nor shasum present; install one to proceed"
    fi
    log "SHA256 verified"
}

# ─── install lock (serialize concurrent installs to one VULTURE_HOME) ─────
# Two `curl | sh` runs against the same VULTURE_HOME would otherwise race on
# the staging dir and the swap (one run's rollback could delete the other's
# freshly-committed install). mkdir is atomically exclusive on POSIX and
# portable across macOS + Linux (flock is not), so use it as the lock. Held
# from just before extraction through commit; the EXIT trap releases it.
acquire_install_lock() {
    LOCK_DIR="${VULTURE_HOME}.lock"
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        LOCK_HELD=1
        return 0
    fi
    err "another vulture install appears to be in progress (lock dir: $LOCK_DIR). If none is running, remove that directory and retry."
}

# ─── 7. extract_atomic (with TOCTOU re-validation) ────────────────────────
extract_atomic() {
    # Re-run the validation immediately before extraction (plan C4).
    REVALIDATED=$(resolve_path "$VULTURE_HOME")
    reject_if_system_dir "$REVALIDATED"
    # umask BEFORE mkdir so the staging dir is never world-readable, even
    # briefly, before extraction populates it.
    umask 077
    # PID-suffixed (like OLD_HOME below) so concurrent runs never share a
    # staging dir even if the lock is bypassed.
    NEW_HOME="${VULTURE_HOME}.new.$$"
    rm -rf "$NEW_HOME"
    mkdir -p "$NEW_HOME"
    log "extracting tarball"
    # Single-pass tar -xzv captures the extracted file list for the macOS
    # quarantine strip below (S7/M3). tar -v writes that list to STDOUT, so
    # capture stdout into .filelist and discard stderr.
    tar -xzvf "$TARBALL" -C "$NEW_HOME" >"$NEW_HOME/.filelist" \
        2>/dev/null || err "tar extraction failed"
    # Retain the previous install as OLD_HOME until commit_install (H2):
    # a crash before commit is rolled back by the EXIT trap.
    if [ -d "$VULTURE_HOME" ]; then
        OLD_HOME="${VULTURE_HOME}.old.$$"
        mv "$VULTURE_HOME" "$OLD_HOME"
    fi
    mv "$NEW_HOME" "$VULTURE_HOME"
    # Mark that VULTURE_HOME now holds OUR freshly-extracted tree, so an abort
    # before commit can roll it back even on a fresh install (no OLD_HOME).
    SWAPPED=1
    NEW_HOME=""
    log "extracted to $VULTURE_HOME"
}

# ─── carry_user_state ─────────────────────────────────────────────────────
# An upgrade keeps the user's state. The release owns only what its tarball
# holds (bin/, runtime/, VERSION); every other top-level entry of the previous
# install (data/, config/.env, token, plugins/, learnings/, ...) is the user's
# and is copied into the new install. Copied, not moved, so OLD_HOME stays whole
# and an abort before commit_install still restores it exactly. -P keeps
# symlinks as links; -p keeps modes (config/.env stays 0600).
carry_user_state() {
    [ -n "${OLD_HOME:-}" ] && [ -d "$OLD_HOME" ] || return 0
    for _entry in "$OLD_HOME"/* "$OLD_HOME"/.[!.]* "$OLD_HOME"/..?*; do
        carry_entry "$_entry"
    done
}

# carry_entry <path> — copy one entry of OLD_HOME unless the release ships it.
# Unmatched globs (no hidden files) arrive as literal patterns and are skipped.
carry_entry() {
    [ -e "$1" ] || [ -L "$1" ] || return 0
    _name=$(basename "$1")
    [ -e "$VULTURE_HOME/$_name" ] || [ -L "$VULTURE_HOME/$_name" ] && return 0
    cp -pPR "$1" "$VULTURE_HOME/$_name" || err "could not carry $_name over from the previous install"
}

# ─── commit_install (H2) ──────────────────────────────────────────────────
# Final commit point: the new install is good, so drop the retained previous
# install and mark the upgrade committed (the trap no longer rolls back).
commit_install() {
    if [ -n "${OLD_HOME:-}" ] && [ -d "$OLD_HOME" ]; then
        rm -rf "$OLD_HOME"
    fi
    COMMITTED=1
    INSTALL_COMMITTED=1
}

# ─── cleanup (H2 EXIT trap) ───────────────────────────────────────────────
# On an uncommitted abort, restore OLD_HOME -> VULTURE_HOME. Always remove
# leftover temp/staging dirs.
cleanup() {
    if [ "${COMMITTED:-}" != "1" ] && [ "${INSTALL_COMMITTED:-}" != "1" ]; then
        if [ -n "${OLD_HOME:-}" ] && [ -d "$OLD_HOME" ]; then
            # Upgrade abort: restore the previous install.
            rm -rf "$VULTURE_HOME"
            mv "$OLD_HOME" "$VULTURE_HOME"
        elif [ "${SWAPPED:-}" = "1" ] && [ -n "${VULTURE_HOME:-}" ] \
             && [ -d "$VULTURE_HOME" ]; then
            # Fresh-install abort after the swap (no prior install to restore):
            # remove the partial new install so a re-run starts clean. Guarded
            # by SWAPPED so a pre-extraction abort never deletes a pre-existing
            # healthy install (e.g. when a download fails).
            rm -rf "$VULTURE_HOME"
        fi
    fi
    [ -n "${NEW_HOME:-}" ] && rm -rf "$NEW_HOME"
    [ -n "${DOWNLOAD_DIR:-}" ] && rm -rf "$DOWNLOAD_DIR"
    # Release the install lock if WE acquired it (never another run's lock).
    [ "${LOCK_HELD:-}" = "1" ] && [ -n "${LOCK_DIR:-}" ] && rm -rf "$LOCK_DIR"
    # Return 0 explicitly: this is the EXIT trap, so its last command's status
    # becomes the script's exit code. On the offline path DOWNLOAD_DIR is unset,
    # so the guard above would otherwise leave a non-zero status and make a
    # SUCCESSFUL install exit non-zero.
    return 0
}

# ─── 8. generate_jwt_secret ────────────────────────────────────────────────
generate_jwt_secret() {
    ENVFILE="$VULTURE_HOME/config/.env"
    if [ -f "$ENVFILE" ]; then
        log "preserving existing $ENVFILE"
        return
    fi
    mkdir -p "$VULTURE_HOME/config"
    chmod 700 "$VULTURE_HOME/config"
    if command -v openssl >/dev/null 2>&1; then
        SECRET=$(openssl rand -hex 32)
        DEVPW=$(openssl rand -hex 12)
    else
        SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
        DEVPW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    {
        printf 'VULTURE_JWT_SECRET=%s\n' "$SECRET"
        printf 'VULTURE_LOCAL_MODE=true\n'
        printf 'VULTURE_PORT=28080\n'
        # Declarative plugin activation. Empty = no external plugins (in-tree
        # built-ins always run); set to all|none|a,comma,list to opt in.
        # NOTE: container (Docker) plugins additionally require Docker to run.
        printf 'VULTURE_PLUGINS=\n'
        # Pin a KNOWN local-dev admin password (admin@vulture.local). The web UI
        # auto-logs-in via the passwordless local session, so this is normally
        # unused — but it guarantees a recoverable credential for explicit
        # sign-in. Pinned at install time (before first start) so it isn't the
        # random, /dev/null-logged value the daemon would otherwise mint. 0055.
        printf 'VULTURE_LOCAL_DEV_PASSWORD=%s\n' "$DEVPW"
    } > "$ENVFILE"
    chmod 600 "$ENVFILE"
    log "generated JWT secret to $ENVFILE (0600)"
    log "local-dev login (if prompted): admin@vulture.local / $DEVPW"
}

# ─── 9. install_python_deps ────────────────────────────────────────────────
# cli_only_note [REASON] — print the honest CLI-only caveat. The vulture CLI
# and the web UI ARE installed and work; what is unavailable is agent/LLM
# SCANNING, because no local agent runtime is present (skills run only inside
# the Python agents — there is no Go-native skill path). Enable it with EITHER
# a local Python 3.14 (auto-detected at install) OR Docker (Mode A/B).
cli_only_note() {
    [ -n "${1:-}" ] && log "agent scanning unavailable: $1"
    log "The 'vulture' CLI and the web UI are installed and work."
    log "Agent/LLM scanning needs a local agent runtime, which is not present."
    log "Enable it by EITHER installing Python 3.14 and re-running the"
    log "installer (or set VULTURE_USE_SYSTEM_PYTHON=1), OR using Docker (Mode A/B)."
}

# reqs_have_hashes FILE — true iff the lockfile carries at least one --hash=.
reqs_have_hashes() { grep -q -- '--hash=' "$1" 2>/dev/null; }

# py_version_ok INTERP MIN_MINOR MAX_MINOR — true iff INTERP is CPython 3.<minor>
# with MIN_MINOR <= minor <= MAX_MINOR. Ask the interpreter itself
# (sys.version_info); never parse --version text (locale / pyenv-shim risk).
# The upper bound is REQUIRED: the agent dependency closure has a ceiling
# (litellm pins Requires-Python <3.15), so a too-new interpreter (e.g. 3.15)
# cannot satisfy the hashed lockfile and must be rejected, not picked.
py_version_ok() {
    "$1" - "$2" "$3" <<'PY' >/dev/null 2>&1
import sys
lo = int(sys.argv[1]); hi = int(sys.argv[2]); v = sys.version_info
sys.exit(0 if (v.major == 3 and lo <= v.minor <= hi) else 1)
PY
}

# py_range — the supported Python versions, for messages: "3.14", or "3.14–3.15"
# when the two bounds differ.
py_range() {
    _min="${VULTURE_PY_MIN_MINOR:-14}"
    _max="${VULTURE_PY_MAX_MINOR:-14}"
    if [ "$_min" = "$_max" ]; then printf '3.%s' "$_min"; else printf '3.%s–3.%s' "$_min" "$_max"; fi
}

# detect_system_python — honor VULTURE_PYTHON, else search python3.14 and then
# the unversioned python3; gate on VULTURE_PY_MIN_MINOR (default 14) <= minor <=
# VULTURE_PY_MAX_MINOR (default 14; bump when the agent closure supports a newer
# Python). Echo the resolved abs path or return non-zero. A python3 outside the
# range is rejected by the gate, never picked.
detect_system_python() {
    _min="${VULTURE_PY_MIN_MINOR:-14}"
    _max="${VULTURE_PY_MAX_MINOR:-14}"
    if [ -n "${VULTURE_PYTHON:-}" ]; then
        _cands="$VULTURE_PYTHON"
    else
        _cands="$PY_BIN python3"
    fi
    for _c in $_cands; do
        _bin=$(command -v "$_c" 2>/dev/null) || continue
        [ -x "$_bin" ] || continue
        if py_version_ok "$_bin" "$_min" "$_max"; then printf '%s\n' "$_bin"; return 0; fi
    done
    return 1
}

# create_system_venv INTERP — build (or idempotently reuse) a venv at
# $VULTURE_HOME/runtime/python with a Go-expected bin/python3.14 name.
create_system_venv() {
    _interp="$1"
    _root="$VULTURE_HOME/runtime/python"
    _vbin="$_root/bin"
    # Idempotent: reuse a working venv; rebuild only if broken/partial.
    if [ -x "$_vbin/$PY_BIN" ] && "$_vbin/$PY_BIN" -c 'import sys' 2>/dev/null; then
        log "reusing existing runtime venv at $_root"
    else
        [ -e "$_root" ] && rm -rf "$_root"
        if ! "$_interp" -c 'import venv, ensurepip' 2>/dev/null; then
            err "system Python at $_interp lacks 'venv'/'ensurepip' (e.g. apt-get install python3-venv), or unset VULTURE_USE_SYSTEM_PYTHON for CLI-only."
        fi
        log "creating runtime venv (system Python: $_interp) at $_root"
        "$_interp" -m venv --copies "$_root" || err "venv creation failed at $_root"
    fi
    # Guarantee the Go-expected $PY_BIN name when the venv lacks it.
    [ -e "$_vbin/$PY_BIN" ] || ln -s python3 "$_vbin/$PY_BIN" \
        || err "could not create $PY_BIN alias in venv"
    "$_vbin/$PY_BIN" -c 'import sys; assert sys.version_info[:2] >= (3,14)' \
        || err "runtime venv interpreter failed version self-check"
}

# install_deps_system_venv — install the shipped HASHED lockfile into the
# system-Python venv with --require-hashes (fail-closed on a hashless lock).
install_deps_system_venv() {
    _pip="$VULTURE_HOME/runtime/python/bin/pip"
    _py="$VULTURE_HOME/runtime/python/bin/$PY_BIN"
    _reqs="$VULTURE_HOME/runtime/agents/requirements-frozen.txt"
    _index="${VULTURE_PIP_INDEX_URL:-https://pypi.org/simple}"
    # Tier B-lite REQUIRES a hashed lockfile (B1), same rule as the bundled
    # path. There is no unhashed mode.
    reqs_have_hashes "$_reqs" || err \
        "requirements-frozen.txt has no --hash= lines; refusing system-Python install (fail-closed). This build ships no hashed lockfile (Tier B item B1); use a bundled-runtime release."
    PYTHONNOUSERSITE=1 "$_py" -m pip install --disable-pip-version-check \
        --no-cache-dir --upgrade pip >/dev/null 2>&1 || true
    set -- --require-hashes --only-binary :all: --no-cache-dir \
           --disable-pip-version-check --index-url "$_index"
    # Only disable TLS verification (--trusted-host) for an explicit http://
    # mirror; never for the default/https index.
    case "$_index" in
        http://*)
            _h=$(printf '%s' "$_index" | sed -e 's,^http://,,' -e 's,/.*$,,')
            warn "VULTURE_PIP_INDEX_URL is http:// ($_index); disabling TLS verification for $_h"
            set -- "$@" --trusted-host "$_h"
            ;;
    esac
    log "installing agent deps (hash-pinned) into runtime venv (system Python)"
    PYTHONNOUSERSITE=1 "$_pip" install "$@" -r "$_reqs" \
        || err "pip install (hash-pinned) failed in runtime venv"
    # Prove the runtime can launch an agent before first 'vulture up'.
    PYTHONNOUSERSITE=1 "$_py" - <<'PY' || err "runtime venv import self-check failed (uvicorn/fastapi/pydantic)"
import importlib
for m in ("uvicorn", "fastapi", "pydantic", "pydantic_core"):
    importlib.import_module(m)
PY
}

# _interp_provenance_note — the 3-line note shared by the REQUIRE and AUTO
# system-Python paths: deps are hash-verified, only the interpreter is
# operator-provided. (DRY — printed before every system-venv build.)
_interp_provenance_note() {
    log "using system Python at $1 — agent DEPENDENCIES are hash-verified against"
    log "requirements-frozen.txt; the INTERPRETER is operator-provided and not"
    log "cosign/PBS-verified. Use a bundled-runtime release for a fully verified stack."
}

# _system_python_build INTERP — shared tail for the REQUIRE and AUTO paths:
# note provenance, build the venv, install the hashed deps, mark agents
# installed. Hash verification + the version gate stay enforced downstream.
_system_python_build() {
    _interp_provenance_note "$1"
    create_system_venv "$1"
    install_deps_system_venv
    AGENTS_INSTALLED=1
}

# _install_python_deps_require — strict opt-in path (VULTURE_USE_SYSTEM_PYTHON
# truthy). Any missing prerequisite is fail-closed (err), preserving existing
# behavior and error strings.
_install_python_deps_require() {
    [ -s "$REQS" ] || err "VULTURE_USE_SYSTEM_PYTHON set but $REQS is missing/empty; this build ships no hashed lockfile (Tier B item B1)."
    _sys_py=$(detect_system_python) \
        || err "VULTURE_USE_SYSTEM_PYTHON set but no supported Python found (need $(py_range); install it, or set VULTURE_PYTHON to such an interpreter)."
    _system_python_build "$_sys_py"
}

# _install_python_deps_auto — AUTO path (flag unset/empty). Opts in only when a
# hashed lockfile AND a host Python in [3.MIN, 3.MAX] (default 3.14 only) are
# both present; otherwise it is a SOFT CLI-only fall-through (exit 0, never
# aborts the whole install). The --require-hashes gate is still enforced: a
# hashless lockfile is refused, but softly (warn + CLI-only) rather than as a
# hard error. An unsupported interpreter (older or newer) is treated as "no suitable
# Python" — the agent closure can't install on it — so AUTO degrades to
# CLI-only instead of failing the whole install.
_install_python_deps_auto() {
    if [ ! -s "$REQS" ]; then
        cli_only_note "no agent lockfile in this build"
        return 0
    fi
    _sys_py=$(detect_system_python) || {
        cli_only_note "no suitable Python found (need $(py_range))"
        return 0
    }
    if ! reqs_have_hashes "$REQS"; then
        warn "agent lockfile carries no --hash= lines; refusing unverified install"
        cli_only_note "agent lockfile is not hash-verified (fail-closed)"
        return 0
    fi
    _system_python_build "$_sys_py"
}

# agent_runtime_mode — which agent-runtime path this install takes; echoes
# bundled|disabled|require|auto. The ONE statement of the precedence, shared by
# install_python_deps and agents_planned:
#   (1) a bundled Python runtime wins (strict hash-pinned logic);
#   (2) else the tri-state VULTURE_USE_SYSTEM_PYTHON:
#       0|false|no  -> disabled -> CLI-only.
#       1|true      -> require  -> strict opt-in (fail-closed on any gap).
#       unset/empty -> auto     -> opt in iff hashed lockfile + Python 3.14.
agent_runtime_mode() {
    if [ -x "$VULTURE_HOME/runtime/python/bin/pip" ]; then
        printf 'bundled\n'
        return 0
    fi
    case "${VULTURE_USE_SYSTEM_PYTHON:-}" in
        0|false|no) printf 'disabled\n' ;;
        1|true)     printf 'require\n' ;;
        *)          printf 'auto\n' ;;
    esac
}

# agents_planned — true when install_python_deps will install the agents (or
# fail trying): a bundled runtime, the require path, or auto with its two
# prerequisites (hashed lockfile + a supported host Python) met.
agents_planned() {
    case $(agent_runtime_mode) in
        disabled) return 1 ;;
        auto) reqs_have_hashes "$VULTURE_HOME/runtime/agents/requirements-frozen.txt" \
                  && detect_system_python >/dev/null ;;
        *) return 0 ;;
    esac
}

install_python_deps() {
    PIP="$VULTURE_HOME/runtime/python/bin/pip"
    REQS="$VULTURE_HOME/runtime/agents/requirements-frozen.txt"
    case $(agent_runtime_mode) in
        bundled)  _install_python_deps_bundled ;;
        disabled) cli_only_note "VULTURE_USE_SYSTEM_PYTHON explicitly disabled" ;;
        require)  _install_python_deps_require ;;
        *)        _install_python_deps_auto ;;
    esac
    return 0
}

# bundled_python — the interpreter a bundled release ships. python3.14 from this
# version on; the unversioned python3 covers an older release this script can
# still install (VULTURE_VERSION, FALLBACK_TAG), which bundles Python 3.12 and
# whose own binary looks for that name.
bundled_python() {
    _bin="$VULTURE_HOME/runtime/python/bin"
    if [ -x "$_bin/$PY_BIN" ]; then printf '%s\n' "$_bin/$PY_BIN"; else printf '%s\n' "$_bin/python3"; fi
}

# Existing bundled-runtime install path, factored out so
# install_python_deps can express the three-way precedence cleanly.
_install_python_deps_bundled() {
    PIP="$VULTURE_HOME/runtime/python/bin/pip"
    PYBIN=$(bundled_python)
    REQS="$VULTURE_HOME/runtime/agents/requirements-frozen.txt"
    # OFFLINE/idempotent fast path (Tier B): a PBS-bundled tarball pre-installs
    # the agent deps into runtime/python at BUILD time, so the interpreter can
    # already import the core stack. When that holds, SKIP the pip install
    # entirely — zero egress, re-running install.sh is a no-op. The self-check
    # imports the SAME core set as the system-venv self-check (uvicorn, fastapi,
    # pydantic, pydantic_core), NOT just uvicorn — so a PARTIAL bundle (e.g.
    # uvicorn present but fastapi/annotated_doc missing) does NOT skip and falls
    # through to the --require-hashes install below instead of shipping broken.
    if [ -x "$PYBIN" ] && \
       PYTHONNOUSERSITE=1 "$PYBIN" -c 'import uvicorn, fastapi, pydantic, pydantic_core' >/dev/null 2>&1; then
        AGENTS_INSTALLED=1
        log "bundled Python runtime already has the agent deps (core import OK) — skipping pip install (offline)"
        return 0
    fi
    # CLI-only build: no/empty frozen manifest.
    if [ ! -s "$REQS" ]; then
        cli_only_note
        return 0
    fi
    # Fail-closed hashless detection: any requirement line (non-blank,
    # non-comment, non-continuation) when the file has no --hash= lines.
    # Use the shared predicate so "what counts as hashed" lives in one place.
    if ! reqs_have_hashes "$REQS"; then
        # Confirm there is at least one real requirement line to install.
        if grep -Eq '^[[:space:]]*[^#[:space:]]' "$REQS"; then
            err "requirements-frozen.txt has no --hash= lines; refusing hashless install (fail-closed)"
        fi
        cli_only_note
        return 0
    fi
    INDEX=${VULTURE_PIP_INDEX_URL:-https://pypi.org/simple}
    log "installing Python deps (this can take a few minutes)"
    # Only disable TLS verification (--trusted-host) for an explicit http://
    # mirror; never for the default/https index.
    case "$INDEX" in
        http://*)
            HOST=$(printf '%s' "$INDEX" | sed -E 's|^http://||;s|/.*$||')
            warn "VULTURE_PIP_INDEX_URL is http:// ($INDEX); disabling TLS verification for $HOST"
            "$PIP" install --require-hashes --no-cache-dir --no-build-isolation \
                --disable-pip-version-check \
                --index-url "$INDEX" --trusted-host "$HOST" \
                -r "$REQS" || err "pip install failed"
            ;;
        *)
            "$PIP" install --require-hashes --no-cache-dir --no-build-isolation \
                --disable-pip-version-check \
                --index-url "$INDEX" \
                -r "$REQS" || err "pip install failed"
            ;;
    esac
    AGENTS_INSTALLED=1
    log "Python deps installed"
}

# ─── 10. set_permissions ──────────────────────────────────────────────────
set_permissions() {
    chmod 700 "$VULTURE_HOME" 2>/dev/null || true
    if [ -d "$VULTURE_HOME/data" ]; then chmod 700 "$VULTURE_HOME/data" 2>/dev/null || true; fi
    if [ -d "$VULTURE_HOME/config" ]; then chmod 700 "$VULTURE_HOME/config" 2>/dev/null || true; fi
    [ -f "$VULTURE_HOME/config/.env" ] && chmod 600 "$VULTURE_HOME/config/.env"
    [ -f "$VULTURE_HOME/bin/vulture" ] && chmod 755 "$VULTURE_HOME/bin/vulture"
    # The CI client `vulture check` execs (0110 D18); not linked on PATH.
    if [ -f "$VULTURE_HOME/bin/vulture-ci" ]; then chmod 755 "$VULTURE_HOME/bin/vulture-ci"; fi
}

# ─── 11. link_binary ───────────────────────────────────────────────────────
link_binary() {
    LOCAL_BIN="$HOME/.local/bin"
    mkdir -p "$LOCAL_BIN"
    LINK="$LOCAL_BIN/vulture"
    if [ -e "$LINK" ] && [ ! -L "$LINK" ]; then
        warn "$LINK exists and is not a symlink; not overwriting (remove it to let vulture manage it)"
    elif [ -L "$LINK" ]; then
        # Canonicalise so a relative existing-symlink target still matches.
        TARGET=$(resolve_path "$LINK")
        case "$TARGET" in
            "$VULTURE_HOME"/*) ln -sf "$VULTURE_HOME/bin/vulture" "$LINK" ;;
            *) warn "$LINK points outside VULTURE_HOME ($TARGET); not overwriting (remove it to let vulture manage it)" ;;
        esac
    else
        ln -sf "$VULTURE_HOME/bin/vulture" "$LINK"
    fi
    case ":$PATH:" in
        *":$LOCAL_BIN:"*) ;;
        *) log "add this to your shell rc: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
    esac
    # A stale `vulture` earlier on PATH (e.g. an old /usr/local/bin/vulture from
    # a previous manual install) would silently shadow the binary we just
    # linked, so `vulture ...` runs the OLD code. Detect and warn actionably.
    _resolved=$(command -v vulture 2>/dev/null || true)
    if [ -n "$_resolved" ]; then
        _resolved_real=$(resolve_path "$_resolved")
        _want_real=$(resolve_path "$VULTURE_HOME/bin/vulture")
        if [ "$_resolved_real" != "$_want_real" ]; then
            warn "'vulture' on your PATH resolves to $_resolved, which shadows the freshly-installed $VULTURE_HOME/bin/vulture"
            warn "remove the stale binary ($_resolved), or run $VULTURE_HOME/bin/vulture directly"
        fi
    fi
}

# ─── 12. strip_quarantine (darwin only, narrowed to extracted files) ─────
strip_quarantine() {
    # Strip macOS quarantine xattrs using the extraction filelist (darwin only).
    if [ "$OS" = darwin ] && command -v xattr >/dev/null 2>&1 \
       && [ -f "$VULTURE_HOME/.filelist" ]; then
        while IFS= read -r entry; do
            # tar -xzvf line format: "x foo/bar/baz" or "foo/bar/baz"
            path=$(printf '%s' "$entry" | sed -E 's|^x[[:space:]]+||')
            full="$VULTURE_HOME/$path"
            if [ -e "$full" ]; then xattr -d com.apple.quarantine "$full" 2>/dev/null || true; fi
        done < "$VULTURE_HOME/.filelist"
    fi
    # Remove the temp filelist on ALL platforms (A3).
    rm -f "$VULTURE_HOME/.filelist"
}

# ─── 13. verify_install ───────────────────────────────────────────────────
verify_install() {
    if [ -x "$VULTURE_HOME/bin/vulture" ]; then
        "$VULTURE_HOME/bin/vulture" doctor --no-update-check >/dev/null 2>&1 \
            || warn "vulture doctor reports issues; run 'vulture doctor' to inspect"
    fi
}

# ─── 14. print_summary ────────────────────────────────────────────────────
print_summary() {
    log ""
    log "  Vulture $VERSION installed to $VULTURE_HOME"
    log ""
    if [ "${AGENTS_INSTALLED:-}" = "1" ]; then
        log "  Agents + skills are installed and run locally via 'vulture start'."
        log "  (LLM analysis additionally needs OPENAI_API_KEY or an LLM endpoint.)"
        log ""
        log "  Quickstart — start the service before scanning:"
        log "    vulture start              # backend + agents + UI (backgrounds in install mode)"
    else
        log "  CLI-only install: the CLI + web UI work; agent scanning needs Docker"
        log "  (Mode A/B) or a Python 3.14 reinstall (VULTURE_USE_SYSTEM_PYTHON=1)."
        log ""
        log "  Quickstart — start the service before scanning:"
        log "    vulture start              # backend + UI (agent scanning via Docker)"
    fi
    log "    vulture scan ./some-repo   # scan a repo (submits to the running service)"
    log "    vulture stop               # stop the service"
    log ""
    log "  Plugins: edit VULTURE_PLUGINS in $VULTURE_HOME/config/.env to enable them"
    log "  (all|none|comma,list). Container plugins additionally require Docker."
    log ""
}

main() {
    # Fail fast / no unset vars during a real install (kept out of top level so
    # sourcing for tests does not inherit it).
    set -eu
    # Install the EXIT trap here (not at top level) so sourcing for tests does
    # not hijack the harness's own trap.
    trap cleanup EXIT INT TERM
    detect_platform
    validate_home
    resolve_version
    download_artifacts
    verify_signature
    verify_checksum
    acquire_install_lock
    extract_atomic
    carry_user_state
    generate_jwt_secret
    # After extraction, not as a preflight: whether the agents are installed
    # (see agents_planned) depends on the extracted tree. An abort here is
    # rolled back by the EXIT trap like any other pre-commit failure.
    check_glibc
    install_python_deps
    set_permissions
    link_binary
    strip_quarantine
    commit_install
    verify_install
    print_summary
}

# Testability seam: when sourced with VULTURE_INSTALL_SOURCE_ONLY=1, expose the
# functions for unit tests without running the installer.
if [ "${VULTURE_INSTALL_SOURCE_ONLY:-}" != "1" ]; then
    main "$@"
fi
