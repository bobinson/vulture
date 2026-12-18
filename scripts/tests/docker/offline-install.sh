# shellcheck shell=sh
#
# scripts/tests/docker/offline-install.sh — the offline install of a release
# tarball inside a test container, shared by check-matrix.sh,
# pbs-bundle-smoke.sh and plugin-smoke.sh. SOURCE it, do not run it.
#
#   tarball_version NAME
#       The version install.sh expects, from a tarball name
#       vulture-<version>-<os>-<arch>.tar.gz. Runs on the host.
#   offline_install TARNAME VERSION SYSTEM_PYTHON
#       In the container: copy /fix/TARNAME to /work, write SHA256SUMS and an
#       empty .sig (accepted with VULTURE_ALLOW_UNSIGNED), export the install
#       settings (VULTURE_HOME=/root/.vulture; VULTURE_VERSION skips the GitHub
#       releases API) and run /repo/install.sh. SYSTEM_PYTHON "" leaves
#       VULTURE_USE_SYSTEM_PYTHON unset; any other value is exported. On a
#       failure it prints the install log and returns 1.

tarball_version() {
    printf '%s' "$1" | sed -E 's/^vulture-(.*)-(linux|darwin)-(amd64|arm64)\.tar\.gz$/\1/'
}

offline_install() {
    mkdir -p /work && cp "/fix/$1" /work/ &&
        (cd /work && sha256sum "$1" > SHA256SUMS && : > "${1%.tar.gz}.sig") || return 1
    export VULTURE_HOME=/root/.vulture VULTURE_OFFLINE_TARBALL="/work/$1" \
        VULTURE_VERSION="$2" VULTURE_ALLOW_UNSIGNED=true VULTURE_NO_UPDATE_CHECK=true
    if [ -n "$3" ]; then export VULTURE_USE_SYSTEM_PYTHON="$3"; fi
    sh /repo/install.sh >/tmp/install.log 2>&1 || { cat /tmp/install.log; return 1; }
}
