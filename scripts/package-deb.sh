#!/usr/bin/env sh
set -eu

usage() {
    cat <<'EOF' >&2
Usage: scripts/package-deb.sh --wisp <path> --helper <path> --arch <amd64|arm64> --version <ver> --out-dir <dir>
EOF
    exit 2
}

WISP_BIN=""
HELPER_BIN=""
ARCH=""
VERSION=""
OUT_DIR=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --wisp)
            [ "$#" -ge 2 ] || usage
            WISP_BIN="$2"
            shift 2
            ;;
        --helper)
            [ "$#" -ge 2 ] || usage
            HELPER_BIN="$2"
            shift 2
            ;;
        --arch)
            [ "$#" -ge 2 ] || usage
            ARCH="$2"
            shift 2
            ;;
        --version)
            [ "$#" -ge 2 ] || usage
            VERSION="$2"
            shift 2
            ;;
        --out-dir)
            [ "$#" -ge 2 ] || usage
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            usage
            ;;
    esac
done

[ -n "${WISP_BIN}" ] && [ -n "${HELPER_BIN}" ] && [ -n "${ARCH}" ] && [ -n "${VERSION}" ] && [ -n "${OUT_DIR}" ] || usage

case "${ARCH}" in
    amd64|arm64) ;;
    *)
        printf 'error: --arch must be amd64 or arm64\n' >&2
        exit 1
        ;;
esac

if [ ! -f "${WISP_BIN}" ]; then
    printf 'error: wisp binary not found: %s\n' "${WISP_BIN}" >&2
    exit 1
fi
if [ ! -f "${HELPER_BIN}" ]; then
    printf 'error: wisp-helper binary not found: %s\n' "${HELPER_BIN}" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DESKTOP_SRC="${REPO_ROOT}/assets/wisp.desktop"
ICON_SRC="${REPO_ROOT}/assets/AppIcon.png"
if [ ! -f "${DESKTOP_SRC}" ]; then
    printf 'error: desktop entry not found: %s\n' "${DESKTOP_SRC}" >&2
    exit 1
fi
if [ ! -f "${ICON_SRC}" ]; then
    printf 'error: icon not found: %s\n' "${ICON_SRC}" >&2
    exit 1
fi

DEB_VERSION="$(printf '%s' "${VERSION}" | sed 's/^v//' | tr '_' '-')"
case "${DEB_VERSION}" in
    [0-9]*) ;;
    *) DEB_VERSION="0.0.0-${DEB_VERSION}" ;;
esac

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_DIR="${WORK_DIR}/wisp"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/usr/share/icons/hicolor/512x512/apps"

cp "${WISP_BIN}" "${STAGE_DIR}/usr/bin/wisp"
chmod 0755 "${STAGE_DIR}/usr/bin/wisp"

cp "${HELPER_BIN}" "${STAGE_DIR}/usr/bin/wisp-helper"
chmod 0755 "${STAGE_DIR}/usr/bin/wisp-helper"

cp "${DESKTOP_SRC}" "${STAGE_DIR}/usr/share/applications/wisp.desktop"
chmod 0644 "${STAGE_DIR}/usr/share/applications/wisp.desktop"

cp "${ICON_SRC}" "${STAGE_DIR}/usr/share/icons/hicolor/512x512/apps/wisp.png"
chmod 0644 "${STAGE_DIR}/usr/share/icons/hicolor/512x512/apps/wisp.png"

INSTALLED_SIZE="$(du -sk "${STAGE_DIR}/usr" | awk '{print $1}')"

cat <<EOF > "${STAGE_DIR}/DEBIAN/control"
Package: wisp
Version: ${DEB_VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6 (>= 2.36)
Recommends: libgl1, libx11-6 | libwayland-client0, polkitd | policykit-1
Maintainer: Wisp Maintainers <noreply@wisp.local>
Description: WireGuard and WebSocket tunnel desktop client
 Cross-platform native desktop client for managing WireGuard and WebSocket tunnels.
EOF
chmod 0644 "${STAGE_DIR}/DEBIAN/control"

mkdir -p "${OUT_DIR}"
OUT_FILE="${OUT_DIR}/wisp_${DEB_VERSION}_${ARCH}.deb"

if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
    dpkg-deb --root-owner-group --build "${STAGE_DIR}" "${OUT_FILE}"
else
    dpkg-deb --build "${STAGE_DIR}" "${OUT_FILE}"
fi

printf '==> Created %s\n' "${OUT_FILE}"
