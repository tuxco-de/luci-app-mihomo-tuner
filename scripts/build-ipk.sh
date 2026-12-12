#!/usr/bin/env bash
set -euo pipefail

# Build OpenWrt opkg (.ipk) and portable tarball (.tar.gz) for luci-app-mihomo-tuner
# Usage:
#   scripts/build-ipk.sh [--arch x86_64|arm64|armv7|all] [--cfst /path/to/cfst] [--version X.Y.Z] [--release N] [--out-dir dist]

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
TARGET_ARCH="x86_64"
CFST_BIN=""
PKG_VERSION_OVERRIDE=""
PKG_RELEASE_OVERRIDE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --arch)    TARGET_ARCH="$2"; shift 2 ;;
        --cfst)    CFST_BIN="$2"; shift 2 ;;
        --version) PKG_VERSION_OVERRIDE="$2"; shift 2 ;;
        --release) PKG_RELEASE_OVERRIDE="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

PKG_NAME=$(awk -F':=' '/^PKG_NAME:=/{print $2; exit}' "${ROOT_DIR}/Makefile" | tr -d '[:space:]')
PKG_VERSION="${PKG_VERSION_OVERRIDE:-$(awk -F':=' '/^PKG_VERSION:=/{print $2; exit}' "${ROOT_DIR}/Makefile" | tr -d '[:space:]')}"
PKG_RELEASE="${PKG_RELEASE_OVERRIDE:-$(awk -F':=' '/^PKG_RELEASE:=/{print $2; exit}' "${ROOT_DIR}/Makefile" | tr -d '[:space:]')}"
PKG_LICENSE=$(awk -F':=' '/^PKG_LICENSE:=/{print $2; exit}' "${ROOT_DIR}/Makefile" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
PKG_MAINTAINER=$(awk -F':=' '/^PKG_MAINTAINER:=/{print $2; exit}' "${ROOT_DIR}/Makefile" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')

PKG_VERSION="${PKG_VERSION#v}"
FULL_VERSION="${PKG_VERSION}-${PKG_RELEASE}"

# Determine opkg Architecture field and output suffix:
# - x86_64 uses exact opkg arch "x86_64"
# - arm64/armv7 use opkg arch "all" so opkg accepts it across all ARM sub-architectures
#   (aarch64_generic, aarch64_cortex-a53, arm_cortex-a7_neon-vfpv4, etc.)
case "$TARGET_ARCH" in
    x86_64)
        OPKG_ARCH="x86_64"
        ARCH_LABEL="x86_64"
        CFST_DESC="includes x86_64 cfst binary"
        [ -z "$CFST_BIN" ] && [ -f "${ROOT_DIR}/root/usr/bin/cfst" ] && CFST_BIN="${ROOT_DIR}/root/usr/bin/cfst"
        ;;
    arm64|aarch64)
        OPKG_ARCH="all"
        ARCH_LABEL="arm64"
        CFST_DESC="includes arm64/aarch64 cfst binary"
        ;;
    armv7|arm)
        OPKG_ARCH="all"
        ARCH_LABEL="armv7"
        CFST_DESC="includes armv7 cfst binary"
        ;;
    all|noarch)
        OPKG_ARCH="all"
        ARCH_LABEL="all-nocfst"
        CFST_DESC="noarch scripts only, without bundled cfst binary"
        CFST_BIN=""
        ;;
    *)
        echo "Unsupported --arch: ${TARGET_ARCH} (expected x86_64|arm64|armv7|all)" >&2
        exit 1
        ;;
esac

if [ "$ARCH_LABEL" != "all-nocfst" ] && [ ! -f "$CFST_BIN" ]; then
    echo "Error: cfst binary not found for arch '${ARCH_LABEL}': ${CFST_BIN:-<unset>}" >&2
    exit 1
fi

# Detect GNU tar vs BSD tar
TAR_BIN="tar"
TAR_IS_GNU=0
if command -v gtar >/dev/null 2>&1; then
    TAR_BIN="gtar"
    TAR_IS_GNU=1
elif tar --version 2>/dev/null | grep -qi "GNU tar"; then
    TAR_IS_GNU=1
fi

make_tar_gz() {
    local src_dir="$1"
    local out_file="$2"
    shift 2
    export COPYFILE_DISABLE=1
    if [ "$TAR_IS_GNU" -eq 1 ]; then
        "$TAR_BIN" -C "$src_dir" --numeric-owner --owner=0 --group=0 --sort=name -czf "$out_file" "$@"
    else
        "$TAR_BIN" -C "$src_dir" --no-xattrs --uid 0 --gid 0 -czf "$out_file" "$@"
    fi
}

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

DATA_DIR="${WORK_DIR}/data"
CTRL_DIR="${WORK_DIR}/control"
IPK_DIR="${WORK_DIR}/ipk"
PORTABLE_DIR="${WORK_DIR}/portable"

mkdir -p \
    "${DATA_DIR}/etc/config" \
    "${DATA_DIR}/etc/init.d" \
    "${DATA_DIR}/usr/lib/lua/luci/controller" \
    "${DATA_DIR}/usr/lib/lua/luci/model/cbi" \
    "${DATA_DIR}/usr/lib/lua/luci/view/mihomo_tuner" \
    "${DATA_DIR}/usr/share/mihomo_tuner" \
    "${DATA_DIR}/usr/share/luci/menu.d" \
    "${DATA_DIR}/usr/share/rpcd/acl.d" \
    "${DATA_DIR}/www/luci-static/resources/mihomo_tuner" \
    "${CTRL_DIR}" "${IPK_DIR}" "${OUT_DIR}"

# 1. Stage data payload for .ipk
cp "${ROOT_DIR}/luasrc/controller/mihomo_tuner.lua" "${DATA_DIR}/usr/lib/lua/luci/controller/"
cp "${ROOT_DIR}/luasrc/model/cbi/"mihomo_tuner_*.lua "${DATA_DIR}/usr/lib/lua/luci/model/cbi/"
cp "${ROOT_DIR}/luasrc/view/mihomo_tuner/"*.htm "${DATA_DIR}/usr/lib/lua/luci/view/mihomo_tuner/"
cp "${ROOT_DIR}/root/etc/config/mihomo_tuner" "${DATA_DIR}/etc/config/mihomo_tuner"
cp "${ROOT_DIR}/root/etc/init.d/mihomo_tuner" "${DATA_DIR}/etc/init.d/mihomo_tuner"
cp "${ROOT_DIR}/root/usr/share/mihomo_tuner/"* "${DATA_DIR}/usr/share/mihomo_tuner/"
cp "${ROOT_DIR}/root/usr/share/luci/menu.d/luci-app-mihomo-tuner.json" "${DATA_DIR}/usr/share/luci/menu.d/"
cp "${ROOT_DIR}/root/usr/share/rpcd/acl.d/luci-app-mihomo-tuner.json" "${DATA_DIR}/usr/share/rpcd/acl.d/"
cp "${ROOT_DIR}/root/www/luci-static/resources/mihomo_tuner/"* "${DATA_DIR}/www/luci-static/resources/mihomo_tuner/"

# Set deterministic permissions
find "${DATA_DIR}" -type d -exec chmod 0755 {} +
find "${DATA_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 \
    "${DATA_DIR}/etc/init.d/mihomo_tuner" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mihomo_tuner.sh" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mt_openclash.rb" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mt_openclash.lua" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mt_match_guard.lua" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mt_match_watcher.lua" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mt_smart_csv.sh" \
    "${DATA_DIR}/usr/share/mihomo_tuner/mt_model_mgr.sh"

if [ -n "$CFST_BIN" ] && [ -f "$CFST_BIN" ]; then
    mkdir -p "${DATA_DIR}/usr/bin"
    cp "$CFST_BIN" "${DATA_DIR}/usr/bin/cfst"
    chmod 0755 "${DATA_DIR}/usr/bin/cfst"
fi

# Calculate installed size in bytes (matching OpenWrt opkg convention)
INSTALLED_SIZE=$(du -sk "${DATA_DIR}" | awk '{print $1 * 1024}')

# 2. Generate opkg control files
cat > "${CTRL_DIR}/control" <<EOF
Package: ${PKG_NAME}
Version: ${FULL_VERSION}
Depends: libc, curl, dnsmasq, luci-base, luci-compat, luci-lib-jsonc, ruby, ruby-yaml
Source: https://github.com/tuxco-de/luci-app-mihomo-tuner
License: ${PKG_LICENSE:-MIT}
Section: luci
Category: LuCI
Maintainer: ${PKG_MAINTAINER:-Veegn}
Architecture: ${OPKG_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Description: OpenWrt/iStoreOS Mihomo (Meta Smart) non-intrusive tuning suite (${CFST_DESC}).
 Features Smart policy tuning, LightGBM dataset denoising/rotation & Model.bin management,
 MATCH fallback traffic auto-probing & zero-downtime dynamic rule hot-reload, and Cloudflare CDN proxy-node IP optimization.
EOF

cat > "${CTRL_DIR}/conffiles" <<'EOF'
/etc/config/mihomo_tuner
EOF

cat > "${CTRL_DIR}/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0

# Seamless migration from legacy luci-app-cf-speedtest if present
if [ ! -f /etc/config/mihomo_tuner ] && [ -f /etc/config/cf_speedtest ]; then
    sed 's/^config cf_speedtest/config mihomo_tuner/g' /etc/config/cf_speedtest > /etc/config/mihomo_tuner
fi
if [ ! -f /etc/mihomo_tuner/match_records.json ] && [ -f /etc/cf_speedtest/match_records.json ]; then
    mkdir -p /etc/mihomo_tuner
    cp -f /etc/cf_speedtest/match_records.json /etc/mihomo_tuner/match_records.json
fi

rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
/etc/init.d/mihomo_tuner enable 2>/dev/null || true
/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua sync >/dev/null 2>&1 || true
/etc/init.d/mihomo_tuner start 2>/dev/null || true
exit 0
EOF

cat > "${CTRL_DIR}/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/mihomo_tuner stop 2>/dev/null || true
/etc/init.d/mihomo_tuner disable 2>/dev/null || true
exit 0
EOF

chmod 0644 "${CTRL_DIR}/control" "${CTRL_DIR}/conffiles"
chmod 0755 "${CTRL_DIR}/postinst" "${CTRL_DIR}/prerm"

# 3. Assemble OpenWrt .ipk (tar.gz containing ./debian-binary, ./data.tar.gz, ./control.tar.gz)
printf '2.0\n' > "${IPK_DIR}/debian-binary"
chmod 0644 "${IPK_DIR}/debian-binary"

make_tar_gz "${DATA_DIR}" "${IPK_DIR}/data.tar.gz" .
make_tar_gz "${CTRL_DIR}" "${IPK_DIR}/control.tar.gz" ./control ./conffiles ./postinst ./prerm

IPK_FILE="${OUT_DIR}/${PKG_NAME}_${FULL_VERSION}_${ARCH_LABEL}.ipk"
make_tar_gz "${IPK_DIR}" "${IPK_FILE}" ./debian-binary ./data.tar.gz ./control.tar.gz

# 4. Assemble portable tarball (install.sh workflow for direct SSH install)
mkdir -p "${PORTABLE_DIR}/luasrc" "${PORTABLE_DIR}/root"
cp "${ROOT_DIR}/install.sh" "${ROOT_DIR}/Makefile" "${ROOT_DIR}/README.md" "${PORTABLE_DIR}/"
cp -R "${ROOT_DIR}/luasrc/controller" "${ROOT_DIR}/luasrc/model" "${ROOT_DIR}/luasrc/view" "${PORTABLE_DIR}/luasrc/"
cp -R "${ROOT_DIR}/root/etc" "${ROOT_DIR}/root/usr" "${ROOT_DIR}/root/www" "${PORTABLE_DIR}/root/"
rm -f "${PORTABLE_DIR}/root/usr/bin/cfst"
if [ -n "$CFST_BIN" ] && [ -f "$CFST_BIN" ]; then
    mkdir -p "${PORTABLE_DIR}/root/usr/bin"
    cp "$CFST_BIN" "${PORTABLE_DIR}/root/usr/bin/cfst"
    chmod 0755 "${PORTABLE_DIR}/root/usr/bin/cfst"
fi
find "${PORTABLE_DIR}" -name '.DS_Store' -delete

TAR_FILE="${OUT_DIR}/${PKG_NAME}-${FULL_VERSION}-${ARCH_LABEL}.tar.gz"
make_tar_gz "${PORTABLE_DIR}" "${TAR_FILE}" .

echo "Built IPK:     ${IPK_FILE}"
echo "Built Tarball: ${TAR_FILE}"
