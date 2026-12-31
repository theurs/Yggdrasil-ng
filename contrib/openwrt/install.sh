#!/bin/sh
set -eu

REPO="theurs/Yggdrasil-ng"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/master"
UPDATE_PUBKEY_HEX="860d8f060b446ceae5d381ca0fb55870adc6efe9ad8fbff38996cc9e73d49612"

INSTALL_LUCI="auto"
DO_START=1
DO_KMOD=1
DO_FIREWALL=1
REQ_VERSION=""

while [ $# -gt 0 ]; do
    case "$1" in
        --no-luci) INSTALL_LUCI="no" ;;
        --with-luci) INSTALL_LUCI="yes" ;;
        --no-start) DO_START=0 ;;
        --no-kmod) DO_KMOD=0 ;;
        --no-firewall) DO_FIREWALL=0 ;;
        --version)
            shift
            [ $# -gt 0 ] || { echo "Error: --version requires an argument" >&2; exit 1; }
            REQ_VERSION="$1"
            ;;
        -h|--help)
            cat <<'EOF'
Usage: install.sh [options]
  --no-luci          Skip LuCI web UI installation
  --with-luci        Force LuCI web UI installation
  --no-start         Do not enable or start the service
  --no-kmod          Do not auto-install kmod-tun when /dev/net/tun is missing
  --no-firewall      Do not auto-create the fw4 'ygg' firewall zone
  --version vX.Y.Z   Install a specific release tag (default: latest)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
    shift
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: run as root." >&2
    exit 1
fi

download() {
    url="$1"
    out="$2"
    tried=0
    if command -v curl >/dev/null 2>&1; then
        tried=1
        if curl -fsSL -o "$out" "$url"; then
            return 0
        fi
        echo "Warning: curl failed for ${url}" >&2
    fi
    if command -v wget >/dev/null 2>&1; then
        tried=1
        if wget -O "$out" "$url"; then
            return 0
        fi
        echo "Warning: wget failed for ${url}" >&2
    fi
    if command -v uclient-fetch >/dev/null 2>&1; then
        tried=1
        if uclient-fetch -O "$out" "$url"; then
            return 0
        fi
        echo "Warning: uclient-fetch failed for ${url}" >&2
    fi
    if [ "$tried" -eq 0 ]; then
        echo "Error: need curl, wget, or uclient-fetch." >&2
    else
        echo "Error: failed to download ${url}" >&2
    fi
    rm -f "$out"
    exit 1
}

detect_mips_endian() {
    if command -v od >/dev/null 2>&1; then
        e="$(od -An -t u1 -j 5 -N 1 /bin/sh 2>/dev/null | tr -d ' \t\n')"
    elif command -v hexdump >/dev/null 2>&1; then
        e="$(hexdump -v -s 5 -n 1 -e '1/1 "%u"' /bin/sh 2>/dev/null | tr -d ' \t\n')"
    else
        e="1"
    fi
    if [ "$e" = "2" ]; then
        echo ""
    else
        echo "el"
    fi
}

detect_asset() {
    m="$(uname -m)"
    case "$m" in
        x86_64|amd64) echo "yggdrasil-amd64" ;;
        aarch64|arm64) echo "yggdrasil-arm64" ;;
        armv7*) echo "yggdrasil-armhf" ;;
        armv6*|armv5*) echo "yggdrasil-armv6" ;;
        i386|i486|i586|i686) echo "yggdrasil-i686" ;;
        mips64*) echo "yggdrasil-mips64$(detect_mips_endian)" ;;
        mips*) echo "yggdrasil-mips$(detect_mips_endian)" ;;
        *)
            echo "Error: unsupported architecture: $m" >&2
            exit 1
            ;;
    esac
}

verify_manifest_sig() {
    manifest="$1"
    sig="$2"
    if ! command -v openssl >/dev/null 2>&1; then
        echo "Note: openssl not found, skipping Ed25519 manifest signature check (sha256 will still be verified)."
        return 0
    fi
    pub_der="$TMPDIR/update_pub.der"
    pub_pem="$TMPDIR/update_pub.pem"
    # ASN.1 SPKI prefix for Ed25519 public key (12 bytes) + 32-byte raw key
    # Use octal escapes for BusyBox ash compatibility (no \x in printf %b).
    hex_str="302a300506032b6570032100${UPDATE_PUBKEY_HEX}"
    : > "$pub_der"
    while [ -n "$hex_str" ]; do
        pair="${hex_str%"${hex_str#??}"}"
        hex_str="${hex_str#??}"
        printf "\\$(printf '%03o' "$((0x$pair))")" >> "$pub_der"
    done
    if ! openssl pkey -pubin -inform DER -in "$pub_der" -out "$pub_pem" 2>/dev/null; then
        echo "Note: openssl lacks Ed25519 support, skipping signature check (sha256 will still be verified)."
        return 0
    fi
    if ! openssl pkeyutl -verify -pubin -inkey "$pub_pem" -rawin -in "$manifest" -sigfile "$sig" >/dev/null 2>&1; then
        echo "Error: manifest signature verification FAILED!" >&2
        exit 1
    fi
    echo "Manifest signature OK."
}

ASSET="$(detect_asset)"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if [ -n "$REQ_VERSION" ]; then
    BASE_URL="https://github.com/${REPO}/releases/download/${REQ_VERSION}"
else
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi

echo "==> Fetching release manifest (${BASE_URL})..."
download "${BASE_URL}/latest.json" "$TMPDIR/latest.json"
download "${BASE_URL}/latest.json.sig" "$TMPDIR/latest.json.sig"
verify_manifest_sig "$TMPDIR/latest.json" "$TMPDIR/latest.json.sig"

VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMPDIR/latest.json")"
[ -n "$VERSION" ] || { echo "Error: version not found in latest.json" >&2; exit 1; }

ENTRY="$(grep -o "\"${ASSET}\"[[:space:]]*:[[:space:]]*{[^}]*}" "$TMPDIR/latest.json" || true)"
[ -n "$ENTRY" ] || { echo "Error: asset ${ASSET} not found in v${VERSION}" >&2; exit 1; }

EXP_SHA="$(printf '%s\n' "$ENTRY" | sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
EXP_SIZE="$(printf '%s\n' "$ENTRY" | sed -n 's/.*"size"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
[ -n "$EXP_SHA" ] && [ -n "$EXP_SIZE" ] || { echo "Error: invalid asset metadata for ${ASSET}" >&2; exit 1; }

BIN_URL="https://github.com/${REPO}/releases/download/v${VERSION}/${ASSET}"
echo "==> Downloading ${ASSET} (v${VERSION})..."
download "$BIN_URL" "$TMPDIR/yggdrasil"

GOT_SIZE="$(wc -c < "$TMPDIR/yggdrasil" | tr -d ' \t\n')"
if [ "$GOT_SIZE" != "$EXP_SIZE" ]; then
    echo "Error: size mismatch (got ${GOT_SIZE}, expected ${EXP_SIZE})" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    GOT_SHA="$(sha256sum "$TMPDIR/yggdrasil" | awk '{print $1}')"
    if [ "$GOT_SHA" != "$EXP_SHA" ]; then
        echo "Error: sha256 mismatch (got ${GOT_SHA}, expected ${EXP_SHA})" >&2
        exit 1
    fi
    echo "SHA256 OK."
else
    echo "Warning: sha256sum not found, skipped hash check." >&2
fi

chmod 0755 "$TMPDIR/yggdrasil"
if ! "$TMPDIR/yggdrasil" --version >/dev/null 2>&1; then
    echo "Error: downloaded binary failed to execute (--version)" >&2
    exit 1
fi

echo "==> Installing /usr/bin/yggdrasil..."
cp "$TMPDIR/yggdrasil" /usr/bin/yggdrasil.tmp
chmod 0755 /usr/bin/yggdrasil.tmp
mv -f /usr/bin/yggdrasil.tmp /usr/bin/yggdrasil

echo "==> Installing /etc/init.d/yggdrasil..."
download "${RAW_BASE}/contrib/openwrt/init.d/yggdrasil" /etc/init.d/yggdrasil.tmp
chmod 0755 /etc/init.d/yggdrasil.tmp
mv -f /etc/init.d/yggdrasil.tmp /etc/init.d/yggdrasil

echo "==> Installing helper scripts into /etc/yggdrasil/..."
mkdir -p /etc/yggdrasil
chmod 0750 /etc/yggdrasil
for s in logs.sh top.sh update.sh start.sh stop.sh restart.sh; do
    download "${RAW_BASE}/contrib/deb/scripts/${s}" "/etc/yggdrasil/${s}.tmp"
    chmod 0755 "/etc/yggdrasil/${s}.tmp"
    mv -f "/etc/yggdrasil/${s}.tmp" "/etc/yggdrasil/${s}"
done

if [ ! -f /etc/yggdrasil/yggdrasil.toml ]; then
    (umask 077; /usr/bin/yggdrasil --genconf=/etc/yggdrasil/yggdrasil.toml --no-replace)
    chmod 0600 /etc/yggdrasil/yggdrasil.toml
else
    /usr/bin/yggdrasil --normalize-inplace=/etc/yggdrasil/yggdrasil.toml >/dev/null 2>&1 || true
fi

HAS_LUCI=0
if [ -d /www/luci-static/resources/view ] && [ -d /usr/share/rpcd/ucode ]; then
    HAS_LUCI=1
fi

DO_LUCI=0
case "$INSTALL_LUCI" in
    yes) DO_LUCI=1 ;;
    no) DO_LUCI=0 ;;
    auto) DO_LUCI="$HAS_LUCI" ;;
esac

if [ "$DO_LUCI" -eq 1 ]; then
    echo "==> Installing LuCI web interface..."
    mkdir -p \
        /usr/share/luci/menu.d \
        /usr/share/rpcd/acl.d \
        /usr/share/rpcd/ucode \
        /www/luci-static/resources/view/yggdrasil-ng

    for f in \
        "usr/share/luci/menu.d/luci-app-yggdrasil-ng.json" \
        "usr/share/rpcd/acl.d/luci-app-yggdrasil-ng.json" \
        "usr/share/rpcd/ucode/luci.yggdrasil-ng.uc" \
        "www/luci-static/resources/view/yggdrasil-ng/i18n.js" \
        "www/luci-static/resources/view/yggdrasil-ng/status.js" \
        "www/luci-static/resources/view/yggdrasil-ng/settings.js" \
        "www/luci-static/resources/view/yggdrasil-ng/translations.json"
    do
        download "${RAW_BASE}/contrib/openwrt/luci/${f}" "/${f}.tmp"
        chmod 0644 "/${f}.tmp"
        mv -f "/${f}.tmp" "/${f}"
    done

    rm -rf /tmp/luci-indexcache /tmp/luci-modulecache 2>/dev/null || true
    /etc/init.d/rpcd restart >/dev/null 2>&1 || true
    echo "LuCI app installed: Services -> Yggdrasil NG"
else
    echo "==> LuCI not detected (or --no-luci specified), skipping web UI."
fi

ensure_tun() {
    if [ -e /dev/net/tun ]; then
        return 0
    fi
    if command -v modprobe >/dev/null 2>&1; then
        modprobe tun >/dev/null 2>&1 || true
        if [ -e /dev/net/tun ]; then
            return 0
        fi
    fi
    if [ "$DO_KMOD" -eq 1 ]; then
        if command -v apk >/dev/null 2>&1; then
            echo "==> /dev/net/tun not found, installing kmod-tun via apk..."
            if ! apk add kmod-tun; then
                apk update && apk add kmod-tun || true
            fi
        elif command -v opkg >/dev/null 2>&1; then
            echo "==> /dev/net/tun not found, installing kmod-tun via opkg..."
            if ! opkg install kmod-tun; then
                opkg update && opkg install kmod-tun || true
            fi
        fi
        if command -v modprobe >/dev/null 2>&1; then
            modprobe tun >/dev/null 2>&1 || true
        fi
    fi
    if [ ! -e /dev/net/tun ]; then
        echo "Warning: /dev/net/tun not found. Install kmod-tun (opkg install kmod-tun / apk add kmod-tun)." >&2
    fi
}

configure_firewall() {
    if [ "$DO_FIREWALL" -eq 0 ]; then
        return 0
    fi
    if ! command -v uci >/dev/null 2>&1 || ! command -v fw4 >/dev/null 2>&1; then
        return 0
    fi
    tun_dev="$(sed -n 's/^[[:space:]]*if_name[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' /etc/yggdrasil/yggdrasil.toml 2>/dev/null | head -n 1 || true)"
    if [ -z "$tun_dev" ] || [ "$tun_dev" = "auto" ]; then
        tun_dev="ygg0"
    fi
    if [ "$tun_dev" = "none" ]; then
        return 0
    fi
    net_proto="$(uci -q get network.ygg.proto || true)"
    net_dev="$(uci -q get network.ygg.device || true)"
    if [ "$net_proto" = "none" ] && [ "$net_dev" = "$tun_dev" ]; then
        echo "Warning: network.ygg (proto=none, device=${tun_dev}) causes netifd to strip ${tun_dev}'s IPv6 address!" >&2
        echo "         Remove network.ygg and attach ${tun_dev} directly via firewall.ygg.device." >&2
    fi
    if uci -q get firewall.ygg >/dev/null 2>&1; then
        echo "==> Firewall zone 'ygg' already exists, keeping existing config."
        return 0
    fi
    echo "==> Configuring fw4 firewall zone 'ygg' for ${tun_dev}..."
    uci -q set firewall.ygg=zone
    uci -q set firewall.ygg.name='ygg'
    uci -q add_list firewall.ygg.device="$tun_dev"
    uci -q set firewall.ygg.input='ACCEPT'
    uci -q set firewall.ygg.output='ACCEPT'
    uci -q set firewall.ygg.forward='REJECT'
    uci -q set firewall.ygg.masq='0'
    uci -q set firewall.ygg.mtu_fix='0'
    uci commit firewall
    if [ -x /etc/init.d/firewall ]; then
        /etc/init.d/firewall reload >/dev/null 2>&1 || true
    fi
}

ensure_tun
configure_firewall

if [ "$DO_START" -eq 1 ]; then
    echo "==> Enabling and starting yggdrasil service..."
    /etc/init.d/yggdrasil enable
    if /etc/init.d/yggdrasil running >/dev/null 2>&1; then
        /etc/init.d/yggdrasil restart
    else
        /etc/init.d/yggdrasil start
    fi
    sleep 1
    if ! /etc/init.d/yggdrasil running >/dev/null 2>&1; then
        echo "Warning: yggdrasil did not stay running. Check: logread | grep yggdrasil" >&2
    fi
fi

echo "==> Done! Yggdrasil-ng v${VERSION} installed."