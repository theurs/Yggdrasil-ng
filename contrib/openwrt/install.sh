#!/bin/sh
set -eu

REPO="${YGG_REPO:-theurs/Yggdrasil-ng}"
MIRROR_BASE="${YGG_MIRROR:-https://theurs.github.io/Yggdrasil-ng}"
MIRROR2_BASE="${YGG_MIRROR2:-https://ygg-ng.dns.army}"
ACTION="${1:-latest}"

BIN_PATH="/usr/bin/yggdrasil"
INIT_PATH="/etc/init.d/yggdrasil"
CONF_DIR="/etc/yggdrasil"
CONF_PATH="$CONF_DIR/yggdrasil.toml"
CACHE_RAM="/tmp/yggdrasil-auto-peers.json"
CACHE_FLASH="$CONF_DIR/auto_peers.json"
KEEP_PATH="/lib/upgrade/keep.d/yggdrasil"
LUCI_VIEW_DIR="/www/luci-static/resources/view/yggdrasil-ng"
LUCI_MENU="/usr/share/luci/menu.d/luci-app-yggdrasil-ng.json"
LUCI_ACL="/usr/share/rpcd/acl.d/luci-app-yggdrasil-ng.json"
LUCI_RPCD="/usr/share/rpcd/ucode/luci.yggdrasil-ng.uc"
RAW_BASE="https://raw.githubusercontent.com/$REPO/master/contrib/openwrt/luci"
MIRROR_LUCI_BASE="$MIRROR_BASE/openwrt/luci"

log() {
    echo "[yggdrasil-openwrt] $*"
}

die() {
    echo "[yggdrasil-openwrt] ERROR: $*" >&2
    exit 1
}

if [ "$(id -u)" -ne 0 ]; then
    die "run as root"
fi

get_tun_ifname() {
    ifname=$(sed -n 's/^[[:space:]]*if_name[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$CONF_PATH" 2>/dev/null | head -n1 || true)
    case "$ifname" in
        ""|"auto") echo "ygg0" ;;
        "none")    echo "" ;;
        *)         echo "$ifname" ;;
    esac
}

cleanup_openwrt_network_and_firewall() {
    command -v uci >/dev/null 2>&1 || return 0
    tun_dev=$(get_tun_ifname)

    if [ -n "$tun_dev" ]; then
        proto=$(uci -q get "network.$tun_dev.proto" 2>/dev/null || true)
        dev=$(uci -q get "network.$tun_dev.device" 2>/dev/null || true)
        if [ "$proto" = "none" ] && [ "$dev" = "$tun_dev" ]; then
            uci delete "network.$tun_dev" 2>/dev/null || true
            uci commit network 2>/dev/null || true
            /etc/init.d/network reload >/dev/null 2>&1 || true
        fi
    fi

    if [ -n "$(uci -q get firewall.ygg 2>/dev/null || true)" ]; then
        other_refs=$(uci show firewall 2>/dev/null | grep -E "^firewall\..*\.(src|dest)='ygg'$" | grep -Ev "^firewall\.(lan_ygg|allow_ping_ygg)\." || true)
        if [ -z "$other_refs" ]; then
            uci delete firewall.allow_ping_ygg 2>/dev/null || true
            uci delete firewall.lan_ygg 2>/dev/null || true
            uci delete firewall.ygg 2>/dev/null || true
            uci commit firewall 2>/dev/null || true
            /etc/init.d/firewall reload >/dev/null 2>&1 || true
        fi
    fi
}

if [ "$ACTION" = "uninstall" ]; then
    if [ -x "$INIT_PATH" ]; then
        "$INIT_PATH" stop >/dev/null 2>&1 || true
        "$INIT_PATH" disable >/dev/null 2>&1 || true
    fi
    cleanup_openwrt_network_and_firewall
    rm -f "$INIT_PATH" "$BIN_PATH" "$CACHE_RAM" "$KEEP_PATH"
    rm -rf "$LUCI_VIEW_DIR" "$LUCI_MENU" "$LUCI_ACL" "$LUCI_RPCD"
    rm -f /tmp/luci-indexcache* 2>/dev/null || true
    rm -rf /tmp/luci-modulecache 2>/dev/null || true
    /etc/init.d/rpcd restart >/dev/null 2>&1 || true
    log "Removed binary, LuCI UI and init script. Config kept in $CONF_DIR"
    exit 0
fi

detect_arch() {
    if [ -f /etc/openwrt_release ]; then
        dist_arch=$(sed -n "s/^DISTRIB_ARCH=['\"]\([^'\"]*\)['\"].*/\1/p" /etc/openwrt_release | head -n1)
        case "$dist_arch" in
            x86_64*)                    echo "amd64"; return ;;
            aarch64*|arm64*)            echo "arm64"; return ;;
            arm_cortex*|arm_v7*|armv7*) echo "armhf"; return ;;
            arm_*|armv6*)               echo "armv6"; return ;;
            i386*|i686*)                echo "i686"; return ;;
            mips64el*)                  echo "mips64el"; return ;;
            mips64*)                    echo "mips64"; return ;;
            mipsel*)                    echo "mipsel"; return ;;
            mips*)                      echo "mips"; return ;;
        esac
    fi

    mach=$(uname -m)
    case "$mach" in
        x86_64|amd64)       echo "amd64" ;;
        aarch64|arm64)      echo "arm64" ;;
        armv7*)             echo "armhf" ;;
        armv6*|arm*)        echo "armv6" ;;
        i386|i686)          echo "i686" ;;
        mips64|mips)
            endian=$(dd if=/bin/busybox bs=1 skip=5 count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
            if [ "$mach" = "mips64" ]; then
                [ "$endian" = "1" ] && echo "mips64el" || echo "mips64"
            else
                [ "$endian" = "1" ] && echo "mipsel" || echo "mips"
            fi
            ;;
        *) die "unsupported architecture: $mach" ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 10 --max-time 120 -o "$dest" "$url"
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -T 10 -q -O "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -T 10 -q -O "$dest" "$url"
    else
        die "no curl, uclient-fetch or wget found"
    fi
}

download_with_mirror() {
    primary="$1"
    fallback="$2"
    dest="$3"
    fallback2="${4:-}"
    if download_file "$primary" "$dest" 2>/dev/null; then
        return 0
    fi
    if [ -n "$fallback" ]; then
        log "Primary download failed, trying mirror ($fallback)..."
        download_file "$fallback" "$dest" 2>/dev/null && return 0
    fi
    if [ -n "$fallback2" ]; then
        log "Second mirror failed, trying ($fallback2)..."
        download_file "$fallback2" "$dest" && return 0
    fi
    return 1
}

ensure_tun() {
    [ -c /dev/net/tun ] && return 0
    modprobe tun 2>/dev/null || true
    [ -c /dev/net/tun ] && return 0

    log "Installing kmod-tun..."
    if command -v apk >/dev/null 2>&1; then
        apk update && apk add kmod-tun
    elif command -v opkg >/dev/null 2>&1; then
        opkg update && opkg install kmod-tun
    else
        die "/dev/net/tun missing and neither apk nor opkg found"
    fi
    modprobe tun 2>/dev/null || true
    [ -c /dev/net/tun ] || die "/dev/net/tun still unavailable after kmod-tun install"
}

kill_by_bin() {
    target_bin="$1"
    for p in /proc/[0-9]*; do
        [ -d "$p" ] || continue
        pid=${p#/proc/}
        cmd=""
        exe=""
        if [ -r "$p/cmdline" ]; then
            cmd=$(tr '\0' '\n' < "$p/cmdline" 2>/dev/null | head -n1 || true)
        fi
        exe=$(readlink "$p/exe" 2>/dev/null || true)
        if [ "$cmd" = "$target_bin" ] || [ "$exe" = "$target_bin" ]; then
            log "Stopping legacy process $target_bin (pid $pid)..."
            kill "$pid" 2>/dev/null || true
            sleep 1
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
}

LEGACY_IFACES=""

cleanup_legacy_yggdrasil() {
    uci_dirty=0
    if command -v uci >/dev/null 2>&1; then
        ifaces=$(uci show network 2>/dev/null | sed -n "s/^network\.\([^.=]*\)\.proto='yggdrasil'$/\1/p" || true)
        for iface in $ifaces; do
            LEGACY_IFACES="$LEGACY_IFACES $iface"
            disabled=$(uci -q get "network.$iface.disabled" 2>/dev/null || true)
            if [ "$disabled" != "1" ]; then
                log "Disabling legacy netifd interface '$iface' (config kept in /etc/config/network)..."
                ifdown "$iface" >/dev/null 2>&1 || true
                uci set "network.$iface.disabled=1" 2>/dev/null || true
                uci_dirty=1
            fi
        done
        if [ "$uci_dirty" -eq 1 ]; then
            uci commit network 2>/dev/null || true
        fi
    fi

    if command -v apk >/dev/null 2>&1; then
        pkgs=$(apk info 2>/dev/null | grep -E '^(luci-proto-yggdrasil|luci-i18n-yggdrasil.*|yggdrasil-jumper|yggdrasil)$' | tr '\n' ' ' || true)
        if [ -n "${pkgs% }" ]; then
            log "Removing legacy packages: $pkgs"
            # shellcheck disable=SC2086
            apk del $pkgs || true
        fi
    elif command -v opkg >/dev/null 2>&1; then
        pkgs=$(opkg list-installed 2>/dev/null | cut -d' ' -f1 | grep -E '^(luci-proto-yggdrasil|luci-i18n-yggdrasil.*|yggdrasil-jumper|yggdrasil)$' | tr '\n' ' ' || true)
        if [ -n "${pkgs% }" ]; then
            log "Removing legacy packages: $pkgs"
            # shellcheck disable=SC2086
            opkg remove $pkgs || true
        fi
    fi

    kill_by_bin "/usr/sbin/yggdrasil-jumper"
    kill_by_bin "/usr/sbin/yggdrasil"

    for iface in $LEGACY_IFACES; do
        if ip link show dev "$iface" >/dev/null 2>&1; then
            log "Removing leftover legacy interface '$iface'..."
            ip link del "$iface" 2>/dev/null || true
        fi
    done
}

ARCH=$(detect_arch)
if [ "$ACTION" = "latest" ]; then
    URL="https://github.com/$REPO/releases/latest/download/yggdrasil-$ARCH"
    MIRROR_URL="$MIRROR_BASE/releases/latest/yggdrasil-$ARCH"
    MIRROR2_URL="$MIRROR2_BASE/releases/latest/yggdrasil-$ARCH"
else
    URL="https://github.com/$REPO/releases/download/$ACTION/yggdrasil-$ARCH"
    MIRROR_URL="$MIRROR_BASE/releases/$ACTION/yggdrasil-$ARCH"
    MIRROR2_URL="$MIRROR2_BASE/releases/$ACTION/yggdrasil-$ARCH"
fi

ensure_tun

TMP_BIN="/tmp/yggdrasil.new.$$"
trap 'rm -f "$TMP_BIN"' EXIT

log "Downloading $URL..."
download_with_mirror "$URL" "$MIRROR_URL" "$TMP_BIN" "$MIRROR2_URL" || die "download failed: $URL"
chmod 0755 "$TMP_BIN"
VER_OUT=$("$TMP_BIN" -v 2>/dev/null) || die "downloaded binary failed to run (-v)"
log "Verified binary: $VER_OUT ($ARCH)"

if [ -x "$INIT_PATH" ]; then
    "$INIT_PATH" stop >/dev/null 2>&1 || true
fi

cleanup_legacy_yggdrasil

mv "$TMP_BIN" "$BIN_PATH"
trap - EXIT

mkdir -p "$CONF_DIR"
chmod 0750 "$CONF_DIR"
if [ ! -f "$CONF_PATH" ]; then
    (umask 077; "$BIN_PATH" --genconf="$CONF_PATH" --no-replace)
    lan_dev=$(uci -q get network.lan.device 2>/dev/null || true)
    case "$lan_dev" in
        ""|*[!A-Za-z0-9_.-]*) lan_dev="br-lan" ;;
    esac
    sed -i "s|^filter = \"\*\"\$|filter = \"$lan_dev\"|; s|^types = \[\"ethernet\", \"wifi\"\]\$|types = [\"all\"]|" "$CONF_PATH"
    chmod 0600 "$CONF_PATH"
    log "Generated config at $CONF_PATH (multicast: $lan_dev)"
else
    TMP_BAK="/tmp/yggdrasil.toml.bak.$$"
    cp -p "$CONF_PATH" "$TMP_BAK"
    if (umask 077; "$BIN_PATH" --normalize="$TMP_BAK" > "$CONF_PATH.new"); then
        chmod 0600 "$CONF_PATH.new"
        mv "$CONF_PATH.new" "$CONF_PATH"
        log "Normalized existing config at $CONF_PATH"
    else
        rm -f "$CONF_PATH.new"
        log "WARNING: failed to normalize config, kept existing $CONF_PATH"
    fi
    rm -f "$TMP_BAK"
fi

cat << 'EOF' > "$INIT_PATH"
#!/bin/sh /etc/rc.common

START=95
STOP=10
USE_PROCD=1

PROG=/usr/bin/yggdrasil
CONF=/etc/yggdrasil/yggdrasil.toml
CACHE_RAM=/tmp/yggdrasil-auto-peers.json
CACHE_FLASH=/etc/yggdrasil/auto_peers.json

start_service() {
    mkdir -p /etc/yggdrasil
    chmod 0750 /etc/yggdrasil

    if [ ! -f "$CONF" ]; then
        (umask 077; "$PROG" --genconf="$CONF" --no-replace)
        chmod 0600 "$CONF"
    fi

    if [ -f "$CACHE_FLASH" ] && [ ! -f "$CACHE_RAM" ]; then
        cp -p "$CACHE_FLASH" "$CACHE_RAM" 2>/dev/null || true
    fi

    procd_open_instance
    procd_set_param command "$PROG" -c "$CONF" --peers-cache "$CACHE_RAM"
    procd_set_param file "$CONF"
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

stop_service() {
    if [ -f "$CACHE_RAM" ]; then
        if [ ! -f "$CACHE_FLASH" ] || ! cmp -s "$CACHE_RAM" "$CACHE_FLASH" 2>/dev/null; then
            (umask 077; cp "$CACHE_RAM" "$CACHE_FLASH.tmp" && mv "$CACHE_FLASH.tmp" "$CACHE_FLASH") 2>/dev/null || true
        fi
    fi
}
EOF
chmod 0755 "$INIT_PATH"

mkdir -p "$(dirname "$KEEP_PATH")"
printf '%s\n' "$CONF_PATH" > "$KEEP_PATH"

download_luci() {
    rel="$1"
    dest="$2"
    download_with_mirror "$RAW_BASE/$rel" "$MIRROR_LUCI_BASE/$rel" "$dest" \
        || die "failed to download LuCI file: $rel"
}

if [ -d /www/luci-static/resources ]; then
    log "Installing LuCI Web UI (Services -> Yggdrasil NG)..."
    mkdir -p "$LUCI_VIEW_DIR" "$(dirname "$LUCI_MENU")" "$(dirname "$LUCI_ACL")" "$(dirname "$LUCI_RPCD")"
    download_luci "usr/share/rpcd/ucode/luci.yggdrasil-ng.uc" "$LUCI_RPCD"
    download_luci "usr/share/rpcd/acl.d/luci-app-yggdrasil-ng.json" "$LUCI_ACL"
    download_luci "usr/share/luci/menu.d/luci-app-yggdrasil-ng.json" "$LUCI_MENU"
    download_luci "www/luci-static/resources/view/yggdrasil-ng/i18n.js" "$LUCI_VIEW_DIR/i18n.js"
    download_luci "www/luci-static/resources/view/yggdrasil-ng/translations.json" "$LUCI_VIEW_DIR/translations.json"
    download_luci "www/luci-static/resources/view/yggdrasil-ng/status.js" "$LUCI_VIEW_DIR/status.js"
    download_luci "www/luci-static/resources/view/yggdrasil-ng/settings.js" "$LUCI_VIEW_DIR/settings.js"
    chmod 0644 "$LUCI_RPCD" "$LUCI_ACL" "$LUCI_MENU" "$LUCI_VIEW_DIR/"*
    rm -f /tmp/luci-indexcache* 2>/dev/null || true
    rm -rf /tmp/luci-modulecache 2>/dev/null || true
    /etc/init.d/rpcd restart >/dev/null 2>&1 || true
fi

setup_openwrt_network_and_firewall() {
    command -v uci >/dev/null 2>&1 || return 0
    tun_dev=$(get_tun_ifname)
    [ -n "$tun_dev" ] || return 0

    net_changed=0
    has_net=$(uci show network 2>/dev/null | grep -E "^network\.[^.]+\.(device|ifname)='$tun_dev'$" || true)
    if [ -z "$has_net" ] && [ -z "$(uci -q get "network.$tun_dev" 2>/dev/null || true)" ]; then
        log "Adding unmanaged network interface '$tun_dev' (proto=none)..."
        uci set "network.$tun_dev=interface"
        uci set "network.$tun_dev.proto=none"
        uci set "network.$tun_dev.device=$tun_dev"
        uci commit network
        net_changed=1
    fi

    fw_changed=0
    has_fw_zone=$(uci show firewall 2>/dev/null | grep -E "^firewall\.[^.]+\.(device|network)=.*'$tun_dev'" || true)
    if [ -z "$has_fw_zone" ] && [ -z "$(uci -q get firewall.ygg 2>/dev/null || true)" ]; then
        log "Configuring firewall zone 'ygg' for '$tun_dev'..."
        uci set firewall.ygg=zone
        uci set firewall.ygg.name='ygg'
        uci add_list "firewall.ygg.device=$tun_dev"
        uci add_list "firewall.ygg.network=$tun_dev"
        uci set firewall.ygg.input='REJECT'
        uci set firewall.ygg.output='ACCEPT'
        uci set firewall.ygg.forward='REJECT'

        if uci show firewall 2>/dev/null | grep -Eq "^firewall\.[^.]+\.name='lan'$"; then
            uci set firewall.lan_ygg=forwarding
            uci set firewall.lan_ygg.src='lan'
            uci set firewall.lan_ygg.dest='ygg'
        fi

        uci set firewall.allow_ping_ygg=rule
        uci set firewall.allow_ping_ygg.name='Allow-Ping-Ygg'
        uci set firewall.allow_ping_ygg.src='ygg'
        uci set firewall.allow_ping_ygg.proto='icmp'
        uci set firewall.allow_ping_ygg.icmp_type='echo-request'
        uci set firewall.allow_ping_ygg.family='ipv6'
        uci set firewall.allow_ping_ygg.target='ACCEPT'
        uci set firewall.allow_ping_ygg.enabled='1'

        uci commit firewall
        fw_changed=1
    fi

    if [ "$net_changed" -eq 1 ]; then
        /etc/init.d/network reload >/dev/null 2>&1 || true
    fi
    if [ "$fw_changed" -eq 1 ]; then
        /etc/init.d/firewall reload >/dev/null 2>&1 || true
    fi
}

setup_openwrt_network_and_firewall

"$INIT_PATH" enable
"$INIT_PATH" start

sleep 2
log "Status:"
"$BIN_PATH" getSelf || true
for iface in $LEGACY_IFACES; do
    if [ "$iface" != "ygg0" ]; then
        log "NOTE: legacy interface '$iface' was found; if /etc/config/firewall references '$iface', set if_name = \"$iface\" in $CONF_PATH or update firewall rules to 'ygg0'."
    fi
done
log "Done. Logs: logread -e yggdrasil | Peers: yggdrasil getPeers"
