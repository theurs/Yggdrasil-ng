# OpenWrt Installation & LuCI Guide

> Part of the [Yggdrasil-ng](../README.md) documentation.

## Requirements

- OpenWrt router (recommended: >= 128 MB RAM and enough flash for ~8–12 MB binary)
- `kmod-tun` (`/dev/net/tun`) — `install.sh` tries to load/install it automatically via `apk` or `opkg` (disable with `--no-kmod`). Manual fallback:
  ```sh
  opkg update && opkg install kmod-tun   # OpenWrt <= 24.10
  # or on apk-based snapshots:
  apk add kmod-tun
  ```
- Optional: `openssl-util` (if installed, `install.sh` also verifies the Ed25519 signature of `latest.json`; `sha256` is always verified when `sha256sum` is available).

## One-Line Installation

```sh
curl -fsSL https://raw.githubusercontent.com/theurs/Yggdrasil-ng/master/contrib/openwrt/install.sh | sh
```

Or with `wget`:

```sh
wget -qO- https://raw.githubusercontent.com/theurs/Yggdrasil-ng/master/contrib/openwrt/install.sh | sh
```

### Installer options

Pass options after `sh -s --`:

```sh
curl -fsSL https://raw.githubusercontent.com/theurs/Yggdrasil-ng/master/contrib/openwrt/install.sh | sh -s -- --no-luci
```

| Flag | Description |
|------|-------------|
| `--no-luci` | Do not install the LuCI web interface |
| `--with-luci` | Force installing the LuCI web interface |
| `--no-start` | Do not enable/start the service after installing |
| `--no-kmod` | Do not auto-install `kmod-tun` when `/dev/net/tun` is missing |
| `--no-firewall` | Do not auto-create the `fw4` `ygg` firewall zone |
| `--version vX.Y.Z` | Install a specific release tag instead of `latest` |

By default, the LuCI plugin is installed automatically **only if LuCI is detected on the router**.

On `fw4` systems (OpenWrt 22.03+), `install.sh` automatically creates a `ygg` firewall zone attached directly via `list device 'ygg0'` (`input=ACCEPT`, `output=ACCEPT`, `forward=REJECT`, `masq=0`, `mtu_fix=0`) so only Yggdrasil's built-in `[firewall]` filters inbound mesh traffic. Do **not** create a `network.ygg` interface with `proto='none'`, because `netifd` strips the IPv6 address and `200::/7` route from `ygg0` on reload.

## Installed Files

| Path | Description |
|------|-------------|
| `/usr/bin/yggdrasil` | Daemon and CLI control tool |
| `/etc/init.d/yggdrasil` | `procd` service script (syncs `peers.json` between RAM and flash on stop) |
| `/etc/yggdrasil/yggdrasil.toml` | Node configuration (generated on first install, normalized on upgrade) |
| `/etc/yggdrasil/logs.sh` | Follow recent logs (`yggdrasil logs -f`; exit with `Esc`, `q`, or `Ctrl+C`) |
| `/etc/yggdrasil/top.sh` | Live peer monitor (`yggdrasil top`; exit with `Esc`, `q`, or `Ctrl+C`) |
| `/etc/yggdrasil/update.sh` | Force signed update from GitHub Releases (`yggdrasil update`) |
| `/etc/yggdrasil/start.sh` | Start the service (`yggdrasil start`) |
| `/etc/yggdrasil/stop.sh` | Stop the service (`yggdrasil stop`) |
| `/etc/yggdrasil/restart.sh` | Restart the service (`yggdrasil restart`) |

If LuCI is installed, the following files are also added:

- `/usr/share/luci/menu.d/luci-app-yggdrasil-ng.json`
- `/usr/share/rpcd/acl.d/luci-app-yggdrasil-ng.json`
- `/usr/share/rpcd/ucode/luci.yggdrasil-ng.uc`
- `/www/luci-static/resources/view/yggdrasil-ng/*`

## LuCI Menu (`Services → Yggdrasil NG`)

### Status
- **Service controls:** Start, Stop, Restart, **Update** (downloads & verifies the latest signed release), **Logs** (last 100 lines), **Diagnostics** (`getDebug` JSON).
- **Node info:** version, IPv6 address, `/64` subnet, public key, TUN interface/MTU, tree coordinates, routing entries.
- **Peers:** live table (URI, state, direction, IPv6, latency, cost, uptime, RX/TX, rate, last error) with **Add** / **Remove** buttons (auto-refreshes every 5 seconds).
- **Active Sessions:** end-to-end encrypted sessions with uptime and traffic counters.

### Settings
Changes are validated before saving (keeping one `.bak` backup) and hot-reloaded automatically:
- **General:** TUN interface/MTU, admin socket, listen addresses, auto-reload interval, log limit, `group_password`, `node_info_privacy`, `allowed_public_keys`, `private_key`, `node_info` (JSON).
- **Peers & AutoPeers:** manual peers, enable AutoPeers, target peer count, cache & debug log paths.
- **Firewall:** enable built-in stateful firewall, allow ICMPv6 echo, open TCP/UDP ports, `open_all_for` subnets.
- **Jumper & Multicast:** enable built-in P2P QUIC jumper, STUN servers, multicast interfaces (JSON).
- **AutoUpdate:** check interval (`7d`, `12h`, `30m`, or empty/`0` to disable).
- **CKR (Tunnel Routing):** enable CKR, standard Yggdrasil routing, system routes, TUN IP addresses, `remote_subnets` (JSON).
- **Raw TOML:** direct editor for `/etc/yggdrasil/yggdrasil.toml` with validation before saving.

## Uninstall

```sh
/etc/init.d/yggdrasil stop
/etc/init.d/yggdrasil disable
rm -f /usr/bin/yggdrasil /etc/init.d/yggdrasil
rm -f /usr/share/luci/menu.d/luci-app-yggdrasil-ng.json \
      /usr/share/rpcd/acl.d/luci-app-yggdrasil-ng.json \
      /usr/share/rpcd/ucode/luci.yggdrasil-ng.uc
rm -rf /www/luci-static/resources/view/yggdrasil-ng
# Remove config and helper scripts only if you want to erase your keys:
# rm -rf /etc/yggdrasil
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache
/etc/init.d/rpcd restart 2>/dev/null || true
```