# Userspace SOCKS5 Mode (`socks`)

> Part of the [Yggdrasil-ng](../README.md) documentation.

The optional `socks` feature adds a userspace TCP/IP stack (`smoltcp`) on top of `ReadWriteCloser`, exposing:

- A no-auth **SOCKS5** proxy (`CONNECT` for TCP and `UDP ASSOCIATE` for UDP, IPv4/IPv6/domain targets).
- **Port forwarding** in both directions (`local_tcp`, `remote_tcp`, `local_udp`, `remote_udp`), similar to `yggstack`.

It runs **without a TUN interface or root privileges** (ideal for running on Android alongside another VPN such as Hiddify), while keeping full wire compatibility and all Yggdrasil-ng features (`auto_peers`, `jumper`, `group_password`, built-in `[firewall]`, etc.).

The `socks` feature is **disabled by default** so standard and slim (OpenWrt) builds stay small.

## Building

With default features + `socks` (for testing on Linux/Windows/macOS):

```bash
cargo build --release --features socks
```

Without TUN (e.g. Android / userspace-only build):

```bash
cargo build --release --no-default-features --features ctl,ws,quic,auto-peers,socks
```

## Configuration

Set `if_name = "none"` and configure the `[socks]` table in `yggdrasil.toml`:

```toml
if_name = "none"

[socks]
listen = "127.0.0.1:1080"

# Forward local listeners into the mesh ("local_addr=remote_addr")
local_tcp = ["127.0.0.1:8080=[200::1]:80"]
local_udp = ["127.0.0.1:5353=[200::1]:53"]

# Expose local services inside the mesh ("mesh_port=local_addr")
remote_tcp = ["80=127.0.0.1:8080"]
remote_udp = ["53=127.0.0.1:5353"]
```

| Option | Type | Description |
|--------|------|-------------|
| `listen` | string | Local address for the SOCKS5 listener (no-auth, e.g. `"127.0.0.1:1080"`). Empty = disabled. |
| `local_tcp` | array | Forward local TCP listeners into the mesh (`"local_addr=remote_addr"`). |
| `remote_tcp` | array | Forward inbound mesh TCP ports to local addresses (`"mesh_port=local_addr"`). |
| `local_udp` | array | Forward local UDP sockets into the mesh (`"local_addr=remote_addr"`). |
| `remote_udp` | array | Forward inbound mesh UDP ports to local addresses (`"mesh_port=local_addr"`). |

If `if_name != "none"` (TUN is active), `[socks]` is ignored with a warning so TUN and `smoltcp` do not compete for the same packets.

Changes to `[socks]` are hot-reloaded automatically when `auto_reload_interval > 0`.

## Quick Test (Desktop)

```bash
# HTTP over SOCKS5 to a Yggdrasil IPv6 address
curl --socks5-hostname 127.0.0.1:1080 http://[200:...]/
```

## Using with Hiddify / sing-box

1. Add a SOCKS outbound pointing to `127.0.0.1:1080`:
   ```json
   {
     "type": "socks",
     "tag": "yggdrasil",
     "server": "127.0.0.1",
     "server_port": 1080,
     "version": "5"
   }
   ```
2. Route Yggdrasil address space (`200::/7`, which covers both `200::/8` and `300::/8`) to it:
   ```json
   {
     "ip_cidr": ["200::/7"],
     "outbound": "yggdrasil"
   }
   ```

## Android Notes

- On Android, `/tmp` is not writable — set `auto_peers_cache` explicitly to a path inside the app data directory (e.g. `"/data/data/<pkg>/files/peers.json"`).
- `socks` listens on `127.0.0.1` without authentication, so avoid binding it to `0.0.0.0` on untrusted networks.
