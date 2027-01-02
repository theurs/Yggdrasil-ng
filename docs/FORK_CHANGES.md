# Fork Changes

Summary of features, default changes, fixes, and packaging added in this fork (`theurs/Yggdrasil-ng`) relative to upstream `Revertron/Yggdrasil-ng`.

## Added Features

- **Automatic public peer discovery (`auto_peers`)** — fetches public peer lists (`yggpeers` JSON, `publicpeers.neilalexander.dev`, GitHub `public-peers`, plus bundled `default_peers.txt` fallback), TCP-probes and ranks candidates by RTT/scheme/stability, monitors health (dead/flapping/stalled/congested), performs make-before-break replacement, handles sleep/wake grace windows and local outage detection, and persists stats to `peers.json`.
  - Optional encrypted in-band **Peer Exchange (PEX)** (`advertise_public_peer`, `public_peer_uris`) using signed announcements with pinned `key=` URIs and busy signaling.
  - Optional compact debug log (`auto_peers_debug_log`, trimmed via `log_max_bytes`).
  - Helper scripts `contrib/update-peers.sh` and `contrib/update-peers.ps1` to refresh `default_peers.txt`.
- **Built-in NAT traversal (`jumper`)** — establishes direct QUIC P2P links between Yggdrasil-ng nodes via encrypted in-band signaling (`proto.rs`) and shared UDP/STUN sockets (no extra inbound port required). Monitors link quality and backs off on failures/unanswered offers.
- **Signed automatic updates (`auto_update`)** — periodically checks GitHub Releases (`latest.json` + Ed25519 `latest.json.sig`), verifies size and SHA-256, and installs updates silently (`.msi`, `.deb`, `.pkg`, or bare binary). Skipped inside containers.
- **Userspace SOCKS5 mode (`socks`, off by default)** (`crates/yggdrasil/src/socks.rs`, `docs/SOCKS.md`) — `smoltcp`-based no-auth SOCKS5 proxy (`CONNECT` TCP + `UDP ASSOCIATE`) and bidirectional TCP/UDP port forwarding (`local_tcp`, `remote_tcp`, `local_udp`, `remote_udp`) running over `ReadWriteCloser` when `if_name = "none"` (no TUN/root required).
- **OpenWrt support & LuCI web UI** (`contrib/openwrt/`, `docs/OPENWRT.md`) — one-line installer (`install.sh`), `procd` init script with RAM/flash `peers.json` sync on stop, and a LuCI app (`Status` & `Settings`, `rpcd` ucode backend, ACLs).
- **In-band file and folder transfer (`transfer.rs`)** — `yggdrasil send <target> <path>` (also accepts `<path> <target>`), `yggdrasil receive|recv [dir] [-y]`, and in-memory `sendbench <target> [mb]` / `recvbench`. Uses `proto.rs` (`TYPE_PROTO_TRANSFER`) for `Offer`/`Accept`/`Reject`/`Cancel`/`Done` and a selective-ACK sliding window (24 × 48 KiB chunks, single fast-retransmit per chunk) over `TYPE_SESSION_TRANSFER` (`0x03`) — works through strict OS firewalls and without TUN (`if_name = "none"`). Supports backward-compatible automatic per-chunk LZ4 compression (`lz4_flex`, pure Rust, `ctl` feature) with exponential auto-bypass for incompressible data, snapshots growing files in folders, and skips missing/shrunk/unreadable files before emitting headers. File I/O and SHA-256 run on dedicated blocking threads with 1 MiB buffering in the CLI process while the daemon relays per-frame flushed IPC over `admin_listen`. Includes a ready-to-copy `send` hint on `recv`, path-traversal/symlink checks, `(1)` collision suffixes, and per-file SHA-256 verification.
- **Control & diagnostic CLI commands**:
  - `log` / `logs [N|lines=N] [-f]` — view/follow the daemon's in-memory log ring buffer.
  - `top [interval=<S>]` — live-refreshing peer table.
  - `start` / `stop` / `restart` — control the system service (`systemd`/`init.d`, `launchd`, or Windows SCM).
  - `update` — trigger an immediate signed update check inside the running daemon.
  - `dump [file=<PATH>] [sample_ms=<MS>]` — non-blocking CPU/state/delta diagnostic JSON dump (including Linux `/proc/self/task` metrics).
  - `dumplogs [file=<PATH>]` — dump current node state plus recent logs (with URI `password=` redacted).
  - `send <target> <path>` (or `<path> <target>`) / `receive|recv [dir] [-y]` / `sendbench` / `recvbench` — encrypted in-band file/folder transfer and benchmark.
  - `-p` / `--peer URI` — repeatable startup peer flag.
- **Config management & hot reload**:
  - Automatic file-watching reload (`auto_reload_interval`, including in-process restart when `private_key` changes).
  - `--normalize` / `--normalize-inplace` — splice new template keys and comments into existing configs while preserving user values/comments (single `.bak` backup).
  - `--config-to-json`, `--validate-config`, `--apply-config-json` — JSON helpers used by LuCI.
  - Lenient TOML parsing on startup with automatic migration of legacy `[auto_peers]` tables.
- **Log rotation & deduplication** — `--logto` file trimming to half when exceeding `log_max_bytes`, plus repeated-line deduplication with periodic summaries.
- **Platform helper scripts** — `logs`/`top`/`update`/`start`/`stop`/`restart` wrappers for Debian/OpenWrt (`contrib/deb/scripts/`) and Windows MSI (`contrib/msi/scripts/`).
- **Packaging, CI & target support**:
  - Dedicated macOS universal `.pkg` workflow (`.github/workflows/release-macos.yml`, `contrib/macos/`) with Intel runner default, `macos-26` fallback, and Cargo caching.
  - Manual Windows MSI rebuild workflow (`.github/workflows/release-windows-rebuild.yml`).
  - MIPS musl cross-compilation setup (`contrib/cross/`, `Cross.toml`, `.cargo/config.toml`) and a mutex-backed `AtomicU64` fallback on 32-bit targets without 64-bit atomics.

## Changed Defaults & Behavior

- **Built-in stateful firewall enabled by default** (`[firewall] enable = true`, `allow_icmp_echo = true`): drops unsolicited inbound IPv6 except ICMPv6 echo/errors, `open_all_for` subnets, `open_tcp`/`open_udp`, and stateful replies. Hot-reloads while preserving conntrack.
- **`auto_peers = true` by default** (`auto_peers_count = 3`); auto-disabled when `group_password` or `allowed_public_keys` is set.
- **`jumper = true` by default**; auto-disabled when `node_info_privacy = true`.
- **`auto_update = "7d"` by default**; set to `""` or `"0"` to disable.
- **`auto_reload_interval = 5`** and **`log_max_bytes = 1048576`** (1 MiB) by default.
- **`advertise_public_peer = false`** by default (opt-in); auto-disabled when `node_info_privacy`, `group_password`, or `allowed_public_keys` is set.
- **QUIC transport** — uses `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` on Linux when permitted, zero-packet UDP route checks before dialing, IPv6→IPv4 fallback, and shared socket/config builders reused by `jumper`.
- **Template layout (`config_template.toml`)** — moved `node_info_privacy` and `allowed_public_keys` above `[node_info]` and added a startup warning if either appears inside `[node_info]`.
- **Strict startup validation** — `allowed_public_keys` is now validated strictly at cold start (not only on reload), rejecting malformed entries instead of silently skipping them.
- **Multicast discovery** — rules with `beacon = false` and `listen = false` now act as exclusions before wildcard patterns; added TCP connect and TLS handshake timeouts; added clean `Multicast::shutdown()`.
- **Security & privacy** — redacts `password=` query parameters in logged CLI arguments and `dumplogs` output; `admin_listen` and `getNodeInfo` (empty/self key) match standard behavior.