#[cfg(feature = "ckr")]
use std::collections::HashMap;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

/// Per-interface multicast discovery configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastInterfaceConfig {
    /// Glob pattern to match network interface names.
    /// Accepts the legacy name `regex` for backwards compatibility
    /// (the value has always been interpreted as a glob, despite the old name).
    #[serde(default = "default_multicast_filter", alias = "regex")]
    pub filter: String,
    /// Whether to send beacons on matching interfaces.
    #[serde(default = "default_true")]
    pub beacon: bool,
    /// Whether to listen for beacons on matching interfaces.
    #[serde(default = "default_true")]
    pub listen: bool,
    /// TLS listener port for this interface (0 = auto-assign).
    #[serde(default)]
    pub port: u16,
    /// Connection priority for peers discovered on this interface.
    #[serde(default)]
    pub priority: u8,
    /// Password for authentication (must match on both sides).
    #[serde(default)]
    pub password: String,
}

fn default_multicast_filter() -> String {
    "*".to_string()
}

fn default_true() -> bool {
    true
}

fn default_multicast_interfaces() -> Vec<MulticastInterfaceConfig> {
    vec![MulticastInterfaceConfig {
        filter: "*".to_string(),
        beacon: true,
        listen: true,
        port: 0,
        priority: 0,
        password: String::new(),
    }]
}

/// Yggdrasil node configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    /// Ed25519 private key as hex string (128 hex chars = 64 bytes).
    #[serde(default)]
    pub private_key: String,

    /// Peer URIs to connect to, e.g. `["tcp://host:port"]`.
    #[serde(default)]
    pub peers: Vec<String>,

    /// Listen addresses, e.g. `["tcp://[::]:1234"]`.
    #[serde(default)]
    pub listen: Vec<String>,

    /// Admin socket listen address, e.g. `"tcp://localhost:9001"`.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,

    /// TUN interface name. "auto" for auto-name, "none" to disable.
    #[serde(default = "default_if_name")]
    pub if_name: String,

    /// TUN MTU (default 65535).
    #[serde(default = "default_mtu")]
    pub if_mtu: u64,

    /// DNS servers to assign to the TUN interface. Windows only; ignored elsewhere.
    /// IP address strings, e.g. ["201:abcd::1", "201:abcd::2"]. Empty = leave unchanged.
    #[serde(default)]
    pub if_dns_servers: Vec<String>,

    /// Custom node info (arbitrary TOML value).
    #[serde(default = "default_node_info")]
    pub node_info: toml::Value,

    /// If true, don't expose node info to other nodes.
    #[serde(default)]
    pub node_info_privacy: bool,

    /// If non-empty, only allow peering with these public keys (hex).
    #[serde(default)]
    pub allowed_public_keys: Vec<String>,

    /// Multicast interface configurations for LAN peer discovery.
    #[serde(default = "default_multicast_interfaces")]
    pub multicast_interfaces: Vec<MulticastInterfaceConfig>,

    /// Tunnel routing (CKR) configuration.
    #[cfg(feature = "ckr")]
    #[serde(default)]
    pub tunnel_routing: TunnelRoutingConfig,

    /// Built-in stateful firewall configuration.
    #[serde(default)]
    pub firewall: FirewallConfig,

    /// Closed-network group password. When non-empty, this node only completes
    /// encrypted sessions with peers that share the same password (folded into
    /// the ironwood handshake signature). Empty = open network. This is separate
    /// from the per-peer/per-multicast `password`, which gates direct peering.
    #[serde(default)]
    pub group_password: String,

    /// Interval in seconds to check the config file for changes and auto-reload.
    /// Set to 0 to disable automatic config reloading.
    #[serde(default = "default_auto_reload_interval")]
    pub auto_reload_interval: u64,

    /// Maximum size of the log file (`--logto`) in bytes. When exceeded, the
    /// file is trimmed down to half. Set to 0 to disable the limit.
    #[serde(default = "default_log_max_bytes")]
    pub log_max_bytes: u64,

    /// Automatically discover, rank, and maintain public peers when none are
    /// configured or when configured peers are dead/flapping. Automatically
    /// disabled when `group_password` or `allowed_public_keys` is set.
    #[serde(default = "default_true")]
    pub auto_peers: bool,

    /// Target number of healthy peers to maintain (including working manual peers).
    #[serde(default = "default_auto_peers_count")]
    pub auto_peers_count: usize,

    /// Optional path to persist peer statistics and cached public peer lists.
    #[serde(default)]
    pub auto_peers_cache: String,

    /// Optional path for a compact auto-peers debug log (trimmed using `log_max_bytes`).
    /// Empty = disabled (default).
    #[serde(default)]
    pub auto_peers_debug_log: String,

    /// Automatic update check interval (e.g. `"7d"`, `"12h"`).
    /// Defaults to `"7d"` when omitted; set to `""` or `"0"` to disable.
    #[serde(default = "default_auto_update")]
    pub auto_update: String,

    /// Built-in NAT traversal ("jumper") for direct QUIC links between Yggdrasil-ng nodes.
    /// Automatically disabled when `node_info_privacy = true`.
    #[serde(default = "default_true")]
    pub jumper: bool,

    /// STUN servers used by the built-in jumper.
    #[serde(default = "default_jumper_stun_servers")]
    pub jumper_stun_servers: Vec<String>,

    /// Opt-in: announce this node as a voluntary public peer via in-band Peer Exchange (PEX).
    /// Automatically disabled when `node_info_privacy`, `group_password`, or `allowed_public_keys` is set.
    #[serde(default)]
    pub advertise_public_peer: bool,

    /// Explicit external peer URIs to advertise when `advertise_public_peer = true`.
    /// When empty, publicly routable entries with non-zero ports are derived from `listen`.
    #[serde(default)]
    pub public_peer_uris: Vec<String>,

    /// Userspace SOCKS5 proxy and TCP/UDP port forwarding configuration.
    /// Requires building with `--features socks`; active when `if_name = "none"`
    /// (or when built without the `tun` feature).
    #[serde(default)]
    pub socks: SocksConfig,
}

/// Userspace SOCKS5 proxy (no-auth) and TCP/UDP port forwarding over `smoltcp`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksConfig {
    /// Local address for the SOCKS5 listener (e.g. `"127.0.0.1:1080"`).
    /// Empty = disabled.
    #[serde(default)]
    pub listen: String,

    /// Forward local TCP listeners into the mesh (`"local_addr=remote_addr"`).
    /// Example: `["127.0.0.1:8080=[200::1]:80"]`.
    #[serde(default)]
    pub local_tcp: Vec<String>,

    /// Forward inbound mesh TCP ports to local addresses (`"mesh_port=local_addr"`).
    /// Example: `["80=127.0.0.1:8080"]`.
    #[serde(default)]
    pub remote_tcp: Vec<String>,

    /// Forward local UDP sockets into the mesh (`"local_addr=remote_addr"`).
    /// Example: `["127.0.0.1:5353=[200::1]:53"]`.
    #[serde(default)]
    pub local_udp: Vec<String>,

    /// Forward inbound mesh UDP ports to local addresses (`"mesh_port=local_addr"`).
    /// Example: `["53=127.0.0.1:5353"]`.
    #[serde(default)]
    pub remote_udp: Vec<String>,
}

impl SocksConfig {
    /// Returns true if a SOCKS5 listener or any port forward is configured.
    pub fn is_active(&self) -> bool {
        !self.listen.trim().is_empty()
            || !self.local_tcp.is_empty()
            || !self.remote_tcp.is_empty()
            || !self.local_udp.is_empty()
            || !self.remote_udp.is_empty()
    }
}

/// Built-in stateful firewall configuration. Enabled by default with only
/// ICMPv6 echo (ping) allowed inbound; other inbound mesh traffic is dropped
/// unless it matches an outbound flow (stateful return), comes from
/// `open_all_for`, or hits an open port. Outbound is always allowed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// Master switch. True by default; set to false to disable filtering.
    #[serde(default = "default_true")]
    pub enable: bool,

    /// Inbound TCP destination ports that are open to the mesh.
    #[serde(default)]
    pub open_tcp: Vec<u16>,

    /// Inbound UDP destination ports that are open to the mesh.
    #[serde(default)]
    pub open_udp: Vec<u16>,

    /// IPv6 source CIDRs (mesh addresses) for which all inbound is allowed.
    /// Use a /128 to whitelist a single peer; a /64 whitelists their subnet.
    #[serde(default)]
    pub open_all_for: Vec<String>,

    /// Allow inbound ICMPv6 Echo Request (ping). Default: true.
    #[serde(default = "default_true")]
    pub allow_icmp_echo: bool,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enable: true,
            open_tcp: Vec::new(),
            open_udp: Vec::new(),
            open_all_for: Vec::new(),
            allow_icmp_echo: true,
        }
    }
}

/// Crypto-Key Routing (CKR) tunnel configuration.
/// Maps IP subnets to Yggdrasil node public keys for VPN tunneling.
#[cfg(feature = "ckr")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRoutingConfig {
    /// Enable or disable tunnel routing.
    #[serde(default)]
    pub enable: bool,

    /// Also route standard Yggdrasil 0200::/7 traffic (default: true).
    #[serde(default = "default_true")]
    pub yggdrasil_routing: bool,

    /// IPv4 address to assign to the TUN interface, in CIDR notation.
    /// Required for exit-node / VPN scenarios where IPv4 traffic is tunneled.
    /// Example: "10.99.0.1/24"
    /// DEPRECATED: kept for backward compatibility; use `ip_addresses` 
    /// for any number of IPv4/IPv6 addresses.
    #[serde(default)]
    pub ipv4_address: String,

    /// Additional IP addresses (IPv4 or IPv6, in CIDR notation; 
    /// prefix optional — IPv4 defaults to /32, IPv6 to /128) to assign
    /// to the TUN interface. Supports any number of addresses. New preferred
    /// option for exit-node / VPN to replace deprecated ‘ipv4_address’.
    /// Example: ["10.99.0.1/24", "2005:8a:9:11::3/64"]
    #[serde(default)]
    pub ip_addresses: Vec<String>,

    /// Remote subnets: maps hex public key -> list of CIDRs (bare IP addresses 
    /// without prefix are supported and treated as /32 for IPv4 or /128 for IPv6; 
    /// this also applies to addresses beginning with "~" and "!").
    /// Example: { "aabbcc...01": ["10.0.0.0/24", "192.168.1.0/24"] }
    /// Supported syntax in the lists:
    /// - "CIDR" (or bare IP) → CKR + system route
    /// - "~CIDR" (or ~bare IP) → CKR tunnel only (no system route)
    /// - "!CIDR" (or !bare IP) → exclude from CKR (applies to both normal and ‘~’ entries)
    /// - "inetv4" / "~inetv4" → full public IPv4 internet (excl. internals) +/– routes
    /// - "inetv6" / "~inetv6" → 2000::/3 +/– routes
    #[serde(default)]
    pub remote_subnets: HashMap<String, Vec<String>>,

    /// Install OS routes via the system route manager. Disable on platforms
    /// that own routing themselves (e.g. Android VpnService).
    #[serde(default = "default_true")]
    pub install_system_routes: bool,
}

#[cfg(feature = "ckr")]
impl Default for TunnelRoutingConfig {
    fn default() -> Self {
        Self {
            enable: false,
            yggdrasil_routing: true,
            ipv4_address: String::new(),
            ip_addresses: Vec::new(),
            remote_subnets: HashMap::new(),
            install_system_routes: true,
        }
    }
}
fn default_admin_listen() -> String {
    "tcp://localhost:9001".to_string()
}

fn default_if_name() -> String {
    "auto".to_string()
}

fn default_mtu() -> u64 {
    65535
}

fn default_node_info() -> toml::Value {
    toml::Value::Table(toml::map::Map::new())
}

fn default_auto_reload_interval() -> u64 {
    5
}

fn default_log_max_bytes() -> u64 {
    1024 * 1024
}

fn default_auto_peers_count() -> usize {
    3
}

fn default_auto_update() -> String {
    "7d".to_string()
}

fn default_jumper_stun_servers() -> Vec<String> {
    vec![
        "stun.sipnet.ru:3478".to_string(),
        "stun.sipnet.net:3478".to_string(),
        "stun.comtube.ru:3478".to_string(),
        "stun.demos.ru:3478".to_string(),
        "stun.chathelp.ru:3478".to_string(),
        "stun.zadarma.com:3478".to_string(),
        "stun.cloudflare.com:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
        "stun1.l.google.com:19302".to_string(),
        "stun2.l.google.com:19302".to_string(),
        "stun.nextcloud.com:443".to_string(),
        "stun.stunprotocol.org:3478".to_string(),
    ]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            private_key: String::new(),
            peers: Vec::new(),
            listen: vec!["tcp://0.0.0.0:0".to_string(), "tcp://[::]:0".to_string()],
            admin_listen: "tcp://localhost:9001".to_string(),
            if_name: default_if_name(),
            if_mtu: default_mtu(),
            if_dns_servers: Vec::new(),
            node_info: toml::Value::Table(toml::map::Map::new()),
            node_info_privacy: false,
            allowed_public_keys: Vec::new(),
            multicast_interfaces: default_multicast_interfaces(),
            #[cfg(feature = "ckr")]
            tunnel_routing: TunnelRoutingConfig::default(),
            firewall: FirewallConfig::default(),
            group_password: String::new(),
            auto_reload_interval: default_auto_reload_interval(),
            log_max_bytes: default_log_max_bytes(),
            auto_peers: true,
            auto_peers_count: default_auto_peers_count(),
            auto_peers_cache: String::new(),
            auto_peers_debug_log: String::new(),
            auto_update: default_auto_update(),
            jumper: true,
            jumper_stun_servers: default_jumper_stun_servers(),
            advertise_public_peer: false,
            public_peer_uris: Vec::new(),
            socks: SocksConfig::default(),
        }
    }
}

const CONFIG_TEMPLATE: &str = include_str!("config_template.toml");

impl Config {
    /// Generate a new config with a fresh random keypair.
    pub fn generate() -> Self {
        let text = Self::generate_config_text();
        toml::from_str(&text).expect("config template must be valid TOML")
    }

    /// Generate a commented config file as a TOML string with a fresh keypair.
    pub fn generate_config_text() -> String {
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;

        let signing_key = SigningKey::generate(&mut OsRng);
        let key_hex = hex::encode(signing_key.to_keypair_bytes());
        CONFIG_TEMPLATE.replace("{{PRIVATE_KEY}}", &key_hex)
    }

    /// Read a TOML config string, add any fields missing from the user's input
    /// (with their template comments), placed near their template neighbors.
    /// Skips keys that appear commented out (`# key = ...`) in the same section,
    /// preserves UTF-8 BOM and CRLF/LF line endings, and leaves unchanged input untouched.
    pub fn normalize_config_text(user_toml: &str) -> Result<String, NormalizeError> {
        use toml_edit::DocumentMut;

        let (has_bom, body) = match user_toml.strip_prefix('\u{feff}') {
            Some(rest) => (true, rest),
            None => (false, user_toml),
        };
        let use_crlf = body.contains("\r\n");

        let mut user_doc: DocumentMut = body.parse().map_err(NormalizeError::ParseUser)?;
        // Strip the {{PRIVATE_KEY}} placeholder so absent user keys stay empty
        // (genconf is the path that mints keys; normalize must be deterministic).
        let template_text = CONFIG_TEMPLATE.replace("{{PRIVATE_KEY}}", "");
        let template_doc: DocumentMut =
            template_text.parse().map_err(NormalizeError::ParseTemplate)?;

        let commented = collect_commented_keys(body);
        let migrated = !migrate_legacy_config_doc(&mut user_doc).is_empty();
        let changed = migrated
            | merge_missing(
                user_doc.as_table_mut(),
                template_doc.as_table(),
                "",
                &commented,
            );
        if !changed {
            return Ok(user_toml.to_string());
        }

        let mut rendered = user_doc.to_string();
        if use_crlf {
            rendered = rendered.replace("\r\n", "\n").replace('\n', "\r\n");
        } else {
            rendered = rendered.replace("\r\n", "\n");
        }
        if has_bom {
            rendered.insert(0, '\u{feff}');
        }
        Ok(rendered)
    }

    /// Normalize a config file in place. Writes nothing if no keys were added.
    /// Validates that the normalized output parses as `Config`, keeps a single
    /// overwriting `<path>.bak` backup, and replaces the file atomically.
    pub fn normalize_file_in_place(path: &str) -> Result<bool, String> {
        let orig = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {}", path, e))?;
        let normalized =
            Self::normalize_config_text(&orig).map_err(|e| format!("normalize {}: {}", path, e))?;
        if normalized == orig {
            return Ok(false);
        }

        let check_body = normalized.strip_prefix('\u{feff}').unwrap_or(&normalized);
        toml::from_str::<Config>(check_body)
            .map_err(|e| format!("normalized config validation failed for {}: {}", path, e))?;

        let bak_path = format!("{}.bak", path);
        let tmp_path = format!("{}.tmp", path);

        // Single rolling backup (overwrites previous .bak).
        std::fs::copy(path, &bak_path)
            .map_err(|e| format!("failed to write backup {}: {}", bak_path, e))?;

        std::fs::write(&tmp_path, normalized.as_bytes())
            .map_err(|e| format!("failed to write temp {}: {}", tmp_path, e))?;

        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(path) {
            let _ = std::fs::set_permissions(&tmp_path, meta.permissions());
        }

        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to replace {}: {}", path, e))?;
        Ok(true)
    }

    /// Overlay a JSON object (e.g. from LuCI) onto an existing TOML config string,
    /// preserving comments/formatting where possible, and validate the result.
    pub fn apply_json_overlay(orig_toml: &str, json_str: &str) -> Result<String, String> {
        use toml_edit::DocumentMut;

        let (has_bom, body) = match orig_toml.strip_prefix('\u{feff}') {
            Some(rest) => (true, rest),
            None => (false, orig_toml),
        };
        let use_crlf = body.contains("\r\n");

        let json_val: serde_json::Value =
            serde_json::from_str(json_str).map_err(|e| format!("invalid JSON: {}", e))?;
        let Some(obj) = json_val.as_object() else {
            return Err("config JSON must be an object".to_string());
        };

        let mut doc: DocumentMut = body
            .parse()
            .map_err(|e| format!("invalid existing TOML: {}", e))?;

        apply_json_map_to_table(doc.as_table_mut(), obj, "")?;

        let mut rendered = doc.to_string();
        if use_crlf {
            rendered = rendered.replace("\r\n", "\n").replace('\n', "\r\n");
        } else {
            rendered = rendered.replace("\r\n", "\n");
        }

        let parsed: Config =
            toml::from_str(&rendered).map_err(|e| format!("resulting TOML invalid: {}", e))?;
        let self_key = if !parsed.private_key.is_empty() {
            parsed.signing_key()?.verifying_key().to_bytes()
        } else {
            [0u8; 32]
        };
        parsed.validate(&self_key)?;

        if has_bom {
            rendered.insert(0, '\u{feff}');
        }
        Ok(rendered)
    }

    /// Atomically apply a JSON config overlay to `path` (keeps a single `.bak` backup).
    pub fn apply_json_file_in_place(config_path: &str, json_path: &str) -> Result<(), String> {
        let orig = std::fs::read_to_string(config_path)
            .map_err(|e| format!("failed to read {}: {}", config_path, e))?;
        let json_str = std::fs::read_to_string(json_path)
            .map_err(|e| format!("failed to read {}: {}", json_path, e))?;
        let updated = Self::apply_json_overlay(&orig, &json_str)?;
        if updated == orig {
            return Ok(());
        }

        let bak_path = format!("{}.bak", config_path);
        let tmp_path = format!("{}.tmp", config_path);
        std::fs::copy(config_path, &bak_path)
            .map_err(|e| format!("failed to write backup {}: {}", bak_path, e))?;
        std::fs::write(&tmp_path, updated.as_bytes())
            .map_err(|e| format!("failed to write temp {}: {}", tmp_path, e))?;
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(config_path) {
            let _ = std::fs::set_permissions(&tmp_path, meta.permissions());
        }
        std::fs::rename(&tmp_path, config_path)
            .map_err(|e| format!("failed to replace {}: {}", config_path, e))?;
        Ok(())
    }

    /// Validate a TOML config file without modifying anything.
    pub fn validate_file(path: &str) -> Result<(), String> {
        let raw =
            std::fs::read_to_string(path).map_err(|e| format!("failed to read {}: {}", path, e))?;
        let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let cfg: Config = toml::from_str(body).map_err(|e| format!("invalid TOML: {}", e))?;
        let self_key = if !cfg.private_key.is_empty() {
            cfg.signing_key()?.verifying_key().to_bytes()
        } else {
            [0u8; 32]
        };
        cfg.validate(&self_key)
    }

    /// Parse a TOML config string leniently: migrates legacy `[auto_peers]`
    /// tables to flat keys and skips fields with incompatible types (falling
    /// back to defaults) so upgrades from older configs never prevent startup.
    pub fn from_toml_lenient(user_toml: &str) -> Result<(Self, Vec<String>), String> {
        let body = user_toml.strip_prefix('\u{feff}').unwrap_or(user_toml);
        let mut doc: toml_edit::DocumentMut =
            body.parse().map_err(|e| format!("invalid TOML: {}", e))?;
        let mut warnings = migrate_legacy_config_doc(&mut doc);
        let effective = if warnings.is_empty() {
            body.to_string()
        } else {
            doc.to_string()
        };

        if let Ok(cfg) = toml::from_str::<Config>(&effective) {
            warn_misplaced_node_info_keys(&cfg.node_info, &mut warnings);
            return Ok((cfg, warnings));
        }

        let raw_val: toml::Value =
            toml::from_str(&effective).map_err(|e| format!("invalid TOML: {}", e))?;
        let Some(raw_tbl) = raw_val.as_table() else {
            return Err("config root must be a TOML table".to_string());
        };

        let mut clean = toml::map::Map::new();
        for (k, v) in raw_tbl {
            let path = vec![k.clone()];
            sanitize_toml_value_into(&mut clean, &path, v.clone(), &mut warnings);
        }
        let cfg = toml::Value::Table(clean)
            .try_into::<Config>()
            .map_err(|e| format!("failed to construct config: {}", e))?;
        warn_misplaced_node_info_keys(&cfg.node_info, &mut warnings);
        Ok((cfg, warnings))
    }
}

fn warn_misplaced_node_info_keys(node_info: &toml::Value, warnings: &mut Vec<String>) {
    let Some(tbl) = node_info.as_table() else {
        return;
    };
    for key in ["allowed_public_keys", "node_info_privacy"] {
        if tbl.contains_key(key) {
            warnings.push(format!(
                "'{}' is inside [node_info], where it has NO effect (and is exposed to peers)! Move it above the [node_info] line.",
                key
            ));
        }
    }
}

fn migrate_legacy_config_doc(doc: &mut toml_edit::DocumentMut) -> Vec<String> {
    let mut warnings = Vec::new();
    let legacy = doc.get("auto_peers").and_then(|item| {
        let tbl = item.as_table_like()?;
        let enabled = tbl
            .get("enabled")
            .or_else(|| tbl.get("enable"))
            .and_then(|i| i.as_value())
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let count = tbl
            .get("count")
            .or_else(|| tbl.get("target_count"))
            .and_then(|i| i.as_value())
            .and_then(|v| v.as_integer())
            .filter(|&n| n >= 0);
        let cache = tbl
            .get("cache")
            .or_else(|| tbl.get("cache_path"))
            .and_then(|i| i.as_value())
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let debug_log = tbl
            .get("debug_log")
            .or_else(|| tbl.get("debug_log_path"))
            .and_then(|i| i.as_value())
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Some((enabled, count, cache, debug_log))
    });

    if let Some((enabled, count, cache, debug_log)) = legacy {
        doc.remove("auto_peers");
        doc.insert(
            "auto_peers",
            toml_edit::Item::Value(toml_edit::Value::from(enabled)),
        );
        if let Some(n) = count {
            if doc.get("auto_peers_count").is_none() {
                doc.insert(
                    "auto_peers_count",
                    toml_edit::Item::Value(toml_edit::Value::from(n)),
                );
            }
        }
        if let Some(s) = cache {
            if doc.get("auto_peers_cache").is_none() {
                doc.insert(
                    "auto_peers_cache",
                    toml_edit::Item::Value(toml_edit::Value::from(s.as_str())),
                );
            }
        }
        if let Some(s) = debug_log {
            if doc.get("auto_peers_debug_log").is_none() {
                doc.insert(
                    "auto_peers_debug_log",
                    toml_edit::Item::Value(toml_edit::Value::from(s.as_str())),
                );
            }
        }
        warnings.push(format!(
            "migrated legacy [auto_peers] table to flat keys (auto_peers = {})",
            enabled
        ));
    }

    warnings
}

fn set_path(root: &mut toml::map::Map<String, toml::Value>, path: &[String], val: toml::Value) {
    let mut cur = root;
    for seg in &path[..path.len() - 1] {
        cur = cur
            .entry(seg.clone())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .expect("intermediate path segment must be a table");
    }
    cur.insert(path[path.len() - 1].clone(), val);
}

fn remove_path(root: &mut toml::map::Map<String, toml::Value>, path: &[String]) {
    let mut cur = root;
    for seg in &path[..path.len() - 1] {
        match cur.get_mut(seg).and_then(|v| v.as_table_mut()) {
            Some(t) => cur = t,
            None => return,
        }
    }
    cur.remove(&path[path.len() - 1]);
}

fn sanitize_toml_value_into(
    clean_root: &mut toml::map::Map<String, toml::Value>,
    path: &[String],
    val: toml::Value,
    warnings: &mut Vec<String>,
) {
    set_path(clean_root, path, val.clone());
    if toml::Value::Table(clean_root.clone())
        .try_into::<Config>()
        .is_ok()
    {
        return;
    }
    remove_path(clean_root, path);

    match val {
        toml::Value::Table(sub) => {
            set_path(clean_root, path, toml::Value::Table(toml::map::Map::new()));
            if toml::Value::Table(clean_root.clone())
                .try_into::<Config>()
                .is_err()
            {
                remove_path(clean_root, path);
                warnings.push(format!(
                    "ignoring incompatible config key '{}', using default",
                    path.join(".")
                ));
                return;
            }
            for (k, v) in sub {
                let mut child = path.to_vec();
                child.push(k);
                sanitize_toml_value_into(clean_root, &child, v, warnings);
            }
        }
        toml::Value::Array(items) => {
            let mut kept = Vec::with_capacity(items.len());
            for (i, item) in items.into_iter().enumerate() {
                kept.push(item);
                set_path(clean_root, path, toml::Value::Array(kept.clone()));
                if toml::Value::Table(clean_root.clone())
                    .try_into::<Config>()
                    .is_err()
                {
                    kept.pop();
                    warnings.push(format!(
                        "ignoring incompatible config entry '{}[{}]'",
                        path.join("."),
                        i
                    ));
                }
            }
            if kept.is_empty() {
                remove_path(clean_root, path);
            } else {
                set_path(clean_root, path, toml::Value::Array(kept));
            }
        }
        _ => {
            warnings.push(format!(
                "ignoring incompatible config key '{}', using default",
                path.join(".")
            ));
        }
    }
}

fn json_to_toml_value(val: &serde_json::Value) -> Result<toml_edit::Value, String> {
    match val {
        serde_json::Value::Bool(b) => Ok(toml_edit::Value::from(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(toml_edit::Value::from(i))
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u)
                    .map(toml_edit::Value::from)
                    .map_err(|_| format!("integer out of TOML range: {}", u))
            } else if let Some(f) = n.as_f64() {
                Ok(toml_edit::Value::from(f))
            } else {
                Err("unsupported JSON number".to_string())
            }
        }
        serde_json::Value::String(s) => Ok(toml_edit::Value::from(s.as_str())),
        serde_json::Value::Array(items) => {
            let mut arr = toml_edit::Array::new();
            for item in items {
                arr.push(json_to_toml_value(item)?);
            }
            Ok(toml_edit::Value::Array(arr))
        }
        serde_json::Value::Object(map) => {
            let mut tbl = toml_edit::InlineTable::new();
            for (k, v) in map {
                tbl.insert(k, json_to_toml_value(v)?);
            }
            Ok(toml_edit::Value::InlineTable(tbl))
        }
        serde_json::Value::Null => Err("null values are not supported in TOML".to_string()),
    }
}

fn json_obj_to_toml_table(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<toml_edit::Table, String> {
    let mut tbl = toml_edit::Table::new();
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        match v {
            serde_json::Value::Object(sub) => {
                tbl.insert(k, toml_edit::Item::Table(json_obj_to_toml_table(sub)?));
            }
            _ => {
                tbl.insert(k, toml_edit::Item::Value(json_to_toml_value(v)?));
            }
        }
    }
    Ok(tbl)
}

fn apply_json_map_to_table(
    table: &mut toml_edit::Table,
    map: &serde_json::Map<String, serde_json::Value>,
    path: &str,
) -> Result<(), String> {
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        let full_key = if path.is_empty() {
            k.clone()
        } else {
            format!("{}.{}", path, k)
        };

        // Free-form maps: replace cleanly so removed entries disappear.
        if matches!(full_key.as_str(), "node_info" | "tunnel_routing.remote_subnets") {
            if let Some(sub) = v.as_object() {
                table.insert(k, toml_edit::Item::Table(json_obj_to_toml_table(sub)?));
            }
            continue;
        }

        match v {
            serde_json::Value::Object(sub) => {
                if let Some(existing) = table.get_mut(k).and_then(|i| i.as_table_mut()) {
                    apply_json_map_to_table(existing, sub, &full_key)?;
                } else {
                    table.insert(k, toml_edit::Item::Table(json_obj_to_toml_table(sub)?));
                }
            }
            serde_json::Value::Array(items)
                if !items.is_empty() && items.iter().all(|i| i.is_object()) =>
            {
                let mut aot = toml_edit::ArrayOfTables::new();
                for item in items {
                    if let Some(obj) = item.as_object() {
                        aot.push(json_obj_to_toml_table(obj)?);
                    }
                }
                table.insert(k, toml_edit::Item::ArrayOfTables(aot));
            }
            serde_json::Value::Array(items) if items.is_empty() && full_key == "multicast_interfaces" => {
                table.insert(k, toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()));
            }
            _ => {
                let mut new_val = json_to_toml_value(v)?;
                if let Some(old_val) = table.get(k).and_then(|i| i.as_value()) {
                    *new_val.decor_mut() = old_val.decor().clone();
                }
                table.insert(k, toml_edit::Item::Value(new_val));
            }
        }
    }
    Ok(())
}

/// Errors returned by [`Config::normalize_config_text`].
#[derive(Debug, thiserror::Error)]
pub enum NormalizeError {
    #[error("invalid input TOML: {0}")]
    ParseUser(toml_edit::TomlError),
    #[error("internal: template TOML is invalid: {0}")]
    ParseTemplate(toml_edit::TomlError),
}

/// Scan TOML text and collect keys that appear commented out (`# key = ...`),
/// grouped by section name (`""` for top-level).
fn collect_commented_keys(
    text: &str,
) -> std::collections::HashMap<String, std::collections::HashSet<String>> {
    let mut map: std::collections::HashMap<String, std::collections::HashSet<String>> =
        std::collections::HashMap::new();
    let mut section = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") {
            if let Some(end) = line.find("]]") {
                section = format!("[[{}]]", line[2..end].trim());
            }
            continue;
        }
        if line.starts_with('[') {
            if let Some(end) = line.find(']') {
                section = line[1..end].trim().to_string();
            }
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let rest = comment.trim_start();
            let key_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if key_len > 0 && rest[key_len..].trim_start().starts_with('=') {
                map.entry(section.clone())
                    .or_default()
                    .insert(rest[..key_len].to_string());
            }
        }
    }
    map
}

/// Walk `from` in declaration order; for each key absent from `into` (and not
/// commented out in `commented`), splice in a clone of the template entry (with
/// its leading comment decor) near its nearest template neighbor. For keys
/// present on both sides as tables, recurse. Returns true if anything changed.
fn merge_missing(
    into: &mut toml_edit::Table,
    from: &toml_edit::Table,
    section: &str,
    commented: &std::collections::HashMap<String, std::collections::HashSet<String>>,
) -> bool {
    let mut changed = false;
    let template_keys: Vec<String> = from.iter().map(|(k, _)| k.to_string()).collect();
    let mut desired_order: Vec<String> = into.iter().map(|(k, _)| k.to_string()).collect();
    let mut reordered = false;

    for (t_idx, key) in template_keys.iter().enumerate() {
        let template_item = from.get(key).expect("key exists in template");
        match into.get_mut(key) {
            None => {
                let is_commented = commented
                    .get(section)
                    .map_or(false, |set| set.contains(key));
                if is_commented {
                    continue;
                }

                into.insert(key, template_item.clone());
                if let Some(template_key) = from.key(key) {
                    if let Some(mut user_key) = into.key_mut(key) {
                        *user_key.leaf_decor_mut() = template_key.leaf_decor().clone();
                    }
                }

                // Place near the nearest preceding template key present in `into`,
                // else before the nearest following template key, else at the end.
                let insert_at = template_keys[..t_idx]
                    .iter()
                    .rev()
                    .find_map(|prev| desired_order.iter().position(|d| d == prev).map(|p| p + 1))
                    .or_else(|| {
                        template_keys[t_idx + 1..]
                            .iter()
                            .find_map(|next| desired_order.iter().position(|d| d == next))
                    })
                    .unwrap_or(desired_order.len());
                if insert_at < desired_order.len() {
                    reordered = true;
                }
                desired_order.insert(insert_at, key.clone());
                changed = true;
            }
            Some(user_item) => {
                if let (Some(user_tbl), Some(template_tbl)) =
                    (user_item.as_table_mut(), template_item.as_table())
                {
                    let sub_section = if section.is_empty() {
                        key.clone()
                    } else {
                        format!("{}.{}", section, key)
                    };
                    changed |= merge_missing(user_tbl, template_tbl, &sub_section, commented);
                }
            }
        }
    }

    if reordered {
        let rank: std::collections::HashMap<&str, usize> = desired_order
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_str(), i))
            .collect();
        into.sort_values_by(|k1, _, k2, _| {
            rank.get(k1.get())
                .unwrap_or(&usize::MAX)
                .cmp(rank.get(k2.get()).unwrap_or(&usize::MAX))
        });
    }

    changed
}

impl Config {

    /// Parse the private key from hex.
    pub fn signing_key(&self) -> Result<SigningKey, String> {
        if self.private_key.is_empty() {
            return Err("no private key configured".to_string());
        }
        let bytes = hex::decode(&self.private_key)
            .map_err(|e| format!("invalid private key hex: {}", e))?;
        if bytes.len() != 64 {
            return Err(format!(
                "private key should be 64 bytes, got {}",
                bytes.len()
            ));
        }
        let key_bytes: [u8; 64] = bytes.try_into().unwrap();
        let key = SigningKey::from_keypair_bytes(&key_bytes)
            .map_err(|e| format!("invalid ed25519 key: {}", e))?;
        if !ironwood::is_public_key_valid(&key.verifying_key().to_bytes()) {
            return Err("invalid ed25519 key: public key is a low-order point".to_string());
        }
        Ok(key)
    }

    /// Get the set of allowed public keys (parsed from hex).
    pub fn allowed_keys(&self) -> Vec<[u8; 32]> {
        self.allowed_public_keys
            .iter()
            .filter_map(|s| {
                let bytes = hex::decode(s).ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(arr)
            })
            .collect()
    }

    /// Parse `allowed_public_keys` strictly, returning an error if any entry is invalid.
    pub fn allowed_keys_strict(&self) -> Result<std::collections::HashSet<[u8; 32]>, String> {
        let mut out = std::collections::HashSet::with_capacity(self.allowed_public_keys.len());
        for s in &self.allowed_public_keys {
            let bytes = hex::decode(s)
                .map_err(|e| format!("invalid allowed_public_keys entry '{}': {}", s, e))?;
            if bytes.len() != 32 {
                return Err(format!(
                    "allowed_public_keys entry '{}' must be 32 bytes, got {}",
                    s,
                    bytes.len()
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            out.insert(arr);
        }
        Ok(out)
    }

    /// Validate all reloadable fields before applying a new config.
    pub fn validate(&self, self_key: &[u8; 32]) -> Result<(), String> {
        if !self.private_key.is_empty() {
            self.signing_key()?;
        }

        if !self.admin_listen.is_empty() && self.admin_listen != "none" {
            let addr = self
                .admin_listen
                .strip_prefix("tcp://")
                .ok_or_else(|| format!("admin_listen must start with tcp://, got: {}", self.admin_listen))?;
            if addr.is_empty() {
                return Err("admin_listen address is empty".to_string());
            }
        }

        for uri in &self.peers {
            crate::links::validate_link_uri(uri, false)
                .map_err(|e| format!("invalid peer '{}': {}", uri, e))?;
        }

        for addr in &self.listen {
            crate::links::validate_link_uri(addr, true)
                .map_err(|e| format!("invalid listen '{}': {}", addr, e))?;
        }

        for uri in &self.public_peer_uris {
            crate::links::validate_link_uri(uri, false)
                .map_err(|e| format!("invalid public_peer_uris entry '{}': {}", uri, e))?;
        }

        self.allowed_keys_strict()?;

        // Always validate firewall rules (including open_all_for CIDRs).
        crate::firewall::Firewall::new(&self.firewall)?;

        crate::auto_update::parse_update_interval(&self.auto_update)?;

        #[cfg(feature = "socks")]
        crate::socks::validate_config(&self.socks)?;

        #[cfg(feature = "ckr")]
        if self.tunnel_routing.enable {
            crate::ckr::validate_tunnel_routing(&self.tunnel_routing, self_key)?;
        }
        #[cfg(not(feature = "ckr"))]
        let _ = self_key;

        Ok(())
    }

    /// Get node info as JSON string (for protocol responses).
    /// Automatically adds build info if node_info_privacy is false.
    pub fn node_info_json(&self) -> String {
        Self::node_info_json_for(&self.node_info, self.node_info_privacy)
    }

    /// Build node info JSON string from explicit `node_info` and `node_info_privacy`.
    pub fn node_info_json_for(node_info: &toml::Value, privacy: bool) -> String {
        // Start with user-provided config
        let mut json_value = toml_to_json(node_info);

        // Ensure we have an object to work with
        let map = match json_value {
            serde_json::Value::Object(ref mut m) => m,
            _ => {
                // If user config is not an object, create empty one
                json_value = serde_json::Value::Object(serde_json::Map::new());
                if let serde_json::Value::Object(ref mut m) = json_value {
                    m
                } else {
                    unreachable!()
                }
            }
        };

        // If privacy is disabled, add build info automatically
        if !privacy {
            map.insert("buildname".to_string(), serde_json::Value::String(env!("CARGO_PKG_NAME").to_string()));
            map.insert("buildversion".to_string(), serde_json::Value::String(env!("CARGO_PKG_VERSION").to_string()));
            map.insert("buildplatform".to_string(), serde_json::Value::String(std::env::consts::OS.to_string()));
            map.insert("buildarch".to_string(), serde_json::Value::String(std::env::consts::ARCH.to_string()));
        }

        serde_json::to_string(&json_value).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Convert TOML value to JSON value.
fn toml_to_json(toml_val: &toml::Value) -> serde_json::Value {
    match toml_val {
        toml::Value::String(s) => serde_json::Value::String(s.clone()),
        toml::Value::Integer(i) => serde_json::Value::Number((*i).into()),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        toml::Value::Boolean(b) => serde_json::Value::Bool(*b),
        toml::Value::Datetime(dt) => serde_json::Value::String(dt.to_string()),
        toml::Value::Array(arr) => {
            let json_arr: Vec<serde_json::Value> = arr.iter().map(toml_to_json).collect();
            serde_json::Value::Array(json_arr)
        }
        toml::Value::Table(tbl) => {
            let json_obj: serde_json::Map<String, serde_json::Value> = tbl
                .iter()
                .map(|(k, v)| (k.clone(), toml_to_json(v)))
                .collect();
            serde_json::Value::Object(json_obj)
        }
    }
}

#[cfg(test)]
mod normalize_tests {
    use super::*;

    #[test]
    fn round_trip_full_config_is_stable() {
        let generated = Config::generate_config_text();
        let normalized = Config::normalize_config_text(&generated).unwrap();
        // After re-running normalize on the output, no further changes should appear.
        let twice = Config::normalize_config_text(&normalized).unwrap();
        assert_eq!(normalized, twice, "normalize must be idempotent");
        // The generated config already deserializes — the normalized one must too.
        toml::from_str::<Config>(&normalized).expect("normalized output is valid Config TOML");
    }

    #[test]
    fn user_inline_comment_is_preserved() {
        let input = "if_mtu = 1280  # custom for my LTE link\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(
            out.contains("# custom for my LTE link"),
            "user comment dropped:\n{out}"
        );
        assert!(out.contains("1280"), "user value dropped:\n{out}");
    }

    #[test]
    fn missing_firewall_section_is_added() {
        let input = "private_key = \"\"\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(out.contains("[firewall]"), "[firewall] not added:\n{out}");
        assert!(
            out.contains("enable = true"),
            "firewall defaults missing:\n{out}"
        );
        assert!(out.contains("open_tcp"), "open_tcp missing:\n{out}");
    }

    #[test]
    fn user_value_is_not_overwritten() {
        let input = "if_mtu = 1280\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(out.contains("if_mtu = 1280"), "if_mtu rewritten:\n{out}");
        assert!(
            !out.contains("if_mtu = 65535"),
            "template default leaked over user value:\n{out}"
        );
    }

    #[test]
    fn empty_array_with_user_comment_is_preserved() {
        let input = "peers = []  # I'll add some later\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(
            out.contains("# I'll add some later"),
            "user array comment dropped:\n{out}"
        );
        assert!(out.contains("peers = []"), "peers rewritten:\n{out}");
    }

    #[test]
    fn unknown_user_keys_are_kept() {
        let input = "experimental_thing = \"x\"\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(
            out.contains("experimental_thing = \"x\""),
            "unknown key dropped:\n{out}"
        );
    }

    #[test]
    fn custom_node_info_table_passes_through() {
        let input = "[node_info]\nname = \"foo\"  # set by ansible\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(out.contains("[node_info]"));
        assert!(out.contains("name = \"foo\""));
        assert!(out.contains("# set by ansible"));
    }

    #[test]
    fn invalid_toml_returns_parse_user_error() {
        let bad = "this is = = not toml\n";
        let err = Config::normalize_config_text(bad).unwrap_err();
        match err {
            NormalizeError::ParseUser(_) => {}
            other => panic!("expected ParseUser, got {other:?}"),
        }
    }

    #[test]
    fn empty_input_yields_template_minus_private_key() {
        let out = Config::normalize_config_text("").unwrap();
        // Should have all the schema scaffolding…
        assert!(out.contains("[firewall]"));
        assert!(out.contains("if_name"));
        // …but no fresh keypair (genconf's job).
        assert!(
            out.contains("private_key = \"\""),
            "normalize must not mint a key:\n{out}"
        );
    }

    #[test]
    fn commented_out_key_is_not_readded() {
        let input = "private_key = \"\"\n# auto_update = \"7d\"\n# jumper = true\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert_eq!(out.matches("auto_update =").count(), 1, "auto_update duplicated:\n{out}");
        assert!(out.contains("# auto_update = \"7d\""));
        assert_eq!(out.matches("jumper =").count(), 1, "jumper duplicated:\n{out}");
        assert!(out.contains("# jumper = true"));
    }

    #[test]
    fn missing_key_inserted_near_template_neighbor() {
        let input = "private_key = \"\"\nauto_peers = true\n# custom\n[node_info]\n";
        let out = Config::normalize_config_text(input).unwrap();
        let peers_pos = out.find("auto_peers = true").unwrap();
        let count_pos = out.find("auto_peers_count =").unwrap();
        let upd_pos = out.find("auto_update =").unwrap();
        let node_pos = out.find("[node_info]").unwrap();
        assert!(peers_pos < count_pos && count_pos < upd_pos && upd_pos < node_pos, "bad order:\n{out}");
    }

    #[test]
    fn preserves_crlf_and_bom() {
        let input = "\u{feff}private_key = \"\"\r\nif_mtu = 1400\r\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(out.starts_with('\u{feff}'), "BOM lost");
        assert!(out.contains("\r\n"), "CRLF lost");
        let bare_lf = out.replace("\r\n", "").contains('\n');
        assert!(!bare_lf, "mixed LF found:\n{out:?}");
    }

    #[test]
    fn migrates_legacy_auto_peers_table() {
        let input = "private_key = \"abc\"\n\n[auto_peers]\nenabled = false\ncount = 5\ncache = \"/tmp/p.json\"\n";
        let (cfg, warnings) = Config::from_toml_lenient(input).unwrap();
        assert_eq!(cfg.private_key, "abc");
        assert!(!cfg.auto_peers);
        assert_eq!(cfg.auto_peers_count, 5);
        assert_eq!(cfg.auto_peers_cache, "/tmp/p.json");
        assert!(!warnings.is_empty());

        let normalized = Config::normalize_config_text(input).unwrap();
        let parsed: Config = toml::from_str(&normalized).unwrap();
        assert!(!parsed.auto_peers);
        assert_eq!(parsed.auto_peers_count, 5);
    }

    #[test]
    fn lenient_parse_skips_incompatible_field_and_keeps_key() {
        let input = "private_key = \"keepme\"\nif_mtu = \"not-a-number\"\nunknown_future = 123\n[firewall]\nenable = \"yes\"\nopen_tcp = [22, \"bad\", 443]\n";
        let (cfg, warnings) = Config::from_toml_lenient(input).unwrap();
        assert_eq!(cfg.private_key, "keepme");
        assert_eq!(cfg.if_mtu, 65535);
        assert!(cfg.firewall.enable);
        assert_eq!(cfg.firewall.open_tcp, vec![22, 443]);
        assert!(warnings.len() >= 3, "expected warnings, got: {:?}", warnings);
    }

    #[test]
    fn warns_on_misplaced_keys_under_node_info() {
        let input = "private_key = \"\"\n[node_info]\nnode_info_privacy = true\nallowed_public_keys = [\"aa\"]\n";
        let (cfg, warnings) = Config::from_toml_lenient(input).unwrap();
        assert!(!cfg.node_info_privacy);
        assert!(cfg.allowed_public_keys.is_empty());
        assert!(warnings.iter().any(|w| w.contains("node_info_privacy")));
        assert!(warnings.iter().any(|w| w.contains("allowed_public_keys")));
    }
}
