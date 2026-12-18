#[cfg(feature = "ckr")]
use std::collections::HashMap;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

/// Network interface category for multicast discovery filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MulticastInterfaceType {
    Ethernet,
    #[serde(alias = "wi-fi")]
    Wifi,
    Virtual,
    All,
}

/// Per-interface multicast discovery configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MulticastInterfaceConfig {
    /// Glob pattern (or list of patterns; `!` negates) to match network interface names.
    /// Accepts the legacy name `regex` for backwards compatibility
    /// (the value has always been interpreted as a glob, despite the old name).
    #[serde(
        default = "default_multicast_filter",
        alias = "regex",
        deserialize_with = "deserialize_string_or_vec",
        serialize_with = "serialize_string_or_vec"
    )]
    pub filter: Vec<String>,
    /// Interface types to allow (default: ["ethernet", "wifi"]).
    #[serde(default = "default_multicast_types")]
    pub types: Vec<MulticastInterfaceType>,
    /// Glob patterns to exclude specific interfaces.
    #[serde(default)]
    pub exclude: Vec<String>,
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

fn default_multicast_filter() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_multicast_types() -> Vec<MulticastInterfaceType> {
    vec![
        MulticastInterfaceType::Ethernet,
        MulticastInterfaceType::Wifi,
    ]
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StringOrVec;

    impl<'de> serde::de::Visitor<'de> for StringOrVec {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a string or a sequence of strings")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(vec![v.to_string()])
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(vec![v])
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(elem) = seq.next_element::<String>()? {
                out.push(elem);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(StringOrVec)
}

fn serialize_string_or_vec<S>(values: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if values.len() == 1 {
        serializer.serialize_str(&values[0])
    } else {
        values.serialize(serializer)
    }
}

fn default_true() -> bool {
    true
}

fn default_multicast_interfaces() -> Vec<MulticastInterfaceConfig> {
    vec![MulticastInterfaceConfig {
        filter: default_multicast_filter(),
        types: default_multicast_types(),
        exclude: Vec::new(),
        beacon: true,
        listen: true,
        port: 0,
        priority: 0,
        password: String::new(),
    }]
}

/// Yggdrasil node configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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

    /// TUN MTU (default 8192; noticeably better than 65535 on symmetric 100 Mbit/s links).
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

    /// Automatic public peer manager configuration.
    #[serde(default)]
    pub auto_peers: AutoPeersConfig,

    /// Built-in NAT traversal (yggdrasil-jumper) configuration.
    #[serde(default)]
    pub jumper: JumperConfig,

    /// Automatic binary self-update configuration.
    #[serde(default)]
    pub auto_update: AutoUpdateConfig,

    /// Decentralized PEX/Gossip and multi-hop relay shortcut configuration.
    #[serde(default)]
    pub pex: PexConfig,

    /// Traffic bandwidth limits (total, transit, local).
    #[serde(default)]
    pub bandwidth: BandwidthConfig,
}

/// Built-in P2P NAT traversal configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JumperConfig {
    /// Enable built-in NAT traversal for active sessions (default: true).
    #[serde(default = "default_true")]
    pub enable: bool,

    /// Enable compatibility with standalone `yggdrasil-jumper` v0.4 over UDP `listen_port` (default: true).
    #[serde(default = "default_true")]
    pub legacy_compat: bool,

    /// UDP port on the Yggdrasil TUN interface for legacy `yggdrasil-jumper` v0.4 signaling (default: 4701).
    #[serde(default = "default_jumper_listen_port")]
    pub listen_port: u16,

    /// STUN servers (host:port) used to discover external IP:port candidates.
    #[serde(default = "default_jumper_stun_servers")]
    pub stun_servers: Vec<String>,

    /// Allow IPv4 NAT traversal (default: true).
    #[serde(default = "default_true")]
    pub allow_ipv4: bool,

    /// Allow IPv6 NAT traversal (default: true).
    #[serde(default = "default_true")]
    pub allow_ipv6: bool,

    /// Optional whitelist of Yggdrasil IPv6 addresses or /64 subnets (empty = allow all).
    #[serde(default)]
    pub whitelist: Vec<String>,

    /// Only attempt direct peering with nodes advertising `jumper: true` in node_info (default: false).
    #[serde(default)]
    pub only_peers_advertising_jumper: bool,

    /// Skip traversal if a direct peering with the target node is already active (default: true).
    #[serde(default = "default_true")]
    pub avoid_redundant_peering: bool,

    /// Cooldown in seconds before retrying a failed traversal to the same node (default: 300).
    #[serde(default = "default_jumper_retry_cooldown")]
    pub retry_cooldown_secs: u64,

    /// Connection priority for direct P2P links (0-255, lower = preferred, default: 0).
    #[serde(default)]
    pub priority: u8,
}

fn default_jumper_listen_port() -> u16 {
    4701
}

fn default_jumper_retry_cooldown() -> u64 {
    300
}

fn default_jumper_stun_servers() -> Vec<String> {
    vec![
        "stun.sipnet.ru:3478".to_string(),
        "stun.comtube.ru:3478".to_string(),
        "stun.cloudflare.com:3478".to_string(),
        "stun.nextcloud.com:443".to_string(),
        "stun.sipgate.net:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
        "stun1.l.google.com:19302".to_string(),
        "stun.freeswitch.org:3478".to_string(),
        "stun.voip.blackberry.com:3478".to_string(),
    ]
}

impl Default for JumperConfig {
    fn default() -> Self {
        Self {
            enable: true,
            legacy_compat: true,
            listen_port: default_jumper_listen_port(),
            stun_servers: default_jumper_stun_servers(),
            allow_ipv4: true,
            allow_ipv6: true,
            whitelist: Vec::new(),
            only_peers_advertising_jumper: false,
            avoid_redundant_peering: true,
            retry_cooldown_secs: default_jumper_retry_cooldown(),
            priority: 0,
        }
    }
}

/// Automatic signed binary self-update configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutoUpdateConfig {
    /// Enable automatic background update checks (default: true).
    #[serde(default = "default_true")]
    pub enable: bool,

    /// Release channel: `"stable"` (default) or `"prerelease"`.
    #[serde(default = "default_auto_update_channel")]
    pub channel: String,

    /// How often to check for updates (e.g. `"168h"`, `"24h"`, `"5m"`; min 60s).
    #[serde(default = "default_auto_update_interval")]
    pub check_interval: String,

    /// Ordered list of base release URLs (GitHub Releases + mirrors).
    #[serde(default = "default_auto_update_sources")]
    pub sources: Vec<String>,

    /// Optional Ed25519 public key override (64 hex chars). Empty = built-in key.
    #[serde(default)]
    pub public_key: String,
}

fn default_auto_update_channel() -> String {
    "stable".to_string()
}

fn default_auto_update_interval() -> String {
    "168h".to_string()
}

fn default_auto_update_sources() -> Vec<String> {
    vec![
        "https://github.com/theurs/Yggdrasil-ng/releases".to_string(),
        "https://theurs.github.io/Yggdrasil-ng/releases".to_string(),
        "https://ygg-ng.dns.army/releases".to_string(),
    ]
}

impl Default for AutoUpdateConfig {
    fn default() -> Self {
        Self {
            enable: true,
            channel: default_auto_update_channel(),
            check_interval: default_auto_update_interval(),
            sources: default_auto_update_sources(),
            public_key: String::new(),
        }
    }
}

/// Controls whether this node advertises its public endpoints in PEX gossip.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AdvertiseMode {
    #[default]
    Off,
    On,
    Auto,
}

impl Serialize for AdvertiseMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            AdvertiseMode::Off => serializer.serialize_bool(false),
            AdvertiseMode::On => serializer.serialize_bool(true),
            AdvertiseMode::Auto => serializer.serialize_str("auto"),
        }
    }
}

impl<'de> Deserialize<'de> for AdvertiseMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AdvertiseMode;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("boolean or 'auto'")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v { AdvertiseMode::On } else { AdvertiseMode::Off })
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v.trim().to_ascii_lowercase().as_str() {
                    "false" | "off" | "no" | "0" => Ok(AdvertiseMode::Off),
                    "true" | "on" | "yes" | "1" => Ok(AdvertiseMode::On),
                    "auto" => Ok(AdvertiseMode::Auto),
                    other => Err(E::custom(format!("invalid pex.advertise '{}'", other))),
                }
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Decentralized PEX/Gossip and multi-hop relay shortcut configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PexConfig {
    /// Enable PEX gossip, relay stability scoring, and multi-hop shortcuts (default: true).
    #[serde(default = "default_true")]
    pub enable: bool,

    /// Advertise own public listen endpoints: `false` (default), `true`, or `"auto"`.
    #[serde(default)]
    pub advertise: AdvertiseMode,

    /// Optional explicit external URIs to advertise (e.g. ["quic://host:7776"]).
    #[serde(default)]
    pub public_endpoints: Vec<String>,

    /// Allow multi-hop shortcut transit through this node (default: true).
    #[serde(default = "default_true")]
    pub allow_relay_transit: bool,

    /// Restrict multi-hop shortcut transit only to peers in `peers` / `allowed_public_keys`.
    #[serde(default)]
    pub relay_transit_peers_only: bool,

    /// Maximum intermediate relay hops for shortcut paths (1..=3, default: 3).
    #[serde(default = "default_pex_max_hops")]
    pub max_hops: usize,

    /// Optional path for persistent PEX relay cache (empty = auto).
    #[serde(default)]
    pub cache_file: String,
}

fn default_pex_max_hops() -> usize {
    3
}

impl Default for PexConfig {
    fn default() -> Self {
        Self {
            enable: true,
            advertise: AdvertiseMode::Off,
            public_endpoints: Vec::new(),
            allow_relay_transit: true,
            relay_transit_peers_only: false,
            max_hops: default_pex_max_hops(),
            cache_file: String::new(),
        }
    }
}

/// Traffic bandwidth limits in Mbit/s (`0` = unlimited).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BandwidthConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Total node traffic limit in Mbit/s (0 = unlimited).
    #[serde(default)]
    pub total_mbps: f64,
    /// Foreign transit / relay traffic limit in Mbit/s (0 = unlimited).
    #[serde(default)]
    pub transit_mbps: f64,
    /// Node's own internal/local traffic limit in Mbit/s (0 = unlimited).
    #[serde(default)]
    pub local_mbps: f64,
}

impl Default for BandwidthConfig {
    fn default() -> Self {
        Self {
            enable: true,
            total_mbps: 0.0,
            transit_mbps: 0.0,
            local_mbps: 0.0,
        }
    }
}

impl BandwidthConfig {
    pub fn to_ironwood(&self) -> ironwood::BandwidthConfig {
        let conv = |mbps: f64| -> u64 {
            if !self.enable || !mbps.is_finite() || mbps <= 0.0 {
                0
            } else {
                (mbps * 125_000.0).round().max(1.0) as u64
            }
        };
        ironwood::BandwidthConfig {
            total_bps: conv(self.total_mbps),
            transit_bps: conv(self.transit_mbps),
            local_bps: conv(self.local_mbps),
        }
    }
}

/// Configuration for automatic public peer discovery and health management.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutoPeersConfig {
    /// Enable automatic public peer management (default: true).
    #[serde(default = "default_true")]
    pub enable: bool,

    /// Minimum number of healthy global peers to maintain (default: 3).
    #[serde(default = "default_target_peers")]
    pub target_peers: usize,

    /// Allowed URI schemes in priority order (default: tls, quic, tcp, ws, wss).
    #[serde(default = "default_auto_peer_schemes")]
    pub schemes: Vec<String>,

    /// HTTP/HTTPS peer list URLs (HTML, JSON, or plain text).
    #[serde(default = "default_auto_peer_sources")]
    pub sources: Vec<String>,

    /// Optional explicit path for the persistent peer cache file.
    /// Empty = auto (next to --logto, else next to --config, else system temp).
    #[serde(default)]
    pub cache_file: String,

    /// Cooldown in seconds for flapping/dead manual `peers` (default: 600; 0 = disable).
    #[serde(default = "default_manual_cooldown_secs")]
    pub manual_cooldown_secs: u64,
}

fn default_target_peers() -> usize {
    3
}

fn default_auto_peer_schemes() -> Vec<String> {
    vec![
        "tls".to_string(),
        "quic".to_string(),
        "tcp".to_string(),
        "ws".to_string(),
        "wss".to_string(),
    ]
}

fn default_auto_peer_sources() -> Vec<String> {
    vec!["https://publicpeers.neilalexander.dev/".to_string()]
}

fn default_manual_cooldown_secs() -> u64 {
    600
}

impl Default for AutoPeersConfig {
    fn default() -> Self {
        Self {
            enable: true,
            target_peers: default_target_peers(),
            schemes: default_auto_peer_schemes(),
            sources: default_auto_peer_sources(),
            cache_file: String::new(),
            manual_cooldown_secs: default_manual_cooldown_secs(),
        }
    }
}

/// Built-in stateful firewall configuration. Default-on; when enabled,
/// inbound mesh traffic is dropped unless it matches an outbound flow
/// (stateful return), comes from `open_all_for`, or hits an open port.
/// Outbound is always allowed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// Master switch. Default: true. False disables filtering.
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
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    8192
}

fn default_node_info() -> toml::Value {
    toml::Value::Table(toml::map::Map::new())
}

impl Default for Config {
    fn default() -> Self {
        Self {
            private_key: String::new(),
            peers: Vec::new(),
            listen: vec!["tcp://[::]:0".to_string()],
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
            auto_peers: AutoPeersConfig::default(),
            jumper: JumperConfig::default(),
            auto_update: AutoUpdateConfig::default(),
            pex: PexConfig::default(),
            bandwidth: BandwidthConfig::default(),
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
    /// (with their template comments), and return the merged document.
    /// Preserves user values, formatting, comments, and unknown keys.
    pub fn normalize_config_text(user_toml: &str) -> Result<String, NormalizeError> {
        use toml_edit::DocumentMut;

        let cleaned = repair_stuck_config_lines(user_toml);
        let mut user_doc: DocumentMut = cleaned.parse().map_err(NormalizeError::ParseUser)?;
        // Strip the {{PRIVATE_KEY}} placeholder so absent user keys stay empty
        // (genconf is the path that mints keys; normalize must be deterministic).
        let template_text = CONFIG_TEMPLATE.replace("{{PRIVATE_KEY}}", "");
        let template_doc: DocumentMut =
            template_text.parse().map_err(NormalizeError::ParseTemplate)?;

        merge_missing(user_doc.as_table_mut(), template_doc.as_table());
        ensure_table_blank_lines(user_doc.as_table_mut());
        Ok(user_doc.to_string())
    }

    /// Parse JSON config, validate it, and apply it onto `existing_toml`
    /// (preserving comments and formatting on unchanged keys).
    pub fn apply_json_to_toml(existing_toml: &str, json_str: &str) -> Result<String, String> {
        let new_cfg: Config =
            serde_json::from_str(json_str).map_err(|e| format!("invalid JSON config: {}", e))?;

        let existing_cfg = if existing_toml.trim().is_empty() {
            None
        } else {
            toml::from_str::<Config>(existing_toml).ok()
        };

        let self_key = if !new_cfg.private_key.is_empty() {
            new_cfg
                .signing_key()
                .map_err(|e| format!("invalid private_key: {}", e))?
                .verifying_key()
                .to_bytes()
        } else if let Some(ref old) = existing_cfg {
            old.signing_key()
                .map(|k| k.verifying_key().to_bytes())
                .unwrap_or([0u8; 32])
        } else {
            [0u8; 32]
        };

        new_cfg.validate(&self_key)?;

        let new_toml_val =
            toml::Value::try_from(&new_cfg).map_err(|e| format!("TOML encode error: {}", e))?;
        let new_table = new_toml_val
            .as_table()
            .ok_or_else(|| "internal: expected TOML table".to_string())?;

        let base_text = if existing_toml.trim().is_empty() {
            CONFIG_TEMPLATE.replace("{{PRIVATE_KEY}}", "")
        } else {
            existing_toml.to_string()
        };
        let mut doc: toml_edit::DocumentMut = base_text
            .parse()
            .map_err(|e| format!("invalid existing TOML: {}", e))?;

        sync_toml_table(doc.as_table_mut(), new_table);
        Ok(doc.to_string())
    }
}

fn sync_toml_table(target: &mut toml_edit::Table, source: &toml::map::Map<String, toml::Value>) {
    target.retain(|k, _| source.contains_key(k));

    for (key, val) in source {
        // `insert` replaces the item (and its key) with fresh default decor, which
        // would drop leading comments. Save and restore the existing key decor.
        let saved_decor = target.key(key).map(|k| k.leaf_decor().clone());
        match val {
            toml::Value::Table(sub) => {
                let needs_new = !matches!(target.get(key), Some(toml_edit::Item::Table(_)));
                if needs_new {
                    target.insert(key, toml_edit::Item::Table(toml_edit::Table::new()));
                }
                if let Some(toml_edit::Item::Table(tbl)) = target.get_mut(key) {
                    sync_toml_table(tbl, sub);
                }
            }
            toml::Value::Array(arr) if !arr.is_empty() && arr.iter().all(|v| v.is_table()) => {
                let mut aot = toml_edit::ArrayOfTables::new();
                for elem in arr {
                    if let Some(src_tbl) = elem.as_table() {
                        let mut t = toml_edit::Table::new();
                        sync_toml_table(&mut t, src_tbl);
                        aot.push(t);
                    }
                }
                target.insert(key, toml_edit::Item::ArrayOfTables(aot));
            }
            _ => {
                target.insert(key, toml_edit::Item::Value(toml_value_to_edit(val)));
            }
        }
        if let Some(decor) = saved_decor {
            if let Some(mut k) = target.key_mut(key) {
                *k.leaf_decor_mut() = decor;
            }
        }
    }
}

fn toml_value_to_edit(val: &toml::Value) -> toml_edit::Value {
    match val {
        toml::Value::String(s) => toml_edit::Value::from(s.as_str()),
        toml::Value::Integer(i) => toml_edit::Value::from(*i),
        toml::Value::Float(f) => toml_edit::Value::from(*f),
        toml::Value::Boolean(b) => toml_edit::Value::from(*b),
        toml::Value::Datetime(dt) => dt
            .to_string()
            .parse::<toml_edit::Datetime>()
            .map(toml_edit::Value::from)
            .unwrap_or_else(|_| toml_edit::Value::from(dt.to_string())),
        toml::Value::Array(arr) => {
            let mut out = toml_edit::Array::new();
            for item in arr {
                out.push(toml_value_to_edit(item));
            }
            toml_edit::Value::Array(out)
        }
        toml::Value::Table(tbl) => {
            let mut out = toml_edit::InlineTable::new();
            for (k, v) in tbl {
                out.insert(k, toml_value_to_edit(v));
            }
            toml_edit::Value::InlineTable(out)
        }
    }
}

/// Errors returned by [`Config::normalize_config_text`].
#[derive(Debug, thiserror::Error)]
pub enum NormalizeError {
    #[error("invalid input TOML: {0}")]
    ParseUser(toml_edit::TomlError),
    #[error("internal: template TOML is invalid: {0}")]
    ParseTemplate(toml_edit::TomlError),
}

/// Walk `from` in declaration order; for each key absent from `into`, splice
/// in a clone of the template entry (with its leading comment decor). For
/// keys present on both sides as tables, recurse. Never overwrite the user's
/// values, never delete unknown keys.
fn clear_table_positions(item: &mut toml_edit::Item) {
    match item {
        toml_edit::Item::Table(tbl) => {
            tbl.set_position(None);
            for (_, v) in tbl.iter_mut() {
                clear_table_positions(v);
            }
        }
        toml_edit::Item::ArrayOfTables(aot) => {
            for tbl in aot.iter_mut() {
                tbl.set_position(None);
                for (_, v) in tbl.iter_mut() {
                    clear_table_positions(v);
                }
            }
        }
        _ => {}
    }
}

fn merge_missing(into: &mut toml_edit::Table, from: &toml_edit::Table) {
    for (key, template_item) in from.iter() {
        match into.get_mut(key) {
            None => {
                let had_entries = !into.is_empty();
                let mut item = template_item.clone();
                clear_table_positions(&mut item);
                if had_entries {
                    if let Some(tbl) = item.as_table_mut() {
                        ensure_leading_blank_line(tbl.decor_mut());
                    }
                }
                into.insert(key, item);
                // Preserve the template's leading comment decor on the key.
                if let Some(template_key) = from.key(key) {
                    if let Some(mut user_key) = into.key_mut(key) {
                        *user_key.leaf_decor_mut() = template_key.leaf_decor().clone();
                    }
                }
            }
            Some(user_item) => {
                if let (Some(user_tbl), Some(template_tbl)) =
                    (user_item.as_table_mut(), template_item.as_table())
                {
                    merge_missing(user_tbl, template_tbl);
                }
                // Arrays-of-tables and scalars: leave the user's choice alone.
            }
        }
    }
}

/// Remove misplaced commented template lines left behind by older templates
/// (e.g. `# cache_file = ""` glued after `[jumper] priority = 0` or `# public_key = ""`
/// glued before `[pex]`). Properly placed lines inside `[pex]` / `[auto_update]` are kept.
fn repair_stuck_config_lines(input: &str) -> String {
    let lines: Vec<&str> = input.split_inclusive('\n').collect();
    if lines.is_empty() {
        return String::new();
    }

    let next_nonempty_starts_with = |start: usize, prefix: &str| -> bool {
        lines[start..]
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.is_empty())
            .is_some_and(|l| l.starts_with(prefix))
    };

    let mut out = String::with_capacity(input.len());
    let mut skipped_prev = false;

    for (i, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let misplaced_cache = trimmed.starts_with("# cache_file = \"\"")
            && trimmed.contains("empty = auto (next to auto_peers cache)")
            && !next_nonempty_starts_with(i + 1, "max_hops");
        let misplaced_pubkey = trimmed.starts_with("# public_key = \"\"")
            && trimmed.contains("optional Ed25519 key override (64 hex chars)")
            && !next_nonempty_starts_with(i + 1, "sources");

        if misplaced_cache || misplaced_pubkey {
            skipped_prev = true;
            continue;
        }

        if skipped_prev
            && trimmed.is_empty()
            && (out.ends_with("\n\n") || out.ends_with("\r\n\r\n"))
        {
            skipped_prev = false;
            continue;
        }
        skipped_prev = false;
        out.push_str(line);
    }

    out
}

fn ensure_leading_blank_line(decor: &mut toml_edit::Decor) {
    let prefix = decor.prefix().and_then(|s| s.as_str()).unwrap_or("");
    if !prefix.starts_with('\n') && !prefix.starts_with("\r\n") {
        decor.set_prefix(format!("\n{prefix}"));
    }
}

/// Ensure every top-level section after the first serialized entry has a leading blank line.
fn ensure_table_blank_lines(table: &mut toml_edit::Table) {
    let has_root_values = table.iter().any(|(_, v)| v.is_value());
    let keys: Vec<String> = table.iter().map(|(k, _)| k.to_string()).collect();
    let mut need_blank_line = has_root_values;
    for key in keys {
        match table.get_mut(&key) {
            Some(toml_edit::Item::Table(tbl)) => {
                if need_blank_line {
                    ensure_leading_blank_line(tbl.decor_mut());
                }
                need_blank_line = true;
            }
            Some(toml_edit::Item::ArrayOfTables(aot)) => {
                if need_blank_line {
                    if let Some(first) = aot.get_mut(0) {
                        ensure_leading_blank_line(first.decor_mut());
                    }
                }
                need_blank_line = true;
            }
            _ => {}
        }
    }
}

#[cfg(feature = "ckr")]
fn validate_ipv4_cidr(cidr: &str) -> Result<(), String> {
    let parts: Vec<&str> = cidr.split('/').collect();
    let (addr_str, prefix_str) = match parts.as_slice() {
        [a] => (*a, "32"),
        [a, p] => (*a, *p),
        _ => return Err(format!("invalid IPv4 CIDR '{}': expected addr or addr/prefix", cidr)),
    };
    addr_str
        .parse::<std::net::Ipv4Addr>()
        .map_err(|e| format!("invalid IPv4 address '{}': {}", addr_str, e))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| format!("invalid prefix length '{}': {}", prefix_str, e))?;
    if prefix > 32 {
        return Err(format!("IPv4 prefix length {} exceeds 32", prefix));
    }
    Ok(())
}

#[cfg(feature = "ckr")]
fn validate_ipv6_cidr(cidr: &str) -> Result<(), String> {
    let parts: Vec<&str> = cidr.split('/').collect();
    let (addr_str, prefix_str) = match parts.as_slice() {
        [a] => (*a, "128"),
        [a, p] => (*a, *p),
        _ => return Err(format!("invalid IPv6 CIDR '{}': expected addr or addr/prefix", cidr)),
    };
    addr_str
        .parse::<std::net::Ipv6Addr>()
        .map_err(|e| format!("invalid IPv6 address '{}': {}", addr_str, e))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| format!("invalid prefix length '{}': {}", prefix_str, e))?;
    if prefix > 128 {
        return Err(format!("IPv6 prefix length {} exceeds 128", prefix));
    }
    Ok(())
}

impl Config {
    /// Validate configuration semantics before applying (e.g. on hot-reload).
    pub fn validate(&self, self_key: &[u8; 32]) -> Result<(), String> {
        #[cfg(not(feature = "ckr"))]
        let _ = self_key; // only used by the CKR ip_addresses check below
        if !self.private_key.is_empty() {
            self.signing_key()
                .map_err(|e| format!("invalid private_key: {}", e))?;
        }

        for (i, hex_key) in self.allowed_public_keys.iter().enumerate() {
            let bytes = hex::decode(hex_key).map_err(|e| {
                format!("allowed_public_keys[{}] invalid hex '{}': {}", i, hex_key, e)
            })?;
            if bytes.len() != 32 {
                return Err(format!(
                    "allowed_public_keys[{}] must be 32 bytes (64 hex chars), got {}",
                    i,
                    bytes.len()
                ));
            }
            let arr: [u8; 32] = bytes.try_into().unwrap();
            if !ironwood::is_public_key_valid(&arr) {
                return Err(format!(
                    "allowed_public_keys[{}] is not a valid Ed25519 public key",
                    i
                ));
            }
        }

        for uri in &self.peers {
            crate::links::validate_peer_uri(uri)
                .map_err(|e| format!("invalid peer '{}': {}", uri, e))?;
        }

        for addr in &self.listen {
            crate::links::validate_listen_uri(addr)
                .map_err(|e| format!("invalid listen '{}': {}", addr, e))?;
        }

        if !self.admin_listen.is_empty() && self.admin_listen != "none" {
            let addr = self.admin_listen.strip_prefix("tcp://").ok_or_else(|| {
                format!(
                    "admin_listen must start with tcp://, got: {}",
                    self.admin_listen
                )
            })?;
            if addr.is_empty() {
                return Err("admin_listen has empty address".to_string());
            }
        }

        if self.firewall.enable {
            crate::firewall::Firewall::new(&self.firewall)?;
        }

        for scheme in &self.auto_peers.schemes {
            if !matches!(scheme.as_str(), "tcp" | "tls" | "quic" | "ws" | "wss") {
                return Err(format!("auto_peers: unsupported scheme '{}'", scheme));
            }
        }
        for src in &self.auto_peers.sources {
            let parsed = url::Url::parse(src)
                .map_err(|e| format!("auto_peers: invalid source URL '{}': {}", src, e))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(format!(
                    "auto_peers: source URL '{}' must be http:// or https:// with a host",
                    src
                ));
            }
        }

        if self.jumper.enable {
            if !self.jumper.allow_ipv4 && !self.jumper.allow_ipv6 {
                return Err("jumper: allow_ipv4 and allow_ipv6 cannot both be false".to_string());
            }
            if self.jumper.legacy_compat && self.jumper.listen_port == 0 {
                return Err("jumper: listen_port must be non-zero when legacy_compat is enabled".to_string());
            }
            for srv in &self.jumper.stun_servers {
                let Some((host, port_str)) = srv.rsplit_once(':') else {
                    return Err(format!("jumper: STUN server '{}' must be host:port", srv));
                };
                if host.is_empty() || port_str.parse::<u16>().is_err() {
                    return Err(format!("jumper: invalid STUN server '{}'", srv));
                }
            }
            for entry in &self.jumper.whitelist {
                if entry.parse::<std::net::Ipv6Addr>().is_err()
                    && entry.parse::<ipnet::Ipv6Net>().is_err()
                {
                    return Err(format!(
                        "jumper: whitelist entry '{}' must be an IPv6 address or CIDR",
                        entry
                    ));
                }
            }
        }

        if !matches!(self.auto_update.channel.as_str(), "stable" | "prerelease") {
            return Err(format!(
                "auto_update: channel must be 'stable' or 'prerelease', got '{}'",
                self.auto_update.channel
            ));
        }
        crate::auto_update::parse_update_interval(&self.auto_update.check_interval)?;
        for src in &self.auto_update.sources {
            let parsed = url::Url::parse(src)
                .map_err(|e| format!("auto_update: invalid source URL '{}': {}", src, e))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(format!(
                    "auto_update: source URL '{}' must be http:// or https:// with a host",
                    src
                ));
            }
        }
        if !self.auto_update.public_key.trim().is_empty() {
            let bytes = hex::decode(self.auto_update.public_key.trim())
                .map_err(|e| format!("auto_update: invalid public_key hex: {}", e))?;
            if bytes.len() != 32 {
                return Err("auto_update: public_key must be 32 bytes (64 hex chars)".to_string());
            }
            let arr: [u8; 32] = bytes.try_into().unwrap();
            if !ironwood::is_public_key_valid(&arr) {
                return Err("auto_update: public_key is not a valid Ed25519 key".to_string());
            }
        }

        if !(1..=3).contains(&self.pex.max_hops) {
            return Err(format!(
                "pex: max_hops must be between 1 and 3, got {}",
                self.pex.max_hops
            ));
        }
        for ep in &self.pex.public_endpoints {
            crate::links::validate_peer_uri(ep)
                .map_err(|e| format!("pex: invalid public_endpoints URI '{}': {}", ep, e))?;
        }
        for (name, val) in [
            ("total_mbps", self.bandwidth.total_mbps),
            ("transit_mbps", self.bandwidth.transit_mbps),
            ("local_mbps", self.bandwidth.local_mbps),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(format!("bandwidth: {} must be >= 0", name));
            }
        }

        #[cfg(feature = "ckr")]
        if self.tunnel_routing.enable {
            let effective_key = if !self.private_key.is_empty() {
                self.signing_key()?.verifying_key().to_bytes()
            } else {
                *self_key
            };
            crate::ckr::CryptoKey::new(&self.tunnel_routing, &effective_key)?;

            if !self.tunnel_routing.ipv4_address.is_empty()
                && self.tunnel_routing.ip_addresses.iter().all(|s| s.is_empty())
            {
                validate_ipv4_cidr(&self.tunnel_routing.ipv4_address)?;
            }
            for cidr in &self.tunnel_routing.ip_addresses {
                if cidr.is_empty() {
                    continue;
                }
                if cidr.contains(':') {
                    validate_ipv6_cidr(cidr)?;
                } else {
                    validate_ipv4_cidr(cidr)?;
                }
            }
        }

        Ok(())
    }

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

    /// Get node info as JSON string (for protocol responses).
    /// Automatically adds build info if node_info_privacy is false.
    pub fn node_info_json(&self) -> String {
        // Start with user-provided config
        let mut json_value = toml_to_json(&self.node_info);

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
        if !self.node_info_privacy {
            map.insert("buildname".to_string(), serde_json::Value::String(env!("CARGO_PKG_NAME").to_string()));
            map.insert("buildversion".to_string(), serde_json::Value::String(env!("CARGO_PKG_VERSION").to_string()));
            map.insert("buildplatform".to_string(), serde_json::Value::String(std::env::consts::OS.to_string()));
            map.insert("buildarch".to_string(), serde_json::Value::String(std::env::consts::ARCH.to_string()));
            #[cfg(feature = "jumper")]
            if self.jumper.enable && !map.contains_key("jumper") {
                map.insert("jumper".to_string(), serde_json::Value::Bool(true));
            }
            if self.pex.enable && !map.contains_key("pex") {
                map.insert("pex".to_string(), serde_json::Value::Bool(true));
            }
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
        assert!(out.contains("open_tcp = []"), "open_tcp missing:\n{out}");
        assert!(out.contains("open_udp = []"), "open_udp missing:\n{out}");
        assert!(
            out.contains("allow_icmp_echo = true"),
            "allow_icmp_echo missing:\n{out}"
        );
    }

    #[test]
    fn firewall_defaults_enabled_with_closed_ports() {
        let cfg = Config::default();
        assert!(cfg.firewall.enable);
        assert!(cfg.firewall.open_tcp.is_empty());
        assert!(cfg.firewall.open_udp.is_empty());
        assert!(cfg.firewall.allow_icmp_echo);

        let parsed: Config = toml::from_str("").unwrap();
        assert!(parsed.firewall.enable);
        assert!(parsed.firewall.open_tcp.is_empty());
        assert!(parsed.firewall.open_udp.is_empty());
        assert!(parsed.firewall.allow_icmp_echo);
    }

    #[test]
    fn user_value_is_not_overwritten() {
        let input = "if_mtu = 1280\n";
        let out = Config::normalize_config_text(input).unwrap();
        assert!(out.contains("if_mtu = 1280"), "if_mtu rewritten:\n{out}");
        assert!(
            !out.contains("if_mtu = 8192"),
            "template default leaked over user value:\n{out}"
        );

        let def = Config::default();
        assert_eq!(def.if_mtu, 8192);
        let parsed: Config = toml::from_str("").unwrap();
        assert_eq!(parsed.if_mtu, 8192);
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
    fn auto_update_defaults_and_validation() {
        let cfg = Config::default();
        assert!(cfg.auto_update.enable);
        assert_eq!(cfg.auto_update.channel, "stable");
        assert_eq!(cfg.auto_update.check_interval, "168h");
        assert!(cfg
            .auto_update
            .sources
            .iter()
            .any(|s| s.contains("ygg-ng.dns.army")));

        let self_key = [0u8; 32];
        let mut bad_chan = cfg.clone();
        bad_chan.auto_update.channel = "nightly".to_string();
        assert!(bad_chan.validate(&self_key).is_err());

        let mut bad_int = cfg.clone();
        bad_int.auto_update.check_interval = "10s".to_string();
        assert!(bad_int.validate(&self_key).is_err());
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
    fn apply_json_to_toml_preserves_comments_and_validates() {
        let base = Config::generate_config_text();
        let mut cfg: Config = toml::from_str(&base).unwrap();
        cfg.if_name = "ygg".to_string();
        cfg.firewall.open_tcp = vec![22, 80];
        let json = serde_json::to_string(&cfg).unwrap();

        let updated = Config::apply_json_to_toml(&base, &json).unwrap();
        assert!(updated.contains("# Your private key."));
        assert!(updated.contains("if_name = \"ygg\""));
        let reparsed: Config = toml::from_str(&updated).unwrap();
        assert_eq!(reparsed.if_name, "ygg");
        assert_eq!(reparsed.firewall.open_tcp, vec![22, 80]);

        // Invalid peer URI must be rejected.
        cfg.peers = vec!["ftp://bad:21".to_string()];
        let bad_json = serde_json::to_string(&cfg).unwrap();
        assert!(Config::apply_json_to_toml(&base, &bad_json).is_err());
    }

    #[test]
    fn validate_accepts_generated_config_and_rejects_bad_fields() {
        let cfg = Config::generate();
        let self_key = cfg.signing_key().unwrap().verifying_key().to_bytes();
        assert!(cfg.validate(&self_key).is_ok());

        let mut bad_fw = cfg.clone();
        bad_fw.firewall.open_all_for = vec!["not-a-cidr".to_string()];
        assert!(bad_fw.validate(&self_key).is_err());

        let mut bad_peer = cfg.clone();
        bad_peer.peers = vec!["ftp://example.com:21".to_string()];
        assert!(bad_peer.validate(&self_key).is_err());

        let mut bad_allowed = cfg.clone();
        bad_allowed.allowed_public_keys = vec!["deadbeef".to_string()];
        assert!(bad_allowed.validate(&self_key).is_err());
    }

    #[test]
    fn multicast_config_parses_legacy_and_new_syntax() {
        // Legacy single-string filter & legacy `regex` alias without types/exclude
        let legacy: Config = toml::from_str(
            r#"
            [[multicast_interfaces]]
            regex = "eth*"
            beacon = true
            listen = false
            "#,
        )
        .unwrap();
        assert_eq!(legacy.multicast_interfaces[0].filter, vec!["eth*"]);
        assert_eq!(
            legacy.multicast_interfaces[0].types,
            vec![MulticastInterfaceType::Ethernet, MulticastInterfaceType::Wifi]
        );
        assert!(legacy.multicast_interfaces[0].exclude.is_empty());

        // New array filter + types + exclude
        let modern: Config = toml::from_str(
            r#"
            [[multicast_interfaces]]
            filter = ["*", "!*VMware*"]
            types = ["ethernet"]
            exclude = ["docker*"]
            "#,
        )
        .unwrap();
        assert_eq!(
            modern.multicast_interfaces[0].filter,
            vec!["*", "!*VMware*"]
        );
        assert_eq!(
            modern.multicast_interfaces[0].types,
            vec![MulticastInterfaceType::Ethernet]
        );
        assert_eq!(modern.multicast_interfaces[0].exclude, vec!["docker*"]);

        // Invalid interface type must be rejected
        let bad: Result<Config, _> = toml::from_str(
            r#"
            [[multicast_interfaces]]
            types = ["bluetooth"]
            "#,
        );
        assert!(bad.is_err());
    }

    #[test]
    fn auto_peers_defaults_and_validation() {
        let cfg = Config::default();
        assert!(cfg.auto_peers.enable);
        assert_eq!(cfg.auto_peers.target_peers, 3);
        assert!(!cfg.auto_peers.sources.is_empty());

        let self_key = [0u8; 32];
        let mut bad_scheme = cfg.clone();
        bad_scheme.auto_peers.schemes = vec!["ftp".to_string()];
        assert!(bad_scheme.validate(&self_key).is_err());

        let mut bad_url = cfg.clone();
        bad_url.auto_peers.sources = vec!["not-a-url".to_string()];
        assert!(bad_url.validate(&self_key).is_err());
    }

    #[test]
    fn jumper_defaults_and_validation() {
        let cfg = Config::default();
        assert!(cfg.jumper.enable);
        assert!(cfg.jumper.legacy_compat);
        assert_eq!(cfg.jumper.listen_port, 4701);
        assert!(cfg.jumper.stun_servers.len() >= 5);

        let self_key = [0u8; 32];
        let mut bad_stun = cfg.clone();
        bad_stun.jumper.stun_servers = vec!["no-port".to_string()];
        assert!(bad_stun.validate(&self_key).is_err());

        let mut bad_wl = cfg.clone();
        bad_wl.jumper.whitelist = vec!["not-ip".to_string()];
        assert!(bad_wl.validate(&self_key).is_err());

        let mut ok_wl = cfg.clone();
        ok_wl.jumper.whitelist = vec!["200::1".to_string(), "300:abcd::/64".to_string()];
        assert!(ok_wl.validate(&self_key).is_ok());
    }

    #[test]
    fn pex_and_bandwidth_defaults_and_validation() {
        let cfg = Config::default();
        assert!(cfg.pex.enable);
        assert_eq!(cfg.pex.advertise, AdvertiseMode::Off);
        assert_eq!(cfg.pex.max_hops, 3);
        assert_eq!(cfg.bandwidth.total_mbps, 0.0);

        let parsed_auto: Config = toml::from_str("[pex]\nadvertise = \"auto\"\n").unwrap();
        assert_eq!(parsed_auto.pex.advertise, AdvertiseMode::Auto);
        let parsed_true: Config = toml::from_str("[pex]\nadvertise = true\n").unwrap();
        assert_eq!(parsed_true.pex.advertise, AdvertiseMode::On);

        let self_key = [0u8; 32];
        let mut bad_hops = cfg.clone();
        bad_hops.pex.max_hops = 5;
        assert!(bad_hops.validate(&self_key).is_err());

        let mut bad_bw = cfg.clone();
        bad_bw.bandwidth.total_mbps = -1.0;
        assert!(bad_bw.validate(&self_key).is_err());

        let bw = BandwidthConfig {
            enable: true,
            total_mbps: 10.0,
            transit_mbps: 2.0,
            local_mbps: 8.0,
        };
        let iw = bw.to_ironwood();
        assert_eq!(iw.total_bps, 1_250_000);
        assert_eq!(iw.transit_bps, 250_000);
        assert_eq!(iw.local_bps, 1_000_000);
    }

    #[test]
    fn normalize_keeps_commented_keys_inside_own_sections_with_blank_line_gap() {
        let user = "[jumper]\npriority = 0\n";
        let out = Config::normalize_config_text(user).unwrap();
        let norm = out.replace("\r\n", "\n");
        assert!(!norm.contains("priority = 0\n# cache_file"));
        assert!(norm.contains("retry_cooldown_secs = 300\n\n"));
        let pex_pos = norm.find("[pex]").unwrap();
        let cache_pos = norm.find("# empty = auto (next to auto_peers cache)").unwrap();
        let bw_pos = norm.find("[bandwidth]").unwrap();
        assert!(cache_pos > pex_pos && cache_pos < bw_pos);
    }

    #[test]
    fn normalize_repairs_previously_glued_template_comments() {
        let broken = concat!(
            "private_key = \"\"\n\n",
            "[node_info]\n\n",
            "[jumper]\n",
            "enable = true\n",
            "legacy_compat = true\n",
            "listen_port = 4701\n",
            "allow_ipv4 = true\n",
            "allow_ipv6 = true\n",
            "stun_servers = []\n",
            "only_peers_advertising_jumper = false\n",
            "avoid_redundant_peering = true\n",
            "retry_cooldown_secs = 300\n",
            "priority = 0\n",
            "# cache_file = \"\"                # empty = auto (next to auto_peers cache)\n",
            "# Bandwidth shaping/policing limits in Mbit/s (0 = unlimited).\n",
            "[bandwidth]\n",
            "enable = true\n",
        );
        let fixed = Config::normalize_config_text(broken).unwrap();
        let fixed_lf = fixed.replace("\r\n", "\n");
        assert!(!fixed_lf.contains("priority = 0\n# cache_file"));
        assert!(
            fixed_lf.contains("priority = 0\n\n# Bandwidth"),
            "ACTUAL fixed_lf:\n{fixed_lf}"
        );
        assert_eq!(Config::normalize_config_text(&fixed).unwrap(), fixed);
    }
}
