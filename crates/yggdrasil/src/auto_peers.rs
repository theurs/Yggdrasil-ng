//! Automatic discovery, ranking, health monitoring, and persistence of public peers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::Config;
use crate::core::Core;
use crate::links::validate_link_uri;

const DEFAULT_PEERS_TXT: &str = include_str!("default_peers.txt");

const TICK_INTERVAL: Duration = Duration::from_secs(15);
const STARTUP_DELAY: Duration = Duration::from_secs(5);
const WALL_JUMP_THRESHOLD: Duration = Duration::from_secs(30);
const WAKE_GRACE_PERIOD: Duration = Duration::from_secs(45);
const OFFLINE_DROP_WINDOW: Duration = Duration::from_secs(45);

const DEAD_TIMEOUT: Duration = Duration::from_secs(90);
const FLAP_WINDOW: Duration = Duration::from_secs(15 * 60);
const FLAP_THRESHOLD: usize = 3;
const STABLE_RESET_UPTIME: Duration = Duration::from_secs(3600);
const MANUAL_RECOVERY_STABLE: Duration = Duration::from_secs(60);

const CONGESTION_LOW_RATE_BPS: usize = 256 * 1024;
const CONGESTION_RTT_RATIO: f64 = 4.0;
const CONGESTION_MIN_ABS_MS: f64 = 120.0;
const CONGESTION_TICKS_THRESHOLD: u32 = 4;

const PROBE_INTERVAL: Duration = Duration::from_secs(60);
const PROBE_FAIL_THRESHOLD: u32 = 2;

const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1800);
const TCP_PROBE_BATCH: usize = 16;
const PROBE_STALE_SECS: u64 = 24 * 3600;

const REPLACEMENT_TIMEOUT: Duration = Duration::from_secs(60);
const EARLY_OPT_INTERVAL: Duration = Duration::from_secs(2 * 60);
const LATENCY_OPT_INTERVAL: Duration = Duration::from_secs(45 * 60);
const LATENCY_OPT_RATIO: f64 = 0.70; // new RTT must be <= 70% of old
const LATENCY_OPT_MIN_DIFF_MS: f64 = 20.0;

#[cfg(feature = "auto-peers")]
const SOURCE_REFRESH_INTERVAL: u64 = 24 * 3600;
const SUMMARY_INTERVAL: Duration = Duration::from_secs(10 * 60);
const DB_SAVE_INTERVAL: Duration = Duration::from_secs(5 * 60);
const DB_MAX_ENTRIES: usize = 1000;
const DB_PRUNE_AGE_SECS: u64 = 30 * 24 * 3600;
const DEBUG_LOG_SCAN_NL: usize = 4096;

const PEX_MAX_ENTRIES: usize = 128;
const PEX_TTL_SECS: u64 = 24 * 3600;
const PEX_PRUNE_AGE_SECS: u64 = 5 * 24 * 3600;
const PEX_RELAY_FRESH_SECS: u64 = 6 * 3600;
const PEX_MAX_RESPONSE: usize = 12;
const PEX_QUERY_INTERVAL: Duration = Duration::from_secs(10 * 60);
const PEX_REQ_COOLDOWN: Duration = Duration::from_secs(60);
const PEX_RES_COOLDOWN: Duration = Duration::from_secs(30);
const PEX_SELF_RESIGN_SECS: u64 = 3600;
const PEX_BUSY_INBOUND_THRESHOLD: usize = 50;
const PEX_BUSY_COOLDOWN_SECS: u64 = 30 * 60;
const PEX_SIGN_DOMAIN: &[u8] = b"ygg-pex-v1\0";

const COOLDOWN_STEPS_SECS: &[u64] = &[600, 1800, 7200, 21600, 86400];

#[cfg(feature = "auto-peers")]
const SOURCE_YGGPEERS_JSON: &str = "https://asciimoth.github.io/yggpeers/peers.json";
#[cfg(feature = "auto-peers")]
const SOURCE_PUBLICPEERS_HTML: &str = "https://publicpeers.neilalexander.dev/";
#[cfg(feature = "auto-peers")]
const SOURCE_GITHUB_TREE: &str =
    "https://api.github.com/repos/yggdrasil-network/public-peers/git/trees/master?recursive=1";
#[cfg(feature = "auto-peers")]
const SOURCE_GITHUB_RAW_PREFIX: &str =
    "https://raw.githubusercontent.com/yggdrasil-network/public-peers/master/";
#[cfg(feature = "auto-peers")]
const MAX_GITHUB_MD_FILES: usize = 8;
#[cfg(feature = "auto-peers")]
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(feature = "auto-peers")]
const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;
#[cfg(feature = "auto-peers")]
const MAX_REDIRECTS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoPeersSettings {
    pub enabled: bool,
    pub target_count: usize,
    pub manual_peers: Vec<String>,
    pub cache_path: PathBuf,
    pub debug_log_path: Option<PathBuf>,
    pub log_max_bytes: u64,
    pub advertise_public_peer: bool,
    pub public_peer_uris: Vec<String>,
    pub listen_addrs: Vec<String>,
}

impl AutoPeersSettings {
    pub fn from_config(cfg: &Config, manual_peers: Vec<String>, config_path: Option<&str>) -> Self {
        let open_mesh = cfg.group_password.is_empty() && cfg.allowed_public_keys.is_empty();
        let enabled = cfg.auto_peers && open_mesh;
        let advertise_public_peer = cfg.advertise_public_peer && open_mesh && !cfg.node_info_privacy;
        let cache_path = resolve_cache_path(&cfg.auto_peers_cache, config_path);
        let debug_log_path = (!cfg.auto_peers_debug_log.trim().is_empty())
            .then(|| PathBuf::from(cfg.auto_peers_debug_log.trim()));
        Self {
            enabled,
            target_count: cfg.auto_peers_count,
            manual_peers,
            cache_path,
            debug_log_path,
            log_max_bytes: cfg.log_max_bytes,
            advertise_public_peer,
            public_peer_uris: cfg.public_peer_uris.clone(),
            listen_addrs: cfg.listen.clone(),
        }
    }
}

fn resolve_cache_path(configured: &str, config_path: Option<&str>) -> PathBuf {
    if !configured.trim().is_empty() {
        return PathBuf::from(configured.trim());
    }
    #[cfg(windows)]
    {
        if let Some(p) = config_path {
            if let Some(parent) = Path::new(p).parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.join("peers.json");
                }
            }
        }
        return std::env::temp_dir().join("yggdrasil-peers.json");
    }
    #[cfg(not(windows))]
    {
        let _ = config_path;
        let state_dir = Path::new("/var/lib/yggdrasil");
        if state_dir.is_dir() {
            return state_dir.join("peers.json");
        }
        // Fallback (e.g. OpenWrt / unprivileged runs): tmpfs avoids wearing flash.
        PathBuf::from("/tmp/yggdrasil-peers.json")
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn uri_host_key(uri: &str) -> String {
    Url::parse(uri)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_else(|| uri.to_ascii_lowercase())
}

/// Canonical endpoint key ignoring query parameters (so `...?key=...` and
/// bare `scheme://host:port` entries collapse into a single peer record).
fn uri_endpoint_key(uri: &str) -> String {
    match Url::parse(uri) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("").to_ascii_lowercase();
            let port = u.port_or_known_default().unwrap_or(0);
            format!(
                "{}://{}:{}{}",
                u.scheme().to_ascii_lowercase(),
                host,
                port,
                u.path()
            )
        }
        Err(_) => uri.split('?').next().unwrap_or(uri).to_ascii_lowercase(),
    }
}

fn uri_has_pinned_key(uri: &str) -> bool {
    Url::parse(uri)
        .ok()
        .map_or(false, |u| u.query_pairs().any(|(k, _)| k == "key"))
}

fn uri_pinned_key(uri: &str) -> Option<String> {
    Url::parse(uri).ok().and_then(|u| {
        u.query_pairs()
            .find(|(k, v)| k == "key" && !v.is_empty())
            .map(|(_, v)| v.to_ascii_lowercase())
    })
}

fn scheme_bonus_ms(uri: &str) -> f64 {
    if uri.starts_with("tls://") || uri.starts_with("wss://") || uri.starts_with("quic://") {
        0.0
    } else {
        15.0 // Slight preference for encrypted transports on similar RTT.
    }
}

// ---------------------------------------------------------------------------
// Compact debug log (disabled by default; in-place trim using log_max_bytes)
// ---------------------------------------------------------------------------

struct DebugLog {
    path: Option<PathBuf>,
    max_bytes: u64,
    file: Option<std::fs::File>,
    len: u64,
}

impl DebugLog {
    fn new(path: Option<PathBuf>, max_bytes: u64) -> Self {
        let mut log = Self {
            path,
            max_bytes,
            file: None,
            len: 0,
        };
        log.ensure_open();
        log
    }

    fn reconfigure(&mut self, path: Option<PathBuf>, max_bytes: u64) {
        if self.path != path {
            self.file = None;
            self.len = 0;
            self.path = path;
        }
        self.max_bytes = max_bytes;
        self.ensure_open();
        if self.max_bytes > 0 && self.len > self.max_bytes {
            let _ = self.trim_to_target((self.max_bytes / 2).max(1));
        }
    }

    fn ensure_open(&mut self) {
        if self.file.is_some() {
            return;
        }
        let Some(ref path) = self.path else {
            return;
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)
        {
            use std::io::{Seek, SeekFrom};
            self.len = file.metadata().map(|m| m.len()).unwrap_or(0);
            let _ = file.seek(SeekFrom::End(0));
            if self.max_bytes > 0 && self.len > self.max_bytes {
                self.file = Some(file);
                let _ = self.trim_to_target((self.max_bytes / 2).max(1));
            } else {
                self.file = Some(file);
            }
        }
    }

    fn trim_to_target(&mut self, keep: u64) -> std::io::Result<()> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let Some(ref mut file) = self.file else {
            return Ok(());
        };
        let start = self.len.saturating_sub(keep);
        file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::with_capacity((self.len - start) as usize);
        file.read_to_end(&mut tail)?;
        let slice = if start > 0 {
            let scan = tail.len().min(DEBUG_LOG_SCAN_NL);
            if let Some(pos) = tail[..scan].iter().position(|&b| b == b'\n') {
                &tail[pos + 1..]
            } else {
                &tail[..]
            }
        } else {
            &tail[..]
        };
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(slice)?;
        file.flush()?;
        self.len = slice.len() as u64;
        Ok(())
    }

    fn write(&mut self, fields: &str) {
        if self.path.is_none() {
            return;
        }
        self.ensure_open();
        if self.file.is_none() {
            return;
        }
        let now = time::OffsetDateTime::now_utc();
        let line = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z {}\n",
            now.year(),
            now.month() as u8,
            now.day(),
            now.hour(),
            now.minute(),
            now.second(),
            fields
        );
        let data = line.as_bytes();
        if self.max_bytes > 0 && self.len.saturating_add(data.len() as u64) > self.max_bytes {
            let keep = (self.max_bytes / 2)
                .max(1)
                .min(self.max_bytes.saturating_sub(data.len() as u64));
            let _ = self.trim_to_target(keep);
        }
        use std::io::{Seek, SeekFrom, Write};
        if let Some(ref mut file) = self.file {
            let _ = file.seek(SeekFrom::End(0));
            if file.write_all(data).is_ok() {
                self.len = self.len.saturating_add(data.len() as u64);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Persistent peer database
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PeerRecord {
    #[serde(default)]
    tcp_rtt_ms: Option<f64>,
    #[serde(default)]
    last_rtt_ms: Option<f64>,
    #[serde(default)]
    flaps: u32,
    #[serde(default)]
    consecutive_fails: u32,
    #[serde(default)]
    cooldown_step: u32,
    #[serde(default)]
    cooldown_until_unix: u64,
    #[serde(default)]
    last_seen_unix: u64,
    #[serde(default)]
    last_ok_unix: u64,
    #[serde(default)]
    last_probed_unix: u64,
    #[serde(default)]
    from_pex: bool,
    #[serde(default)]
    pex_pubkey: String,
    #[serde(default)]
    pex_ts: u64,
    #[serde(default)]
    pex_sig: String,
}

impl PeerRecord {
    fn is_cooled(&self, now: u64) -> bool {
        self.cooldown_until_unix > now
    }

    fn has_rtt(&self) -> bool {
        self.last_rtt_ms.is_some() || self.tcp_rtt_ms.is_some()
    }

    fn effective_rtt_ms(&self) -> f64 {
        self.last_rtt_ms.or(self.tcp_rtt_ms).unwrap_or(500.0)
    }

    fn score(&self, uri: &str) -> f64 {
        self.effective_rtt_ms()
            + scheme_bonus_ms(uri)
            + (self.flaps as f64) * 50.0
            + (self.consecutive_fails as f64) * 100.0
    }

    fn apply_cooldown(&mut self, now: u64) {
        let idx = (self.cooldown_step as usize).min(COOLDOWN_STEPS_SECS.len() - 1);
        let dur = COOLDOWN_STEPS_SECS[idx];
        self.cooldown_until_unix = now.saturating_add(dur);
        self.cooldown_step = (self.cooldown_step + 1).min(COOLDOWN_STEPS_SECS.len() as u32);
    }

    fn reset_health(&mut self) {
        self.consecutive_fails = 0;
        self.cooldown_step = 0;
        self.cooldown_until_unix = 0;
        self.flaps = self.flaps.saturating_sub(1);
    }

    fn merge_from(&mut self, other: &PeerRecord) {
        self.tcp_rtt_ms = match (self.tcp_rtt_ms, other.tcp_rtt_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.last_rtt_ms = match (self.last_rtt_ms, other.last_rtt_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.flaps = self.flaps.max(other.flaps);
        self.consecutive_fails = self.consecutive_fails.max(other.consecutive_fails);
        self.cooldown_step = self.cooldown_step.max(other.cooldown_step);
        self.cooldown_until_unix = self.cooldown_until_unix.max(other.cooldown_until_unix);
        self.last_seen_unix = self.last_seen_unix.max(other.last_seen_unix);
        self.last_ok_unix = self.last_ok_unix.max(other.last_ok_unix);
        self.last_probed_unix = self.last_probed_unix.max(other.last_probed_unix);
        self.from_pex &= other.from_pex;
        if other.pex_ts > self.pex_ts && !other.pex_sig.is_empty() && !other.pex_pubkey.is_empty() {
            self.pex_pubkey = other.pex_pubkey.clone();
            self.pex_ts = other.pex_ts;
            self.pex_sig = other.pex_sig.clone();
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PeerDb {
    #[serde(default)]
    last_fetched_unix: u64,
    #[serde(default)]
    entries: HashMap<String, PeerRecord>,
}

impl PeerDb {
    fn load(path: &Path) -> Self {
        let mut db: PeerDb = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        db.seed_defaults();
        db.dedup_entries();
        db
    }

    /// Collapse duplicate entries pointing to the same `scheme://host:port/path`
    /// (e.g. with and without `?key=...`), preferring pinned keys and merging stats.
    fn dedup_entries(&mut self) -> bool {
        let orig_len = self.entries.len();
        let mut best: HashMap<String, (String, PeerRecord)> = HashMap::with_capacity(orig_len);
        for (uri, rec) in std::mem::take(&mut self.entries) {
            let ep = uri_endpoint_key(&uri);
            match best.get_mut(&ep) {
                Some((best_uri, best_rec)) => {
                    let new_pinned = uri_has_pinned_key(&uri);
                    let cur_pinned = uri_has_pinned_key(best_uri);
                    let prefer_new = (new_pinned && !cur_pinned)
                        || (new_pinned == cur_pinned
                            && (uri.len(), uri.as_str()) < (best_uri.len(), best_uri.as_str()));
                    best_rec.merge_from(&rec);
                    if prefer_new {
                        *best_uri = uri;
                    }
                }
                None => {
                    best.insert(ep, (uri, rec));
                }
            }
        }
        for (_, (uri, rec)) in best {
            self.entries.insert(uri, rec);
        }
        self.entries.len() != orig_len
    }

    fn seed_defaults(&mut self) -> bool {
        let now = now_unix();
        let mut changed = false;
        for uri in parse_uris_from_text(DEFAULT_PEERS_TXT) {
            match self.entries.entry(uri) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(PeerRecord {
                        last_seen_unix: now,
                        ..Default::default()
                    });
                    changed = true;
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if e.get().from_pex {
                        e.get_mut().from_pex = false;
                        changed = true;
                    }
                }
            }
        }
        changed |= self.dedup_entries();
        changed
    }

    #[cfg(feature = "auto-peers")]
    fn merge_discovered(&mut self, uris: Vec<String>) -> usize {
        let now = now_unix();
        let mut known_eps: HashSet<String> = self
            .entries
            .keys()
            .map(|u| uri_endpoint_key(u))
            .collect();
        let mut added = 0usize;
        for uri in uris {
            let ep = uri_endpoint_key(&uri);
            if let Some(rec) = self.entries.get_mut(&uri) {
                rec.last_seen_unix = now;
                rec.from_pex = false;
            } else {
                if known_eps.insert(ep) {
                    added += 1;
                }
                self.entries.insert(
                    uri,
                    PeerRecord {
                        last_seen_unix: now,
                        ..Default::default()
                    },
                );
            }
        }
        self.dedup_entries();
        self.prune(now);
        added
    }

    fn merge_pex(&mut self, ann: &PexAnnounce, now: u64) -> bool {
        let ep = uri_endpoint_key(&ann.uri);
        if ann.busy {
            // Do not relay overloaded volunteers; cool down any matching entry we know.
            let mut changed = false;
            for (u, rec) in self.entries.iter_mut() {
                if uri_endpoint_key(u) == ep {
                    rec.cooldown_until_unix =
                        rec.cooldown_until_unix.max(now.saturating_add(PEX_BUSY_COOLDOWN_SECS));
                    changed = true;
                }
            }
            return changed;
        }

        if let Some(rec) = self.entries.get_mut(&ann.uri) {
            rec.last_seen_unix = rec.last_seen_unix.max(now);
            if ann.ts > rec.pex_ts {
                rec.pex_pubkey = ann.pubkey.clone();
                rec.pex_ts = ann.ts;
                rec.pex_sig = ann.sig.clone();
                return true;
            }
            return false;
        }

        // If the same endpoint already exists (e.g. unpinned website entry), merge and
        // let `dedup_entries` keep the pinned PEX URI while preserving non-PEX origin.
        let exists_ep = self.entries.keys().any(|u| uri_endpoint_key(u) == ep);
        self.entries.insert(
            ann.uri.clone(),
            PeerRecord {
                last_seen_unix: now,
                from_pex: !exists_ep,
                pex_pubkey: ann.pubkey.clone(),
                pex_ts: ann.ts,
                pex_sig: ann.sig.clone(),
                ..Default::default()
            },
        );
        self.dedup_entries();
        self.prune(now);
        true
    }

    fn prune(&mut self, now: u64) {
        self.entries.retain(|_, rec| {
            let max_age = if rec.from_pex {
                PEX_PRUNE_AGE_SECS
            } else {
                DB_PRUNE_AGE_SECS
            };
            rec.last_seen_unix == 0 || now.saturating_sub(rec.last_seen_unix) < max_age
        });

        let pex_count = self.entries.values().filter(|r| r.from_pex).count();
        if pex_count > PEX_MAX_ENTRIES {
            let mut pex_items: Vec<(String, f64, u64)> = self
                .entries
                .iter()
                .filter(|(_, v)| v.from_pex)
                .map(|(k, v)| (k.clone(), v.score(k), v.last_ok_unix))
                .collect();
            pex_items.sort_by(|a, b| {
                (b.2 > 0)
                    .cmp(&(a.2 > 0))
                    .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            });
            for (k, _, _) in pex_items.into_iter().skip(PEX_MAX_ENTRIES) {
                self.entries.remove(&k);
            }
        }

        if self.entries.len() > DB_MAX_ENTRIES {
            let mut items: Vec<(String, f64, u64)> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.score(k), v.last_ok_unix))
                .collect();
            // Keep highest-ok / lowest-score entries.
            items.sort_by(|a, b| {
                (b.2 > 0)
                    .cmp(&(a.2 > 0))
                    .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            });
            for (k, _, _) in items.into_iter().skip(DB_MAX_ENTRIES) {
                self.entries.remove(&k);
            }
        }
    }

    fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
            }
        }
        let json = serde_json::to_vec(self).map_err(|e| format!("serialize peer db: {}", e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {}", path.display(), e))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Supervisor runtime state
// ---------------------------------------------------------------------------

struct RuntimePeerState {
    was_up: bool,
    ever_up: bool,
    down_since: Option<Instant>,
    up_since: Option<Instant>,
    disconnects: VecDeque<Instant>,
    last_probe: Option<Instant>,
    probe_fails: u32,
    min_rtt_ms: Option<f64>,
    congested_ticks: u32,
}

impl Default for RuntimePeerState {
    fn default() -> Self {
        Self {
            was_up: false,
            ever_up: false,
            down_since: Some(Instant::now()),
            up_since: None,
            disconnects: VecDeque::new(),
            last_probe: None,
            probe_fails: 0,
            min_rtt_ms: None,
            congested_ticks: 0,
        }
    }
}

struct PendingReplacement {
    old_uri: String,
    new_uri: String,
    old_rtt_ms: f64,
    started: Instant,
}

pub struct AutoPeers {
    settings_tx: watch::Sender<AutoPeersSettings>,
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl AutoPeers {
    pub fn start(core: Arc<Core>, settings: AutoPeersSettings) -> Self {
        let (settings_tx, settings_rx) = watch::channel(settings);
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(supervisor_loop(core, settings_rx, cancel.clone()));
        Self {
            settings_tx,
            cancel,
            handle: Some(handle),
        }
    }

    pub fn update(&self, settings: AutoPeersSettings) {
        let _ = self.settings_tx.send(settings);
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(mut handle) = self.handle.take() {
            if tokio::time::timeout(Duration::from_secs(3), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

async fn supervisor_loop(
    core: Arc<Core>,
    mut settings_rx: watch::Receiver<AutoPeersSettings>,
    cancel: CancellationToken,
) {
    let mut settings = settings_rx.borrow().clone();
    let mut db = PeerDb::load(&settings.cache_path);
    let mut dlog = DebugLog::new(settings.debug_log_path.clone(), settings.log_max_bytes);
    let mut db_dirty = false;
    let mut last_save = Instant::now();
    let mut last_summary = Instant::now();

    let mut active_auto: HashSet<String> = HashSet::new();
    let mut rt: HashMap<String, RuntimePeerState> = HashMap::new();
    let mut pending_replace: Option<PendingReplacement> = None;

    let mut last_wall = SystemTime::now();
    let mut grace_until: Option<Instant> = None;
    let mut offline = false;
    let mut last_latency_opt = Instant::now();
    let mut scan_improved = false;
    let mut peer_events = core.subscribe_peer_events();
    let mut events_open = true;
    let mut key_to_uri: HashMap<[u8; 32], String> = HashMap::new();
    let (pex_tx, mut pex_rx) = tokio::sync::mpsc::channel::<([u8; 32], Vec<u8>)>(32);
    core.proto_handler().set_pex_tx(Some(pex_tx)).await;
    let mut pex_last_req_from: HashMap<[u8; 32], Instant> = HashMap::new();
    let mut pex_last_res_from: HashMap<[u8; 32], Instant> = HashMap::new();
    let mut pex_last_queried: HashMap<[u8; 32], Instant> = HashMap::new();
    let mut last_pex_query: Option<Instant> = None;
    let mut cached_self_pex: Vec<PexAnnounce> = Vec::new();
    let mut cached_self_pex_ts: u64 = 0;
    let mut cached_self_pex_busy = false;
    #[cfg(feature = "auto-peers")]
    let mut last_fetch_attempt: Option<Instant> = None;

    dlog.write(&format!(
        "ev=start enabled={} adv={} target={} man={} db={} cache={}",
        settings.enabled as u8,
        settings.advertise_public_peer as u8,
        settings.target_count,
        settings.manual_peers.len(),
        db.entries.len(),
        settings.cache_path.display()
    ));

    // Initial tick runs quickly so a fresh node without peers connects right away.
    let mut first_tick = true;

    'outer: loop {
        if !first_tick {
            // Measure wall-clock elapsed only across the sleep window so slow
            // fetches/probes do not trigger a false sleep/wake grace period.
            last_wall = SystemTime::now();
            let next_tick = tokio::time::Instant::now() + TICK_INTERVAL;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break 'outer,
                    res = settings_rx.changed() => {
                        if res.is_err() {
                            break 'outer;
                        }
                        let new_settings = settings_rx.borrow().clone();
                        if new_settings.cache_path != settings.cache_path {
                            if db_dirty {
                                let _ = db.save_atomic(&settings.cache_path);
                                db_dirty = false;
                            }
                            db = PeerDb::load(&new_settings.cache_path);
                        }
                        if new_settings.advertise_public_peer != settings.advertise_public_peer
                            || new_settings.public_peer_uris != settings.public_peer_uris
                            || new_settings.listen_addrs != settings.listen_addrs
                        {
                            cached_self_pex.clear();
                            cached_self_pex_ts = 0;
                        }
                        dlog.reconfigure(new_settings.debug_log_path.clone(), new_settings.log_max_bytes);
                        // Promote any auto peer that became a manual peer without dropping it.
                        for m in &new_settings.manual_peers {
                            active_auto.remove(m);
                        }
                        // If auto_peers turned off (or closed-network/whitelist enabled), drop auto peers immediately.
                        if !new_settings.enabled && !active_auto.is_empty() {
                            tracing::info!("auto_peers disabled — removing {} managed peer(s)", active_auto.len());
                            for uri in active_auto.drain() {
                                dlog.write(&format!("ev=rm uri={} reason=disabled", uri));
                                let _ = core.remove_peer(&uri).await;
                                rt.remove(&uri);
                            }
                            pending_replace = None;
                        }
                        dlog.write(&format!(
                            "ev=cfg enabled={} adv={} target={} man={} cache={}",
                            new_settings.enabled as u8,
                            new_settings.advertise_public_peer as u8,
                            new_settings.target_count,
                            new_settings.manual_peers.len(),
                            new_settings.cache_path.display()
                        ));
                        settings = new_settings;
                        break;
                    }
                    Some((from_key, raw)) = pex_rx.recv() => {
                        if (!settings.enabled && !settings.advertise_public_peer)
                            || from_key == core.public_key
                            || !core.is_key_allowed(&from_key)
                        {
                            continue;
                        }
                        let Ok(msg) = serde_json::from_slice::<PexMsg>(&raw) else {
                            continue;
                        };
                        let now_inst = Instant::now();
                        let now_u = now_unix();
                        match msg {
                            PexMsg::Req { max } => {
                                if pex_last_req_from
                                    .get(&from_key)
                                    .map_or(false, |t| now_inst.duration_since(*t) < PEX_REQ_COOLDOWN)
                                {
                                    continue;
                                }
                                if pex_last_req_from.len() > 256 {
                                    pex_last_req_from
                                        .retain(|_, t| now_inst.duration_since(*t) < PEX_REQ_COOLDOWN);
                                }
                                pex_last_req_from.insert(from_key, now_inst);

                                let want = (max as usize).clamp(1, PEX_MAX_RESPONSE);
                                let mut out = Vec::new();
                                if settings.advertise_public_peer {
                                    let busy =
                                        core.active_links.count_inbound().await >= PEX_BUSY_INBOUND_THRESHOLD;
                                    if cached_self_pex_ts == 0
                                        || busy != cached_self_pex_busy
                                        || now_u.saturating_sub(cached_self_pex_ts) >= PEX_SELF_RESIGN_SECS
                                    {
                                        cached_self_pex = build_self_pex_announces(
                                            &core.signing_key,
                                            &core.public_key,
                                            &settings.public_peer_uris,
                                            &settings.listen_addrs,
                                            now_u,
                                            busy,
                                        );
                                        cached_self_pex_ts = now_u;
                                        cached_self_pex_busy = busy;
                                    }
                                    for a in &cached_self_pex {
                                        if out.len() >= want {
                                            break;
                                        }
                                        out.push(a.clone());
                                    }
                                }
                                let rem = want.saturating_sub(out.len());
                                if rem > 0 {
                                    out.extend(pick_pex_relay(&db, &from_key, now_u, rem));
                                }
                                if !out.is_empty() {
                                    if let Ok(bytes) = serde_json::to_vec(&PexMsg::Res { peers: out }) {
                                        let _ = core.proto_handler().send_pex_message(from_key, bytes).await;
                                    }
                                }
                            }
                            PexMsg::Res { peers } => {
                                if !settings.enabled {
                                    continue;
                                }
                                if pex_last_res_from
                                    .get(&from_key)
                                    .map_or(false, |t| now_inst.duration_since(*t) < PEX_RES_COOLDOWN)
                                {
                                    continue;
                                }
                                if pex_last_res_from.len() > 256 {
                                    pex_last_res_from
                                        .retain(|_, t| now_inst.duration_since(*t) < PEX_RES_COOLDOWN);
                                }
                                pex_last_res_from.insert(from_key, now_inst);

                                let self_key_hex = hex::encode(core.public_key);
                                let mut accepted = 0usize;
                                for ann in peers.into_iter().take(PEX_MAX_RESPONSE) {
                                    if !verify_pex_announce(&ann, now_u) {
                                        continue;
                                    }
                                    if ann.pubkey.eq_ignore_ascii_case(&self_key_hex) {
                                        continue;
                                    }
                                    if db.merge_pex(&ann, now_u) {
                                        db_dirty = true;
                                        accepted += 1;
                                    }
                                }
                                if accepted > 0 {
                                    dlog.write(&format!(
                                        "ev=pex_rx from={} added={}",
                                        hex::encode(&from_key[..4]),
                                        accepted
                                    ));
                                }
                            }
                        }
                    }
                    ev = peer_events.recv(), if events_open => {
                        match ev {
                            Ok(crate::links::PeerEvent::Connected { key, uri, inbound: false }) => {
                                key_to_uri.insert(key, uri);
                            }
                            Ok(crate::links::PeerEvent::Disconnected { key }) => {
                                // Catch rapid disconnects that reconnect before the next 15s poll tick.
                                if let Some(uri) = key_to_uri.get(&key) {
                                    let in_grace = grace_until.map_or(false, |g| Instant::now() < g);
                                    if !in_grace && (active_auto.contains(uri) || settings.manual_peers.contains(uri)) {
                                        rt.entry(uri.clone()).or_default().disconnects.push_back(Instant::now());
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                events_open = false;
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(next_tick) => break,
                }
            }
        } else {
            first_tick = false;
            // Give manual peers a brief head start to connect and report their
            // public keys before auto_peers fills slots or checks outage state.
            tokio::select! {
                _ = cancel.cancelled() => break 'outer,
                _ = tokio::time::sleep(STARTUP_DELAY) => {}
            }
        }

        if cancel.is_cancelled() {
            break;
        }

        // Sleep / wake detection via wall-clock delta.
        let wall_now = SystemTime::now();
        if let Ok(elapsed) = wall_now.duration_since(last_wall) {
            if elapsed >= WALL_JUMP_THRESHOLD {
                tracing::info!(
                    "auto_peers: wall-clock jumped {}s (sleep/wake) — entering {}s grace period",
                    elapsed.as_secs(),
                    WAKE_GRACE_PERIOD.as_secs()
                );
                dlog.write(&format!(
                    "ev=state mode=wake jump_s={} grace_s={}",
                    elapsed.as_secs(),
                    WAKE_GRACE_PERIOD.as_secs()
                ));
                grace_until = Some(Instant::now() + WAKE_GRACE_PERIOD);
                for st in rt.values_mut() {
                    st.disconnects.clear();
                    st.probe_fails = 0;
                    st.congested_ticks = 0;
                    st.min_rtt_ms = None;
                    st.down_since = None;
                }
                core.retry_peers_now().await;
                core.force_router_refresh();
            }
        }
        last_wall = wall_now;

        if !settings.enabled || settings.target_count == 0 {
            continue;
        }

        let now_inst = Instant::now();
        let now_u = now_unix();
        let in_grace = grace_until.map_or(false, |g| now_inst < g);

        // Refresh public peer sources periodically (at most every 24h, backoff 1h on attempt).
        #[cfg(feature = "auto-peers")]
        {
            let stale = now_u.saturating_sub(db.last_fetched_unix) >= SOURCE_REFRESH_INTERVAL;
            let retry_ok = last_fetch_attempt
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(3600));
            if !offline && (stale || db.entries.len() < 5) && retry_ok {
                last_fetch_attempt = Some(now_inst);
                let fetched = fetch_all_sources(&mut dlog).await;
                if !fetched.is_empty() {
                    let added = db.merge_discovered(fetched);
                    db.last_fetched_unix = now_u;
                    db_dirty = true;
                    tracing::info!(
                        "auto_peers: refreshed public peer list ({} new, {} total)",
                        added,
                        db.entries.len()
                    );
                }
            }
        }

        // Snapshot current peers from Core.
        let peers_snap = core.get_peers().await;
        for p in &peers_snap {
            if !p.inbound && p.up {
                key_to_uri.insert(p.key, p.uri.clone());
            }
        }
        let peer_by_uri: HashMap<&str, &crate::links::LinkPeerInfo> = peers_snap
            .iter()
            .map(|p| (p.uri.as_str(), p))
            .collect();

        let manual_set: HashSet<&str> = settings.manual_peers.iter().map(|s| s.as_str()).collect();
        let tracked_uris: Vec<String> = settings
            .manual_peers
            .iter()
            .chain(active_auto.iter())
            .cloned()
            .collect();

        // Update runtime state for all tracked peers.
        let mut up_count = 0usize;
        let mut recent_drops = 0usize;
        let mut tracked_count = 0usize;
        for uri in &tracked_uris {
            tracked_count += 1;
            let st = rt.entry(uri.clone()).or_default();
            let info = peer_by_uri.get(uri.as_str()).copied();
            let is_up = info.map_or(false, |p| p.up);

            if is_up {
                up_count += 1;
                if !st.was_up {
                    st.ever_up = true;
                    st.up_since = Some(now_inst);
                    st.down_since = None;
                    st.probe_fails = 0;
                    st.min_rtt_ms = None;
                    st.congested_ticks = 0;
                }
                if let Some(p) = info {
                    if p.latency_ms > 0.0 {
                        let min_rtt = match st.min_rtt_ms {
                            Some(prev) => prev.min(p.latency_ms),
                            None => p.latency_ms,
                        };
                        st.min_rtt_ms = Some(min_rtt);
                        let rate = p.rx_rate.max(p.tx_rate);
                        if !in_grace
                            && rate > 0
                            && rate < CONGESTION_LOW_RATE_BPS
                            && p.latency_ms >= min_rtt * CONGESTION_RTT_RATIO
                            && p.latency_ms - min_rtt >= CONGESTION_MIN_ABS_MS
                        {
                            st.congested_ticks = st.congested_ticks.saturating_add(1);
                        } else {
                            st.congested_ticks = 0;
                        }
                        let rec = db.entries.entry(uri.clone()).or_default();
                        let first_real_rtt = rec.last_rtt_ms.is_none();
                        let tcp_rtt = rec.tcp_rtt_ms;
                        rec.last_rtt_ms = Some(p.latency_ms);
                        rec.last_ok_unix = now_u;
                        rec.last_seen_unix = now_u;
                        db_dirty = true;
                        if first_real_rtt && active_auto.contains(uri) {
                            if let Some(tcp) = tcp_rtt {
                                if is_rtt_much_worse_than_tcp(p.latency_ms, tcp) {
                                    tracing::debug!(
                                        "auto_peers: {} real RTT ({:.1}ms) >> tcp RTT ({:.1}ms), scheduling early optimization",
                                        uri,
                                        p.latency_ms,
                                        tcp
                                    );
                                    dlog.write(&format!(
                                        "ev=rtt_mismatch uri={} tcp_rtt={:.1} real_rtt={:.1}",
                                        uri, tcp, p.latency_ms
                                    ));
                                    scan_improved = true;
                                }
                            }
                        }
                    }
                    if st
                        .up_since
                        .map_or(false, |t| now_inst.duration_since(t) >= STABLE_RESET_UPTIME)
                    {
                        if let Some(rec) = db.entries.get_mut(uri) {
                            if rec.cooldown_step > 0 || rec.consecutive_fails > 0 || rec.flaps > 0 {
                                rec.reset_health();
                                db_dirty = true;
                            }
                        }
                    }
                }
            } else {
                if st.was_up {
                    st.up_since = None;
                    st.down_since = Some(now_inst);
                    // Avoid double-counting if PeerEvent::Disconnected already recorded this drop.
                    let already_recorded = st
                        .disconnects
                        .back()
                        .map_or(false, |t| now_inst.duration_since(*t) < TICK_INTERVAL);
                    if !in_grace && !already_recorded {
                        st.disconnects.push_back(now_inst);
                    }
                } else if st.down_since.is_none() {
                    st.down_since = Some(now_inst);
                }
            }
            st.was_up = is_up;

            // Prune old disconnects outside flap window.
            while let Some(&front) = st.disconnects.front() {
                if now_inst.duration_since(front) > FLAP_WINDOW {
                    st.disconnects.pop_front();
                } else {
                    break;
                }
            }
            if st.ever_up
                && st
                    .down_since
                    .map_or(false, |d| now_inst.duration_since(d) <= OFFLINE_DROP_WINDOW)
            {
                recent_drops += 1;
            }
        }

        // Offline / local internet failure detection (avoid penalizing peers).
        if tracked_count > 0 && up_count == 0 {
            if recent_drops >= tracked_count.min(2) {
                if !offline {
                    tracing::warn!(
                        "auto_peers: all peers dropped — assuming local network outage, pausing penalties"
                    );
                    dlog.write(&format!(
                        "ev=state mode=offline reason=all_dropped recent={} tracked={}",
                        recent_drops, tracked_count
                    ));
                    offline = true;
                }
            } else if !offline {
                let probe_targets =
                    pick_probe_batch(&db, &HashSet::new(), now_u, 3, false);
                if !probe_targets.is_empty() {
                    let results = tcp_probe_batch(&probe_targets).await;
                    let all_err = results
                        .iter()
                        .all(|(_, r)| matches!(r, ProbeOutcome::Err { .. }));
                    for (u, res) in &results {
                        log_probe(&mut dlog, u, res, db.entries.get(u));
                    }
                    if all_err {
                        tracing::warn!(
                            "auto_peers: connectivity probes failed — entering offline mode"
                        );
                        dlog.write("ev=state mode=offline reason=probes_failed");
                        offline = true;
                    }
                }
            }
        } else if up_count > 0 && offline {
            tracing::info!("auto_peers: connectivity restored");
            dlog.write(&format!("ev=state mode=online up={}/{}", up_count, tracked_count));
            offline = false;
        }

        if offline {
            continue;
        }

        // Occasional lightweight zombie probe on ONE idle healthy peer per tick.
        if !in_grace {
            for uri in &tracked_uris {
                let Some(info) = peer_by_uri.get(uri.as_str()).copied() else {
                    continue;
                };
                if !info.up || info.rx_rate > 0 || info.tx_rate > 0 {
                    continue;
                }
                let st = rt.entry(uri.clone()).or_default();
                let due = st
                    .last_probe
                    .map_or(true, |t| now_inst.duration_since(t) >= PROBE_INTERVAL);
                if !due {
                    continue;
                }
                st.last_probe = Some(now_inst);
                let key = info.key;
                let p_start = Instant::now();
                match core.proto_handler().send_get_self_request(key).await {
                    Ok(_) => {
                        st.probe_fails = 0;
                        dlog.write(&format!(
                            "ev=idle_probe uri={} ok=1 ms={}",
                            uri,
                            p_start.elapsed().as_millis()
                        ));
                    }
                    Err(e) => {
                        st.probe_fails += 1;
                        dlog.write(&format!(
                            "ev=idle_probe uri={} ok=0 fails={}/{} err=\"{}\"",
                            uri, st.probe_fails, PROBE_FAIL_THRESHOLD, e
                        ));
                        tracing::debug!(
                            "auto_peers: idle probe failed for {} ({}/{})",
                            uri,
                            st.probe_fails,
                            PROBE_FAIL_THRESHOLD
                        );
                    }
                }
                break; // One probe per tick.
            }
        }

        // Handle pending make-before-break replacement.
        // Wait for real SigReq/SigRes latency on the new peer before dropping
        // the old one so proxied TCP peers with fake ~1ms connect times cannot
        // displace genuinely faster peers.
        if let Some(rep) = pending_replace.take() {
            if !active_auto.contains(&rep.old_uri) {
                // Old peer was removed externally or promoted to manual; keep the new one.
            } else {
                let new_info = peer_by_uri.get(rep.new_uri.as_str()).copied();
                let new_up = new_info.map_or(false, |p| p.up);
                let new_rtt = new_info
                    .filter(|p| p.up && p.latency_ms > 0.0)
                    .map(|p| p.latency_ms);
                let old_info = peer_by_uri.get(rep.old_uri.as_str()).copied();
                let old_up = old_info.map_or(false, |p| p.up);
                let old_rtt = old_info
                    .filter(|p| p.up && p.latency_ms > 0.0)
                    .map(|p| p.latency_ms)
                    .unwrap_or(rep.old_rtt_ms);

                if let Some(new_rtt_ms) = new_rtt {
                    if !old_up || is_meaningfully_faster(new_rtt_ms, old_rtt) {
                        tracing::info!(
                            "auto_peers: replacement {} is up ({:.1}ms vs {} {:.1}ms), dropping {}",
                            rep.new_uri,
                            new_rtt_ms,
                            rep.old_uri,
                            old_rtt,
                            rep.old_uri
                        );
                        dlog.write(&format!(
                            "ev=rm uri={} reason=rep_ok by={} old_rtt={:.1} new_rtt={:.1}",
                            rep.old_uri, rep.new_uri, old_rtt, new_rtt_ms
                        ));
                        if active_auto.remove(&rep.old_uri) {
                            let _ = core.remove_peer(&rep.old_uri).await;
                            rt.remove(&rep.old_uri);
                        }
                    } else {
                        tracing::info!(
                            "auto_peers: replacement {} real RTT ({:.1}ms) is not faster than {} ({:.1}ms), keeping {}",
                            rep.new_uri,
                            new_rtt_ms,
                            rep.old_uri,
                            old_rtt,
                            rep.old_uri
                        );
                        let rec = db.entries.entry(rep.new_uri.clone()).or_default();
                        rec.last_rtt_ms = Some(new_rtt_ms);
                        rec.last_seen_unix = now_u;
                        db_dirty = true;
                        dlog.write(&format!(
                            "ev=rm uri={} reason=rep_slower kept={} old_rtt={:.1} new_rtt={:.1}",
                            rep.new_uri, rep.old_uri, old_rtt, new_rtt_ms
                        ));
                        if active_auto.remove(&rep.new_uri) {
                            let _ = core.remove_peer(&rep.new_uri).await;
                            rt.remove(&rep.new_uri);
                        }
                    }
                } else if now_inst.duration_since(rep.started) >= REPLACEMENT_TIMEOUT {
                    let reason = if new_up { "rep_no_rtt" } else { "rep_timeout" };
                    if new_up {
                        let rec = db.entries.entry(rep.new_uri.clone()).or_default();
                        rec.apply_cooldown(now_u);
                        db_dirty = true;
                    }
                    tracing::debug!(
                        "auto_peers: replacement {} timed out ({}), keeping {}",
                        rep.new_uri,
                        reason,
                        rep.old_uri
                    );
                    dlog.write(&format!(
                        "ev=rm uri={} reason={} kept={}",
                        rep.new_uri, reason, rep.old_uri
                    ));
                    if active_auto.remove(&rep.new_uri) {
                        let _ = core.remove_peer(&rep.new_uri).await;
                        rt.remove(&rep.old_uri);
                    }
                } else {
                    pending_replace = Some(rep);
                }
            }
        }

        // Evaluate health (only penalize outside grace period and when internet is up).
        let can_penalize = !in_grace && up_count > 0;
        let mut healthy_manual = 0usize;
        let mut healthy_manual_stable = 0usize;
        let mut healthy_auto: Vec<(String, f64)> = Vec::new();
        let mut bad_auto: Vec<(String, &'static str)> = Vec::new();

        for uri in &tracked_uris {
            let is_manual = manual_set.contains(uri.as_str());
            if !is_manual && !active_auto.contains(uri) {
                // Removed earlier in this tick (e.g. by pending_replace).
                continue;
            }
            let st = rt.entry(uri.clone()).or_default();
            let info = peer_by_uri.get(uri.as_str()).copied();
            let is_up = info.map_or(false, |p| p.up);

            let flapping = st.disconnects.len() >= FLAP_THRESHOLD;
            let dead = !is_up
                && st
                    .down_since
                    .map_or(false, |d| now_inst.duration_since(d) >= DEAD_TIMEOUT);
            let stalled = is_up && st.probe_fails >= PROBE_FAIL_THRESHOLD;
            let congested =
                is_up && up_count > 1 && st.congested_ticks >= CONGESTION_TICKS_THRESHOLD;

            if is_manual {
                if is_up && !flapping && !stalled {
                    healthy_manual += 1;
                    if st
                        .up_since
                        .map_or(false, |t| now_inst.duration_since(t) >= MANUAL_RECOVERY_STABLE)
                    {
                        healthy_manual_stable += 1;
                    }
                }
            } else if dead || flapping || stalled || congested {
                if !in_grace && (can_penalize || dead) {
                    let reason = if flapping {
                        "flap"
                    } else if stalled {
                        "stalled"
                    } else if congested {
                        "congested"
                    } else {
                        "dead"
                    };
                    bad_auto.push((uri.clone(), reason));
                    let rec = db.entries.entry(uri.clone()).or_default();
                    rec.consecutive_fails = rec.consecutive_fails.saturating_add(1);
                    if flapping {
                        rec.flaps = rec.flaps.saturating_add(1);
                    }
                    rec.apply_cooldown(now_u);
                    db_dirty = true;
                }
            } else if is_up {
                let rtt = info
                    .and_then(|p| (p.latency_ms > 0.0).then_some(p.latency_ms))
                    .or_else(|| db.entries.get(uri).and_then(|r| r.tcp_rtt_ms))
                    .unwrap_or(500.0);
                healthy_auto.push((uri.clone(), rtt));
            }
        }

        // Remove dead / flapping / stalled auto peers immediately.
        for (uri, reason) in bad_auto {
            let cool_s = db
                .entries
                .get(&uri)
                .map(|r| r.cooldown_until_unix.saturating_sub(now_u))
                .unwrap_or(0);
            tracing::info!("auto_peers: removing unhealthy auto peer {} ({})", uri, reason);
            dlog.write(&format!("ev=rm uri={} reason={} cool_s={}", uri, reason, cool_s));
            active_auto.remove(&uri);
            let _ = core.remove_peer(&uri).await;
            rt.remove(&uri);
        }

        // If manual peers recovered and are stable, drop surplus auto peers
        // (release any down/pending auto peers first so they don't linger until DEAD_TIMEOUT).
        let total_healthy_incl_stable_manual = healthy_manual_stable + healthy_auto.len();
        if pending_replace.is_none() && total_healthy_incl_stable_manual >= settings.target_count {
            let down_auto: Vec<String> = active_auto
                .iter()
                .filter(|u| !healthy_auto.iter().any(|(hu, _)| hu == *u))
                .cloned()
                .collect();
            for uri in down_auto {
                let down_long = rt
                    .get(&uri)
                    .and_then(|s| s.down_since)
                    .map_or(false, |d| now_inst.duration_since(d) >= TICK_INTERVAL);
                let cool_s = if can_penalize && down_long {
                    let rec = db.entries.entry(uri.clone()).or_default();
                    rec.consecutive_fails = rec.consecutive_fails.saturating_add(1);
                    rec.apply_cooldown(now_u);
                    db_dirty = true;
                    rec.cooldown_until_unix.saturating_sub(now_u)
                } else {
                    0
                };
                tracing::info!(
                    "auto_peers: manual peer recovered, releasing down auto peer {}",
                    uri
                );
                dlog.write(&format!(
                    "ev=rm uri={} reason=manual_recovered cool_s={}",
                    uri, cool_s
                ));
                active_auto.remove(&uri);
                let _ = core.remove_peer(&uri).await;
                rt.remove(&uri);
            }
        }
        if pending_replace.is_none()
            && total_healthy_incl_stable_manual > settings.target_count
            && !healthy_auto.is_empty()
        {
            healthy_auto
                .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            let excess = (total_healthy_incl_stable_manual - settings.target_count)
                .min(healthy_auto.len());
            for (uri, _) in healthy_auto.iter().take(excess) {
                tracing::info!(
                    "auto_peers: manual peer recovered, releasing surplus auto peer {}",
                    uri
                );
                dlog.write(&format!("ev=rm uri={} reason=manual_recovered", uri));
                active_auto.remove(uri);
                let _ = core.remove_peer(uri).await;
                rt.remove(uri);
            }
            healthy_auto.drain(..excess);
        }

        // Fill up to target_count (counting pending auto peers too so we don't overshoot).
        // Skip filling during sleep/wake grace or while existing peers are mass-dropping.
        let exclude_uris: HashSet<String> = tracked_uris.iter().cloned().collect();
        let exclude_hosts: HashSet<String> =
            tracked_uris.iter().map(|u| uri_host_key(u)).collect();
        let mut exclude_keys: HashSet<String> = tracked_uris
            .iter()
            .filter_map(|u| uri_pinned_key(u))
            .collect();
        for p in &peers_snap {
            if !p.inbound && p.up && p.key != [0u8; 32] {
                exclude_keys.insert(hex::encode(p.key));
            }
        }
        exclude_keys.insert(hex::encode(core.public_key));
        let network_unstable = in_grace
            || (up_count == 0 && tracked_count > 0 && recent_drops > 0)
            || (tracked_count >= 2 && recent_drops >= 2 && up_count <= 1);

        let current_total = healthy_manual + active_auto.len();
        if current_total < settings.target_count {
            if !network_unstable {
                let need = settings.target_count - current_total;
                let mut ready = pick_best_probed(
                    &db,
                    &exclude_uris,
                    &exclude_hosts,
                    &exclude_keys,
                    now_u,
                    need * 2,
                );

                if ready.len() < need {
                    let batch =
                        pick_probe_batch(&db, &exclude_uris, now_u, TCP_PROBE_BATCH, false);
                    if !batch.is_empty() {
                        let results = tcp_probe_batch(&batch).await;
                        let (dirty, _) =
                            apply_probe_results(&mut db, &mut dlog, results, now_u, can_penalize);
                        db_dirty |= dirty;
                        ready = pick_best_probed(
                            &db,
                            &exclude_uris,
                            &exclude_hosts,
                            &exclude_keys,
                            now_u,
                            need * 2,
                        );
                    }
                }

                let mut added_hosts = exclude_hosts.clone();
                let mut added_keys = exclude_keys.clone();
                let mut added = 0usize;
                for (uri, score, _rtt) in ready {
                    if added >= need {
                        break;
                    }
                    let host = uri_host_key(&uri);
                    if added_hosts.contains(&host) {
                        continue;
                    }
                    let pkey = uri_pinned_key(&uri);
                    if pkey.as_ref().map_or(false, |k| added_keys.contains(k)) {
                        continue;
                    }
                    match core.add_auto_peer(&uri).await {
                        Ok(()) => {
                            tracing::info!("auto_peers: added {} (score={:.1})", uri, score);
                            dlog.write(&format!(
                                "ev=add uri={} reason=fill score={:.1}",
                                uri, score
                            ));
                            active_auto.insert(uri.clone());
                            rt.insert(uri, RuntimePeerState::default());
                            added_hosts.insert(host);
                            if let Some(k) = pkey {
                                added_keys.insert(k);
                            }
                            added += 1;
                        }
                        Err(e) => {
                            dlog.write(&format!("ev=add_err uri={} err=\"{}\"", uri, e));
                            tracing::debug!("auto_peers: failed to add {}: {}", uri, e);
                        }
                    }
                }
            }
        } else {
            // Quiet background scan of unprobed/stale eligible peers (1 batch per tick)
            // so the whole DB gets measured without starving unseen peers.
            if !in_grace {
                let scan_batch =
                    pick_probe_batch(&db, &exclude_uris, now_u, TCP_PROBE_BATCH, true);
                if !scan_batch.is_empty() {
                    let results = tcp_probe_batch(&scan_batch).await;
                    let (dirty, ok_list) =
                        apply_probe_results(&mut db, &mut dlog, results, now_u, can_penalize);
                    db_dirty |= dirty;
                    if let Some((_, worst_rtt)) = healthy_auto
                        .iter()
                        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
                    {
                        if ok_list.iter().any(|(_, rtt)| {
                            *rtt <= worst_rtt * LATENCY_OPT_RATIO
                                && worst_rtt - *rtt >= LATENCY_OPT_MIN_DIFF_MS
                        }) {
                            scan_improved = true;
                        }
                    }
                }
            }

            let opt_due = (scan_improved && last_latency_opt.elapsed() >= EARLY_OPT_INTERVAL)
                || last_latency_opt.elapsed() >= LATENCY_OPT_INTERVAL;
            if pending_replace.is_none() && !in_grace && !healthy_auto.is_empty() && opt_due {
                // Make-before-break optimization for the slowest idle auto peer
                // using already-measured candidates from the DB.
                last_latency_opt = now_inst;
                scan_improved = false;
                healthy_auto
                    .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                let (worst_uri, worst_rtt) = healthy_auto[0].clone();
                let idle = peer_by_uri
                    .get(worst_uri.as_str())
                    .map_or(false, |p| p.rx_rate == 0 && p.tx_rate == 0);

                if idle && worst_rtt > 20.0 {
                    let best = pick_best_probed(
                        &db,
                        &exclude_uris,
                        &exclude_hosts,
                        &exclude_keys,
                        now_u,
                        1,
                    );
                    if let Some((new_uri, _score, new_rtt)) = best.into_iter().next() {
                        if is_meaningfully_faster(new_rtt, worst_rtt) {
                            if core.add_auto_peer(&new_uri).await.is_ok() {
                                tracing::info!(
                                    "auto_peers: trying faster peer {} ({:.1}ms vs {} {:.1}ms)",
                                    new_uri,
                                    new_rtt,
                                    worst_uri,
                                    worst_rtt
                                );
                                dlog.write(&format!(
                                    "ev=add uri={} reason=faster old={} old_rtt={:.1} new_rtt={:.1}",
                                    new_uri, worst_uri, worst_rtt, new_rtt
                                ));
                                active_auto.insert(new_uri.clone());
                                rt.insert(new_uri.clone(), RuntimePeerState::default());
                                pending_replace = Some(PendingReplacement {
                                    old_uri: worst_uri,
                                    new_uri,
                                    old_rtt_ms: worst_rtt,
                                    started: now_inst,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Periodic in-band Peer Exchange (PEX) request to one peer or active session.
        if !in_grace
            && !offline
            && last_pex_query.map_or(true, |t| now_inst.duration_since(t) >= PEX_QUERY_INTERVAL)
        {
            let mut candidates: Vec<[u8; 32]> = Vec::new();
            for p in &peers_snap {
                if p.up && p.key != [0u8; 32] && p.key != core.public_key {
                    candidates.push(p.key);
                }
            }
            for s in core.get_sessions().await {
                if s.key != core.public_key && !candidates.contains(&s.key) {
                    candidates.push(s.key);
                }
            }
            candidates.retain(|k| {
                pex_last_queried
                    .get(k)
                    .map_or(true, |t| now_inst.duration_since(*t) >= PEX_QUERY_INTERVAL)
            });
            let target = {
                use rand::seq::SliceRandom;
                candidates.choose(&mut rand::thread_rng()).copied()
            };
            if let Some(target) = target {
                if let Ok(bytes) =
                    serde_json::to_vec(&PexMsg::Req { max: PEX_MAX_RESPONSE as u8 })
                {
                    if core
                        .proto_handler()
                        .send_pex_message(target, bytes)
                        .await
                        .is_ok()
                    {
                        last_pex_query = Some(now_inst);
                        if pex_last_queried.len() > 256 {
                            pex_last_queried.retain(|_, t| {
                                now_inst.duration_since(*t) < PEX_QUERY_INTERVAL
                            });
                        }
                        pex_last_queried.insert(target, now_inst);
                    }
                }
            }
        }

        // Periodic compact summary for analysis.
        if last_summary.elapsed() >= SUMMARY_INTERVAL {
            last_summary = now_inst;
            let cooled = db.entries.values().filter(|r| r.is_cooled(now_u)).count();
            let mut peer_items = Vec::with_capacity(tracked_uris.len());
            for uri in &tracked_uris {
                let kind = if manual_set.contains(uri.as_str()) {
                    "m"
                } else {
                    "a"
                };
                let info = peer_by_uri.get(uri.as_str()).copied();
                let st = rt.get(uri);
                let up_s = if info.map_or(false, |p| p.up) {
                    "up"
                } else {
                    "dn"
                };
                let rtt_s = info
                    .filter(|p| p.latency_ms > 0.0)
                    .map(|p| format!("{:.0}ms", p.latency_ms))
                    .unwrap_or_else(|| "-".to_string());
                let flaps = st.map_or(0, |s| s.disconnects.len());
                peer_items.push(format!(
                    "{}:{}:{}:{}:f{}",
                    uri_host_key(uri),
                    kind,
                    up_s,
                    rtt_s,
                    flaps
                ));
            }
            dlog.write(&format!(
                "ev=sum up={}/{} off={} grace={} auto={} man={} db={} cool={} peers=\"{}\"",
                up_count,
                tracked_count,
                offline as u8,
                in_grace as u8,
                active_auto.len(),
                settings.manual_peers.len(),
                db.entries.len(),
                cooled,
                peer_items.join(",")
            ));
        }

        // Throttled atomic save to protect flash storage.
        if db_dirty && last_save.elapsed() >= DB_SAVE_INTERVAL {
            if let Err(e) = db.save_atomic(&settings.cache_path) {
                tracing::debug!(
                    "auto_peers: failed to save db {}: {}",
                    settings.cache_path.display(),
                    e
                );
            }
            db_dirty = false;
            last_save = Instant::now();
        }
    }

    core.proto_handler().set_pex_tx(None).await;
    dlog.write(&format!(
        "ev=stop auto={} db={}",
        active_auto.len(),
        db.entries.len()
    ));
    if db_dirty {
        let _ = db.save_atomic(&settings.cache_path);
    }
}

fn is_meaningfully_faster(new_rtt_ms: f64, old_rtt_ms: f64) -> bool {
    new_rtt_ms <= old_rtt_ms * LATENCY_OPT_RATIO && old_rtt_ms - new_rtt_ms >= LATENCY_OPT_MIN_DIFF_MS
}

fn is_rtt_much_worse_than_tcp(real_rtt_ms: f64, tcp_rtt_ms: f64) -> bool {
    real_rtt_ms > tcp_rtt_ms * 3.0 && real_rtt_ms - tcp_rtt_ms >= LATENCY_OPT_MIN_DIFF_MS
}

// ---------------------------------------------------------------------------
// Signed in-band Peer Exchange (PEX) helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PexAnnounce {
    uri: String,
    pubkey: String,
    ts: u64,
    #[serde(default)]
    busy: bool,
    sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum PexMsg {
    Req { max: u8 },
    Res { peers: Vec<PexAnnounce> },
}

fn pex_sign_bytes(pubkey: &[u8; 32], ts: u64, busy: bool, uri: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(PEX_SIGN_DOMAIN.len() + 32 + 8 + 1 + uri.len());
    out.extend_from_slice(PEX_SIGN_DOMAIN);
    out.extend_from_slice(pubkey);
    out.extend_from_slice(&ts.to_be_bytes());
    out.push(if busy { 1 } else { 0 });
    out.extend_from_slice(uri.as_bytes());
    out
}

pub(crate) fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !cgnat
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            let o = v6.octets();
            let ula = (s[0] & 0xFE00) == 0xFC00;
            let link_local = (s[0] & 0xFFC0) == 0xFE80;
            let ygg = o[0] == 0x02 || o[0] == 0x03;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !ula
                && !link_local
                && !ygg
        }
    }
}

pub(crate) fn is_public_routable_uri(uri: &str) -> bool {
    if !is_auto_eligible(uri) {
        return false;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return is_public_ip(ip);
    }
    true
}

fn with_pinned_key(uri: &str, pubkey_hex: &str) -> String {
    if uri_has_pinned_key(uri) {
        return uri.to_string();
    }
    if uri.contains('?') {
        format!("{}&key={}", uri, pubkey_hex)
    } else {
        format!("{}?key={}", uri, pubkey_hex)
    }
}

fn uri_pinned_key_matches(uri: &str, expected_hex: &str) -> bool {
    Url::parse(uri).ok().map_or(false, |u| {
        let mut found = false;
        for (k, v) in u.query_pairs() {
            if k == "key" {
                if !v.eq_ignore_ascii_case(expected_hex) {
                    return false;
                }
                found = true;
            }
        }
        found
    })
}

fn sign_pex_announce(
    signing_key: &ed25519_dalek::SigningKey,
    pubkey: &[u8; 32],
    uri: &str,
    ts: u64,
    busy: bool,
) -> PexAnnounce {
    use ed25519_dalek::Signer;
    let pubkey_hex = hex::encode(pubkey);
    let pinned_uri = with_pinned_key(uri, &pubkey_hex);
    let msg = pex_sign_bytes(pubkey, ts, busy, &pinned_uri);
    let sig = signing_key.sign(&msg);
    PexAnnounce {
        uri: pinned_uri,
        pubkey: pubkey_hex,
        ts,
        busy,
        sig: hex::encode(sig.to_bytes()),
    }
}

fn verify_pex_announce(ann: &PexAnnounce, now: u64) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    if ann.ts == 0 || now.saturating_sub(ann.ts) > PEX_TTL_SECS || ann.ts > now.saturating_add(300) {
        return false;
    }
    if !is_public_routable_uri(&ann.uri) {
        return false;
    }
    let Ok(pk_vec) = hex::decode(&ann.pubkey) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
        return false;
    };
    if !ironwood::is_public_key_valid(&pk_arr) {
        return false;
    }
    if !uri_pinned_key_matches(&ann.uri, &ann.pubkey) {
        return false;
    }
    let Ok(sig_vec) = hex::decode(&ann.sig) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let msg = pex_sign_bytes(&pk_arr, ann.ts, ann.busy, &ann.uri);
    vk.verify(&msg, &sig).is_ok()
}

fn derive_advertised_uris(explicit: &[String], listen_addrs: &[String]) -> Vec<String> {
    let source = if !explicit.is_empty() {
        explicit
    } else {
        listen_addrs
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in source {
        let trimmed = raw.trim();
        if !is_public_routable_uri(trimmed) {
            continue;
        }
        let ep = uri_endpoint_key(trimmed);
        if seen.insert(ep) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn build_self_pex_announces(
    signing_key: &ed25519_dalek::SigningKey,
    pubkey: &[u8; 32],
    explicit: &[String],
    listen_addrs: &[String],
    ts: u64,
    busy: bool,
) -> Vec<PexAnnounce> {
    let pubkey_hex = hex::encode(pubkey);
    let mut valid_explicit = Vec::new();
    for raw in explicit {
        let trimmed = raw.trim();
        if !is_public_routable_uri(trimmed) {
            tracing::warn!(
                "auto_peers: ignoring non-public/invalid public_peer_uris entry '{}'",
                trimmed
            );
            continue;
        }
        if uri_has_pinned_key(trimmed) && !uri_pinned_key_matches(trimmed, &pubkey_hex) {
            tracing::warn!(
                "auto_peers: ignoring public_peer_uris entry '{}' with mismatched key=",
                trimmed
            );
            continue;
        }
        valid_explicit.push(trimmed.to_string());
    }

    let uris = if !explicit.is_empty() {
        derive_advertised_uris(&valid_explicit, &[])
    } else {
        derive_advertised_uris(&[], listen_addrs)
    };
    if uris.is_empty() {
        tracing::warn!(
            "auto_peers: advertise_public_peer = true, but no valid public URIs found \
             (set public_peer_uris or use a public non-zero port in listen)"
        );
    }

    uris.into_iter()
        .take(4)
        .map(|uri| sign_pex_announce(signing_key, pubkey, &uri, ts, busy))
        .collect()
}

fn pick_pex_relay(db: &PeerDb, exclude_key: &[u8; 32], now: u64, limit: usize) -> Vec<PexAnnounce> {
    let exclude_hex = hex::encode(exclude_key);
    let mut eligible: Vec<PexAnnounce> = db
        .entries
        .iter()
        .filter(|(_, rec)| {
            !rec.pex_sig.is_empty()
                && !rec.pex_pubkey.is_empty()
                && !rec.pex_pubkey.eq_ignore_ascii_case(&exclude_hex)
                && !rec.is_cooled(now)
                && rec.last_rtt_ms.is_some()
                && rec.last_ok_unix > 0
                && now.saturating_sub(rec.last_ok_unix) <= PEX_RELAY_FRESH_SECS
                && now.saturating_sub(rec.pex_ts) <= PEX_TTL_SECS
        })
        .map(|(uri, rec)| PexAnnounce {
            uri: uri.clone(),
            pubkey: rec.pex_pubkey.clone(),
            ts: rec.pex_ts,
            busy: false,
            sig: rec.pex_sig.clone(),
        })
        .collect();

    use rand::seq::SliceRandom;
    eligible.shuffle(&mut rand::thread_rng());
    eligible.truncate(limit);
    eligible
}

/// Exclude `quic://` (cannot measure UDP RTT cheaply without a QUIC handshake),
/// overlay domains (`.onion`, `.b32.i2p`), and loopback/unspecified addresses
/// from automatic discovery. Manual peers are unaffected.
fn is_auto_eligible(uri: &str) -> bool {
    if uri.starts_with("quic://") {
        return false;
    }
    let host = uri_host_key(uri);
    let lower_uri = uri.to_ascii_lowercase();
    if host.ends_with(".onion") || host.ends_with(".b32.i2p") || lower_uri.contains(".onion") {
        return false;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host == "0.0.0.0"
        || host == "[::]"
        || host == "::"
    {
        return false;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return false;
        }
    }
    validate_link_uri(uri, false).is_ok()
}

/// Hosts that currently have a cooled-down entry due to flapping — avoid
/// immediately hopping to another port/scheme of the exact same node.
fn flapping_cooled_hosts(db: &PeerDb, now_u: u64) -> HashSet<String> {
    db.entries
        .iter()
        .filter(|(_, rec)| rec.flaps > 0 && rec.is_cooled(now_u))
        .map(|(uri, _)| uri_host_key(uri))
        .collect()
}

/// Select peers to TCP-probe next. Always prioritizes never-probed entries
/// (`last_probed_unix == 0`), then oldest-probed un-cooled entries, so slow
/// already-probed peers never starve the rest of the database.
fn pick_probe_batch(
    db: &PeerDb,
    exclude_uris: &HashSet<String>,
    now_u: u64,
    limit: usize,
    only_unprobed: bool,
) -> Vec<String> {
    let flapped_hosts = flapping_cooled_hosts(db, now_u);
    let mut items: Vec<(String, u64)> = db
        .entries
        .iter()
        .filter(|(uri, _)| !exclude_uris.contains(*uri))
        .filter(|(uri, _)| is_auto_eligible(uri))
        .filter(|(uri, _)| !flapped_hosts.contains(&uri_host_key(uri)))
        .filter(|(_, rec)| !rec.is_cooled(now_u))
        .filter(|(_, rec)| {
            !only_unprobed
                || rec.last_probed_unix == 0
                || now_u.saturating_sub(rec.last_probed_unix) >= PROBE_STALE_SECS
        })
        .map(|(uri, rec)| (uri.clone(), rec.last_probed_unix))
        .collect();

    // Never-probed (0) first, then oldest probe timestamp.
    items.sort_by_key(|(_, ts)| (*ts > 0, *ts));

    let mut seen_hosts = HashSet::new();
    let mut out = Vec::with_capacity(limit);
    for (uri, _) in items {
        let host = uri_host_key(&uri);
        if seen_hosts.insert(host) {
            out.push(uri);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// Select the best already-measured, un-cooled candidates by score (real RTT +
/// scheme preference + flapping/failure penalties).
fn pick_best_probed(
    db: &PeerDb,
    exclude_uris: &HashSet<String>,
    exclude_hosts: &HashSet<String>,
    exclude_keys: &HashSet<String>,
    now_u: u64,
    limit: usize,
) -> Vec<(String, f64, f64)> {
    let flapped_hosts = flapping_cooled_hosts(db, now_u);
    let mut items: Vec<(String, f64, f64)> = db
        .entries
        .iter()
        .filter(|(uri, _)| !exclude_uris.contains(*uri))
        .filter(|(uri, _)| !exclude_hosts.contains(&uri_host_key(uri)))
        .filter(|(uri, _)| {
            uri_pinned_key(uri).map_or(true, |k| !exclude_keys.contains(&k))
        })
        .filter(|(uri, _)| is_auto_eligible(uri))
        .filter(|(uri, _)| !flapped_hosts.contains(&uri_host_key(uri)))
        .filter(|(_, rec)| !rec.is_cooled(now_u) && rec.has_rtt())
        .map(|(uri, rec)| (uri.clone(), rec.score(uri), rec.effective_rtt_ms()))
        .collect();

    items.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));

    let mut seen_hosts = HashSet::new();
    let mut seen_keys = HashSet::new();
    let mut out = Vec::with_capacity(limit);
    for item in items {
        let host = uri_host_key(&item.0);
        let pkey = uri_pinned_key(&item.0);
        if pkey.as_ref().map_or(false, |k| seen_keys.contains(k)) {
            continue;
        }
        if seen_hosts.insert(host) {
            if let Some(k) = pkey {
                seen_keys.insert(k);
            }
            out.push(item);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn apply_probe_results(
    db: &mut PeerDb,
    dlog: &mut DebugLog,
    results: Vec<(String, ProbeOutcome)>,
    now_u: u64,
    can_penalize: bool,
) -> (bool, Vec<(String, f64)>) {
    let mut dirty = false;
    let mut ok_list = Vec::new();
    for (uri, outcome) in results {
        let rec = db.entries.entry(uri.clone()).or_default();
        rec.last_probed_unix = now_u;
        dirty = true;
        match &outcome {
            ProbeOutcome::Ok { rtt_ms, .. } => {
                rec.tcp_rtt_ms = Some(*rtt_ms);
                rec.last_seen_unix = now_u;
                ok_list.push((uri.clone(), *rtt_ms));
            }
            ProbeOutcome::Err { .. } if can_penalize => {
                rec.consecutive_fails = rec.consecutive_fails.saturating_add(1);
                rec.apply_cooldown(now_u);
            }
            _ => {}
        }
        log_probe(dlog, &uri, &outcome, Some(rec));
    }
    (dirty, ok_list)
}

enum ProbeOutcome {
    Ok {
        rtt_ms: f64,
        fam: &'static str,
        elapsed_ms: u64,
    },
    Err {
        kind: &'static str,
        elapsed_ms: u64,
    },
}

fn log_probe(dlog: &mut DebugLog, uri: &str, outcome: &ProbeOutcome, rec: Option<&PeerRecord>) {
    match outcome {
        ProbeOutcome::Ok {
            rtt_ms,
            fam,
            elapsed_ms,
        } => {
            let score = rec.map(|r| r.score(uri)).unwrap_or(*rtt_ms);
            dlog.write(&format!(
                "ev=probe uri={} ok=1 fam={} rtt={:.1} score={:.1} ms={}",
                uri, fam, rtt_ms, score, elapsed_ms
            ));
        }
        ProbeOutcome::Err { kind, elapsed_ms } => {
            dlog.write(&format!(
                "ev=probe uri={} ok=0 err={} ms={}",
                uri, kind, elapsed_ms
            ));
        }
    }
}

fn classify_io_err(err: &std::io::Error, only_v6: bool) -> &'static str {
    use std::io::ErrorKind;
    let msg = err.to_string().to_ascii_lowercase();
    if err.kind() == ErrorKind::ConnectionRefused {
        return "refused";
    }
    if err.kind() == ErrorKind::TimedOut {
        return "timeout";
    }
    let is_unreach = matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable
    ) || msg.contains("network is unreachable")
        || msg.contains("no route to host")
        || msg.contains("address family")
        || msg.contains("unreachable");
    if is_unreach {
        if only_v6 {
            "no_v6"
        } else {
            "unreachable"
        }
    } else {
        "other"
    }
}

/// Measure TCP connect latency (and classify errors, including IPv6-only domains
/// without IPv6 connectivity) for a batch of peer URIs in parallel.
async fn tcp_probe_batch(uris: &[String]) -> Vec<(String, ProbeOutcome)> {
    let mut handles = Vec::with_capacity(uris.len());
    for uri in uris {
        let uri = uri.clone();
        handles.push(tokio::spawn(async move {
            let outcome = tcp_probe_one(&uri).await;
            (uri, outcome)
        }));
    }
    let mut out = Vec::with_capacity(uris.len());
    for h in handles {
        if let Ok(item) = h.await {
            out.push(item);
        }
    }
    out
}

async fn tcp_probe_one(uri: &str) -> ProbeOutcome {
    let started = Instant::now();
    let elapsed_ms = || started.elapsed().as_millis() as u64;

    let Ok(url) = Url::parse(uri) else {
        return ProbeOutcome::Err {
            kind: "other",
            elapsed_ms: elapsed_ms(),
        };
    };
    let Some(host) = url.host_str() else {
        return ProbeOutcome::Err {
            kind: "dns",
            elapsed_ms: elapsed_ms(),
        };
    };
    let Some(port) = url.port_or_known_default() else {
        return ProbeOutcome::Err {
            kind: "other",
            elapsed_ms: elapsed_ms(),
        };
    };
    let target = format!("{}:{}", host, port);

    let addrs =
        match tokio::time::timeout(TCP_PROBE_TIMEOUT, tokio::net::lookup_host(&target)).await {
            Ok(Ok(iter)) => {
                let v: Vec<_> = iter.collect();
                if v.is_empty() {
                    return ProbeOutcome::Err {
                        kind: "dns",
                        elapsed_ms: elapsed_ms(),
                    };
                }
                v
            }
            Ok(Err(_)) => {
                return ProbeOutcome::Err {
                    kind: "dns",
                    elapsed_ms: elapsed_ms(),
                };
            }
            Err(_) => {
                return ProbeOutcome::Err {
                    kind: "timeout",
                    elapsed_ms: elapsed_ms(),
                };
            }
        };

    let has_v4 = addrs.iter().any(|a| a.is_ipv4());
    let has_v6 = addrs.iter().any(|a| a.is_ipv6());
    let only_v6 = has_v6 && !has_v4;

    // For QUIC, do a zero-packet UDP route check so IPv6-only peers on IPv4-only
    // hosts are rejected immediately instead of stalling until DEAD_TIMEOUT.
    if url.scheme() == "quic" {
        let mut last_kind = "unreachable";
        for addr in &addrs {
            let bind_addr = if addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match std::net::UdpSocket::bind(bind_addr).and_then(|s| s.connect(addr)) {
                Ok(()) => {
                    return ProbeOutcome::Ok {
                        rtt_ms: 250.0,
                        fam: if addr.is_ipv6() { "v6" } else { "v4" },
                        elapsed_ms: elapsed_ms(),
                    };
                }
                Err(e) => {
                    last_kind = classify_io_err(&e, only_v6);
                }
            }
        }
        return ProbeOutcome::Err {
            kind: last_kind,
            elapsed_ms: elapsed_ms(),
        };
    }

    let deadline = started + TCP_PROBE_TIMEOUT;
    let mut last_kind = "timeout";
    for addr in addrs {
        let rem = match deadline.checked_duration_since(Instant::now()) {
            Some(r) if !r.is_zero() => r,
            _ => break,
        };
        let t0 = Instant::now();
        match tokio::time::timeout(rem, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                return ProbeOutcome::Ok {
                    rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    fam: if addr.is_ipv6() { "v6" } else { "v4" },
                    elapsed_ms: elapsed_ms(),
                };
            }
            Ok(Err(e)) => {
                last_kind = classify_io_err(&e, only_v6);
            }
            Err(_) => {
                last_kind = "timeout";
            }
        }
    }
    ProbeOutcome::Err {
        kind: last_kind,
        elapsed_ms: elapsed_ms(),
    }
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

pub(crate) fn parse_uris_from_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let schemes = ["tls://", "tcp://", "quic://", "wss://", "ws://"];

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for scheme in &schemes {
            let mut rest = line;
            while let Some(pos) = rest.find(scheme) {
                let candidate_start = &rest[pos..];
                let end = candidate_start
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(
                                c,
                                '"' | '\'' | '<' | '>' | '`' | ')' | '(' | ',' | ';' | '|' | ']' | '}'
                            )
                    })
                    .unwrap_or(candidate_start.len());
                let raw_uri = candidate_start[..end].trim_end_matches(&['.', ','][..]);
                if validate_link_uri(raw_uri, false).is_ok() && seen.insert(raw_uri.to_string()) {
                    out.push(raw_uri.to_string());
                }
                rest = &candidate_start[end..];
            }
        }
    }
    out
}

#[cfg(feature = "auto-peers")]
pub(crate) fn parse_yggpeers_json(body: &str) -> Vec<String> {
    fn collect(val: &serde_json::Value, out: &mut Vec<String>, seen: &mut HashSet<String>) {
        match val {
            serde_json::Value::String(s) => {
                if validate_link_uri(s, false).is_ok() && seen.insert(s.clone()) {
                    out.push(s.clone());
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    collect(item, out, seen);
                }
            }
            serde_json::Value::Object(map) => {
                for v in map.values() {
                    collect(v, out, seen);
                }
            }
            _ => {}
        }
    }

    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    collect(&val, &mut out, &mut seen);
    out
}

// ---------------------------------------------------------------------------
// Minimal HTTPS/HTTP GET client (feature `auto-peers`)
// ---------------------------------------------------------------------------

#[cfg(feature = "auto-peers")]
async fn fetch_all_sources(dlog: &mut DebugLog) -> Vec<String> {
    let mut all = Vec::new();
    let mut seen = HashSet::new();

    let mut add = |uris: Vec<String>| -> (usize, usize) {
        let total = uris.len();
        let mut added = 0;
        for u in uris {
            if seen.insert(u.clone()) {
                all.push(u);
                added += 1;
            }
        }
        (total, added)
    };

    // 1. asciimoth/yggpeers JSON
    let t0 = Instant::now();
    match http_get(SOURCE_YGGPEERS_JSON).await {
        Ok(body) => {
            let (n, new) = add(parse_yggpeers_json(&body));
            dlog.write(&format!(
                "ev=fetch src=yggpeers ok=1 n={} new={} ms={}",
                n,
                new,
                t0.elapsed().as_millis()
            ));
        }
        Err(e) => {
            dlog.write(&format!(
                "ev=fetch src=yggpeers ok=0 err=\"{}\" ms={}",
                e,
                t0.elapsed().as_millis()
            ));
        }
    }

    // 2. publicpeers.neilalexander.dev HTML
    let t0 = Instant::now();
    match http_get(SOURCE_PUBLICPEERS_HTML).await {
        Ok(body) => {
            let (n, new) = add(parse_uris_from_text(&body));
            dlog.write(&format!(
                "ev=fetch src=publicpeers ok=1 n={} new={} ms={}",
                n,
                new,
                t0.elapsed().as_millis()
            ));
        }
        Err(e) => {
            dlog.write(&format!(
                "ev=fetch src=publicpeers ok=0 err=\"{}\" ms={}",
                e,
                t0.elapsed().as_millis()
            ));
        }
    }

    // 3. GitHub public-peers markdown (sample up to MAX_GITHUB_MD_FILES files)
    let t0 = Instant::now();
    match http_get(SOURCE_GITHUB_TREE).await {
        Ok(tree_json) => {
            let mut md_paths: Vec<String> = serde_json::from_str::<serde_json::Value>(&tree_json)
                .ok()
                .and_then(|val| {
                    val.get("tree").and_then(|v| v.as_array()).map(|arr| {
                        arr.iter()
                            .filter(|e| e.get("type").and_then(|t| t.as_str()) == Some("blob"))
                            .filter_map(|e| e.get("path").and_then(|p| p.as_str()))
                            .filter(|p| p.ends_with(".md") && p.contains('/'))
                            .map(|p| p.to_string())
                            .collect()
                    })
                })
                .unwrap_or_default();
            let seed = now_unix() as usize;
            let len = md_paths.len();
            if len > 0 {
                md_paths.rotate_left(seed % len);
            }
            let mut gh_total = 0usize;
            let mut gh_new = 0usize;
            let mut gh_files = 0usize;
            for path in md_paths.into_iter().take(MAX_GITHUB_MD_FILES) {
                let raw_url = format!("{}{}", SOURCE_GITHUB_RAW_PREFIX, path);
                if let Ok(md) = http_get(&raw_url).await {
                    let (n, new) = add(parse_uris_from_text(&md));
                    gh_total += n;
                    gh_new += new;
                    gh_files += 1;
                }
            }
            dlog.write(&format!(
                "ev=fetch src=github ok=1 files={} n={} new={} ms={}",
                gh_files,
                gh_total,
                gh_new,
                t0.elapsed().as_millis()
            ));
        }
        Err(e) => {
            dlog.write(&format!(
                "ev=fetch src=github ok=0 err=\"{}\" ms={}",
                e,
                t0.elapsed().as_millis()
            ));
        }
    }

    all
}

#[cfg(feature = "auto-peers")]
fn https_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| format!("rustls config: {}", e))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(feature = "auto-peers")]
async fn http_get(initial_url: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut current = initial_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let url = Url::parse(&current).map_err(|e| format!("bad url: {}", e))?;
        let scheme = url.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(format!("unsupported scheme: {}", scheme));
        }
        let host = url.host_str().ok_or("missing host")?.to_string();
        let port = url.port_or_known_default().ok_or("missing port")?;
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        let path_and_query = if path_and_query.is_empty() {
            "/".to_string()
        } else {
            path_and_query
        };

        let target = format!("{}:{}", host, port);
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: yggdrasil-ng\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path_and_query, host
        );

        let raw_resp = tokio::time::timeout(HTTP_TIMEOUT, async {
            let tcp = TcpStream::connect(&target)
                .await
                .map_err(|e| format!("connect {}: {}", target, e))?;
            let mut buf = Vec::new();

            if scheme == "https" {
                let tls_cfg = https_client_config()?;
                let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                let sni = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|_| format!("invalid server name: {}", host))?;
                let mut tls = connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|e| format!("tls {}: {}", host, e))?;
                tls.write_all(req.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                tls.flush().await.map_err(|e| e.to_string())?;
                let mut limited = tls.take((MAX_HTTP_BODY + 16384) as u64);
                limited.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            } else {
                let mut tcp = tcp;
                tcp.write_all(req.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                tcp.flush().await.map_err(|e| e.to_string())?;
                let mut limited = tcp.take((MAX_HTTP_BODY + 16384) as u64);
                limited.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            }
            Ok::<Vec<u8>, String>(buf)
        })
        .await
        .map_err(|_| format!("timeout fetching {}", current))??;

        let Some(hdr_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("malformed HTTP response".to_string());
        };
        let header_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
        let body_raw = &raw_resp[hdr_end + 4..];

        let status = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = header_str.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("location").then(|| v.trim())
            }) {
                let next_url = url.join(loc).map_err(|e| format!("bad redirect: {}", e))?;
                current = next_url.to_string();
                continue;
            }
        }

        if !(200..300).contains(&status) {
            return Err(format!("HTTP {} from {}", status, current));
        }

        let is_chunked = header_str.lines().any(|l| {
            let Some((k, v)) = l.split_once(':') else {
                return false;
            };
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });

        let body_bytes = if is_chunked {
            decode_chunked(body_raw)?
        } else {
            body_raw.to_vec()
        };

        return Ok(String::from_utf8_lossy(&body_bytes).into_owned());
    }

    Err(format!("too many redirects for {}", initial_url))
}

#[cfg(feature = "auto-peers")]
fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&data[pos..pos + rel_end])
            .map_err(|_| "invalid chunk size utf8")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{}'", size_hex))?;
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() || out.len() + size > MAX_HTTP_BODY {
            let take = data
                .len()
                .saturating_sub(pos)
                .min(MAX_HTTP_BODY.saturating_sub(out.len()));
            out.extend_from_slice(&data[pos..pos + take]);
            break;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // skip trailing \r\n
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uris_extracts_from_html_and_markdown() {
        let sample = r#"
            <td>tls://109.176.250.101:65534</td>
            * `tcp://Yggdrasil.UnderEu.Net:37001`, online 1 week+
            ignore socks://1.2.3.4:1080
            <a href="tls://syd.joel.net.au:8443">link</a>
        "#;
        let uris = parse_uris_from_text(sample);
        assert!(uris.contains(&"tls://109.176.250.101:65534".to_string()));
        assert!(uris.contains(&"tcp://Yggdrasil.UnderEu.Net:37001".to_string()));
        assert!(uris.contains(&"tls://syd.joel.net.au:8443".to_string()));
        assert!(!uris.iter().any(|u| u.starts_with("socks://")));
    }

    #[test]
    fn bundled_default_peers_are_valid() {
        let uris = parse_uris_from_text(DEFAULT_PEERS_TXT);
        assert!(uris.len() >= 5, "expected bundled fallback peers");
    }

    #[cfg(feature = "auto-peers")]
    #[test]
    fn parse_yggpeers_json_recursive() {
        let json = r#"{
            "peers": [
                {"uri": "tls://109.176.250.101:65534", "country": "at"},
                {"uri": "tcp://koishi.nadeko.net:44441", "uptime": 100}
            ]
        }"#;
        let uris = parse_yggpeers_json(json);
        assert_eq!(uris.len(), 2);
    }

    #[cfg(feature = "auto-peers")]
    #[test]
    fn decode_chunked_basic() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"hello world");
    }

    #[test]
    fn cooldown_exponential_backoff() {
        let mut rec = PeerRecord::default();
        rec.apply_cooldown(1000);
        assert_eq!(rec.cooldown_until_unix, 1600);
        rec.apply_cooldown(1000);
        assert_eq!(rec.cooldown_until_unix, 2800);
        rec.reset_health();
        assert_eq!(rec.cooldown_until_unix, 0);
        assert_eq!(rec.cooldown_step, 0);
    }

    #[test]
    fn auto_peers_disabled_when_group_password_or_allowed_keys_set() {
        let mut cfg = Config::default();
        assert!(AutoPeersSettings::from_config(&cfg, vec![], None).enabled);
        cfg.group_password = "secret".to_string();
        assert!(!AutoPeersSettings::from_config(&cfg, vec![], None).enabled);
        cfg.group_password.clear();
        cfg.allowed_public_keys.push("00".repeat(32));
        assert!(!AutoPeersSettings::from_config(&cfg, vec![], None).enabled);
    }

    #[test]
    fn dedup_entries_prefers_pinned_key() {
        let mut db = PeerDb::default();
        db.entries.insert(
            "tls://example.com:8884".to_string(),
            PeerRecord {
                tcp_rtt_ms: Some(120.0),
                last_probed_unix: 10,
                ..Default::default()
            },
        );
        db.entries.insert(
            "tls://example.com:8884?key=abcd".to_string(),
            PeerRecord {
                tcp_rtt_ms: Some(100.0),
                consecutive_fails: 1,
                ..Default::default()
            },
        );
        assert!(db.dedup_entries());
        assert_eq!(db.entries.len(), 1);
        let rec = db
            .entries
            .get("tls://example.com:8884?key=abcd")
            .expect("pinned entry kept");
        assert_eq!(rec.tcp_rtt_ms, Some(100.0));
        assert_eq!(rec.last_probed_unix, 10);
        assert_eq!(rec.consecutive_fails, 1);
    }

    #[test]
    fn rtt_comparison_helpers() {
        assert!(is_meaningfully_faster(20.0, 60.0));
        assert!(!is_meaningfully_faster(120.0, 30.0));
        assert!(!is_meaningfully_faster(10.0, 25.0)); // diff < 20ms
        assert!(!is_meaningfully_faster(45.0, 60.0)); // ratio > 0.70

        assert!(is_rtt_much_worse_than_tcp(120.0, 1.0));
        assert!(!is_rtt_much_worse_than_tcp(10.0, 1.0)); // diff < 20ms
        assert!(!is_rtt_much_worse_than_tcp(60.0, 40.0)); // <= 3x
    }

    #[test]
    fn pex_sign_and_verify_roundtrip() {
        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let now = now_unix();
        let ann = sign_pex_announce(&sk, &pk, "tls://1.1.1.1:443", now, false);
        assert!(verify_pex_announce(&ann, now));
        assert!(ann.uri.contains("?key="));

        let mut tampered_busy = ann.clone();
        tampered_busy.busy = true;
        assert!(!verify_pex_announce(&tampered_busy, now));

        let mut tampered_uri = ann.clone();
        tampered_uri.uri = format!("tls://1.0.0.1:443?key={}", ann.pubkey);
        assert!(!verify_pex_announce(&tampered_uri, now));

        let mut expired = ann.clone();
        expired.ts = now.saturating_sub(PEX_TTL_SECS + 10);
        assert!(!verify_pex_announce(&expired, now));

        let wrong_key_uri = sign_pex_announce(
            &sk,
            &pk,
            &format!("tls://1.1.1.1:443?key={}", "00".repeat(32)),
            now,
            false,
        );
        assert!(!verify_pex_announce(&wrong_key_uri, now));
    }

    #[test]
    fn public_routable_uri_filters_private_and_zero_port() {
        assert!(is_public_routable_uri("tls://1.1.1.1:443"));
        assert!(is_public_routable_uri("tls://peer.example.com:8443"));
        assert!(!is_public_routable_uri("tls://198.51.100.10:443"));
        assert!(!is_public_routable_uri("tcp://0.0.0.0:0"));
        assert!(!is_public_routable_uri("tcp://[::]:0"));
        assert!(!is_public_routable_uri("tls://192.168.1.10:443"));
        assert!(!is_public_routable_uri("tls://10.0.0.1:443"));
        assert!(!is_public_routable_uri("tls://100.64.0.1:443"));
        assert!(!is_public_routable_uri("tls://[fe80::1]:443"));
        assert!(!is_public_routable_uri("tls://[fd00::1]:443"));
        assert!(!is_public_routable_uri("tls://[200::1]:443"));
        assert!(!is_public_routable_uri("tls://localhost:443"));
        assert!(!is_public_routable_uri("quic://1.1.1.1:443"));
    }

    #[test]
    fn pex_prune_caps_entries_without_touching_site_peers() {
        let now = 1_700_000_000u64;
        let mut db = PeerDb::default();
        for i in 0..5 {
            db.entries.insert(
                format!("tls://203.0.113.{}:443", i + 1),
                PeerRecord {
                    last_seen_unix: now,
                    from_pex: false,
                    ..Default::default()
                },
            );
        }
        for i in 0..(PEX_MAX_ENTRIES + 30) {
            db.entries.insert(
                format!("tls://198.51.100.{}:{}", (i % 250) + 1, 10000 + i),
                PeerRecord {
                    last_seen_unix: now,
                    from_pex: true,
                    last_rtt_ms: Some(10.0 + i as f64),
                    last_ok_unix: if i < 10 { now } else { 0 },
                    ..Default::default()
                },
            );
        }
        db.prune(now);
        let pex_left = db.entries.values().filter(|r| r.from_pex).count();
        let site_left = db.entries.values().filter(|r| !r.from_pex).count();
        assert_eq!(pex_left, PEX_MAX_ENTRIES);
        assert_eq!(site_left, 5);
    }

    #[test]
    fn advertise_disabled_with_privacy_or_closed_network() {
        let mut cfg = Config::default();
        cfg.advertise_public_peer = true;
        assert!(AutoPeersSettings::from_config(&cfg, vec![], None).advertise_public_peer);
        cfg.node_info_privacy = true;
        assert!(!AutoPeersSettings::from_config(&cfg, vec![], None).advertise_public_peer);
        cfg.node_info_privacy = false;
        cfg.group_password = "secret".to_string();
        assert!(!AutoPeersSettings::from_config(&cfg, vec![], None).advertise_public_peer);
        cfg.group_password.clear();
        cfg.allowed_public_keys.push("00".repeat(32));
        assert!(!AutoPeersSettings::from_config(&cfg, vec![], None).advertise_public_peer);
    }

    #[test]
    fn derive_advertised_uris_prefers_explicit() {
        let explicit = vec!["tls://public.example.com:443".to_string()];
        let listen = vec!["tls://1.1.1.1:8443".to_string()];
        assert_eq!(derive_advertised_uris(&explicit, &listen), explicit);
        assert_eq!(derive_advertised_uris(&[], &listen), listen);
        assert!(derive_advertised_uris(&[], &["tcp://0.0.0.0:0".to_string()]).is_empty());
    }

    #[test]
    fn build_self_pex_filters_mismatched_key_and_does_not_fallback_to_listen() {
        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let bad_explicit = vec![
            "tls://192.168.1.10:443".to_string(),
            format!("tls://1.1.1.1:443?key={}", "00".repeat(32)),
        ];
        let listen = vec!["tls://1.1.1.1:8443".to_string()];
        assert!(build_self_pex_announces(&sk, &pk, &bad_explicit, &listen, now_unix(), false).is_empty());

        let mixed = vec![
            "tls://192.168.1.10:443".to_string(),
            "tls://public.example.com:443".to_string(),
        ];
        let out = build_self_pex_announces(&sk, &pk, &mixed, &listen, now_unix(), false);
        assert_eq!(out.len(), 1);
        assert!(verify_pex_announce(&out[0], now_unix()));
    }

    #[test]
    fn pick_best_probed_dedups_by_pinned_key() {
        let now = now_unix();
        let mut db = PeerDb::default();
        let key_a = "aa".repeat(32);
        let key_b = "bb".repeat(32);
        db.entries.insert(
            format!("tls://1.1.1.1:7771?key={}", key_a),
            PeerRecord { tcp_rtt_ms: Some(2.0), last_probed_unix: now, ..Default::default() },
        );
        db.entries.insert(
            format!("tls://1.0.0.1:7771?key={}", key_a),
            PeerRecord { tcp_rtt_ms: Some(3.0), last_probed_unix: now, ..Default::default() },
        );
        db.entries.insert(
            format!("tls://8.8.8.8:7771?key={}", key_b),
            PeerRecord { tcp_rtt_ms: Some(5.0), last_probed_unix: now, ..Default::default() },
        );

        let empty = HashSet::new();
        let picked = pick_best_probed(&db, &empty, &empty, &empty, now, 3);
        assert_eq!(picked.len(), 2);
        assert!(picked[0].0.contains("1.1.1.1"));
        assert!(picked[1].0.contains("8.8.8.8"));

        let mut ex_keys = HashSet::new();
        ex_keys.insert(key_a);
        let picked2 = pick_best_probed(&db, &empty, &empty, &ex_keys, now, 3);
        assert_eq!(picked2.len(), 1);
        assert!(picked2[0].0.contains("8.8.8.8"));
    }
}