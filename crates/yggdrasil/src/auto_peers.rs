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
const WALL_JUMP_THRESHOLD: Duration = Duration::from_secs(30);
const WAKE_GRACE_PERIOD: Duration = Duration::from_secs(45);
const OFFLINE_DROP_WINDOW: Duration = Duration::from_secs(45);

const DEAD_TIMEOUT: Duration = Duration::from_secs(90);
const FLAP_WINDOW: Duration = Duration::from_secs(15 * 60);
const FLAP_THRESHOLD: usize = 3;
const STABLE_RESET_UPTIME: Duration = Duration::from_secs(3600);
const MANUAL_RECOVERY_STABLE: Duration = Duration::from_secs(60);

const PROBE_INTERVAL: Duration = Duration::from_secs(150);
const PROBE_FAIL_THRESHOLD: u32 = 2;

const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1800);
const TCP_PROBE_BATCH: usize = 10;

const REPLACEMENT_TIMEOUT: Duration = Duration::from_secs(60);
const LATENCY_OPT_INTERVAL: Duration = Duration::from_secs(45 * 60);
const LATENCY_OPT_RATIO: f64 = 0.70; // new RTT must be <= 70% of old
const LATENCY_OPT_MIN_DIFF_MS: f64 = 20.0;

const SOURCE_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const DB_SAVE_INTERVAL: Duration = Duration::from_secs(5 * 60);
const DB_MAX_ENTRIES: usize = 200;
const DB_PRUNE_AGE_SECS: u64 = 30 * 24 * 3600;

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
}

impl AutoPeersSettings {
    pub fn from_config(cfg: &Config, manual_peers: Vec<String>, config_path: Option<&str>) -> Self {
        let enabled = cfg.auto_peers
            && cfg.group_password.is_empty()
            && cfg.allowed_public_keys.is_empty();
        let cache_path = resolve_cache_path(&cfg.auto_peers_cache, config_path);
        Self {
            enabled,
            target_count: cfg.auto_peers_count,
            manual_peers,
            cache_path,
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

fn scheme_bonus_ms(uri: &str) -> f64 {
    if uri.starts_with("tls://") || uri.starts_with("wss://") || uri.starts_with("quic://") {
        0.0
    } else {
        15.0
    }
}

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
}

impl PeerRecord {
    fn is_cooled(&self, now: u64) -> bool {
        self.cooldown_until_unix > now
    }

    fn effective_rtt_ms(&self) -> f64 {
        self.last_rtt_ms
            .or(self.tcp_rtt_ms)
            .unwrap_or(500.0)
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
        db
    }

    fn seed_defaults(&mut self) -> bool {
        let now = now_unix();
        let mut changed = false;
        for uri in parse_uris_from_text(DEFAULT_PEERS_TXT) {
            if let std::collections::hash_map::Entry::Vacant(e) = self.entries.entry(uri) {
                e.insert(PeerRecord {
                    last_seen_unix: now,
                    ..Default::default()
                });
                changed = true;
            }
        }
        changed
    }

    fn merge_discovered(&mut self, uris: Vec<String>) -> usize {
        let now = now_unix();
        let mut added = 0usize;
        for uri in uris {
            if let Some(rec) = self.entries.get_mut(&uri) {
                rec.last_seen_unix = now;
            } else {
                self.entries.insert(
                    uri,
                    PeerRecord {
                        last_seen_unix: now,
                        ..Default::default()
                    },
                );
                added += 1;
            }
        }
        self.prune(now);
        added
    }

    fn prune(&mut self, now: u64) {
        self.entries.retain(|_, rec| {
            rec.last_seen_unix == 0 || now.saturating_sub(rec.last_seen_unix) < DB_PRUNE_AGE_SECS
        });
        if self.entries.len() > DB_MAX_ENTRIES {
            let mut items: Vec<(String, f64, u64)> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.score(k), v.last_ok_unix))
                .collect();
            items.sort_by(|a, b| {
                (b.2 > 0).cmp(&(a.2 > 0))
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
    down_since: Option<Instant>,
    up_since: Option<Instant>,
    disconnects: VecDeque<Instant>,
    last_probe: Option<Instant>,
    probe_fails: u32,
}

impl Default for RuntimePeerState {
    fn default() -> Self {
        Self {
            was_up: false,
            down_since: Some(Instant::now()),
            up_since: None,
            disconnects: VecDeque::new(),
            last_probe: None,
            probe_fails: 0,
        }
    }
}

struct PendingReplacement {
    old_uri: String,
    new_uri: String,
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
    let mut db_dirty = false;
    let mut last_save = Instant::now();

    let mut active_auto: HashSet<String> = HashSet::new();
    let mut rt: HashMap<String, RuntimePeerState> = HashMap::new();
    let mut pending_replace: Option<PendingReplacement> = None;

    let mut last_wall = SystemTime::now();
    let mut grace_until: Option<Instant> = None;
    let mut offline = false;
    let mut last_latency_opt = Instant::now();
    let mut last_fetch_attempt: Option<Instant> = None;

    let mut first_tick = true;

    loop {
        if !first_tick {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = settings_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let new_settings = settings_rx.borrow().clone();
                    if new_settings.cache_path != settings.cache_path {
                        if db_dirty {
                            let _ = db.save_atomic(&settings.cache_path);
                            db_dirty = false;
                        }
                        db = PeerDb::load(&new_settings.cache_path);
                    }
                    for m in &new_settings.manual_peers {
                        active_auto.remove(m);
                    }
                    if !new_settings.enabled && !active_auto.is_empty() {
                        tracing::info!("auto_peers disabled — removing {} managed peer(s)", active_auto.len());
                        for uri in active_auto.drain() {
                            let _ = core.remove_peer(&uri).await;
                            rt.remove(&uri);
                        }
                        pending_replace = None;
                    }
                    settings = new_settings;
                }
                _ = tokio::time::sleep(TICK_INTERVAL) => {}
            }
        } else {
            first_tick = false;
        }

        if cancel.is_cancelled() {
            break;
        }

        let wall_now = SystemTime::now();
        if let Ok(elapsed) = wall_now.duration_since(last_wall) {
            if elapsed >= WALL_JUMP_THRESHOLD {
                tracing::info!(
                    "auto_peers: wall-clock jumped {}s (sleep/wake) — entering {}s grace period",
                    elapsed.as_secs(),
                    WAKE_GRACE_PERIOD.as_secs()
                );
                grace_until = Some(Instant::now() + WAKE_GRACE_PERIOD);
                for st in rt.values_mut() {
                    st.disconnects.clear();
                    st.probe_fails = 0;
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

        #[cfg(feature = "auto-peers")]
        {
            let stale = now_u.saturating_sub(db.last_fetched_unix) >= SOURCE_REFRESH_INTERVAL.as_secs();
            let retry_ok = last_fetch_attempt
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(3600));
            if !offline && (stale || db.entries.len() < 5) && retry_ok {
                last_fetch_attempt = Some(now_inst);
                let fetched = fetch_all_sources().await;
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
        #[cfg(not(feature = "auto-peers"))]
        let _ = (&mut last_fetch_attempt, SOURCE_REFRESH_INTERVAL);

        let peers_snap = core.get_peers().await;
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
                    st.up_since = Some(now_inst);
                    st.down_since = None;
                    st.probe_fails = 0;
                }
                if let Some(p) = info {
                    if p.latency_ms > 0.0 {
                        let rec = db.entries.entry(uri.clone()).or_default();
                        rec.last_rtt_ms = Some(p.latency_ms);
                        rec.last_ok_unix = now_u;
                        rec.last_seen_unix = now_u;
                        db_dirty = true;
                    }
                    if st.up_since.map_or(false, |t| now_inst.duration_since(t) >= STABLE_RESET_UPTIME) {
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
                    if !in_grace {
                        st.disconnects.push_back(now_inst);
                    }
                } else if st.down_since.is_none() {
                    st.down_since = Some(now_inst);
                }
            }
            st.was_up = is_up;

            while let Some(&front) = st.disconnects.front() {
                if now_inst.duration_since(front) > FLAP_WINDOW {
                    st.disconnects.pop_front();
                } else {
                    break;
                }
            }
            if st.down_since.map_or(false, |d| now_inst.duration_since(d) <= OFFLINE_DROP_WINDOW) {
                recent_drops += 1;
            }
        }

        if tracked_count > 0 && up_count == 0 {
            if recent_drops >= tracked_count.min(2) {
                if !offline {
                    tracing::warn!("auto_peers: all peers dropped — assuming local network outage, pausing penalties");
                    offline = true;
                }
            } else if !offline {
                let probe_targets = pick_candidates(&db, &HashSet::new(), &HashSet::new(), now_u, 3);
                if !probe_targets.is_empty() {
                    let results = tcp_probe_batch(&probe_targets).await;
                    if results.iter().all(|(_, r)| r.is_none()) {
                        tracing::warn!("auto_peers: connectivity probes failed — entering offline mode");
                        offline = true;
                    }
                }
            }
        } else if up_count > 0 && offline {
            tracing::info!("auto_peers: connectivity restored");
            offline = false;
        }

        if offline {
            continue;
        }

        if !in_grace {
            for uri in &tracked_uris {
                let Some(info) = peer_by_uri.get(uri.as_str()).copied() else {
                    continue;
                };
                if !info.up || info.rx_rate > 0 || info.tx_rate > 0 {
                    continue;
                }
                let st = rt.entry(uri.clone()).or_default();
                let due = st.last_probe.map_or(true, |t| now_inst.duration_since(t) >= PROBE_INTERVAL);
                if !due {
                    continue;
                }
                st.last_probe = Some(now_inst);
                let key = info.key;
                match core.proto_handler().send_get_self_request(key).await {
                    Ok(_) => {
                        st.probe_fails = 0;
                    }
                    Err(_) => {
                        st.probe_fails += 1;
                        tracing::debug!(
                            "auto_peers: idle probe failed for {} ({}/{})",
                            uri,
                            st.probe_fails,
                            PROBE_FAIL_THRESHOLD
                        );
                    }
                }
                break;
            }
        }
    }
}

fn pick_candidates(
    db: &PeerDb,
    exclude_uris: &HashSet<String>,
    exclude_hosts: &HashSet<String>,
    now_u: u64,
    limit: usize,
) -> Vec<String> {
    let mut items: Vec<(String, f64, bool)> = db
        .entries
        .iter()
        .filter(|(uri, _)| !exclude_uris.contains(*uri))
        .filter(|(uri, _)| !exclude_hosts.contains(&uri_host_key(uri)))
        .filter(|(uri, _)| validate_link_uri(uri, false).is_ok())
        .map(|(uri, rec)| {
            let cooled = rec.is_cooled(now_u);
            (uri.clone(), rec.score(uri), cooled)
        })
        .collect();

    items.sort_by(|a, b| {
        a.2.cmp(&b.2)
            .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    });

    let mut seen_hosts = HashSet::new();
    let mut out = Vec::with_capacity(limit);
    for (uri, _, cooled) in items {
        if cooled && !out.is_empty() {
            break;
        }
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

async fn tcp_probe_batch(uris: &[String]) -> Vec<(String, Option<f64>)> {
    let mut handles = Vec::with_capacity(uris.len());
    for uri in uris {
        let uri = uri.clone();
        handles.push(tokio::spawn(async move {
            let rtt = tcp_probe_one(&uri).await;
            (uri, rtt)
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

async fn tcp_probe_one(uri: &str) -> Option<f64> {
    let url = Url::parse(uri).ok()?;
    if url.scheme() == "quic" {
        return Some(250.0);
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    let target = format!("{}:{}", host, port);
    let started = Instant::now();
    let res = tokio::time::timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(&target)).await;
    match res {
        Ok(Ok(stream)) => {
            drop(stream);
            Some(started.elapsed().as_secs_f64() * 1000.0)
        }
        _ => None,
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
                            || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | '(' | ',' | ';' | '|' | ']' | '}')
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
async fn fetch_all_sources() -> Vec<String> {
    let mut all = Vec::new();
    let mut seen = HashSet::new();

    let mut add = |uris: Vec<String>| {
        for u in uris {
            if seen.insert(u.clone()) {
                all.push(u);
            }
        }
    };

    if let Ok(body) = http_get(SOURCE_YGGPEERS_JSON).await {
        add(parse_yggpeers_json(&body));
    }

    if let Ok(body) = http_get(SOURCE_PUBLICPEERS_HTML).await {
        add(parse_uris_from_text(&body));
    }

    if let Ok(tree_json) = http_get(SOURCE_GITHUB_TREE).await {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&tree_json) {
            let mut md_paths: Vec<String> = val
                .get("tree")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|e| e.get("type").and_then(|t| t.as_str()) == Some("blob"))
                        .filter_map(|e| e.get("path").and_then(|p| p.as_str()))
                        .filter(|p| p.ends_with(".md") && p.contains('/'))
                        .map(|p| p.to_string())
                        .collect()
                })
                .unwrap_or_default();
            let seed = now_unix() as usize;
            if !md_paths.is_empty() {
                let len = md_paths.len();
                md_paths.rotate_left(seed % len);
            }
            for path in md_paths.into_iter().take(MAX_GITHUB_MD_FILES) {
                let raw_url = format!("{}{}", SOURCE_GITHUB_RAW_PREFIX, path);
                if let Ok(md) = http_get(&raw_url).await {
                    add(parse_uris_from_text(&md));
                }
            }
        }
    }

    all
}

#[cfg(feature = "auto-peers")]
fn https_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let root_store = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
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
                tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
                tls.flush().await.map_err(|e| e.to_string())?;
                let mut limited = tls.take((MAX_HTTP_BODY + 16384) as u64);
                limited.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            } else {
                let mut tcp = tcp;
                tcp.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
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
            let Some((k, v)) = l.split_once(':') else { return false };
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
            let take = (data.len().saturating_sub(pos)).min(MAX_HTTP_BODY.saturating_sub(out.len()));
            out.extend_from_slice(&data[pos..pos + take]);
            break;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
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
}