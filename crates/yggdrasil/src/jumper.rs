//! Built-in NAT traversal ("jumper") for direct QUIC links between Yggdrasil-ng nodes.
//!
//! Signaling runs over `proto.rs` (`TYPE_PROTO_JUMPER`), so no extra port needs to be
//! opened in the built-in firewall. Each address family uses a single UDP socket
//! shared between STUN lookups, hole-punch probes, and `quinn` (works identically on
//! Linux, Windows, and OpenWrt).

#[cfg(feature = "quic")]
use std::collections::{HashMap, VecDeque};
#[cfg(any(feature = "quic", test))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
#[cfg(feature = "quic")]
use std::time::{Duration, Instant, SystemTime};

#[cfg(feature = "quic")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "quic")]
use tokio::sync::{mpsc, watch};
#[cfg(feature = "quic")]
use tokio::task::JoinHandle;
#[cfg(feature = "quic")]
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::core::Core;

#[cfg(any(feature = "quic", test))]
const STUN_MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
#[cfg(any(feature = "quic", test))]
const PROBE_MAGIC: &[u8; 4] = b"JPRP";
#[cfg(any(feature = "quic", test))]
const ACK_MAGIC: &[u8; 4] = b"JPRA";

#[cfg(feature = "quic")]
const TICK_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(feature = "quic")]
const WALL_JUMP_THRESHOLD: Duration = Duration::from_secs(30);
#[cfg(feature = "quic")]
const WAKE_GRACE_PERIOD: Duration = Duration::from_secs(25);
#[cfg(feature = "quic")]
const STUN_CACHE_TTL: Duration = Duration::from_secs(180);
#[cfg(feature = "quic")]
const STUN_MIN_REFRESH: Duration = Duration::from_secs(30);
#[cfg(feature = "quic")]
const STUN_DNS_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(feature = "quic")]
const STUN_TIMEOUT: Duration = Duration::from_millis(1200);
#[cfg(feature = "quic")]
const STUN_FAMILY_TIMEOUT: Duration = Duration::from_millis(2500);
#[cfg(feature = "quic")]
const STUN_DEAD_TTL: Duration = Duration::from_secs(600);
#[cfg(feature = "quic")]
const STUN_NO_ROUTE_BACKOFF: Duration = Duration::from_secs(600);
#[cfg(feature = "quic")]
const STUN_WARN_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(feature = "quic")]
const MAX_STUN_PROBES_PER_FAMILY: usize = 12;
#[cfg(feature = "quic")]
const MAX_CANDS_PER_FAMILY: usize = 3;
#[cfg(feature = "quic")]
const PUNCH_RETRIES: usize = 16;
#[cfg(feature = "quic")]
const PUNCH_INTERVAL: Duration = Duration::from_millis(250);
#[cfg(feature = "quic")]
const QUIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
#[cfg(feature = "quic")]
const QUIC_STREAM_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(feature = "quic")]
const QUALITY_INTERVAL: Duration = Duration::from_secs(15);
#[cfg(feature = "quic")]
const QUALITY_MIN_PACKETS: u64 = 20;
#[cfg(feature = "quic")]
const QUALITY_LOSS_LIMIT: f64 = 0.15;
#[cfg(feature = "quic")]
const QUALITY_BAD_SAMPLES: u32 = 3;
#[cfg(feature = "quic")]
const QUALITY_RTT_SAMPLES: u32 = 4;
#[cfg(feature = "quic")]
const QUALITY_RTT_FLOOR: Duration = Duration::from_millis(100);
#[cfg(feature = "quic")]
const QUALITY_LOAD_PACKETS: u64 = 300;
#[cfg(feature = "quic")]
const RELAY_CMP_MARGIN_NUM: u32 = 5;
#[cfg(feature = "quic")]
const RELAY_CMP_MARGIN_DEN: u32 = 4;
#[cfg(feature = "quic")]
const RELAY_CMP_MIN_DIFF: Duration = Duration::from_millis(25);
#[cfg(feature = "quic")]
const STABLE_LINK_UPTIME: Duration = Duration::from_secs(10 * 60);
#[cfg(feature = "quic")]
const FLAP_WINDOW: Duration = Duration::from_secs(15 * 60);
#[cfg(feature = "quic")]
const FLAP_THRESHOLD: usize = 3;
#[cfg(feature = "quic")]
const FAIL_COOLDOWNS_SECS: &[u64] = &[15, 60, 300, 600];
#[cfg(feature = "quic")]
const NO_ANSWER_COOLDOWNS_SECS: &[u64] = &[30, 300, 3600, 7200];
#[cfg(feature = "quic")]
const PENALTY_COOLDOWNS_SECS: &[u64] = &[600, 1800];
#[cfg(feature = "quic")]
const MAX_SHARED_RELAYS: usize = 4;
#[cfg(feature = "quic")]
const MAX_ACTIVE_RELAY_LINKS: usize = 4;
#[cfg(feature = "quic")]
const RELAY_PROBE_TIMEOUT: Duration = Duration::from_millis(1800);
#[cfg(feature = "quic")]
const RELAY_SESSION_GRACE: Duration = Duration::from_secs(60);
#[cfg(feature = "quic")]
const RELAY_SELECT_INTERVAL: Duration = Duration::from_secs(45);
#[cfg(feature = "quic")]
const RELAY_NO_SUPPORT_COOLDOWNS_SECS: &[u64] = &[60, 300, 600];
#[cfg(feature = "quic")]
const RELAY_MIN_RECHECK_GAP: Duration = Duration::from_secs(10);
#[cfg(feature = "quic")]
const RELAY_LIST_TIMEOUT: Duration = Duration::from_secs(4);
#[cfg(feature = "quic")]
const RELAY_PROBE_COUNT: usize = 5;
#[cfg(feature = "quic")]
const RELAY_LOSS_DIFF_MIN: usize = 2;
#[cfg(feature = "quic")]
const RELAY_PROBE_REPLY_TIMEOUT: Duration = Duration::from_millis(1200);
#[cfg(feature = "quic")]
const RELAY_MAX_CANDIDATES: usize = 6;
#[cfg(feature = "quic")]
const RELAY_MAX_SHARED_KEYS: usize = 32;
#[cfg(feature = "quic")]
const RELAY_SWITCH_RATIO_NUM: u32 = 4; // candidate <= current * 4/5 (20% faster)
#[cfg(feature = "quic")]
const RELAY_SWITCH_RATIO_DEN: u32 = 5;
#[cfg(feature = "quic")]
const RELAY_SWITCH_MIN_DIFF: Duration = Duration::from_millis(20);
#[cfg(feature = "quic")]
const RELAY_SWITCH_WINS_NEEDED: u32 = 2;
#[cfg(feature = "quic")]
const RELAY_SWITCH_WINS_LOADED: u32 = 3;
#[cfg(feature = "quic")]
const RELAY_LOADED_RATE_BPS: usize = 64 * 1024;
#[cfg(feature = "quic")]
const RELAY_PIN_TTL: Duration = Duration::from_secs(180);
#[cfg(feature = "quic")]
const RELAY_LIST_REQ_COOLDOWN: Duration = Duration::from_secs(15);
#[cfg(feature = "quic")]
const RELAY_PROBE_WINDOW: Duration = Duration::from_secs(10);
#[cfg(feature = "quic")]
const RELAY_PROBE_MAX_PER_WINDOW: u32 = 48;
#[cfg(feature = "quic")]
const RELAY_SELECT_COOLDOWN: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumperSettings {
    /// Respects both `cfg.jumper` and `cfg.node_info_privacy`.
    pub enabled: bool,
    pub stun_servers: Vec<String>,
}

impl JumperSettings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            enabled: cfg.jumper && !cfg.node_info_privacy,
            stun_servers: cfg.jumper_stun_servers.clone(),
        }
    }
}

#[cfg(feature = "quic")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum JumperSignal {
    Offer {
        id: u64,
        token: u64,
        cands: Vec<SocketAddr>,
        sym: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        relays: Vec<String>,
    },
    Answer {
        id: u64,
        token: u64,
        cands: Vec<SocketAddr>,
        sym: bool,
        #[serde(default)]
        prep_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        relays: Vec<String>,
    },
    RelayListReq {
        id: u64,
    },
    RelayListRes {
        id: u64,
        keys: Vec<String>,
    },
    RelayProbe {
        id: u64,
        relay: String,
    },
    RelayProbeAck {
        id: u64,
    },
    RelaySelect {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay: Option<String>,
    },
}

#[cfg(feature = "quic")]
fn parse_key_hex(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

/// Check whether a connected peer URI may be shared in `RelayListRes`
/// (excludes password-protected links, LAN/private/VPN IPs, and overlays).
/// Allows `quic://` relays unlike `auto_peers::is_public_routable_uri`.
#[cfg(any(feature = "quic", test))]
fn is_shareable_relay_peer(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if !matches!(url.scheme(), "tcp" | "tls" | "ws" | "wss" | "quic") {
        return false;
    }
    if url.query_pairs().any(|(k, _)| k == "password") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".onion")
        || lower.ends_with(".b32.i2p")
        || lower.contains('%')
    {
        return false;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return crate::auto_peers::is_public_ip(ip);
    }
    true
}

#[cfg(feature = "quic")]
fn median_duration(samples: &mut [Duration]) -> Duration {
    if samples.is_empty() {
        return Duration::MAX;
    }
    samples.sort_unstable();
    let mid = samples.len() / 2;
    if samples.len() % 2 == 1 {
        samples[mid]
    } else {
        (samples[mid - 1] + samples[mid]) / 2
    }
}

#[cfg(feature = "quic")]
#[derive(Clone, Debug)]
struct RelayProbeStat {
    key: [u8; 32],
    received: usize,
    rtt: Duration,
}

#[cfg(feature = "quic")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayDecision {
    Keep([u8; 32]),
    Switch([u8; 32]),
    Clear,
}

#[cfg(feature = "quic")]
#[derive(Default)]
struct RelaySelectState {
    in_flight: bool,
    selected: Option<[u8; 32]>,
    pending_candidate: Option<[u8; 32]>,
    pending_wins: u32,
    no_support_step: usize,
    last_check: Option<Instant>,
    next_check: Option<Instant>,
}

#[cfg(feature = "quic")]
impl RelaySelectState {
    fn reset_on_wake(&mut self) {
        self.pending_candidate = None;
        self.pending_wins = 0;
        self.no_support_step = 0;
        self.last_check = None;
        self.next_check = None;
    }

    fn record_no_support(&mut self, now: Instant) {
        let idx = self
            .no_support_step
            .min(RELAY_NO_SUPPORT_COOLDOWNS_SECS.len() - 1);
        self.next_check = Some(now + Duration::from_secs(RELAY_NO_SUPPORT_COOLDOWNS_SECS[idx]));
        self.no_support_step =
            (self.no_support_step + 1).min(RELAY_NO_SUPPORT_COOLDOWNS_SECS.len());
    }

    fn nudge_recheck(&mut self, now: Instant) {
        if self.in_flight || self.no_support_step > 0 {
            return;
        }
        let earliest = self
            .last_check
            .map_or(now, |t| t + RELAY_MIN_RECHECK_GAP)
            .max(now);
        if self.next_check.map_or(true, |cur| earliest < cur) {
            self.next_check = Some(earliest);
        }
    }
}

#[cfg(feature = "quic")]
#[derive(Default)]
struct RelayRateLimiter {
    list_req: HashMap<[u8; 32], Instant>,
    probe_win: HashMap<[u8; 32], (Instant, u32)>,
    select_req: HashMap<[u8; 32], Instant>,
}

#[cfg(feature = "quic")]
impl RelayRateLimiter {
    fn allow_list_req(&mut self, from: [u8; 32], now: Instant, cooldown: Duration) -> bool {
        if self
            .list_req
            .get(&from)
            .map_or(false, |t| now.duration_since(*t) < cooldown)
        {
            return false;
        }
        if self.list_req.len() > 256 {
            self.list_req
                .retain(|_, t| now.duration_since(*t) < cooldown);
        }
        self.list_req.insert(from, now);
        true
    }

    fn allow_probe(
        &mut self,
        from: [u8; 32],
        now: Instant,
        window: Duration,
        max_per_window: u32,
    ) -> bool {
        if self.probe_win.len() > 256 {
            self.probe_win
                .retain(|_, (start, _)| now.duration_since(*start) < window);
        }
        let entry = self.probe_win.entry(from).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= max_per_window {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn allow_select(
        &mut self,
        from: [u8; 32],
        now: Instant,
        cooldown: Duration,
        is_clear: bool,
    ) -> bool {
        if is_clear {
            return true;
        }
        if self
            .select_req
            .get(&from)
            .map_or(false, |t| now.duration_since(*t) < cooldown)
        {
            return false;
        }
        if self.select_req.len() > 256 {
            self.select_req
                .retain(|_, t| now.duration_since(*t) < cooldown);
        }
        self.select_req.insert(from, now);
        true
    }
}

#[cfg(feature = "quic")]
#[derive(Default)]
struct PendingRelayWaits {
    lists: HashMap<u64, tokio::sync::oneshot::Sender<Vec<String>>>,
    probes: HashMap<u64, tokio::sync::oneshot::Sender<()>>,
}

#[cfg(feature = "quic")]
fn evaluate_relay_switch(
    state: &mut RelaySelectState,
    stats: &[RelayProbeStat],
    cur_loaded: bool,
) -> RelayDecision {
    let best = stats
        .iter()
        .filter(|s| s.received > 0)
        .max_by(|a, b| a.received.cmp(&b.received).then_with(|| b.rtt.cmp(&a.rtt)));

    let Some(best) = best else {
        state.pending_candidate = None;
        state.pending_wins = 0;
        return RelayDecision::Clear;
    };

    let Some(cur_key) = state.selected else {
        state.pending_candidate = None;
        state.pending_wins = 0;
        return RelayDecision::Switch(best.key);
    };

    let Some(cur) = stats.iter().find(|s| s.key == cur_key) else {
        state.pending_candidate = None;
        state.pending_wins = 0;
        return RelayDecision::Switch(best.key);
    };

    if cur.received == 0 {
        state.pending_candidate = None;
        state.pending_wins = 0;
        return RelayDecision::Switch(best.key);
    }

    if best.key == cur_key {
        state.pending_candidate = None;
        state.pending_wins = 0;
        return RelayDecision::Keep(cur_key);
    }

    let loss_diff = best.received.saturating_sub(cur.received);
    let severe_loss = cur.received * 3 <= RELAY_PROBE_COUNT;
    let better = if severe_loss && best.received > cur.received {
        // Severe loss (>= ~67% dropped): switch immediately.
        state.pending_candidate = None;
        state.pending_wins = 0;
        return RelayDecision::Switch(best.key);
    } else if loss_diff >= RELAY_LOSS_DIFF_MIN {
        true
    } else if best.received >= cur.received {
        // Ignore a single-probe difference when RTTs are comparable;
        // still allow switching on a clear RTT win (>=20% and >=20ms).
        cur.rtt.saturating_sub(best.rtt) >= RELAY_SWITCH_MIN_DIFF
            && best.rtt.saturating_mul(RELAY_SWITCH_RATIO_DEN)
                <= cur.rtt.saturating_mul(RELAY_SWITCH_RATIO_NUM)
    } else {
        false
    };

    if better {
        if state.pending_candidate == Some(best.key) {
            state.pending_wins = state.pending_wins.saturating_add(1);
        } else {
            state.pending_candidate = Some(best.key);
            state.pending_wins = 1;
        }
        let wins_needed = if cur_loaded {
            RELAY_SWITCH_WINS_LOADED
        } else {
            RELAY_SWITCH_WINS_NEEDED
        };
        if state.pending_wins >= wins_needed {
            state.pending_candidate = None;
            state.pending_wins = 0;
            return RelayDecision::Switch(best.key);
        }
    } else {
        state.pending_candidate = None;
        state.pending_wins = 0;
    }

    RelayDecision::Keep(cur_key)
}

#[cfg(feature = "quic")]
enum RelayCheckOutcome {
    Done {
        key: [u8; 32],
        stats: Vec<RelayProbeStat>,
    },
    NoSupport {
        key: [u8; 32],
    },
}

#[cfg(feature = "quic")]
async fn send_relay_select(core: &Core, peer_key: [u8; 32], relay: Option<[u8; 32]>) {
    let msg = JumperSignal::RelaySelect {
        relay: relay.map(hex::encode),
    };
    if let Ok(bytes) = serde_json::to_vec(&msg) {
        if let Some(rk) = relay {
            if core
                .send_jumper_message_via(peer_key, rk, bytes.clone())
                .await
                .is_ok()
            {
                return;
            }
        }
        let _ = core.proto_handler().send_jumper_message(peer_key, bytes).await;
    }
}

#[cfg(feature = "quic")]
async fn probe_shared_relays(
    core: Arc<Core>,
    peer_key: [u8; 32],
    current_relay: Option<[u8; 32]>,
    waits: Arc<std::sync::Mutex<PendingRelayWaits>>,
) -> RelayCheckOutcome {
    let list_id: u64 = rand::random();
    let (list_tx, list_rx) = tokio::sync::oneshot::channel();
    if let Ok(mut w) = waits.lock() {
        w.lists.insert(list_id, list_tx);
    }
    let req = JumperSignal::RelayListReq { id: list_id };
    let Ok(req_bytes) = serde_json::to_vec(&req) else {
        if let Ok(mut w) = waits.lock() {
            w.lists.remove(&list_id);
        }
        return RelayCheckOutcome::NoSupport { key: peer_key };
    };
    if core
        .proto_handler()
        .send_jumper_message(peer_key, req_bytes)
        .await
        .is_err()
    {
        if let Ok(mut w) = waits.lock() {
            w.lists.remove(&list_id);
        }
        return RelayCheckOutcome::NoSupport { key: peer_key };
    }

    let remote_keys = match tokio::time::timeout(RELAY_LIST_TIMEOUT, list_rx).await {
        Ok(Ok(keys)) => keys,
        _ => {
            if let Ok(mut w) = waits.lock() {
                w.lists.remove(&list_id);
            }
            return RelayCheckOutcome::NoSupport { key: peer_key };
        }
    };

    let my_peers = core.get_peers().await;
    let mut my_rtts: HashMap<[u8; 32], f64> = HashMap::new();
    for p in my_peers.iter().filter(|p| p.up && p.key != [0u8; 32]) {
        if p.key == core.public_key || p.key == peer_key {
            continue;
        }
        let rtt = if p.latency_ms > 0.0 {
            p.latency_ms
        } else {
            10_000.0
        };
        my_rtts
            .entry(p.key)
            .and_modify(|cur| *cur = cur.min(rtt))
            .or_insert(rtt);
    }

    let mut candidates: Vec<([u8; 32], bool, f64)> = Vec::new();
    for raw in remote_keys {
        let Some(k) = parse_key_hex(&raw) else {
            continue;
        };
        if let Some(&rtt) = my_rtts.get(&k) {
            if !candidates.iter().any(|(ck, _, _)| *ck == k) {
                candidates.push((k, current_relay == Some(k), rtt));
            }
        }
    }
    if candidates.is_empty() {
        return RelayCheckOutcome::Done {
            key: peer_key,
            stats: Vec::new(),
        };
    }

    // Always re-probe the currently pinned relay first, then lowest local RTT.
    candidates.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
    });
    candidates.truncate(RELAY_MAX_CANDIDATES);

    let mut set = tokio::task::JoinSet::new();
    for (relay_key, _, _) in candidates {
        let core_c = core.clone();
        let waits_c = waits.clone();
        let relay_hex = hex::encode(relay_key);
        set.spawn(async move {
            let mut rtts = Vec::with_capacity(RELAY_PROBE_COUNT);
            for _ in 0..RELAY_PROBE_COUNT {
                let probe_id: u64 = rand::random();
                let (ptx, prx) = tokio::sync::oneshot::channel();
                if let Ok(mut w) = waits_c.lock() {
                    w.probes.insert(probe_id, ptx);
                }
                let msg = JumperSignal::RelayProbe {
                    id: probe_id,
                    relay: relay_hex.clone(),
                };
                let Ok(bytes) = serde_json::to_vec(&msg) else {
                    if let Ok(mut w) = waits_c.lock() {
                        w.probes.remove(&probe_id);
                    }
                    continue;
                };
                let t0 = Instant::now();
                if core_c
                    .send_jumper_message_via(peer_key, relay_key, bytes)
                    .await
                    .is_err()
                {
                    if let Ok(mut w) = waits_c.lock() {
                        w.probes.remove(&probe_id);
                    }
                    continue;
                }
                match tokio::time::timeout(RELAY_PROBE_REPLY_TIMEOUT, prx).await {
                    Ok(Ok(())) => {
                        rtts.push(t0.elapsed());
                    }
                    _ => {
                        if let Ok(mut w) = waits_c.lock() {
                            w.probes.remove(&probe_id);
                        }
                    }
                }
            }
            let received = rtts.len();
            let rtt = median_duration(&mut rtts);
            RelayProbeStat {
                key: relay_key,
                received,
                rtt,
            }
        });
    }

    let mut stats = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(st) = res {
            stats.push(st);
        }
    }
    RelayCheckOutcome::Done {
        key: peer_key,
        stats,
    }
}

#[cfg(feature = "quic")]
fn is_direct_worse_than_relay(direct_rtt: Duration, relay_rtt: Duration) -> bool {
    if direct_rtt.is_zero() || relay_rtt.is_zero() {
        return false;
    }
    direct_rtt.saturating_sub(relay_rtt) >= RELAY_CMP_MIN_DIFF
        && direct_rtt.saturating_mul(RELAY_CMP_MARGIN_DEN)
            > relay_rtt.saturating_mul(RELAY_CMP_MARGIN_NUM)
}

#[cfg(feature = "quic")]
fn relay_uri_has_password(uri: &str) -> bool {
    url::Url::parse(uri)
        .ok()
        .map_or(false, |u| u.query_pairs().any(|(k, _)| k == "password"))
}

#[cfg(feature = "quic")]
fn relay_uri_pinned_key(uri: &str) -> Option<[u8; 32]> {
    let url = url::Url::parse(uri).ok()?;
    let hex_key = url
        .query_pairs()
        .find(|(k, v)| k == "key" && !v.is_empty())
        .map(|(_, v)| v.into_owned())?;
    let bytes = hex::decode(hex_key).ok()?;
    bytes.try_into().ok()
}

#[cfg(feature = "quic")]
fn relay_uri_with_key(uri: &str, key: &[u8; 32]) -> String {
    if relay_uri_pinned_key(uri).is_some() {
        return uri.to_string();
    }
    let key_hex = hex::encode(key);
    if uri.contains('?') {
        format!("{}&key={}", uri, key_hex)
    } else {
        format!("{}?key={}", uri, key_hex)
    }
}

#[cfg(feature = "quic")]
fn relay_uri_host(uri: &str) -> Option<String> {
    url::Url::parse(uri)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

#[cfg(feature = "quic")]
fn can_use_relay_fallback(core: &Core) -> bool {
    let cfg = core.config.load();
    !cfg.node_info_privacy && cfg.group_password.is_empty() && cfg.allowed_public_keys.is_empty()
}

#[cfg(feature = "quic")]
async fn collect_public_relays(core: &Core) -> Vec<String> {
    if !can_use_relay_fallback(core) {
        return Vec::new();
    }
    let mut peers: Vec<(f64, String)> = core
        .get_peers()
        .await
        .into_iter()
        .filter(|p| {
            !p.inbound
                && p.up
                && p.key != [0u8; 32]
                && !relay_uri_has_password(&p.uri)
                && crate::auto_peers::is_public_routable_uri(&p.uri)
        })
        .map(|p| {
            let rtt = if p.latency_ms > 0.0 {
                p.latency_ms
            } else {
                10_000.0
            };
            (rtt, relay_uri_with_key(&p.uri, &p.key))
        })
        .collect();
    peers.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    peers.dedup_by(|a, b| a.1 == b.1);
    peers
        .into_iter()
        .take(MAX_SHARED_RELAYS)
        .map(|(_, uri)| uri)
        .collect()
}

#[cfg(feature = "quic")]
async fn probe_fastest_relay(candidates: &[String]) -> Option<(String, Duration)> {
    let mut set = tokio::task::JoinSet::new();
    for uri in candidates {
        let Ok(url) = url::Url::parse(uri) else {
            continue;
        };
        let (Some(host), Some(port)) = (url.host_str().map(str::to_string), url.port_or_known_default()) else {
            continue;
        };
        let uri_c = uri.clone();
        set.spawn(async move {
            let target = format!("{}:{}", host, port);
            let t0 = Instant::now();
            match tokio::time::timeout(RELAY_PROBE_TIMEOUT, tokio::net::TcpStream::connect(&target)).await {
                Ok(Ok(stream)) => {
                    drop(stream);
                    Some((uri_c, t0.elapsed()))
                }
                _ => None,
            }
        });
    }

    let mut best: Option<(String, Duration)> = None;
    while let Some(res) = set.join_next().await {
        if let Ok(Some((uri, rtt))) = res {
            if best.as_ref().map_or(true, |(_, b_rtt)| rtt < *b_rtt) {
                best = Some((uri, rtt));
            }
        }
    }
    best
}

#[cfg(feature = "quic")]
fn is_relay_worth_adding(best_shared_rtt_ms: Option<f64>, candidate_rtt_ms: f64) -> bool {
    let Some(shared) = best_shared_rtt_ms else {
        return true;
    };
    shared - candidate_rtt_ms >= 20.0 && shared > candidate_rtt_ms * 1.5
}

#[cfg(feature = "quic")]
async fn try_open_relay_fallback(
    core: &Core,
    peer_key: [u8; 32],
    remote_relays: &[String],
) -> Option<String> {
    if !can_use_relay_fallback(core) || remote_relays.is_empty() {
        return None;
    }
    let my_peers = core.get_peers().await;
    let mut my_key_rtts: HashMap<[u8; 32], Option<f64>> = HashMap::new();
    let mut my_host_rtts: HashMap<String, Option<f64>> = HashMap::new();
    for p in my_peers.iter().filter(|p| p.up) {
        let rtt = (p.latency_ms > 0.0).then_some(p.latency_ms);
        if p.key != [0u8; 32] {
            my_key_rtts
                .entry(p.key)
                .and_modify(|cur| match (*cur, rtt) {
                    (Some(a), Some(b)) => *cur = Some(a.min(b)),
                    (None, Some(b)) => *cur = Some(b),
                    _ => {}
                })
                .or_insert(rtt);
        }
        if let Some(h) = relay_uri_host(&p.uri) {
            my_host_rtts
                .entry(h)
                .and_modify(|cur| match (*cur, rtt) {
                    (Some(a), Some(b)) => *cur = Some(a.min(b)),
                    (None, Some(b)) => *cur = Some(b),
                    _ => {}
                })
                .or_insert(rtt);
        }
    }

    let mut has_shared = false;
    let mut best_shared_rtt_ms: Option<f64> = None;
    let mut record_shared = |rtt: Option<f64>| {
        has_shared = true;
        if let Some(ms) = rtt {
            best_shared_rtt_ms = Some(match best_shared_rtt_ms {
                Some(prev) => prev.min(ms),
                None => ms,
            });
        }
    };

    let mut candidates = Vec::new();
    for raw in remote_relays.iter().take(MAX_SHARED_RELAYS) {
        if relay_uri_has_password(raw) || !crate::auto_peers::is_public_routable_uri(raw) {
            continue;
        }
        if let Some(k) = relay_uri_pinned_key(raw) {
            if k == core.public_key || k == peer_key {
                continue;
            }
            if let Some(&lat) = my_key_rtts.get(&k) {
                record_shared(lat);
                continue;
            }
        }
        if let Some(h) = relay_uri_host(raw) {
            if let Some(&lat) = my_host_rtts.get(&h) {
                record_shared(lat);
                continue;
            }
        }
        if !candidates.contains(raw) {
            candidates.push(raw.clone());
        }
    }

    if candidates.is_empty() || (has_shared && best_shared_rtt_ms.is_none()) {
        return None;
    }

    let (uri, rtt) = probe_fastest_relay(&candidates).await?;
    let cand_ms = rtt.as_secs_f64() * 1000.0;
    if has_shared && !is_relay_worth_adding(best_shared_rtt_ms, cand_ms) {
        tracing::debug!(
            "jumper: keeping shared relay ({:.1}ms) over {} ({:.1}ms) for {}",
            best_shared_rtt_ms.unwrap_or(0.0),
            uri,
            cand_ms,
            short_key(&peer_key)
        );
        return None;
    }
    match core.add_auto_peer(&uri).await {
        Ok(()) => {
            tracing::info!(
                "jumper: added 1-hop fallback relay {} for {} (tcp={:.1}ms, shared={})",
                uri,
                short_key(&peer_key),
                cand_ms,
                best_shared_rtt_ms
                    .map(|ms| format!("{:.1}ms", ms))
                    .unwrap_or_else(|| "none".to_string())
            );
            Some(uri)
        }
        Err(e) => {
            tracing::debug!(
                "jumper: skipped fallback relay {} for {}: {}",
                uri,
                short_key(&peer_key),
                e
            );
            None
        }
    }
}

#[cfg(feature = "quic")]
async fn remove_fallback_relay(core: &Core, uri: &str, peer_key: [u8; 32], reason: &str) {
    if core.config.load().peers.iter().any(|p| p == uri) {
        return;
    }
    if core.remove_peer(uri).await.is_ok() {
        tracing::info!(
            "jumper: removed 1-hop fallback relay {} for {} ({})",
            uri,
            short_key(&peer_key),
            reason
        );
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 5389 STUN codec (Binding Request / XOR-MAPPED-ADDRESS)
// ---------------------------------------------------------------------------

#[cfg(feature = "quic")]
pub(crate) fn encode_stun_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x00;
    pkt[1] = 0x01; // Binding Request
    pkt[4..8].copy_from_slice(&STUN_MAGIC);
    pkt[8..20].copy_from_slice(txid);
    pkt
}

#[cfg(any(feature = "quic", test))]
pub(crate) fn decode_stun_response(buf: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if buf.len() < 20 || buf[0] != 0x01 || buf[1] != 0x01 || buf[4..8] != STUN_MAGIC {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 20 + msg_len {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&buf[8..20]);

    let mut pos = 20;
    let end = 20 + msg_len;
    let mut fallback = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &buf[pos..pos + attr_len];
        pos += (attr_len + 3) & !3; // 4-byte padding

        match attr_type {
            0x0020 => {
                // XOR-MAPPED-ADDRESS
                if let Some(addr) = parse_stun_addr(val, Some(&txid)) {
                    return Some((txid, addr));
                }
            }
            0x0001 => {
                // MAPPED-ADDRESS
                if fallback.is_none() {
                    fallback = parse_stun_addr(val, None);
                }
            }
            _ => {}
        }
    }

    fallback.map(|addr| (txid, addr))
}

#[cfg(any(feature = "quic", test))]
fn parse_stun_addr(val: &[u8], xor_txid: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let mut port = u16::from_be_bytes([val[2], val[3]]);
    if xor_txid.is_some() {
        port ^= u16::from_be_bytes([STUN_MAGIC[0], STUN_MAGIC[1]]);
    }
    match family {
        0x01 if val.len() >= 8 => {
            let mut ip = [val[4], val[5], val[6], val[7]];
            if xor_txid.is_some() {
                for i in 0..4 {
                    ip[i] ^= STUN_MAGIC[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&val[4..20]);
            if let Some(txid) = xor_txid {
                for i in 0..4 {
                    ip[i] ^= STUN_MAGIC[i];
                }
                for i in 0..12 {
                    ip[4 + i] ^= txid[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

#[cfg(any(feature = "quic", test))]
fn encode_probe(magic: &[u8; 4], token: u64) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0..4].copy_from_slice(magic);
    pkt[4..12].copy_from_slice(&token.to_le_bytes());
    pkt
}

#[cfg(any(feature = "quic", test))]
fn decode_probe(buf: &[u8]) -> Option<(bool, u64)> {
    if buf.len() != 12 {
        return None;
    }
    let is_ack = if &buf[0..4] == PROBE_MAGIC {
        false
    } else if &buf[0..4] == ACK_MAGIC {
        true
    } else {
        return None;
    };
    let token = u64::from_le_bytes(buf[4..12].try_into().ok()?);
    Some((is_ack, token))
}

#[cfg(any(feature = "quic", test))]
fn is_acceptable_punch_source(from: SocketAddr, remotes: &[SocketAddr]) -> bool {
    remotes.iter().any(|r| r.ip() == from.ip())
}

// ---------------------------------------------------------------------------
// Non-QUIC fallback stub
// ---------------------------------------------------------------------------

#[cfg(not(feature = "quic"))]
pub struct Jumper;

#[cfg(not(feature = "quic"))]
impl Jumper {
    pub fn start(_core: Arc<Core>, _settings: JumperSettings) -> Self {
        Self
    }

    pub fn update(&self, _settings: JumperSettings) {}

    pub async fn shutdown(self) {}
}

// ---------------------------------------------------------------------------
// QUIC-backed implementation
// ---------------------------------------------------------------------------

#[cfg(feature = "quic")]
pub struct Jumper {
    settings_tx: watch::Sender<JumperSettings>,
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

#[cfg(feature = "quic")]
impl Jumper {
    pub fn start(core: Arc<Core>, settings: JumperSettings) -> Self {
        let (settings_tx, settings_rx) = watch::channel(settings);
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(jumper_loop(core, settings_rx, cancel.clone()));
        Self {
            settings_tx,
            cancel,
            handle: Some(handle),
        }
    }

    pub fn update(&self, settings: JumperSettings) {
        let _ = self.settings_tx.send(settings);
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(mut handle) = self.handle.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

#[cfg(feature = "quic")]
#[derive(Default, Debug)]
struct DemuxState {
    stun_waiters: HashMap<[u8; 12], tokio::sync::oneshot::Sender<SocketAddr>>,
    punch_waiters: HashMap<u64, mpsc::UnboundedSender<(SocketAddr, bool)>>,
}

#[cfg(feature = "quic")]
#[derive(Debug)]
struct DemuxUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    state: Arc<std::sync::Mutex<DemuxState>>,
}

#[cfg(feature = "quic")]
impl quinn::AsyncUdpSocket for DemuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        loop {
            let n = match self.inner.poll_recv(cx, bufs, meta) {
                std::task::Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            let mut kept = 0usize;
            for i in 0..n {
                let len = meta[i].len;
                let single = len == meta[i].stride;
                let mut consumed = false;

                if single && len >= 20 {
                    if let Some((txid, addr)) = decode_stun_response(&bufs[i][..len]) {
                        if let Ok(mut st) = self.state.lock() {
                            if let Some(tx) = st.stun_waiters.remove(&txid) {
                                let _ = tx.send(addr);
                                consumed = true;
                            }
                        }
                    }
                }
                if !consumed && single && len == 12 {
                    if let Some((is_ack, token)) = decode_probe(&bufs[i][..len]) {
                        let remote = meta[i].addr;
                        if let Ok(mut st) = self.state.lock() {
                            if let Some(tx) = st.punch_waiters.get(&token) {
                                if tx.send((remote, is_ack)).is_err() {
                                    st.punch_waiters.remove(&token);
                                }
                                consumed = true;
                            }
                        }
                    }
                }

                if !consumed {
                    if kept != i {
                        let (left, right) = bufs.split_at_mut(i);
                        left[kept][..len].copy_from_slice(&right[0][..len]);
                        meta[kept] = meta[i];
                    }
                    kept += 1;
                }
            }
            if kept > 0 || n == 0 {
                return std::task::Poll::Ready(Ok(kept));
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(feature = "quic")]
struct SharedFamily {
    endpoint: quinn::Endpoint,
    sender: Arc<std::net::UdpSocket>,
    demux: Arc<std::sync::Mutex<DemuxState>>,
    is_ipv4: bool,
}

#[cfg(feature = "quic")]
impl SharedFamily {
    fn new(
        bind_addr: SocketAddr,
        server_cfg: quinn::ServerConfig,
        client_cfg: quinn::ClientConfig,
    ) -> Result<Self, String> {
        let std_sock = crate::transport::quic::make_udp_socket(bind_addr)?;
        let sender = Arc::new(
            std_sock
                .try_clone()
                .map_err(|e| format!("clone udp socket: {}", e))?,
        );
        let runtime = quinn::default_runtime().ok_or("no async runtime for QUIC")?;
        let inner = runtime
            .wrap_udp_socket(std_sock)
            .map_err(|e| format!("wrap udp socket: {}", e))?;
        let demux = Arc::new(std::sync::Mutex::new(DemuxState::default()));
        let abstract_sock: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(DemuxUdpSocket {
            inner,
            state: demux.clone(),
        });
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            abstract_sock,
            runtime,
        )
        .map_err(|e| format!("jumper quic endpoint: {}", e))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self {
            endpoint,
            sender,
            demux,
            is_ipv4: bind_addr.is_ipv4(),
        })
    }

    async fn stun_query(&self, server: &str) -> Result<(SocketAddr, Duration), StunError> {
        let lookup = tokio::time::timeout(STUN_DNS_TIMEOUT, tokio::net::lookup_host(server))
            .await
            .map_err(|_| StunError::Other(format!("dns timeout {}", server)))?
            .map_err(|e| StunError::Other(format!("dns {}: {}", server, e)))?;
        let addrs: Vec<SocketAddr> = lookup.filter(|a| a.is_ipv4() == self.is_ipv4).collect();
        let Some(target) = addrs.into_iter().next() else {
            return Err(StunError::Other(format!("no matching address for {}", server)));
        };

        if let Err(e) = check_udp_route(target) {
            if is_no_route_err(&e) {
                return Err(StunError::NoRoute(format!("no route to {}: {}", target, e)));
            }
            return Err(StunError::Other(format!("route {}: {}", target, e)));
        }

        let txid: [u8; 12] = rand::random();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.demux.lock().unwrap().stun_waiters.insert(txid, tx);

        let pkt = encode_stun_request(&txid);
        let sent = Instant::now();
        if let Err(e) = self.sender.send_to(&pkt, target) {
            self.demux.lock().unwrap().stun_waiters.remove(&txid);
            if is_no_route_err(&e) {
                return Err(StunError::NoRoute(format!("send {}: {}", server, e)));
            }
            return Err(StunError::Other(format!("send {}: {}", server, e)));
        }

        let res = tokio::time::timeout(STUN_TIMEOUT, rx).await;
        self.demux.lock().unwrap().stun_waiters.remove(&txid);
        match res {
            Ok(Ok(addr)) => Ok((addr, sent.elapsed())),
            Ok(Err(_)) => Err(StunError::Other("stun waiter dropped".to_string())),
            Err(_) => Err(StunError::Other(format!("stun timeout {}", server))),
        }
    }

    async fn punch(&self, remotes: &[SocketAddr], token: u64) -> Vec<SocketAddr> {
        if remotes.is_empty() {
            return Vec::new();
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.demux.lock().unwrap().punch_waiters.insert(token, tx);

        // Keep every peer address that replied, ordered by first ACK arrival
        // (fastest path first), so a slower VPN exit never overwrites a direct
        // ISP path.
        let mut ack_targets: Vec<SocketAddr> = Vec::new();
        let mut acked_targets: Vec<SocketAddr> = Vec::new();
        let mut ack_replied: Vec<SocketAddr> = Vec::new();
        let mut left = PUNCH_RETRIES;

        while left > 0 {
            left -= 1;
            let probe = encode_probe(PROBE_MAGIC, token);
            for &target in remotes {
                if !ack_targets.contains(&target) {
                    let _ = self.sender.send_to(&probe, target);
                }
            }
            let ack = encode_probe(ACK_MAGIC, token);
            for &target in &ack_targets {
                let _ = self.sender.send_to(&ack, target);
            }

            let wait = tokio::time::sleep(PUNCH_INTERVAL);
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    _ = &mut wait => break,
                    msg = rx.recv() => {
                        let Some((from, is_ack)) = msg else {
                            self.demux.lock().unwrap().punch_waiters.remove(&token);
                            return acked_targets;
                        };
                        if !is_acceptable_punch_source(from, remotes) {
                            tracing::debug!(
                                "jumper: ignoring punch packet from unexpected IP {} (expected one of {:?})",
                                from,
                                remotes
                            );
                            continue;
                        }
                        if !ack_targets.contains(&from) {
                            ack_targets.push(from);
                        }
                        if !is_ack {
                            if !ack_replied.contains(&from) {
                                ack_replied.push(from);
                                let ack = encode_probe(ACK_MAGIC, token);
                                let _ = self.sender.send_to(&ack, from);
                            }
                        } else if !acked_targets.contains(&from) {
                            acked_targets.push(from);
                            let ack = encode_probe(ACK_MAGIC, token);
                            let _ = self.sender.send_to(&ack, from);
                            if acked_targets.len() == 1 {
                                left = left.min(2);
                            }
                        }
                    }
                }
            }
        }

        self.demux.lock().unwrap().punch_waiters.remove(&token);
        acked_targets
    }
}

#[cfg(feature = "quic")]
enum StunError {
    NoRoute(String),
    Other(String),
}

#[cfg(feature = "quic")]
fn check_udp_route(addr: SocketAddr) -> std::io::Result<()> {
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    std::net::UdpSocket::bind(bind_addr)?.connect(addr)
}

#[cfg(feature = "quic")]
fn is_no_route_err(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    let msg = err.to_string().to_ascii_lowercase();
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable
    ) || msg.contains("network is unreachable")
        || msg.contains("no route to host")
        || msg.contains("address family")
}

#[cfg(feature = "quic")]
fn short_key(key: &[u8; 32]) -> String {
    hex::encode(&key[..4])
}

#[cfg(feature = "quic")]
#[derive(Clone)]
struct StunCache {
    cands: Vec<SocketAddr>,
    symmetric: bool,
    updated: Instant,
}

#[cfg(feature = "quic")]
#[derive(Default)]
struct StunResolver {
    cache: Option<StunCache>,
    dead_v4: HashMap<String, Instant>,
    dead_v6: HashMap<String, Instant>,
    v4_no_route_until: Option<Instant>,
    v6_no_route_until: Option<Instant>,
    last_warn: Option<Instant>,
    last_logged: Option<(Vec<SocketAddr>, bool)>,
}

#[cfg(feature = "quic")]
impl StunResolver {
    fn reset(&mut self) {
        self.cache = None;
        self.dead_v4.clear();
        self.dead_v6.clear();
        self.v4_no_route_until = None;
        self.v6_no_route_until = None;
        self.last_warn = None;
        self.last_logged = None;
    }

    fn invalidate_if_stale(&mut self) {
        if self
            .cache
            .as_ref()
            .map_or(false, |c| c.updated.elapsed() >= STUN_MIN_REFRESH)
        {
            self.cache = None;
        }
    }

    fn warn_rate_limited(&mut self, msg: &str) {
        if self
            .last_warn
            .map_or(true, |t| t.elapsed() >= STUN_WARN_INTERVAL)
        {
            self.last_warn = Some(Instant::now());
            tracing::warn!("jumper: {}", msg);
        } else {
            tracing::debug!("jumper: {}", msg);
        }
    }

    async fn resolve(
        &mut self,
        servers: &[String],
        fam4: &Option<Arc<SharedFamily>>,
        fam6: &Option<Arc<SharedFamily>>,
    ) -> Option<StunCache> {
        if let Some(c) = self.cache.as_ref() {
            if c.updated.elapsed() < STUN_CACHE_TTL {
                return Some(c.clone());
            }
        }
        if servers.is_empty() {
            self.warn_rate_limited("STUN server list is empty");
            return None;
        }

        let now = Instant::now();
        let mut cands = Vec::new();
        let mut symmetric = false;
        let mut last_err = String::new();

        if let Some(f4) = fam4.as_ref() {
            if self.v4_no_route_until.map_or(true, |t| now >= t) {
                match resolve_family(f4, servers, &mut self.dead_v4, &mut last_err).await {
                    FamilyStun::Ok(addrs, sym) => {
                        cands.extend(addrs);
                        symmetric |= sym;
                    }
                    FamilyStun::NoRoute => {
                        self.v4_no_route_until = Some(now + STUN_NO_ROUTE_BACKOFF);
                    }
                    FamilyStun::Empty => {}
                }
            }
        }

        if let Some(f6) = fam6.as_ref() {
            if self.v6_no_route_until.map_or(true, |t| now >= t) {
                match resolve_family(f6, servers, &mut self.dead_v6, &mut last_err).await {
                    FamilyStun::Ok(addrs, sym) => {
                        cands.extend(addrs);
                        symmetric |= sym;
                    }
                    FamilyStun::NoRoute => {
                        self.v6_no_route_until = Some(now + STUN_NO_ROUTE_BACKOFF);
                        tracing::debug!(
                            "jumper: IPv6 STUN unavailable (no route), pausing v6 probes for {}s",
                            STUN_NO_ROUTE_BACKOFF.as_secs()
                        );
                    }
                    FamilyStun::Empty => {}
                }
            }
        }

        if cands.is_empty() {
            if last_err.is_empty() {
                self.warn_rate_limited("STUN resolution failed (no routable address family)");
            } else {
                self.warn_rate_limited(&format!("STUN resolution failed ({})", last_err));
            }
            return None;
        }

        let new_cache = StunCache {
            cands,
            symmetric,
            updated: Instant::now(),
        };
        let changed = self
            .last_logged
            .as_ref()
            .map_or(true, |(prev_c, prev_s)| {
                prev_c != &new_cache.cands || *prev_s != new_cache.symmetric
            });
        if changed {
            self.last_logged = Some((new_cache.cands.clone(), new_cache.symmetric));
            tracing::info!(
                "jumper: STUN cands={:?} symmetric={}",
                new_cache.cands,
                new_cache.symmetric
            );
        } else {
            tracing::debug!(
                "jumper: STUN cands={:?} symmetric={}",
                new_cache.cands,
                new_cache.symmetric
            );
        }
        self.cache = Some(new_cache.clone());
        Some(new_cache)
    }
}

#[cfg(feature = "quic")]
enum FamilyStun {
    Ok(Vec<SocketAddr>, bool),
    NoRoute,
    Empty,
}

/// Group STUN observations by public IP, keeping each IP's fastest observed
/// address and whether that IP changed ports across servers (symmetric NAT).
///
/// On split-tunnel VPN hosts (direct ISP + VPN exits), VPN exits often
/// randomize ports and have higher RTT while the direct ISP keeps one port and
/// low RTT. When at least one stable-port IP exists, jumping-port IPs are
/// dropped; remaining candidates are sorted by lowest STUN RTT. Global
/// `symmetric` is true only when *every* observed IP changes ports.
#[cfg(feature = "quic")]
fn analyze_stun_results(
    results: &[(SocketAddr, Duration)],
    max_cands: usize,
) -> (Vec<SocketAddr>, bool) {
    struct IpGroup {
        ip: IpAddr,
        best_addr: SocketAddr,
        min_rtt: Duration,
        ports: Vec<u16>,
        count: usize,
    }

    let mut groups: Vec<IpGroup> = Vec::new();
    for &(addr, rtt) in results {
        if let Some(g) = groups.iter_mut().find(|g| g.ip == addr.ip()) {
            g.count += 1;
            if !g.ports.contains(&addr.port()) {
                g.ports.push(addr.port());
            }
            if rtt < g.min_rtt {
                g.min_rtt = rtt;
                g.best_addr = addr;
            }
        } else {
            groups.push(IpGroup {
                ip: addr.ip(),
                best_addr: addr,
                min_rtt: rtt,
                ports: vec![addr.port()],
                count: 1,
            });
        }
    }

    if groups.is_empty() {
        return (Vec::new(), false);
    }

    let has_stable = groups.iter().any(|g| g.ports.len() == 1);
    if has_stable {
        groups.retain(|g| g.ports.len() == 1);
    }

    groups.sort_by(|a, b| {
        a.min_rtt
            .cmp(&b.min_rtt)
            .then_with(|| b.count.cmp(&a.count))
    });

    let cands = groups
        .into_iter()
        .take(max_cands)
        .map(|g| g.best_addr)
        .collect();
    (cands, !has_stable)
}

#[cfg(feature = "quic")]
async fn resolve_family(
    fam: &Arc<SharedFamily>,
    servers: &[String],
    dead: &mut HashMap<String, Instant>,
    last_err: &mut String,
) -> FamilyStun {
    dead.retain(|_, t| t.elapsed() < STUN_DEAD_TTL);
    let mut active: Vec<String> = servers
        .iter()
        .filter(|s| !dead.contains_key(s.as_str()))
        .cloned()
        .collect();
    if active.is_empty() {
        dead.clear();
        active = servers.to_vec();
    }

    use rand::seq::SliceRandom;
    active.shuffle(&mut rand::thread_rng());

    let mut set = tokio::task::JoinSet::new();
    for srv in active.into_iter().take(MAX_STUN_PROBES_PER_FAMILY) {
        let fam_c = fam.clone();
        set.spawn(async move {
            let res = fam_c.stun_query(&srv).await;
            (srv, res)
        });
    }

    let mut results = Vec::new();
    let mut saw_no_route = false;
    let deadline = tokio::time::Instant::now() + STUN_FAMILY_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok((srv, res)))) => match res {
                Ok(obs) => results.push(obs),
                Err(StunError::NoRoute(msg)) => {
                    *last_err = msg;
                    saw_no_route = true;
                }
                Err(StunError::Other(msg)) => {
                    *last_err = msg;
                    dead.insert(srv, Instant::now());
                }
            },
            Ok(Some(Err(_))) => {}
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();

    if results.is_empty() {
        if saw_no_route {
            FamilyStun::NoRoute
        } else {
            FamilyStun::Empty
        }
    } else {
        let (cands, sym) = analyze_stun_results(&results, MAX_CANDS_PER_FAMILY);
        FamilyStun::Ok(cands, sym)
    }
}

#[cfg(feature = "quic")]
#[derive(Default)]
struct PeerJumpState {
    in_flight: bool,
    cooldown_until: Option<Instant>,
    fail_step: usize,
    no_answer_step: usize,
    penalty_step: usize,
    disconnects: VecDeque<Instant>,
    last_attempt_id: u64,
    last_fail_reason: Option<String>,
    last_responder_fail: Option<String>,
}

#[cfg(feature = "quic")]
impl PeerJumpState {
    fn in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.map_or(false, |t| now < t)
    }

    fn cooldown_secs_left(&self, now: Instant) -> u64 {
        self.cooldown_until
            .and_then(|t| t.checked_duration_since(now))
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn record_fail(&mut self, now: Instant) {
        let idx = self.fail_step.min(FAIL_COOLDOWNS_SECS.len() - 1);
        self.cooldown_until = Some(now + Duration::from_secs(FAIL_COOLDOWNS_SECS[idx]));
        self.fail_step = (self.fail_step + 1).min(FAIL_COOLDOWNS_SECS.len());
    }

    fn record_no_answer(&mut self, now: Instant) {
        let idx = self.no_answer_step.min(NO_ANSWER_COOLDOWNS_SECS.len() - 1);
        self.cooldown_until = Some(now + Duration::from_secs(NO_ANSWER_COOLDOWNS_SECS[idx]));
        self.no_answer_step = (self.no_answer_step + 1).min(NO_ANSWER_COOLDOWNS_SECS.len());
    }

    fn record_penalty(&mut self, now: Instant) {
        let idx = self.penalty_step.min(PENALTY_COOLDOWNS_SECS.len() - 1);
        self.cooldown_until = Some(now + Duration::from_secs(PENALTY_COOLDOWNS_SECS[idx]));
        self.penalty_step = (self.penalty_step + 1).min(PENALTY_COOLDOWNS_SECS.len());
    }

    fn record_ok(&mut self) {
        self.fail_step = 0;
        self.no_answer_step = 0;
        self.cooldown_until = None;
        self.last_fail_reason = None;
        self.last_responder_fail = None;
    }

    fn record_stable(&mut self) {
        self.fail_step = 0;
        self.no_answer_step = 0;
        self.penalty_step = 0;
        self.cooldown_until = None;
        self.disconnects.clear();
        self.last_fail_reason = None;
        self.last_responder_fail = None;
    }

    fn reset_on_wake(&mut self) {
        self.cooldown_until = None;
        self.fail_step = 0;
        self.no_answer_step = 0;
        self.penalty_step = 0;
        self.disconnects.clear();
        self.last_fail_reason = None;
        self.last_responder_fail = None;
    }

    fn should_log_fail(&mut self, reason: &str) -> bool {
        let key = normalize_log_reason(reason);
        if self.last_fail_reason.as_deref() == Some(key.as_str()) {
            return false;
        }
        self.last_fail_reason = Some(key);
        true
    }

    fn should_log_responder_fail(&mut self, reason: &str) -> bool {
        let key = normalize_log_reason(reason);
        if self.last_responder_fail.as_deref() == Some(key.as_str()) {
            return false;
        }
        self.last_responder_fail = Some(key);
        true
    }

    /// Returns true if the disconnect triggered a flap penalty.
    fn record_disconnect(&mut self, now: Instant) -> bool {
        self.disconnects.push_back(now);
        while let Some(&front) = self.disconnects.front() {
            if now.duration_since(front) > FLAP_WINDOW {
                self.disconnects.pop_front();
            } else {
                break;
            }
        }
        if self.disconnects.len() >= FLAP_THRESHOLD {
            self.record_penalty(now);
            true
        } else {
            false
        }
    }
}

/// Strip ephemeral port numbers from bracketed `SocketAddr` lists (IPv4/IPv6)
/// so changing NAT ports do not bypass repeated-failure log deduplication.
#[cfg(feature = "quic")]
fn normalize_log_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    let mut rest = reason;
    while let Some(start) = rest.find('[') {
        let (head, tail) = rest.split_at(start);
        out.push_str(head);
        let mut depth = 0usize;
        let mut end = None;
        for (i, b) in tail.bytes().enumerate() {
            match b {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = end {
            let inner = &tail[1..end];
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if !parts.is_empty() && parts.iter().all(|p| p.parse::<SocketAddr>().is_ok()) {
                out.push('[');
                for (i, p) in parts.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&p.parse::<SocketAddr>().unwrap().ip().to_string());
                }
                out.push(']');
                rest = &tail[end + 1..];
                continue;
            }
        }
        out.push('[');
        rest = &tail[1..];
    }
    out.push_str(rest);
    out
}

#[cfg(feature = "quic")]
enum AttemptOutcome {
    Connected {
        key: [u8; 32],
        uptime: Duration,
        bad_quality: bool,
        error: Option<String>,
    },
    Failed {
        key: [u8; 32],
        reason: String,
        invalidate_stun: bool,
        no_answer: bool,
        fallback_relay: Option<String>,
    },
    Skipped {
        key: [u8; 32],
    },
    ResponderDone {
        key: [u8; 32],
        fail_reason: Option<String>,
    },
}

#[cfg(feature = "quic")]
async fn jumper_loop(
    core: Arc<Core>,
    mut settings_rx: watch::Receiver<JumperSettings>,
    cancel: CancellationToken,
) {
    let server_cfg = match crate::transport::quic::build_server_config(
        core.tls_server_config.read().await.clone(),
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("jumper: server config error: {}", e);
            return;
        }
    };
    let client_cfg = match crate::transport::quic::build_client_config(
        core.tls_client_config.read().await.clone(),
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("jumper: client config error: {}", e);
            return;
        }
    };

    let fam4 = SharedFamily::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_cfg.clone(),
        client_cfg.clone(),
    )
    .ok()
    .map(Arc::new);
    let fam6 = SharedFamily::new(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_cfg,
        client_cfg,
    )
    .ok()
    .map(Arc::new);

    if fam4.is_none() && fam6.is_none() {
        tracing::warn!("jumper: failed to bind any UDP socket");
        return;
    }

    let (sig_tx, mut sig_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(64);
    let (done_tx, mut done_rx) = mpsc::channel::<AttemptOutcome>(64);
    let (relay_done_tx, mut relay_done_rx) = mpsc::channel::<RelayCheckOutcome>(32);
    let relay_waits = Arc::new(std::sync::Mutex::new(PendingRelayWaits::default()));
    core.proto_handler().set_jumper_tx(Some(sig_tx)).await;

    // Spawn QUIC accept loops on shared endpoints.
    let mut accept_handles = Vec::new();
    for fam in fam4.iter().chain(fam6.iter()) {
        let ep = fam.endpoint.clone();
        let core_c = core.clone();
        let cancel_c = cancel.clone();
        let done_c = done_tx.clone();
        accept_handles.push(tokio::spawn(async move {
            accept_loop(ep, core_c, done_c, cancel_c).await;
        }));
    }

    let mut peer_states: HashMap<[u8; 32], PeerJumpState> = HashMap::new();
    let mut relay_links: HashMap<[u8; 32], (String, Option<Instant>)> = HashMap::new();
    let mut relay_select_states: HashMap<[u8; 32], RelaySelectState> = HashMap::new();
    let mut relay_pins: HashMap<[u8; 32], ([u8; 32], Instant)> = HashMap::new();
    let mut relay_rl = RelayRateLimiter::default();
    let mut peer_events = core.subscribe_peer_events();
    let mut events_open = true;
    let mut pending_answers: HashMap<
        u64,
        tokio::sync::oneshot::Sender<(Vec<SocketAddr>, bool, Option<u64>, Vec<String>)>,
    > = HashMap::new();
    let mut stun = StunResolver::default();
    let mut last_wall = SystemTime::now();
    let mut grace_until: Option<Instant> = None;
    let mut settings = settings_rx.borrow().clone();
    let mut next_tick = tokio::time::Instant::now() + TICK_INTERVAL;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = settings_rx.changed() => {
                if res.is_err() {
                    break;
                }
                let new_settings = settings_rx.borrow().clone();
                if !new_settings.enabled || new_settings.stun_servers != settings.stun_servers {
                    stun.reset();
                }
                settings = new_settings;
            }
            Some(outcome) = done_rx.recv() => {
                let now = Instant::now();
                match outcome {
                    AttemptOutcome::Connected { key, uptime, bad_quality, error } => {
                        let st = peer_states.entry(key).or_default();
                        st.in_flight = false;
                        if bad_quality {
                            st.record_penalty(now);
                            tracing::info!(
                                "jumper: direct link to {} closed (bad quality, uptime={:.0}s, cooldown={}s)",
                                short_key(&key),
                                uptime.as_secs_f64(),
                                st.cooldown_secs_left(now)
                            );
                        } else if uptime >= STABLE_LINK_UPTIME {
                            st.record_stable();
                            tracing::info!(
                                "jumper: direct link to {} closed after stable session (uptime={:.0}s, err={})",
                                short_key(&key),
                                uptime.as_secs_f64(),
                                error.as_deref().unwrap_or("none")
                            );
                        } else {
                            st.record_ok();
                            let penalized = st.record_disconnect(now);
                            if penalized {
                                tracing::info!(
                                    "jumper: direct link to {} flapping ({}/{} in {}m, err={}), cooldown={}s",
                                    short_key(&key),
                                    st.disconnects.len(),
                                    FLAP_THRESHOLD,
                                    FLAP_WINDOW.as_secs() / 60,
                                    error.as_deref().unwrap_or("none"),
                                    st.cooldown_secs_left(now)
                                );
                            } else {
                                tracing::info!(
                                    "jumper: direct link to {} closed (uptime={:.0}s, flaps={}/{}, err={})",
                                    short_key(&key),
                                    uptime.as_secs_f64(),
                                    st.disconnects.len(),
                                    FLAP_THRESHOLD,
                                    error.as_deref().unwrap_or("none")
                                );
                            }
                        }
                    }
                    AttemptOutcome::Failed { key, reason, invalidate_stun, no_answer, fallback_relay } => {
                        if invalidate_stun {
                            stun.invalidate_if_stale();
                        }
                        if let Some(uri) = fallback_relay {
                            if core.active_links.has_key(&key).await || relay_links.contains_key(&key) {
                                remove_fallback_relay(&core, &uri, key, "unused").await;
                            } else {
                                relay_links.insert(key, (uri, None));
                            }
                        }
                        let st = peer_states.entry(key).or_default();
                        st.in_flight = false;
                        if no_answer {
                            st.record_no_answer(now);
                        } else {
                            st.record_fail(now);
                        }
                        if st.should_log_fail(&reason) {
                            tracing::info!(
                                "jumper: attempt to {} failed: {} (cooldown={}s)",
                                short_key(&key),
                                reason,
                                st.cooldown_secs_left(now)
                            );
                        } else {
                            tracing::debug!(
                                "jumper: attempt to {} failed: {} (cooldown={}s)",
                                short_key(&key),
                                reason,
                                st.cooldown_secs_left(now)
                            );
                        }
                    }
                    AttemptOutcome::Skipped { key } => {
                        let st = peer_states.entry(key).or_default();
                        st.in_flight = false;
                    }
                    AttemptOutcome::ResponderDone { key, fail_reason } => {
                        let st = peer_states.entry(key).or_default();
                        st.in_flight = false;
                        match fail_reason {
                            None => {
                                st.last_responder_fail = None;
                            }
                            Some(reason) => {
                                if st.should_log_responder_fail(&reason) {
                                    tracing::info!(
                                        "jumper: responder punch to {} ({}) failed",
                                        short_key(&key),
                                        reason
                                    );
                                } else {
                                    tracing::debug!(
                                        "jumper: responder punch to {} ({}) failed",
                                        short_key(&key),
                                        reason
                                    );
                                }
                            }
                        }
                    }
                }
            }
            ev = peer_events.recv(), if events_open => {
                match ev {
                    Ok(crate::links::PeerEvent::Connected { key, uri, inbound: _ }) => {
                        let shareable =
                            !can_use_relay_fallback(&core) || is_shareable_relay_peer(&uri);
                        if shareable {
                            let now = Instant::now();
                            for (&peer_key, rs) in relay_select_states.iter_mut() {
                                if peer_key != key && rs.selected != Some(key) {
                                    rs.nudge_recheck(now);
                                }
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
            Some(outcome) = relay_done_rx.recv() => {
                let now = Instant::now();
                match outcome {
                    RelayCheckOutcome::NoSupport { key } => {
                        let st = relay_select_states.entry(key).or_default();
                        st.in_flight = false;
                        st.last_check = Some(now);
                        st.record_no_support(now);
                        tracing::debug!(
                            "jumper: relay list request to {} timed out/unsupported (backoff={}s)",
                            short_key(&key),
                            st.next_check
                                .and_then(|t| t.checked_duration_since(now))
                                .map(|d| d.as_secs())
                                .unwrap_or(0)
                        );
                    }
                    RelayCheckOutcome::Done { key, stats } => {
                        let is_direct = core.active_links.has_key(&key).await;
                        let cur_selected =
                            relay_select_states.get(&key).and_then(|s| s.selected);
                        let cur_loaded = if !is_direct {
                            match cur_selected {
                                Some(cur_key) => core.get_peers().await.iter().any(|p| {
                                    p.up && p.key == cur_key
                                        && p.rx_rate.max(p.tx_rate) >= RELAY_LOADED_RATE_BPS
                                }),
                                None => false,
                            }
                        } else {
                            false
                        };
                        let st = relay_select_states.entry(key).or_default();
                        st.in_flight = false;
                        st.last_check = Some(now);
                        st.no_support_step = 0;
                        st.next_check = Some(now + RELAY_SELECT_INTERVAL);
                        if is_direct {
                            if st.selected.take().is_some() {
                                core.set_relay_override(key, None);
                                send_relay_select(&core, key, None).await;
                            }
                            continue;
                        }
                        let prev = st.selected;
                        match evaluate_relay_switch(st, &stats, cur_loaded) {
                            RelayDecision::Switch(new_relay) => {
                                let new_stat = stats.iter().find(|s| s.key == new_relay);
                                st.selected = Some(new_relay);
                                core.set_relay_override_info(
                                    key,
                                    crate::core::RelayRouteInfo {
                                        relay_key: new_relay,
                                        rtt_ms: new_stat.map(|s| s.rtt.as_secs_f64() * 1000.0),
                                        received: new_stat.map(|s| s.received),
                                        sent: Some(RELAY_PROBE_COUNT),
                                        role: "initiator",
                                    },
                                );
                                send_relay_select(&core, key, Some(new_relay)).await;
                                if let Some(prev_key) = prev {
                                    let prev_stat = stats.iter().find(|s| s.key == prev_key);
                                    tracing::info!(
                                        "jumper: switched shared relay for {}: {} ({}) -> {} ({})",
                                        short_key(&key),
                                        short_key(&prev_key),
                                        prev_stat
                                            .map(|s| format!("{}/{}, {:.0}ms", s.received, RELAY_PROBE_COUNT, s.rtt.as_secs_f64() * 1000.0))
                                            .unwrap_or_else(|| "gone".to_string()),
                                        short_key(&new_relay),
                                        new_stat
                                            .map(|s| format!("{}/{}, {:.0}ms", s.received, RELAY_PROBE_COUNT, s.rtt.as_secs_f64() * 1000.0))
                                            .unwrap_or_else(|| "n/a".to_string()),
                                    );
                                } else {
                                    tracing::info!(
                                        "jumper: selected shared relay {} for {} ({})",
                                        short_key(&new_relay),
                                        short_key(&key),
                                        new_stat
                                            .map(|s| format!("{}/{}, {:.0}ms", s.received, RELAY_PROBE_COUNT, s.rtt.as_secs_f64() * 1000.0))
                                            .unwrap_or_else(|| "n/a".to_string()),
                                    );
                                }
                            }
                            RelayDecision::Keep(cur_relay) => {
                                let cur_stat = stats.iter().find(|s| s.key == cur_relay);
                                core.set_relay_override_info(
                                    key,
                                    crate::core::RelayRouteInfo {
                                        relay_key: cur_relay,
                                        rtt_ms: cur_stat.map(|s| s.rtt.as_secs_f64() * 1000.0),
                                        received: cur_stat.map(|s| s.received),
                                        sent: Some(RELAY_PROBE_COUNT),
                                        role: "initiator",
                                    },
                                );
                                // Refresh responder TTL.
                                send_relay_select(&core, key, Some(cur_relay)).await;
                                if tracing::enabled!(tracing::Level::DEBUG) {
                                    tracing::debug!(
                                        "jumper: keeping shared relay {} for {} ({})",
                                        short_key(&cur_relay),
                                        short_key(&key),
                                        cur_stat
                                            .map(|s| format!("{}/{}, {:.0}ms", s.received, RELAY_PROBE_COUNT, s.rtt.as_secs_f64() * 1000.0))
                                            .unwrap_or_else(|| "n/a".to_string()),
                                    );
                                }
                            }
                            RelayDecision::Clear => {
                                if let Some(prev_key) = st.selected.take() {
                                    core.set_relay_override(key, None);
                                    send_relay_select(&core, key, None).await;
                                    tracing::info!(
                                        "jumper: cleared shared relay {} for {} (no healthy shared relay)",
                                        short_key(&prev_key),
                                        short_key(&key)
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Some((from_key, raw)) = sig_rx.recv() => {
                if !settings.enabled || !core.is_key_allowed(&from_key) {
                    continue;
                }
                let Ok(sig) = serde_json::from_slice::<JumperSignal>(&raw) else {
                    continue;
                };
                match sig {
                    JumperSignal::RelayListReq { id } => {
                        if !relay_rl.allow_list_req(from_key, Instant::now(), RELAY_LIST_REQ_COOLDOWN) {
                            continue;
                        }
                        let open_mesh = can_use_relay_fallback(&core);
                        let my_peers = core.active_links.get_peers().await;
                        let mut keys = Vec::new();
                        for p in my_peers {
                            if p.up && p.key != [0u8; 32] && p.key != core.public_key && p.key != from_key {
                                if open_mesh && !is_shareable_relay_peer(&p.uri) {
                                    continue;
                                }
                                let h = hex::encode(p.key);
                                if !keys.contains(&h) {
                                    keys.push(h);
                                    if keys.len() >= RELAY_MAX_SHARED_KEYS {
                                        break;
                                    }
                                }
                            }
                        }
                        let resp = JumperSignal::RelayListRes { id, keys };
                        if let Ok(bytes) = serde_json::to_vec(&resp) {
                            let _ = core.proto_handler().send_jumper_message(from_key, bytes).await;
                        }
                    }
                    JumperSignal::RelayListRes { id, keys } => {
                        if let Ok(mut waits) = relay_waits.lock() {
                            if let Some(tx) = waits.lists.remove(&id) {
                                let _ = tx.send(keys);
                            }
                        }
                    }
                    JumperSignal::RelayProbe { id, relay } => {
                        if !relay_rl.allow_probe(
                            from_key,
                            Instant::now(),
                            RELAY_PROBE_WINDOW,
                            RELAY_PROBE_MAX_PER_WINDOW,
                        ) {
                            continue;
                        }
                        let Some(relay_key) = parse_key_hex(&relay) else {
                            continue;
                        };
                        if !core.active_links.has_key(&relay_key).await {
                            continue;
                        }
                        let ack = JumperSignal::RelayProbeAck { id };
                        if let Ok(bytes) = serde_json::to_vec(&ack) {
                            let core_c = core.clone();
                            tokio::spawn(async move {
                                let _ = core_c
                                    .send_jumper_message_via(from_key, relay_key, bytes)
                                    .await;
                            });
                        }
                    }
                    JumperSignal::RelayProbeAck { id } => {
                        if let Ok(mut waits) = relay_waits.lock() {
                            if let Some(tx) = waits.probes.remove(&id) {
                                let _ = tx.send(());
                            }
                        }
                    }
                    JumperSignal::RelaySelect { relay } => {
                        // Only accept selection from the initiator (larger public key).
                        if from_key <= core.public_key {
                            continue;
                        }
                        let parsed_relay = relay.as_deref().and_then(parse_key_hex);
                        if !relay_rl.allow_select(
                            from_key,
                            Instant::now(),
                            RELAY_SELECT_COOLDOWN,
                            parsed_relay.is_none(),
                        ) {
                            continue;
                        }
                        match parsed_relay {
                            Some(relay_key) if core.active_links.has_key(&relay_key).await => {
                                let changed = relay_pins
                                    .get(&from_key)
                                    .map_or(true, |(cur, _)| *cur != relay_key);
                                core.set_relay_override(from_key, Some(relay_key));
                                relay_pins.insert(from_key, (relay_key, Instant::now()));
                                if changed {
                                    tracing::info!(
                                        "jumper: peer {} selected shared relay {}",
                                        short_key(&from_key),
                                        short_key(&relay_key)
                                    );
                                }
                            }
                            _ => {
                                if relay_pins.remove(&from_key).is_some() {
                                    core.set_relay_override(from_key, None);
                                    tracing::info!(
                                        "jumper: cleared peer {} shared relay pin",
                                        short_key(&from_key)
                                    );
                                }
                            }
                        }
                    }
                    JumperSignal::Answer { id, token: _, cands, sym, prep_ms, relays } => {
                        if let Some(tx) = pending_answers.remove(&id) {
                            let _ = tx.send((cands, sym, prep_ms, relays));
                        }
                    }
                    JumperSignal::Offer { id, token, cands, sym, relays: _ } => {
                        // Ignore glare if our key is larger (we are initiator for this pair).
                        if core.public_key > from_key {
                            tracing::debug!("jumper: ignoring offer from {} (we are initiator)", short_key(&from_key));
                            continue;
                        }
                        if core.active_links.has_key(&from_key).await {
                            tracing::debug!("jumper: ignoring offer from {} (already directly linked)", short_key(&from_key));
                            continue;
                        }
                        let now = Instant::now();
                        let st = peer_states.entry(from_key).or_default();
                        if st.in_flight || st.in_cooldown(now) {
                            tracing::debug!(
                                "jumper: ignoring offer from {} (in_flight={}, cooldown={}s)",
                                short_key(&from_key),
                                st.in_flight,
                                st.cooldown_secs_left(now)
                            );
                            continue;
                        }
                        let prep_started = Instant::now();
                        let Some(cache) = stun.resolve(&settings.stun_servers, &fam4, &fam6).await else {
                            continue;
                        };
                        let relays = collect_public_relays(&core).await;
                        if cache.symmetric && sym {
                            let answer = JumperSignal::Answer {
                                id,
                                token,
                                cands: cache.cands.clone(),
                                sym: true,
                                prep_ms: Some(prep_started.elapsed().as_millis() as u64),
                                relays,
                            };
                            if let Ok(bytes) = serde_json::to_vec(&answer) {
                                let _ = core.proto_handler().send_jumper_message(from_key, bytes).await;
                            }
                            st.record_fail(now);
                            tracing::info!(
                                "jumper: offer from {} skipped (both behind symmetric NAT, cooldown={}s)",
                                short_key(&from_key),
                                st.cooldown_secs_left(now)
                            );
                            continue;
                        }
                        let Some((fam, remote_cands)) = pick_common_cands(&fam4, &fam6, &cache.cands, &cands) else {
                            let answer = JumperSignal::Answer {
                                id,
                                token,
                                cands: cache.cands.clone(),
                                sym: cache.symmetric,
                                prep_ms: Some(prep_started.elapsed().as_millis() as u64),
                                relays,
                            };
                            if let Ok(bytes) = serde_json::to_vec(&answer) {
                                let _ = core.proto_handler().send_jumper_message(from_key, bytes).await;
                            }
                            tracing::info!(
                                "jumper: offer from {} skipped (no common candidate: local={:?}, remote={:?})",
                                short_key(&from_key),
                                cache.cands,
                                cands
                            );
                            continue;
                        };
                        let answer = JumperSignal::Answer {
                            id,
                            token,
                            cands: cache.cands.clone(),
                            sym: cache.symmetric,
                            prep_ms: Some(prep_started.elapsed().as_millis() as u64),
                            relays,
                        };
                        if let Ok(bytes) = serde_json::to_vec(&answer) {
                            if let Err(e) = core.proto_handler().send_jumper_message(from_key, bytes).await {
                                tracing::debug!("jumper: failed to send answer to {}: {}", short_key(&from_key), e);
                                continue;
                            }
                        }
                        tracing::debug!("jumper: answered offer from {}, punching {:?}", short_key(&from_key), remote_cands);
                        st.in_flight = true;
                        st.last_attempt_id = id;
                        let done_c = done_tx.clone();
                        tokio::spawn(async move {
                            let acked = fam.punch(&remote_cands, token).await;
                            let fail_reason = if let Some(addr) = acked.first() {
                                tracing::debug!("jumper: responder punch ok to {} ({})", short_key(&from_key), addr);
                                None
                            } else {
                                Some(format!("{:?}", remote_cands))
                            };
                            // Server side accepts in accept_loop; release in_flight after punch window.
                            let _ = done_c
                                .send(AttemptOutcome::ResponderDone {
                                    key: from_key,
                                    fail_reason,
                                })
                                .await;
                        });
                    }
                }
            }
            _ = tokio::time::sleep_until(next_tick) => {
                // Sleep/wake detection.
                let wall_now = SystemTime::now();
                if let Ok(elapsed) = wall_now.duration_since(last_wall) {
                    if elapsed >= WALL_JUMP_THRESHOLD {
                        tracing::info!(
                            "jumper: wall-clock jumped {}s (sleep/wake), resetting STUN cache and cooldowns",
                            elapsed.as_secs()
                        );
                        stun.reset();
                        for st in peer_states.values_mut() {
                            st.reset_on_wake();
                        }
                        for rs in relay_select_states.values_mut() {
                            rs.reset_on_wake();
                        }
                        grace_until = Some(Instant::now() + WAKE_GRACE_PERIOD);
                    }
                }

                let now = Instant::now();
                if !relay_pins.is_empty() {
                    let sessions = core.get_sessions().await;
                    let mut expired_pins = Vec::new();
                    for (&peer_key, &(relay_key, updated)) in &relay_pins {
                        if now.duration_since(updated) >= RELAY_PIN_TTL
                            || core.active_links.has_key(&peer_key).await
                            || !core.active_links.has_key(&relay_key).await
                            || !sessions.iter().any(|s| s.key == peer_key)
                        {
                            expired_pins.push(peer_key);
                        }
                    }
                    for peer_key in expired_pins {
                        relay_pins.remove(&peer_key);
                        core.set_relay_override(peer_key, None);
                    }
                }
                if !relay_select_states.is_empty() {
                    let sessions = core.get_sessions().await;
                    let mut drop_states = Vec::new();
                    for (&peer_key, st) in &relay_select_states {
                        let direct = core.active_links.has_key(&peer_key).await;
                        let active = sessions.iter().any(|s| s.key == peer_key);
                        if direct || !active {
                            if let Some(prev) = st.selected {
                                core.set_relay_override(peer_key, None);
                                tracing::info!(
                                    "jumper: cleared shared relay {} for {} ({})",
                                    short_key(&prev),
                                    short_key(&peer_key),
                                    if direct { "direct link up" } else { "session closed" }
                                );
                            }
                            if !st.in_flight {
                                drop_states.push(peer_key);
                            }
                        }
                    }
                    for peer_key in drop_states {
                        relay_select_states.remove(&peer_key);
                    }
                }
                if settings.enabled
                    && grace_until.map_or(true, |g| now >= g)
                    && !core.active_links.get_peers().await.is_empty()
                {
                    let sessions = core.get_sessions().await;
                    for s in sessions {
                        if s.key == core.public_key || core.public_key <= s.key {
                            continue;
                        }
                        if !core.is_key_allowed(&s.key) || core.active_links.has_key(&s.key).await {
                            continue;
                        }
                        let st = relay_select_states.entry(s.key).or_default();
                        if st.in_flight || st.next_check.map_or(false, |t| now < t) {
                            continue;
                        }
                        st.in_flight = true;
                        let cur_relay = st.selected;
                        let core_c = core.clone();
                        let waits_c = relay_waits.clone();
                        let done_c = relay_done_tx.clone();
                        tokio::spawn(async move {
                            let outcome =
                                probe_shared_relays(core_c, s.key, cur_relay, waits_c).await;
                            let _ = done_c.send(outcome).await;
                        });
                        break; // One session probe batch per tick.
                    }
                }
                if !relay_links.is_empty() {
                    let sessions = core.get_sessions().await;
                    let mut to_remove = Vec::new();
                    for (&peer_key, (uri, gone_since)) in relay_links.iter_mut() {
                        if core.active_links.has_key(&peer_key).await {
                            to_remove.push((peer_key, uri.clone(), "direct link up"));
                        } else if !sessions.iter().any(|s| s.key == peer_key) {
                            let since = gone_since.get_or_insert(now);
                            if now.duration_since(*since) >= RELAY_SESSION_GRACE {
                                to_remove.push((peer_key, uri.clone(), "session closed"));
                            }
                        } else {
                            *gone_since = None;
                        }
                    }
                    for (peer_key, uri, reason) in to_remove {
                        relay_links.remove(&peer_key);
                        remove_fallback_relay(&core, &uri, peer_key, reason).await;
                    }
                }
                if settings.enabled
                    && grace_until.map_or(true, |g| now >= g)
                    && !core.active_links.get_peers().await.is_empty()
                {
                    let sessions = core.get_sessions().await;
                    let mut target_key = None;
                    for s in sessions {
                        if s.key == core.public_key || core.public_key <= s.key {
                            continue; // Larger key initiates Offer to prevent glare.
                        }
                        if !core.is_key_allowed(&s.key) {
                            continue;
                        }
                        if core.active_links.has_key(&s.key).await {
                            continue;
                        }
                        let st = peer_states.entry(s.key).or_default();
                        if st.in_flight || st.in_cooldown(now) {
                            continue;
                        }
                        target_key = Some(s.key);
                        break;
                    }

                    if let Some(peer_key) = target_key {
                        if let Some(cache) = stun.resolve(&settings.stun_servers, &fam4, &fam6).await {
                            let id: u64 = rand::random();
                            let token: u64 = rand::random();
                            let (ans_tx, ans_rx) = tokio::sync::oneshot::channel();
                            pending_answers.insert(id, ans_tx);

                            let offer = JumperSignal::Offer {
                                id,
                                token,
                                cands: cache.cands.clone(),
                                sym: cache.symmetric,
                                relays: Vec::new(),
                            };
                            if let Ok(bytes) = serde_json::to_vec(&offer) {
                                let offer_sent = Instant::now();
                                if core.proto_handler().send_jumper_message(peer_key, bytes).await.is_ok() {
                                    tracing::debug!("jumper: sent offer to {}", short_key(&peer_key));
                                    let st = peer_states.entry(peer_key).or_default();
                                    st.in_flight = true;
                                    st.last_attempt_id = id;
                                    let allow_relay_fallback = !relay_links.contains_key(&peer_key)
                                        && relay_links.len() < MAX_ACTIVE_RELAY_LINKS;

                                    // Wait for Answer in background so the main loop stays responsive.
                                    let fam4_c = fam4.clone();
                                    let fam6_c = fam6.clone();
                                    let core_c = core.clone();
                                    let done_c = done_tx.clone();
                                    tokio::spawn(async move {
                                        let Ok(Ok((remote_cands, remote_sym, prep_ms, remote_relays))) =
                                            tokio::time::timeout(Duration::from_secs(6), ans_rx).await
                                        else {
                                            let _ = done_c.send(AttemptOutcome::Failed {
                                                key: peer_key,
                                                reason: "answer timeout".to_string(),
                                                invalidate_stun: false,
                                                no_answer: true,
                                                fallback_relay: None,
                                            }).await;
                                            return;
                                        };
                                        let offer_elapsed = offer_sent.elapsed();
                                        let relay_rtt = prep_ms.map(|p| {
                                            offer_elapsed
                                                .saturating_sub(Duration::from_millis(p))
                                                .max(Duration::from_millis(1))
                                        });
                                        if cache.symmetric && remote_sym {
                                            let fallback_relay = if allow_relay_fallback {
                                                try_open_relay_fallback(&core_c, peer_key, &remote_relays).await
                                            } else {
                                                None
                                            };
                                            let _ = done_c.send(AttemptOutcome::Failed {
                                                key: peer_key,
                                                reason: "both behind symmetric NAT".to_string(),
                                                invalidate_stun: false,
                                                no_answer: false,
                                                fallback_relay,
                                            }).await;
                                            return;
                                        }
                                        let Some((fam, matched_cands)) =
                                            pick_common_cands(&fam4_c, &fam6_c, &cache.cands, &remote_cands)
                                        else {
                                            let fallback_relay = if allow_relay_fallback {
                                                try_open_relay_fallback(&core_c, peer_key, &remote_relays).await
                                            } else {
                                                None
                                            };
                                            let _ = done_c.send(AttemptOutcome::Failed {
                                                key: peer_key,
                                                reason: format!(
                                                    "no common candidate (local={:?}, remote={:?})",
                                                    cache.cands, remote_cands
                                                ),
                                                invalidate_stun: false,
                                                no_answer: false,
                                                fallback_relay,
                                            }).await;
                                            return;
                                        };

                                        let punched_addrs = fam.punch(&matched_cands, token).await;
                                        if punched_addrs.is_empty() {
                                            let fallback_relay = if allow_relay_fallback {
                                                try_open_relay_fallback(&core_c, peer_key, &remote_relays).await
                                            } else {
                                                None
                                            };
                                            let _ = done_c.send(AttemptOutcome::Failed {
                                                key: peer_key,
                                                reason: format!("punch failed to {:?}", matched_cands),
                                                invalidate_stun: true,
                                                no_answer: false,
                                                fallback_relay,
                                            }).await;
                                            return;
                                        }

                                        let mut chosen = None;
                                        let mut last_reason = String::new();
                                        let mut last_invalidate = true;

                                        for punched_addr in punched_addrs {
                                            let connecting = match fam.endpoint.connect(punched_addr, "yggdrasil") {
                                                Ok(c) => c,
                                                Err(e) => {
                                                    last_reason = format!("quic connect error {}: {}", punched_addr, e);
                                                    last_invalidate = true;
                                                    continue;
                                                }
                                            };
                                            let conn = match tokio::time::timeout(QUIC_CONNECT_TIMEOUT, connecting).await {
                                                Ok(Ok(c)) => c,
                                                Ok(Err(e)) => {
                                                    last_reason = format!("quic handshake failed {}: {}", punched_addr, e);
                                                    last_invalidate = true;
                                                    continue;
                                                }
                                                Err(_) => {
                                                    last_reason = format!("quic connect timeout {}", punched_addr);
                                                    last_invalidate = true;
                                                    continue;
                                                }
                                            };
                                            let (send, recv) = match tokio::time::timeout(QUIC_STREAM_TIMEOUT, conn.open_bi()).await {
                                                Ok(Ok(s)) => s,
                                                Ok(Err(e)) => {
                                                    conn.close(0u32.into(), b"stream error");
                                                    last_reason = format!("quic open_bi error {}: {}", punched_addr, e);
                                                    last_invalidate = false;
                                                    continue;
                                                }
                                                Err(_) => {
                                                    conn.close(0u32.into(), b"stream error");
                                                    last_reason = format!("quic open_bi timeout {}", punched_addr);
                                                    last_invalidate = false;
                                                    continue;
                                                }
                                            };

                                            let direct_rtt = conn.stats().path.rtt;
                                            if let Some(r_rtt) = relay_rtt {
                                                if is_direct_worse_than_relay(direct_rtt, r_rtt) {
                                                    conn.close(4u32.into(), b"worse than relay");
                                                    last_reason = format!(
                                                        "direct rtt {:.0}ms worse than relay {:.0}ms",
                                                        direct_rtt.as_secs_f64() * 1000.0,
                                                        r_rtt.as_secs_f64() * 1000.0
                                                    );
                                                    last_invalidate = true;
                                                    continue;
                                                }
                                            }

                                            chosen = Some((conn, send, recv, punched_addr, direct_rtt));
                                            break;
                                        }

                                        let Some((conn, send, recv, punched_addr, direct_rtt)) = chosen else {
                                            let fallback_relay = if allow_relay_fallback {
                                                try_open_relay_fallback(&core_c, peer_key, &remote_relays).await
                                            } else {
                                                None
                                            };
                                            let _ = done_c.send(AttemptOutcome::Failed {
                                                key: peer_key,
                                                reason: last_reason,
                                                invalidate_stun: last_invalidate,
                                                no_answer: false,
                                                fallback_relay,
                                            }).await;
                                            return;
                                        };

                                        let mon_conn = conn.clone();
                                        let qstream =
                                            crate::transport::quic::wrap_stream(conn, send, recv, punched_addr);
                                        let uri = format!("quic://{}", punched_addr);
                                        tracing::info!(
                                            "jumper: direct link established to {} (direct={:.0}ms relay={})",
                                            uri,
                                            direct_rtt.as_secs_f64() * 1000.0,
                                            relay_rtt
                                                .map(|d| format!("{:.0}ms", d.as_secs_f64() * 1000.0))
                                                .unwrap_or_else(|| "n/a".to_string())
                                        );

                                        let q_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                                        let q_handle = tokio::spawn(monitor_conn_quality(mon_conn, q_flag.clone()));

                                        let started = Instant::now();
                                        let res = crate::links::handle_connection(
                                            crate::links::LinkType::Ephemeral,
                                            crate::links::LinkOptions::default(),
                                            crate::links::Stream::Quic(qstream),
                                            &core_c,
                                            &core_c.active_links,
                                            &uri,
                                        )
                                        .await;

                                        q_handle.abort();
                                        if matches!(res, Err(ref e) if e == "duplicate connection") {
                                            tracing::debug!("jumper: direct link to {} skipped (duplicate connection)", uri);
                                            let _ = done_c.send(AttemptOutcome::Skipped { key: peer_key }).await;
                                            return;
                                        }
                                        let bad_quality = q_flag.load(std::sync::atomic::Ordering::Relaxed);
                                        let _ = done_c
                                            .send(AttemptOutcome::Connected {
                                                key: peer_key,
                                                uptime: started.elapsed(),
                                                bad_quality,
                                                error: res.err(),
                                            })
                                            .await;
                                    });

                                    // Prune stale unanswered entries.
                                    if pending_answers.len() > 32 {
                                        pending_answers.retain(|_, tx| !tx.is_closed());
                                    }
                                } else {
                                    pending_answers.remove(&id);
                                    tracing::debug!("jumper: failed to send offer to {}", short_key(&peer_key));
                                }
                            } else {
                                pending_answers.remove(&id);
                            }
                        }
                    }
                }

                // Update wall-clock after tick work so slow STUN probes never trigger false wake.
                last_wall = SystemTime::now();
                next_tick = tokio::time::Instant::now() + TICK_INTERVAL;
            }
        }
    }

    for peer_key in relay_pins.keys().copied().collect::<Vec<_>>() {
        core.set_relay_override(peer_key, None);
    }
    for peer_key in relay_select_states.keys().copied().collect::<Vec<_>>() {
        core.set_relay_override(peer_key, None);
    }
    for (peer_key, (uri, _)) in relay_links.drain() {
        remove_fallback_relay(&core, &uri, peer_key, "shutdown").await;
    }
    core.proto_handler().set_jumper_tx(None).await;
    for fam in fam4.iter().chain(fam6.iter()) {
        fam.endpoint.close(0u32.into(), b"shutdown");
    }
    for h in accept_handles {
        h.abort();
    }
}

#[cfg(feature = "quic")]
async fn accept_loop(
    endpoint: quinn::Endpoint,
    core: Arc<Core>,
    _done_tx: mpsc::Sender<AttemptOutcome>,
    cancel: CancellationToken,
) {
    loop {
        let incoming = tokio::select! {
            _ = cancel.cancelled() => break,
            inc = endpoint.accept() => match inc {
                Some(i) => i,
                None => break,
            },
        };
        let core_c = core.clone();
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let conn = match tokio::time::timeout(QUIC_CONNECT_TIMEOUT, incoming).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    tracing::debug!("jumper: accept from {} failed: {}", remote, e);
                    return;
                }
                Err(_) => {
                    tracing::debug!("jumper: accept from {} timed out", remote);
                    return;
                }
            };
            let (send, recv) = match tokio::time::timeout(QUIC_STREAM_TIMEOUT, conn.accept_bi()).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!("jumper: accept_bi from {} failed: {}", remote, e);
                    conn.close(1u32.into(), b"stream error");
                    return;
                }
                Err(_) => {
                    tracing::debug!("jumper: accept_bi from {} timed out", remote);
                    conn.close(1u32.into(), b"stream error");
                    return;
                }
            };
            let mon_conn = conn.clone();
            let qstream = crate::transport::quic::wrap_stream(conn, send, recv, remote);
            let uri = format!("quic://{}", remote);
            tracing::info!("jumper: accepted direct link from {}", uri);
            let q_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let q_handle = tokio::spawn(monitor_conn_quality(mon_conn, q_flag));
            let started = Instant::now();
            let res = crate::links::handle_connection(
                crate::links::LinkType::Incoming,
                crate::links::LinkOptions::default(),
                crate::links::Stream::Quic(qstream),
                &core_c,
                &core_c.active_links,
                &uri,
            )
            .await;
            q_handle.abort();
            if let Err(e) = res {
                tracing::info!(
                    "jumper: accepted link from {} ended (uptime={:.0}s, err={})",
                    uri,
                    started.elapsed().as_secs_f64(),
                    e
                );
            }
        });
    }
}

#[cfg(feature = "quic")]
async fn monitor_conn_quality(
    conn: quinn::Connection,
    bad_flag: Arc<std::sync::atomic::AtomicBool>,
) {
    let mut prev_sent = 0u64;
    let mut prev_lost = 0u64;
    let mut base_rtt: Option<Duration> = None;
    let mut loss_strikes = 0u32;
    let mut rtt_strikes = 0u32;

    loop {
        tokio::select! {
            _ = conn.closed() => break,
            _ = tokio::time::sleep(QUALITY_INTERVAL) => {}
        }
        let path = conn.stats().path;
        let d_sent = path.sent_packets.saturating_sub(prev_sent);
        let d_lost = path.lost_packets.saturating_sub(prev_lost);
        prev_sent = path.sent_packets;
        prev_lost = path.lost_packets;

        if d_sent >= QUALITY_MIN_PACKETS {
            let ratio = d_lost as f64 / d_sent as f64;
            if ratio > QUALITY_LOSS_LIMIT {
                loss_strikes += 1;
                if loss_strikes >= QUALITY_BAD_SAMPLES {
                    tracing::warn!(
                        "jumper: closing degraded direct link (loss={:.1}%)",
                        ratio * 100.0
                    );
                    bad_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    conn.close(2u32.into(), b"high packet loss");
                    break;
                }
            } else {
                loss_strikes = 0;
            }
        }

        // Ignore RTT inflation under heavy traffic (normal bufferbloat),
        // only track RTT degradation on lightly loaded links.
        if !path.rtt.is_zero() {
            let b = match base_rtt {
                Some(prev) => prev.min(path.rtt),
                None => path.rtt,
            };
            base_rtt = Some(b);
            if d_sent >= QUALITY_LOAD_PACKETS {
                rtt_strikes = 0;
            } else if path.rtt > QUALITY_RTT_FLOOR && path.rtt > b.saturating_mul(3) {
                rtt_strikes += 1;
                if rtt_strikes >= QUALITY_RTT_SAMPLES {
                    tracing::warn!(
                        "jumper: closing degraded direct link (rtt={:?}, base={:?})",
                        path.rtt,
                        b
                    );
                    bad_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    conn.close(3u32.into(), b"rtt degraded");
                    break;
                }
            } else {
                rtt_strikes = 0;
            }
        }
    }
}

#[cfg(feature = "quic")]
fn pick_common_cands(
    fam4: &Option<Arc<SharedFamily>>,
    fam6: &Option<Arc<SharedFamily>>,
    local_cands: &[SocketAddr],
    remote_cands: &[SocketAddr],
) -> Option<(Arc<SharedFamily>, Vec<SocketAddr>)> {
    if let (Some(f4), Some(_)) = (fam4.as_ref(), local_cands.iter().find(|a| a.is_ipv4())) {
        let rc: Vec<SocketAddr> = remote_cands
            .iter()
            .copied()
            .filter(|a| a.is_ipv4())
            .take(MAX_CANDS_PER_FAMILY)
            .collect();
        if !rc.is_empty() {
            return Some((f4.clone(), rc));
        }
    }
    if let (Some(f6), Some(_)) = (fam6.as_ref(), local_cands.iter().find(|a| a.is_ipv6())) {
        let rc: Vec<SocketAddr> = remote_cands
            .iter()
            .copied()
            .filter(|a| a.is_ipv6())
            .take(MAX_CANDS_PER_FAMILY)
            .collect();
        if !rc.is_empty() {
            return Some((f6.clone(), rc));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_mapped_ipv4_roundtrip() {
        let txid = [0x11u8; 12];
        let mut resp = vec![0x01, 0x01, 0x00, 0x0C];
        resp.extend_from_slice(&STUN_MAGIC);
        resp.extend_from_slice(&txid);
        // Attr: XOR-MAPPED-ADDRESS (0x0020), len 8
        resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
        let port = 12345u16 ^ 0x2112;
        resp.extend_from_slice(&port.to_be_bytes());
        let ip = [203u8, 0, 113, 42];
        for i in 0..4 {
            resp.push(ip[i] ^ STUN_MAGIC[i]);
        }
        let (got_txid, got_addr) = decode_stun_response(&resp).unwrap();
        assert_eq!(got_txid, txid);
        assert_eq!(got_addr, "203.0.113.42:12345".parse().unwrap());
    }

    #[test]
    fn probe_roundtrip() {
        let p = encode_probe(PROBE_MAGIC, 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(decode_probe(&p), Some((false, 0xDEAD_BEEF_CAFE_BABE)));
        let a = encode_probe(ACK_MAGIC, 42);
        assert_eq!(decode_probe(&a), Some((true, 42)));
        assert_eq!(decode_probe(b"not-a-probe!"), None);
    }

    #[test]
    fn jumper_disabled_when_node_info_privacy_set() {
        let mut cfg = Config::default();
        assert!(JumperSettings::from_config(&cfg).enabled);
        cfg.node_info_privacy = true;
        assert!(!JumperSettings::from_config(&cfg).enabled);
        cfg.node_info_privacy = false;
        cfg.jumper = false;
        assert!(!JumperSettings::from_config(&cfg).enabled);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn peer_jump_state_recovery_and_flap() {
        let now = Instant::now();
        let mut st = PeerJumpState::default();

        assert!(!st.record_disconnect(now));
        assert!(!st.record_disconnect(now + Duration::from_secs(1)));
        assert!(st.record_disconnect(now + Duration::from_secs(2)));
        assert!(st.in_cooldown(now + Duration::from_secs(2)));
        assert_eq!(st.penalty_step, 1);

        st.record_stable();
        assert_eq!(st.fail_step, 0);
        assert_eq!(st.penalty_step, 0);
        assert!(st.disconnects.is_empty());
        assert!(!st.in_cooldown(now + Duration::from_secs(2)));

        st.record_fail(now);
        st.record_penalty(now);
        st.reset_on_wake();
        assert_eq!(st.fail_step, 0);
        assert_eq!(st.penalty_step, 0);
        assert!(!st.in_cooldown(now));
    }

    #[cfg(feature = "quic")]
    #[test]
    fn direct_vs_relay_comparison() {
        assert!(is_direct_worse_than_relay(
            Duration::from_millis(280),
            Duration::from_millis(140)
        ));
        assert!(!is_direct_worse_than_relay(
            Duration::from_millis(35),
            Duration::from_millis(50)
        ));
        assert!(!is_direct_worse_than_relay(
            Duration::from_millis(30),
            Duration::from_millis(20)
        ));
        assert!(!is_direct_worse_than_relay(
            Duration::ZERO,
            Duration::from_millis(50)
        ));
    }

    #[cfg(feature = "quic")]
    #[test]
    fn stun_analysis_multi_ip_and_symmetric() {
        let vpn1: SocketAddr = "83.219.243.75:52735".parse().unwrap();
        let vpn2: SocketAddr = "83.219.243.75:61000".parse().unwrap();
        let isp1: SocketAddr = "95.154.67.221:55424".parse().unwrap();
        let isp2: SocketAddr = "95.154.67.221:60000".parse().unwrap();
        let fast = Duration::from_millis(5);
        let slow = Duration::from_millis(120);

        // Different stable IPs are NOT symmetric NAT; lowest RTT goes first.
        let (cands, sym) = analyze_stun_results(&[(vpn1, slow), (isp1, fast)], 3);
        assert_eq!(cands, vec![isp1, vpn1]);
        assert!(!sym);

        // Split-tunnel: symmetric VPN exit is dropped when a stable ISP IP exists.
        let (cands, sym) = analyze_stun_results(&[(vpn1, slow), (vpn2, slow), (isp1, fast)], 3);
        assert_eq!(cands, vec![isp1]);
        assert!(!sym);

        // Every observed IP changes ports -> symmetric NAT, deduped keeping fastest port.
        let (cands, sym) = analyze_stun_results(
            &[
                (vpn1, slow),
                (vpn2, Duration::from_millis(100)),
                (isp1, Duration::from_millis(20)),
                (isp2, fast),
            ],
            3,
        );
        assert_eq!(cands, vec![isp2, vpn2]);
        assert!(sym);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn no_answer_backoff_reaches_hours() {
        let now = Instant::now();
        let mut st = PeerJumpState::default();
        st.record_no_answer(now);
        assert!(st.cooldown_secs_left(now) <= 30);
        st.record_no_answer(now);
        assert!(st.cooldown_secs_left(now) >= 299);
        st.record_no_answer(now);
        assert!(st.cooldown_secs_left(now) >= 3599);
        st.record_no_answer(now);
        assert!(st.cooldown_secs_left(now) >= 7199);
        st.record_ok();
        assert_eq!(st.no_answer_step, 0);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn relay_uri_helpers() {
        let key = [0xabu8; 32];
        let hex_key = hex::encode(key);

        assert!(!relay_uri_has_password("tls://1.1.1.1:443?key=abcd"));
        assert!(relay_uri_has_password("tls://1.1.1.1:443?password=secret"));
        assert!(relay_uri_has_password("tls://1.1.1.1:443?key=abcd&password=s"));

        let pinned = relay_uri_with_key("tls://1.1.1.1:443", &key);
        assert_eq!(pinned, format!("tls://1.1.1.1:443?key={}", hex_key));
        assert_eq!(relay_uri_pinned_key(&pinned), Some(key));
        assert_eq!(relay_uri_with_key(&pinned, &[0x11u8; 32]), pinned);
        assert_eq!(relay_uri_host("tls://Example.COM:443"), Some("example.com".to_string()));

        assert!(is_relay_worth_adding(None, 120.0));
        assert!(is_relay_worth_adding(Some(150.0), 5.0));
        assert!(is_relay_worth_adding(Some(45.0), 25.0));
        assert!(!is_relay_worth_adding(Some(5.0), 4.0));
        assert!(!is_relay_worth_adding(Some(30.0), 20.0));
    }

    #[test]
    fn punch_source_filter_rejects_unexpected_and_vpn_ips() {
        let remotes: Vec<SocketAddr> = vec!["217.150.75.72:6683".parse().unwrap()];
        assert!(is_acceptable_punch_source(
            "217.150.75.72:6683".parse().unwrap(),
            &remotes
        ));
        // NAT may rewrite source port, same public IP is still accepted.
        assert!(is_acceptable_punch_source(
            "217.150.75.72:41234".parse().unwrap(),
            &remotes
        ));
        // VPN tunnel / unexpected IP must be rejected.
        assert!(!is_acceptable_punch_source(
            "10.8.3.4:56558".parse().unwrap(),
            &remotes
        ));
        assert!(!is_acceptable_punch_source(
            "198.51.100.9:56558".parse().unwrap(),
            &remotes
        ));
    }

    #[test]
    fn is_shareable_relay_peer_filters_private_password_and_lan() {
        assert!(is_shareable_relay_peer("quic://45.150.67.99:51328"));
        assert!(is_shareable_relay_peer("quic://kashtan23.dns.army:7776"));
        assert!(is_shareable_relay_peer("tls://194.147.35.30:54734"));
        assert!(is_shareable_relay_peer("tcp://kunsun-proxy.dns.army:7779"));
        assert!(!is_shareable_relay_peer("quic://10.8.3.4:56340"));
        assert!(!is_shareable_relay_peer("tls://192.168.1.10:443"));
        assert!(!is_shareable_relay_peer("tls://1.1.1.1:443?password=secret"));
        assert!(!is_shareable_relay_peer("tls://[fe80::b0f6:c26e:ba3d:108f%Ethernet]:49693"));
        assert!(!is_shareable_relay_peer("tls://localhost:443"));
    }

    #[cfg(feature = "quic")]
    #[test]
    fn median_duration_ignores_outliers() {
        let mut odd = [
            Duration::from_millis(500),
            Duration::from_millis(120),
            Duration::from_millis(125),
        ];
        assert_eq!(median_duration(&mut odd), Duration::from_millis(125));

        let mut even = [Duration::from_millis(100), Duration::from_millis(140)];
        assert_eq!(median_duration(&mut even), Duration::from_millis(120));

        assert_eq!(median_duration(&mut []), Duration::MAX);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn evaluate_relay_switch_hysteresis_and_loss() {
        let r_a = [1u8; 32];
        let r_b = [2u8; 32];
        let mut st = RelaySelectState::default();

        let stat = |key, received, ms| RelayProbeStat {
            key,
            received,
            rtt: Duration::from_millis(ms),
        };

        // Initial selection picks healthy relay immediately.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 200), stat(r_b, 5, 150)], false),
            RelayDecision::Switch(r_b)
        );
        st.selected = Some(r_b);

        // Small improvement (150ms -> 135ms) is ignored.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 135), stat(r_b, 5, 150)], false),
            RelayDecision::Keep(r_b)
        );

        // Single dropped probe (4/5 vs 5/5) with comparable RTT must not flap.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 148), stat(r_b, 4, 151)], false),
            RelayDecision::Keep(r_b)
        );
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 148), stat(r_b, 4, 151)], false),
            RelayDecision::Keep(r_b)
        );

        // Single dropped probe on a faster relay also stays put.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 148), stat(r_b, 4, 130)], false),
            RelayDecision::Keep(r_b)
        );
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 148), stat(r_b, 4, 130)], false),
            RelayDecision::Keep(r_b)
        );

        // Meaningful improvement (150ms -> 110ms) requires 2 consecutive wins when idle.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 110), stat(r_b, 5, 150)], false),
            RelayDecision::Keep(r_b)
        );
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 5, 110), stat(r_b, 5, 150)], false),
            RelayDecision::Switch(r_a)
        );
        st.selected = Some(r_a);

        // Loaded relay requires 3 consecutive wins for real loss difference (3/5 vs 5/5).
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 3, 110), stat(r_b, 5, 150)], true),
            RelayDecision::Keep(r_a)
        );
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 3, 110), stat(r_b, 5, 150)], true),
            RelayDecision::Keep(r_a)
        );
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 3, 110), stat(r_b, 5, 150)], true),
            RelayDecision::Switch(r_b)
        );
        st.selected = Some(r_b);

        // Severe loss (1/5) on current switches immediately even when loaded.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 4, 150), stat(r_b, 1, 100)], true),
            RelayDecision::Switch(r_a)
        );
        st.selected = Some(r_a);

        // All relays dead -> Clear.
        assert_eq!(
            evaluate_relay_switch(&mut st, &[stat(r_a, 0, 0), stat(r_b, 0, 0)], false),
            RelayDecision::Clear
        );
    }

    #[cfg(feature = "quic")]
    #[test]
    fn relay_select_state_backoff_and_nudge() {
        let now = Instant::now();
        let mut st = RelaySelectState::default();

        st.record_no_support(now);
        assert_eq!(st.next_check, Some(now + Duration::from_secs(60)));
        st.record_no_support(now);
        assert_eq!(st.next_check, Some(now + Duration::from_secs(300)));
        st.record_no_support(now);
        assert_eq!(st.next_check, Some(now + Duration::from_secs(600)));

        // Do not nudge peers in no-support backoff.
        st.nudge_recheck(now + Duration::from_secs(5));
        assert_eq!(st.next_check, Some(now + Duration::from_secs(600)));

        st.reset_on_wake();
        st.last_check = Some(now);
        st.next_check = Some(now + Duration::from_secs(45));
        st.nudge_recheck(now + Duration::from_secs(2));
        assert_eq!(st.next_check, Some(now + RELAY_MIN_RECHECK_GAP));
    }

    #[cfg(feature = "quic")]
    #[test]
    fn relay_rate_limiter_enforces_cooldowns_and_allows_clear() {
        let now = Instant::now();
        let k = [7u8; 32];
        let mut rl = RelayRateLimiter::default();

        assert!(rl.allow_list_req(k, now, Duration::from_secs(15)));
        assert!(!rl.allow_list_req(k, now + Duration::from_secs(5), Duration::from_secs(15)));
        assert!(rl.allow_list_req(k, now + Duration::from_secs(16), Duration::from_secs(15)));

        assert!(rl.allow_probe(k, now, Duration::from_secs(10), 2));
        assert!(rl.allow_probe(k, now + Duration::from_secs(1), Duration::from_secs(10), 2));
        assert!(!rl.allow_probe(k, now + Duration::from_secs(2), Duration::from_secs(10), 2));
        assert!(rl.allow_probe(k, now + Duration::from_secs(11), Duration::from_secs(10), 2));

        assert!(rl.allow_select(k, now, Duration::from_secs(2), false));
        assert!(!rl.allow_select(k, now + Duration::from_secs(1), Duration::from_secs(2), false));
        assert!(rl.allow_select(k, now + Duration::from_secs(1), Duration::from_secs(2), true));
        assert!(rl.allow_select(k, now + Duration::from_secs(3), Duration::from_secs(2), false));
    }

    #[cfg(feature = "quic")]
    #[test]
    fn peer_jump_state_log_dedup() {
        let mut st = PeerJumpState::default();
        assert!(st.should_log_fail("punch failed to [1.2.3.4:5678]"));
        assert!(!st.should_log_fail("punch failed to [1.2.3.4:9999]"));
        assert!(st.should_log_fail("punch failed to [[2001:db8::1]:1111]"));
        assert!(!st.should_log_fail("punch failed to [[2001:db8::1]:2222]"));
        assert!(st.should_log_fail("punch failed to [5.6.7.8:2222]"));
        assert!(st.should_log_fail("answer timeout"));
        assert!(st.should_log_responder_fail("[1.2.3.4:5678]"));
        assert!(!st.should_log_responder_fail("[1.2.3.4:4321]"));
        st.record_ok();
        assert!(st.should_log_fail("answer timeout"));
        assert!(st.should_log_responder_fail("[1.2.3.4:5678]"));
    }
}