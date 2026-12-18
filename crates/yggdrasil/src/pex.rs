//! Decentralized signed PEX/Gossip, relay stability scoring, and 1..=3-hop shortcut routing.
//! - `yggdrasil-ng` nodes gossip signed cards and neighbor RTT metrics over `TYPE_PROTO_PEX`.
//! - Relays are scored by `ewma_rtt + jitter/2 + loss*5 + drops*40 - quic_bonus`.
//! - 1-hop: direct `ironwood` `relay_pin`.
//! - 2..=3-hop: E2E-encrypted `TYPE_SESSION_RELAY` circuit through intermediate nodes.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::address::addr_for_key;
use crate::config::{AdvertiseMode, PexConfig};
use crate::core::{Core, LocalCircuitRoute};
use crate::links;
use crate::version::Metadata;

const PEX_VERSION: u8 = 1;
const LOOP_INTERVAL: Duration = Duration::from_secs(5);
const GOSSIP_INTERVAL: Duration = Duration::from_secs(45);
const CARD_MAX_AGE_SECS: u64 = 24 * 60 * 60;
const CARD_MAX_FUTURE_SECS: u64 = 5 * 60;
const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const PROBE_BATCH: usize = 6;
const STUN_TIMEOUT: Duration = Duration::from_millis(900);
const STUN_REFRESH_SECS: u64 = 30 * 60;
const SHORTCUT_ATTEMPT_INTERVAL: Duration = Duration::from_secs(15);
const MONITOR_INTERVAL: Duration = Duration::from_secs(15);
const CIRCUIT_TTL: Duration = Duration::from_secs(45);
const PIN_TTL: Duration = Duration::from_secs(45);
const FAIL_COOLDOWN: Duration = Duration::from_secs(120);
const DROP_DECAY_SECS: u64 = 15 * 60;
const CACHE_SAVE_INTERVAL: Duration = Duration::from_secs(60);
const NEIGHBOR_GRAPH_TTL: Duration = Duration::from_secs(180);
const PEX_CACHE_FILENAME: &str = "pex_cache.json";

const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.cloudflare.com:3478",
    "stun.l.google.com:19302",
    "stun.nextcloud.com:443",
    "stun.sipgate.net:3478",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCard {
    pub key: String,
    pub endpoints: Vec<String>,
    pub timestamp: u64,
    pub sig: String,
}

impl RelayCard {
    fn canonical_bytes(key_bytes: &[u8; 32], timestamp: u64, endpoints: &[String]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + endpoints.len() * 32);
        out.extend_from_slice(b"ygg-pex-card-v1\0");
        out.extend_from_slice(key_bytes);
        out.extend_from_slice(&timestamp.to_be_bytes());
        for ep in endpoints {
            out.extend_from_slice(ep.as_bytes());
            out.push(0);
        }
        out
    }

    pub fn sign_new(
        signing_key: &ed25519_dalek::SigningKey,
        endpoints: Vec<String>,
        timestamp: u64,
    ) -> Self {
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let msg = Self::canonical_bytes(&pub_bytes, timestamp, &endpoints);
        let sig = signing_key.sign(&msg);
        Self {
            key: hex::encode(pub_bytes),
            endpoints,
            timestamp,
            sig: hex::encode(sig.to_bytes()),
        }
    }

    pub fn verify(&self, now_unix: u64) -> Option<[u8; 32]> {
        if self.endpoints.is_empty() || self.endpoints.len() > 8 {
            return None;
        }
        if self.timestamp > now_unix.saturating_add(CARD_MAX_FUTURE_SECS) {
            return None;
        }
        if now_unix.saturating_sub(self.timestamp) > CARD_MAX_AGE_SECS {
            return None;
        }
        let pk_bytes = decode_hex_32(&self.key)?;
        if !ironwood::is_public_key_valid(&pk_bytes) {
            return None;
        }
        for ep in &self.endpoints {
            if links::validate_peer_uri(ep).is_err() {
                return None;
            }
        }
        let sig_raw = hex::decode(&self.sig).ok()?;
        let sig_arr: [u8; 64] = sig_raw.try_into().ok()?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).ok()?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = Self::canonical_bytes(&pk_bytes, self.timestamp, &self.endpoints);
        vk.verify(&msg, &sig).ok()?;
        Some(pk_bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NeighborLink {
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
    rtt_ms: u64,
    score_ms: u64,
    #[serde(default)]
    is_ng: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RelayMetrics {
    #[serde(default)]
    ewma_rtt_ms: Option<u64>,
    #[serde(default)]
    jitter_ms: u64,
    #[serde(default)]
    probes_ok: u32,
    #[serde(default)]
    probes_fail: u32,
    #[serde(default)]
    recent_drops: u32,
    #[serde(default)]
    last_drop_unix: u64,
    #[serde(default)]
    last_probe_unix: u64,
    #[serde(default)]
    pub_key: Option<String>,
}

impl RelayMetrics {
    fn record_probe_ok(&mut self, rtt_ms: u64, pk: Option<[u8; 32]>, now: u64) {
        if let Some(prev) = self.ewma_rtt_ms {
            let diff = rtt_ms.abs_diff(prev);
            self.jitter_ms = (self.jitter_ms * 3 + diff) / 4;
            self.ewma_rtt_ms = Some((prev * 3 + rtt_ms) / 4);
        } else {
            self.ewma_rtt_ms = Some(rtt_ms);
            self.jitter_ms = 0;
        }
        self.probes_ok = self.probes_ok.saturating_add(1).min(100);
        self.probes_fail = self.probes_fail.saturating_sub(1);
        self.last_probe_unix = now;
        if let Some(k) = pk {
            self.pub_key = Some(hex::encode(k));
        }
    }

    fn record_probe_fail(&mut self, now: u64) {
        self.probes_fail = self.probes_fail.saturating_add(1).min(50);
        self.last_probe_unix = now;
    }

    fn record_drop(&mut self, now: u64) {
        let decayed = self.decayed_drops(now);
        self.recent_drops = decayed.saturating_add(1).min(10);
        self.last_drop_unix = now;
    }

    fn decayed_drops(&self, now: u64) -> u32 {
        if self.recent_drops == 0 || self.last_drop_unix == 0 {
            return 0;
        }
        let elapsed = now.saturating_sub(self.last_drop_unix);
        let halvings = (elapsed / DROP_DECAY_SECS).min(10);
        self.recent_drops >> halvings
    }

    fn score_ms(&self, uri: &str, base_rtt_ms: u64, now: u64) -> u64 {
        let rtt = self.ewma_rtt_ms.unwrap_or(base_rtt_ms);
        let total = self.probes_ok.saturating_add(self.probes_fail);
        let loss_pct = if total >= 3 {
            ((self.probes_fail as u64) * 100) / (total as u64)
        } else {
            0
        };
        let drops = self.decayed_drops(now) as u64;
        let is_quic = uri.starts_with("quic://");
        let raw = rtt
            .saturating_add(self.jitter_ms / 2)
            .saturating_add(loss_pct.saturating_mul(5))
            .saturating_add(drops.saturating_mul(40));
        if is_quic {
            raw.saturating_sub(5).max(1)
        } else {
            raw.max(1)
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PexCache {
    #[serde(default)]
    cards: HashMap<String, RelayCard>,
    #[serde(default)]
    metrics: HashMap<String, RelayMetrics>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GoBridgeHint {
    relay_key: [u8; 32],
    uri_from_prev: Option<String>,
    uri_from_dst: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum PexMsg {
    Gossip {
        v: u8,
        cards: Vec<RelayCard>,
        neighbors: Vec<NeighborLink>,
        allow_transit: bool,
    },
    RequestReport {
        v: u8,
    },
    PeerReport {
        v: u8,
        relays: Vec<NeighborLink>,
        current_rtt_ms: Option<u64>,
    },
    DirectRelaySetup {
        v: u8,
        flow_id: u64,
        uri: Option<String>,
        relay_key: [u8; 32],
        expected_rtt_ms: u64,
        baseline_rtt_ms: Option<u64>,
    },
    DirectRelayKeepalive {
        v: u8,
        flow_id: u64,
        relay_key: [u8; 32],
    },
    DirectRelayClose {
        v: u8,
        flow_id: u64,
    },
    CircuitSetup {
        v: u8,
        flow_id: u64,
        src: [u8; 32],
        dst: [u8; 32],
        nodes: Vec<[u8; 32]>,
        node_uris: Vec<Option<String>>,
        idx: usize,
        incoming_cid: u64,
        go_bridge: Option<GoBridgeHint>,
        expected_rtt_ms: u64,
    },
    CircuitAck {
        v: u8,
        flow_id: u64,
        ok: bool,
        last_cid: u64,
    },
    CircuitActivate {
        v: u8,
        flow_id: u64,
    },
    CircuitKeepalive {
        v: u8,
        flow_id: u64,
    },
    CircuitClose {
        v: u8,
        flow_id: u64,
    },
    Ping {
        v: u8,
        ping_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_cid: Option<u64>,
    },
    Pong {
        v: u8,
        ping_id: u64,
    },
}

struct TransitFlow {
    prev_peer: [u8; 32],
    prev_cid: u64,
    next_peer: [u8; 32],
    next_cid: u64,
    go_relay: Option<[u8; 32]>,
    expires_at: Instant,
    dial_cancel: Option<CancellationToken>,
}

struct RemoteCircuitFlow {
    prev_peer: [u8; 32],
    cid: u64,
    real_remote: [u8; 32],
    go_relay: Option<[u8; 32]>,
    expires_at: Instant,
    dial_cancel: Option<CancellationToken>,
}

enum ActiveShortcut {
    DirectRelay {
        flow_id: u64,
        relay_key: [u8; 32],
        relay_uri: Option<String>,
        initial_rtt_ms: u64,
        bad_streak: u32,
        last_ping_at: Instant,
        dial_cancel: Option<CancellationToken>,
    },
    Circuit {
        flow_id: u64,
        next_hop: [u8; 32],
        cid: u64,
        nodes: Vec<[u8; 32]>,
        initial_rtt_ms: u64,
        bad_streak: u32,
        last_ping_at: Instant,
        dial_cancel: Option<CancellationToken>,
    },
}

#[derive(Clone, Debug)]
struct RemoteGraphInfo {
    neighbors: Vec<NeighborLink>,
    allow_transit: bool,
    updated_at: Instant,
}

#[derive(Clone, Debug)]
struct PeerReportState {
    relays: Vec<NeighborLink>,
    updated_at: Instant,
}

pub struct PexManager {
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
    core: Arc<Core>,
}

impl PexManager {
    pub fn spawn(core: Arc<Core>, config: PexConfig, cache_path: PathBuf) -> Self {
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let core_clone = core.clone();
        let handle = tokio::spawn(async move {
            run_manager(core_clone, config, cache_path, cancel_clone).await;
        });
        Self {
            cancel,
            handle: Some(handle),
            core,
        }
    }

    pub async fn stop(mut self) {
        self.cancel.cancel();
        self.core.proto_handler().set_pex_tx(None);
        self.core.set_clear_relay_tx(None);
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

pub fn resolve_cache_path(
    cli_override: Option<&str>,
    cfg_cache_file: &str,
    logto: Option<&str>,
    config_path: Option<&str>,
) -> PathBuf {
    if !cfg_cache_file.is_empty() {
        return PathBuf::from(cfg_cache_file);
    }
    if let Some(p) = cli_override.filter(|s| !s.is_empty()) {
        if let Some(dir) = Path::new(p).parent().filter(|d| !d.as_os_str().is_empty()) {
            return dir.join(PEX_CACHE_FILENAME);
        }
    }
    if let Some(log_path) = logto.filter(|s| !s.is_empty()) {
        if let Some(dir) = Path::new(log_path)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            return dir.join(PEX_CACHE_FILENAME);
        }
    }
    if let Some(cfg_path) = config_path.filter(|s| !s.is_empty()) {
        if let Some(dir) = Path::new(cfg_path)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            return dir.join(PEX_CACHE_FILENAME);
        }
    }
    std::env::temp_dir().join("yggdrasil-pex-cache.json")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

fn load_cache(path: &Path) -> PexCache {
    let mut cache: PexCache = match std::fs::read_to_string(path) {
        Ok(t) => serde_json::from_str(&t).unwrap_or_default(),
        Err(_) => PexCache::default(),
    };
    let now = now_unix();
    cache.cards.retain(|_, c| c.verify(now).is_some());
    cache
}

fn save_cache(path: &Path, cache: &PexCache) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(json) = serde_json::to_string_pretty(cache) else {
        return;
    };
    let tmp = path.with_file_name(format!("{}.tmp.{}", PEX_CACHE_FILENAME, std::process::id()));
    if std::fs::write(&tmp, json).is_ok() {
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

async fn run_manager(
    core: Arc<Core>,
    config: PexConfig,
    cache_path: PathBuf,
    cancel: CancellationToken,
) {
    let (pex_tx, mut pex_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(128);
    core.proto_handler().set_pex_tx(Some(pex_tx));

    let (clear_tx, mut clear_rx) = mpsc::channel::<[u8; 32]>(32);
    core.set_clear_relay_tx(Some(clear_tx));

    let cache = Arc::new(Mutex::new(load_cache(&cache_path)));
    let cache_dirty = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut last_cache_save = Instant::now();

    let peer_graphs: Arc<Mutex<HashMap<[u8; 32], RemoteGraphInfo>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let peer_reports: Arc<Mutex<HashMap<[u8; 32], PeerReportState>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let ng_peers: Arc<Mutex<HashMap<[u8; 32], bool>>> = Arc::new(Mutex::new(HashMap::new()));

    let active_shortcuts: Arc<Mutex<HashMap<[u8; 32], ActiveShortcut>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let remote_direct_relays: Arc<Mutex<HashMap<[u8; 32], (u64, [u8; 32], Instant, Option<CancellationToken>)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let transit_flows: Arc<Mutex<HashMap<u64, TransitFlow>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let remote_circuits: Arc<Mutex<HashMap<u64, RemoteCircuitFlow>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let pending_circuit_acks: Arc<Mutex<HashMap<u64, oneshot::Sender<(bool, u64)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let attempt_in_progress: Arc<Mutex<HashSet<[u8; 32]>>> =
        Arc::new(Mutex::new(HashSet::new()));
    let monitor_in_progress: Arc<Mutex<HashSet<[u8; 32]>>> =
        Arc::new(Mutex::new(HashSet::new()));
    let session_cooldowns: Arc<Mutex<HashMap<[u8; 32], Instant>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut own_card: Option<RelayCard> = None;
    let mut cached_stun_ips: Vec<IpAddr> = Vec::new();
    let mut last_stun_unix: u64 = 0;
    let mut last_gossip_at: Option<Instant> = None;
    let mut last_probe_at: Option<Instant> = None;
    let mut last_shortcut_check: Option<Instant> = None;

    tracing::info!(
        "PEX enabled (advertise={:?}, transit={}, max_hops={}, cached_cards={})",
        config.advertise,
        config.allow_relay_transit,
        config.max_hops,
        cache.lock().await.cards.len()
    );

    let mut ticker = tokio::time::interval(LOOP_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let now_unix_fn = now_unix;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,

            Some(peer_key) = clear_rx.recv() => {
                if let Some(sc) = active_shortcuts.lock().await.remove(&peer_key) {
                    teardown_shortcut(&core, peer_key, sc, &cancel).await;
                }
            }

            Some((from_key, raw)) = pex_rx.recv() => {
                let Ok(msg) = serde_json::from_slice::<PexMsg>(&raw) else {
                    continue;
                };
                match msg {
                    PexMsg::Ping {
                        v,
                        ping_id,
                        reply_cid,
                    } if v == PEX_VERSION => {
                        let core_c = core.clone();
                        let rc_c = remote_circuits.clone();
                        tokio::spawn(async move {
                            let Ok(b) = serde_json::to_vec(&PexMsg::Pong { v, ping_id }) else {
                                return;
                            };
                            if let Some(cid) = reply_cid {
                                let via = rc_c
                                    .lock()
                                    .await
                                    .values()
                                    .find(|rc| rc.real_remote == from_key && rc.cid == cid)
                                    .map(|rc| (rc.prev_peer, rc.cid));
                                if let Some((nh, lcid)) = via {
                                    let _ = core_c
                                        .send_pex_via_circuit(nh, lcid, from_key, &b)
                                        .await;
                                    return;
                                }
                            }
                            let _ = core_c.proto_handler().send_pex_message(from_key, &b).await;
                        });
                    }
                    PexMsg::Pong { ping_id, .. } => {
                        if let Some(tx) = pending_pings.lock().await.remove(&ping_id) {
                            let _ = tx.send(());
                        }
                    }
                    PexMsg::Gossip {
                        v,
                        cards,
                        neighbors,
                        allow_transit,
                    } if v == PEX_VERSION => {
                        ng_peers.lock().await.insert(from_key, true);
                        let now = now_unix();
                        let mut cg = cache.lock().await;
                        for card in cards.into_iter().take(32) {
                            if let Some(pk) = card.verify(now) {
                                if pk == core.public_key {
                                    continue;
                                }
                                let khex = card.key.clone();
                                let replace = cg
                                    .cards
                                    .get(&khex)
                                    .is_none_or(|old| card.timestamp > old.timestamp);
                                if replace {
                                    cg.cards.insert(khex, card);
                                    cache_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                                }
                            }
                        }
                        peer_graphs.lock().await.insert(
                            from_key,
                            RemoteGraphInfo {
                                neighbors: neighbors.into_iter().take(32).collect(),
                                allow_transit,
                                updated_at: Instant::now(),
                            },
                        );
                    }
                    PexMsg::RequestReport { v } if v == PEX_VERSION => {
                        ng_peers.lock().await.insert(from_key, true);
                        let core_c = core.clone();
                        let cache_c = cache.clone();
                        let ng_c = ng_peers.clone();
                        tokio::spawn(async move {
                            let relays = build_local_neighbor_links(&core_c, &cache_c, &ng_c).await;
                            let rep = PexMsg::PeerReport {
                                v: PEX_VERSION,
                                relays,
                                current_rtt_ms: None,
                            };
                            if let Ok(b) = serde_json::to_vec(&rep) {
                                let _ = core_c.proto_handler().send_pex_message_direct(from_key, &b).await;
                            }
                        });
                    }
                    PexMsg::PeerReport {
                        v,
                        relays,
                        ..
                    } if v == PEX_VERSION => {
                        ng_peers.lock().await.insert(from_key, true);
                        peer_reports.lock().await.insert(
                            from_key,
                            PeerReportState {
                                relays: relays.into_iter().take(32).collect(),
                                updated_at: Instant::now(),
                            },
                        );
                    }
                    PexMsg::DirectRelaySetup {
                        v,
                        flow_id,
                        uri,
                        relay_key,
                        expected_rtt_ms,
                        ..
                    } if v == PEX_VERSION => {
                        let core_d = core.clone();
                        let cache_d = cache.clone();
                        let rdr_d = remote_direct_relays.clone();
                        let cancel_d = cancel.clone();
                        tokio::spawn(async move {
                            let trusted =
                                is_trusted_relay(&core_d, &cache_d, uri.as_deref(), relay_key)
                                    .await;
                            if !trusted {
                                return;
                            }
                            let dial_cancel = cancel_d.child_token();
                            if let Some(u) = uri {
                                ensure_ephemeral_link_ready(
                                    &core_d,
                                    &u,
                                    Some(relay_key),
                                    dial_cancel.clone(),
                                    Duration::from_millis(2500),
                                )
                                .await;
                            }
                            core_d.set_relay_pin(
                                core_d.public_key,
                                from_key,
                                Some(relay_key),
                                Some(PIN_TTL),
                            );
                            let _ = core_d.force_lookup(from_key).await;
                            core_d.set_active_relay_rtt(from_key, Some(expected_rtt_ms));
                            rdr_d.lock().await.insert(
                                from_key,
                                (
                                    flow_id,
                                    relay_key,
                                    Instant::now() + PIN_TTL,
                                    Some(dial_cancel),
                                ),
                            );
                        });
                    }
                    PexMsg::DirectRelayKeepalive {
                        v,
                        flow_id,
                        relay_key,
                    } if v == PEX_VERSION => {
                        let mut map = remote_direct_relays.lock().await;
                        if let Some(entry) = map.get_mut(&from_key) {
                            if entry.0 == flow_id {
                                entry.2 = Instant::now() + PIN_TTL;
                                core.set_relay_pin(
                                    core.public_key,
                                    from_key,
                                    Some(relay_key),
                                    Some(PIN_TTL),
                                );
                            }
                        }
                    }
                    PexMsg::DirectRelayClose { v, flow_id } if v == PEX_VERSION => {
                        let mut map = remote_direct_relays.lock().await;
                        if map.get(&from_key).is_some_and(|e| e.0 == flow_id) {
                            if let Some((_, _, _, dc)) = map.remove(&from_key) {
                                if let Some(c) = dc {
                                    c.cancel();
                                }
                            }
                            core.set_relay_pin(core.public_key, from_key, None, None);
                            core.set_active_relay_rtt(from_key, None);
                        }
                    }
                    PexMsg::CircuitSetup {
                        v,
                        flow_id,
                        src,
                        dst,
                        nodes,
                        node_uris,
                        idx,
                        incoming_cid,
                        go_bridge,
                        expected_rtt_ms,
                    } if v == PEX_VERSION => {
                        let core_c = core.clone();
                        let cfg_c = config.clone();
                        let tf_c = transit_flows.clone();
                        let rc_c = remote_circuits.clone();
                        let cancel_c = cancel.clone();
                        tokio::spawn(async move {
                            handle_circuit_setup(
                                &core_c,
                                &cfg_c,
                                from_key,
                                flow_id,
                                src,
                                dst,
                                nodes,
                                node_uris,
                                idx,
                                incoming_cid,
                                go_bridge,
                                expected_rtt_ms,
                                &tf_c,
                                &rc_c,
                                &cancel_c,
                            )
                            .await;
                        });
                    }
                    PexMsg::CircuitAck {
                        v,
                        flow_id,
                        ok,
                        last_cid,
                    } if v == PEX_VERSION => {
                        if let Some(tx) = pending_circuit_acks.lock().await.remove(&flow_id) {
                            let _ = tx.send((ok, last_cid));
                        }
                    }
                    PexMsg::CircuitActivate { v, flow_id } if v == PEX_VERSION => {
                        if let Some(rc) = remote_circuits.lock().await.get(&flow_id) {
                            core.set_active_circuit(
                                rc.real_remote,
                                Some(LocalCircuitRoute {
                                    next_hop: rc.prev_peer,
                                    cid: rc.cid,
                                }),
                            );
                        }
                    }
                    PexMsg::CircuitKeepalive { v, flow_id } if v == PEX_VERSION => {
                        if let Some(tf) = transit_flows.lock().await.get_mut(&flow_id) {
                            tf.expires_at = Instant::now() + CIRCUIT_TTL;
                            core.relay_circuits().refresh(tf.prev_peer, tf.prev_cid, CIRCUIT_TTL);
                            core.relay_circuits().refresh(tf.next_peer, tf.next_cid, CIRCUIT_TTL);
                            if let Some(gr) = tf.go_relay {
                                core.set_relay_pin(core.public_key, tf.next_peer, Some(gr), Some(PIN_TTL));
                            }
                            let next = tf.next_peer;
                            let core_c = core.clone();
                            tokio::spawn(async move {
                                if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitKeepalive { v, flow_id }) {
                                    let _ = core_c.proto_handler().send_pex_message_direct(next, &b).await;
                                }
                            });
                        } else if let Some(rc) = remote_circuits.lock().await.get_mut(&flow_id) {
                            rc.expires_at = Instant::now() + CIRCUIT_TTL;
                            core.relay_circuits().refresh(rc.prev_peer, rc.cid, CIRCUIT_TTL);
                            if let Some(gr) = rc.go_relay {
                                core.set_relay_pin(core.public_key, rc.prev_peer, Some(gr), Some(PIN_TTL));
                            }
                        }
                    }
                    PexMsg::CircuitClose { v, flow_id } if v == PEX_VERSION => {
                        if let Some(tf) = transit_flows.lock().await.remove(&flow_id) {
                            core.relay_circuits().remove(tf.prev_peer, tf.prev_cid);
                            core.relay_circuits().remove(tf.next_peer, tf.next_cid);
                            if tf.go_relay.is_some() {
                                core.set_relay_pin(core.public_key, tf.next_peer, None, None);
                            }
                            if let Some(c) = tf.dial_cancel {
                                c.cancel();
                            }
                            let next = tf.next_peer;
                            let core_c = core.clone();
                            tokio::spawn(async move {
                                if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitClose { v, flow_id }) {
                                    let _ = core_c.proto_handler().send_pex_message_direct(next, &b).await;
                                }
                            });
                        } else if let Some(rc) = remote_circuits.lock().await.remove(&flow_id) {
                            core.relay_circuits().remove(rc.prev_peer, rc.cid);
                            core.set_active_circuit(rc.real_remote, None);
                            core.set_active_relay_rtt(rc.real_remote, None);
                            if rc.go_relay.is_some() {
                                core.set_relay_pin(core.public_key, rc.prev_peer, None, None);
                            }
                            if let Some(c) = rc.dial_cancel {
                                c.cancel();
                            }
                        }
                    }
                    _ => {}
                }
            }

            _ = ticker.tick() => {
                let now_unix = now_unix_fn();
                let now_inst = Instant::now();

                // 1. Refresh own signed RelayCard if advertising is enabled.
                if config.advertise != AdvertiseMode::Off {
                    let live_cfg = core.config.load_full();
                    let can_auto = live_cfg.allowed_public_keys.is_empty() && !is_inside_container();
                    if config.advertise == AdvertiseMode::On || can_auto {
                        if config.public_endpoints.is_empty()
                            && now_unix.saturating_sub(last_stun_unix) >= STUN_REFRESH_SECS
                        {
                            cached_stun_ips = discover_stun_external_ips().await;
                            last_stun_unix = now_unix;
                        }
                        let eps = build_advertised_endpoints(
                            &config,
                            &live_cfg.listen,
                            &cached_stun_ips,
                        );
                        if !eps.is_empty() {
                            let need_resign = own_card.as_ref().is_none_or(|c| {
                                c.endpoints != eps || now_unix.saturating_sub(c.timestamp) >= 3600
                            });
                            if need_resign {
                                own_card = Some(RelayCard::sign_new(&core.signing_key, eps, now_unix));
                            }
                        } else {
                            own_card = None;
                        }
                    }
                } else {
                    own_card = None;
                }

                // 2. Expire old transit / remote circuits / direct relay pins.
                {
                    let mut tf_map = transit_flows.lock().await;
                    let expired: Vec<u64> = tf_map
                        .iter()
                        .filter(|(_, v)| v.expires_at <= now_inst)
                        .map(|(k, _)| *k)
                        .collect();
                    for fid in expired {
                        if let Some(tf) = tf_map.remove(&fid) {
                            core.relay_circuits().remove(tf.prev_peer, tf.prev_cid);
                            core.relay_circuits().remove(tf.next_peer, tf.next_cid);
                            if tf.go_relay.is_some() {
                                core.set_relay_pin(core.public_key, tf.next_peer, None, None);
                            }
                            if let Some(c) = tf.dial_cancel {
                                c.cancel();
                            }
                        }
                    }
                }
                {
                    let mut rc_map = remote_circuits.lock().await;
                    let expired: Vec<u64> = rc_map
                        .iter()
                        .filter(|(_, v)| v.expires_at <= now_inst)
                        .map(|(k, _)| *k)
                        .collect();
                    for fid in expired {
                        if let Some(rc) = rc_map.remove(&fid) {
                            core.relay_circuits().remove(rc.prev_peer, rc.cid);
                            core.set_active_circuit(rc.real_remote, None);
                            core.set_active_relay_rtt(rc.real_remote, None);
                            if rc.go_relay.is_some() {
                                core.set_relay_pin(core.public_key, rc.prev_peer, None, None);
                            }
                            if let Some(c) = rc.dial_cancel {
                                c.cancel();
                            }
                        }
                    }
                }
                {
                    let mut rd_map = remote_direct_relays.lock().await;
                    let expired: Vec<[u8; 32]> = rd_map
                        .iter()
                        .filter(|(_, v)| v.2 <= now_inst)
                        .map(|(k, _)| *k)
                        .collect();
                    for pk in expired {
                        if let Some((_, _, _, dc)) = rd_map.remove(&pk) {
                            if let Some(c) = dc {
                                c.cancel();
                            }
                        }
                        core.set_relay_pin(core.public_key, pk, None, None);
                        core.set_active_relay_rtt(pk, None);
                    }
                }

                // Prune stale neighbor graphs.
                peer_graphs
                    .lock()
                    .await
                    .retain(|_, g| g.updated_at.elapsed() < NEIGHBOR_GRAPH_TTL);

                // 3. Probe untested/stale PEX cards in background.
                if last_probe_at.is_none_or(|t| t.elapsed() >= PROBE_INTERVAL) {
                    last_probe_at = Some(now_inst);
                    let to_probe = {
                        let mut cg = cache.lock().await;
                        cg.cards.retain(|_, c| c.verify(now_unix).is_some());
                        pick_cards_to_probe(&cg, PROBE_BATCH, now_unix)
                    };
                    if !to_probe.is_empty() {
                        let core_p = core.clone();
                        let cache_p = cache.clone();
                        let dirty_p = cache_dirty.clone();
                        tokio::spawn(async move {
                            for (uri, expected_pk) in to_probe {
                                let res = probe_relay_endpoint(&uri, &core_p, Some(expected_pk)).await;
                                let mut cg = cache_p.lock().await;
                                let m = cg.metrics.entry(uri).or_default();
                                match res {
                                    Ok(rtt) => m.record_probe_ok(rtt, Some(expected_pk), now_unix_fn()),
                                    Err(_) => m.record_probe_fail(now_unix_fn()),
                                }
                                dirty_p.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        });
                    }
                }

                // 4. Periodic Gossip with yggdrasil-ng peers & active sessions.
                let sessions = core.get_sessions().await;
                let active_session_keys: HashSet<[u8; 32]> =
                    sessions.iter().map(|s| s.key).collect();

                // Clean up shortcuts whose sessions ended.
                {
                    let mut sc_map = active_shortcuts.lock().await;
                    let ended: Vec<[u8; 32]> = sc_map
                        .keys()
                        .filter(|k| !active_session_keys.contains(*k))
                        .copied()
                        .collect();
                    for k in ended {
                        if let Some(sc) = sc_map.remove(&k) {
                            teardown_shortcut(&core, k, sc, &cancel).await;
                        }
                    }
                }

                if last_gossip_at.is_none_or(|t| t.elapsed() >= GOSSIP_INTERVAL) {
                    last_gossip_at = Some(now_inst);
                    let core_g = core.clone();
                    let cache_g = cache.clone();
                    let ng_g = ng_peers.clone();
                    let own_g = own_card.clone();
                    let allow_transit = config.allow_relay_transit;
                    let sess_keys: Vec<[u8; 32]> = sessions.iter().map(|s| s.key).collect();
                    tokio::spawn(async move {
                        send_gossip_round(&core_g, &cache_g, &ng_g, own_g, allow_transit, &sess_keys).await;
                    });
                }

                // 5. Continuous monitoring of active shortcuts (spawned so pex_rx keeps receiving Pongs).
                {
                    let keys_to_check: Vec<[u8; 32]> = active_shortcuts
                        .lock()
                        .await
                        .iter()
                        .filter(|(_, sc)| match sc {
                            ActiveShortcut::DirectRelay { last_ping_at, .. }
                            | ActiveShortcut::Circuit { last_ping_at, .. } => {
                                last_ping_at.elapsed() >= MONITOR_INTERVAL
                            }
                        })
                        .map(|(k, _)| *k)
                        .collect();

                    for peer_key in keys_to_check {
                        if !monitor_in_progress.lock().await.insert(peer_key) {
                            continue;
                        }
                        let core_m = core.clone();
                        let sc_m = active_shortcuts.clone();
                        let pp_m = pending_pings.clone();
                        let cache_m = cache.clone();
                        let dirty_m = cache_dirty.clone();
                        let cd_m = session_cooldowns.clone();
                        let mip_m = monitor_in_progress.clone();
                        let cancel_m = cancel.clone();
                        tokio::spawn(async move {
                            monitor_one_shortcut(
                                &core_m,
                                peer_key,
                                &sc_m,
                                &pp_m,
                                &cache_m,
                                &dirty_m,
                                &cd_m,
                                &cancel_m,
                            )
                            .await;
                            mip_m.lock().await.remove(&peer_key);
                        });
                    }
                }

                // 6. Attempt / upgrade shortcuts for active sessions (lower-key initiates).
                if last_shortcut_check.is_none_or(|t| t.elapsed() >= SHORTCUT_ATTEMPT_INTERVAL) {
                    last_shortcut_check = Some(now_inst);
                    for sess in &sessions {
                        let peer_key = sess.key;
                        if core.public_key >= peer_key || sess.uptime_seconds < 3.0 {
                            continue;
                        }
                        if session_cooldowns
                            .lock()
                            .await
                            .get(&peer_key)
                            .is_some_and(|t| *t > now_inst)
                        {
                            continue;
                        }
                        if !attempt_in_progress.lock().await.insert(peer_key) {
                            continue;
                        }

                        let core_s = core.clone();
                        let cfg_s = config.clone();
                        let cache_s = cache.clone();
                        let ng_s = ng_peers.clone();
                        let pg_s = peer_graphs.clone();
                        let pr_s = peer_reports.clone();
                        let sc_s = active_shortcuts.clone();
                        let pp_s = pending_pings.clone();
                        let ack_s = pending_circuit_acks.clone();
                        let cd_s = session_cooldowns.clone();
                        let ip_s = attempt_in_progress.clone();
                        let dirty_s = cache_dirty.clone();
                        let cancel_s = cancel.clone();

                        tokio::spawn(async move {
                            try_optimize_session(
                                &core_s,
                                &cfg_s,
                                peer_key,
                                &cache_s,
                                &ng_s,
                                &pg_s,
                                &pr_s,
                                &sc_s,
                                &pp_s,
                                &ack_s,
                                &cd_s,
                                &dirty_s,
                                &cancel_s,
                            )
                            .await;
                            ip_s.lock().await.remove(&peer_key);
                        });
                    }
                }

                // 7. Publish diagnostic snapshot & save cache periodically.
                let cards_cnt = cache.lock().await.cards.len();
                let sc_snap: Vec<serde_json::Value> = active_shortcuts
                    .lock()
                    .await
                    .iter()
                    .map(|(k, sc)| match sc {
                        ActiveShortcut::DirectRelay { relay_key, initial_rtt_ms, .. } => serde_json::json!({
                            "peer": addr_for_key(k).to_string(),
                            "mode": "1-hop-relay",
                            "relay": addr_for_key(relay_key).to_string(),
                            "rtt_ms": initial_rtt_ms,
                        }),
                        ActiveShortcut::Circuit { nodes, initial_rtt_ms, .. } => serde_json::json!({
                            "peer": addr_for_key(k).to_string(),
                            "mode": format!("{}-hop-circuit", nodes.len().saturating_sub(2)),
                            "hops": nodes.iter().map(|n| addr_for_key(n).to_string()).collect::<Vec<_>>(),
                            "rtt_ms": initial_rtt_ms,
                        }),
                    })
                    .collect();
                core.set_pex_snapshot(serde_json::json!({
                    "advertise": format!("{:?}", config.advertise),
                    "own_endpoints": own_card.as_ref().map(|c| c.endpoints.clone()).unwrap_or_default(),
                    "known_cards": cards_cnt,
                    "known_neighbor_graphs": peer_graphs.lock().await.len(),
                    "active_transit_circuits": core.relay_circuits().transit_count(),
                    "active_shortcuts": sc_snap,
                }));

                if cache_dirty.load(std::sync::atomic::Ordering::Relaxed)
                    && last_cache_save.elapsed() >= CACHE_SAVE_INTERVAL
                {
                    let snap = cache.lock().await.clone();
                    save_cache(&cache_path, &snap);
                    cache_dirty.store(false, std::sync::atomic::Ordering::Relaxed);
                    last_cache_save = Instant::now();
                }
            }
        }
    }

    // Cleanup on stop.
    core.set_pex_snapshot(serde_json::json!({}));
    let drained: Vec<([u8; 32], ActiveShortcut)> = active_shortcuts.lock().await.drain().collect();
    for (k, sc) in drained {
        teardown_shortcut(&core, k, sc, &cancel).await;
    }
    let snap = cache.lock().await.clone();
    save_cache(&cache_path, &snap);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlannedHop {
    key: [u8; 32],
    uri_from_prev: Option<String>,
    is_ng: bool,
    hop_cost_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlannedPath {
    hops: Vec<PlannedHop>,
    last_uri_from_dst: Option<String>,
    est_rtt_ms: u64,
}

/// Bounded Dijkstra (`1..=max_hops` intermediate relays) to find the fastest loop-free path from `self_key` to `dest_key`.
fn find_best_shortcut_path(
    self_key: [u8; 32],
    dest_key: [u8; 32],
    max_hops: usize,
    local_edges: &[PlannedHop],
    peer_graphs: &HashMap<[u8; 32], RemoteGraphInfo>,
    remote_edges: &[NeighborLink],
    baseline_rtt_ms: u64,
) -> Option<PlannedPath> {
    if max_hops == 0 {
        return None;
    }

    let mut remote_map: HashMap<[u8; 32], (u64, Option<String>)> = HashMap::new();
    for r in remote_edges {
        let Some(rk) = decode_hex_32(&r.key) else {
            continue;
        };
        if rk == self_key || rk == dest_key {
            continue;
        }
        let cost = if r.score_ms > 0 { r.score_ms } else { r.rtt_ms }.max(1);
        remote_map
            .entry(rk)
            .and_modify(|e| {
                if cost < e.0 {
                    *e = (cost, r.uri.clone());
                }
            })
            .or_insert((cost, r.uri.clone()));
    }
    if remote_map.is_empty() {
        return None;
    }

    #[derive(Clone, Eq, PartialEq)]
    struct State {
        cost: u64,
        hops: Vec<PlannedHop>,
    }
    impl Ord for State {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            other
                .cost
                .cmp(&self.cost)
                .then_with(|| other.hops.len().cmp(&self.hops.len()))
        }
    }
    impl PartialOrd for State {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    let mut heap: BinaryHeap<State> = BinaryHeap::new();
    let mut best_to_node: HashMap<([u8; 32], usize), u64> = HashMap::new();
    let mut best_solution: Option<PlannedPath> = None;

    for edge in local_edges {
        if edge.key == self_key || edge.key == dest_key {
            continue;
        }
        heap.push(State {
            cost: edge.hop_cost_ms,
            hops: vec![edge.clone()],
        });
    }

    while let Some(st) = heap.pop() {
        let last = st.hops.last().unwrap();
        let depth = st.hops.len();
        if let Some(ref best) = best_solution {
            if st.cost >= best.est_rtt_ms {
                continue;
            }
        }
        let seen_key = (last.key, depth);
        if best_to_node.get(&seen_key).is_some_and(|&c| c <= st.cost) {
            continue;
        }
        best_to_node.insert(seen_key, st.cost);

        if let Some((rem_cost, rem_uri)) = remote_map.get(&last.key) {
            let total = st.cost.saturating_add(*rem_cost);
            let better = best_solution
                .as_ref()
                .is_none_or(|b| total < b.est_rtt_ms);
            if better {
                best_solution = Some(PlannedPath {
                    hops: st.hops.clone(),
                    last_uri_from_dst: rem_uri.clone(),
                    est_rtt_ms: total,
                });
            }
        }

        // Only yggdrasil-ng nodes with transit allowed can forward onward to another relay.
        if depth >= max_hops || !last.is_ng {
            continue;
        }
        let Some(graph) = peer_graphs.get(&last.key) else {
            continue;
        };
        if !graph.allow_transit {
            continue;
        }

        for nl in &graph.neighbors {
            let Some(nk) = decode_hex_32(&nl.key) else {
                continue;
            };
            if nk == self_key || nk == dest_key || st.hops.iter().any(|h| h.key == nk) {
                continue;
            }
            let edge_cost = if nl.score_ms > 0 { nl.score_ms } else { nl.rtt_ms }.max(1);
            let next_cost = st.cost.saturating_add(edge_cost);
            if best_solution
                .as_ref()
                .is_some_and(|b| next_cost >= b.est_rtt_ms)
            {
                continue;
            }
            let mut next_hops = st.hops.clone();
            next_hops.push(PlannedHop {
                key: nk,
                uri_from_prev: nl.uri.clone(),
                is_ng: nl.is_ng,
                hop_cost_ms: edge_cost,
            });
            heap.push(State {
                cost: next_cost,
                hops: next_hops,
            });
        }
    }

    best_solution.filter(|p| {
        p.est_rtt_ms.saturating_add(25) <= baseline_rtt_ms
            && p.est_rtt_ms.saturating_mul(4) <= baseline_rtt_ms.saturating_mul(3)
    })
}

#[allow(clippy::too_many_arguments)]
async fn try_optimize_session(
    core: &Arc<Core>,
    config: &PexConfig,
    peer_key: [u8; 32],
    cache: &Arc<Mutex<PexCache>>,
    ng_peers: &Arc<Mutex<HashMap<[u8; 32], bool>>>,
    peer_graphs: &Arc<Mutex<HashMap<[u8; 32], RemoteGraphInfo>>>,
    peer_reports: &Arc<Mutex<HashMap<[u8; 32], PeerReportState>>>,
    active_shortcuts: &Arc<Mutex<HashMap<[u8; 32], ActiveShortcut>>>,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    pending_circuit_acks: &Arc<Mutex<HashMap<u64, oneshot::Sender<(bool, u64)>>>>,
    session_cooldowns: &Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    cache_dirty: &Arc<std::sync::atomic::AtomicBool>,
    cancel: &CancellationToken,
) {
    // Request a fresh report if missing or stale.
    let need_report = peer_reports
        .lock()
        .await
        .get(&peer_key)
        .is_none_or(|r| r.updated_at.elapsed() > Duration::from_secs(30));
    if need_report {
        if let Ok(b) = serde_json::to_vec(&PexMsg::RequestReport { v: PEX_VERSION }) {
            let _ = core
                .proto_handler()
                .send_pex_message_direct(peer_key, &b)
                .await;
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(800)) => {}
        }
    }

    let Some(report) = peer_reports.lock().await.get(&peer_key).cloned() else {
        return;
    };

    let current_sc_rtt = {
        let map = active_shortcuts.lock().await;
        map.get(&peer_key).map(|sc| match sc {
            ActiveShortcut::DirectRelay { initial_rtt_ms, .. }
            | ActiveShortcut::Circuit { initial_rtt_ms, .. } => *initial_rtt_ms,
        })
    };

    let baseline_ms = if let Some(sc_rtt) = current_sc_rtt {
        sc_rtt
    } else {
        let Some(d) = measure_pex_rtt(core, peer_key, pending_pings, false, PingRoute::Active).await else {
            return;
        };
        d.as_millis().max(1) as u64
    };

    let local_edges = build_local_planned_hops(core, cache, ng_peers).await;
    let graphs_snap = peer_graphs.lock().await.clone();

    let Some(plan) = find_best_shortcut_path(
        core.public_key,
        peer_key,
        config.max_hops,
        &local_edges,
        &graphs_snap,
        &report.relays,
        baseline_ms,
    ) else {
        return;
    };

    tracing::info!(
        "PEX planned {}-hop shortcut to {} (est ~{}ms vs current {}ms)",
        plan.hops.len(),
        addr_for_key(&peer_key),
        plan.est_rtt_ms,
        baseline_ms
    );

    if plan.hops.len() == 1 {
        let hop = &plan.hops[0];
        let flow_id: u64 = rand::random();
        let dial_cancel = cancel.child_token();
        if let Some(ref uri) = hop.uri_from_prev {
            ensure_ephemeral_link_ready(
                core,
                uri,
                Some(hop.key),
                dial_cancel.clone(),
                Duration::from_millis(2500),
            )
            .await;
        }
        core.set_relay_pin(core.public_key, peer_key, Some(hop.key), Some(PIN_TTL));
        let _ = core.force_lookup(peer_key).await;

        let setup = PexMsg::DirectRelaySetup {
            v: PEX_VERSION,
            flow_id,
            uri: plan.last_uri_from_dst.clone(),
            relay_key: hop.key,
            expected_rtt_ms: plan.est_rtt_ms,
            baseline_rtt_ms: Some(baseline_ms),
        };
        if let Ok(b) = serde_json::to_vec(&setup) {
            let _ = core
                .proto_handler()
                .send_pex_message_direct(peer_key, &b)
                .await;
        }

        tokio::select! {
            _ = cancel.cancelled() => {
                core.set_relay_pin(core.public_key, peer_key, None, None);
                dial_cancel.cancel();
                return;
            }
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }

        let actual = measure_pex_rtt(core, peer_key, pending_pings, true, PingRoute::DirectPin).await;
        let ok = actual.is_some_and(|d| {
            let ms = d.as_millis().max(1) as u64;
            ms < (baseline_ms.saturating_mul(9) / 10).max(1)
        });

        if !ok {
            tracing::info!(
                "PEX dropping 1-hop relay for {} (measured {:?} vs {}ms)",
                addr_for_key(&peer_key),
                actual,
                baseline_ms
            );
            core.set_relay_pin(core.public_key, peer_key, None, None);
            dial_cancel.cancel();
            if let Ok(b) = serde_json::to_vec(&PexMsg::DirectRelayClose {
                v: PEX_VERSION,
                flow_id,
            }) {
                let _ = core
                    .proto_handler()
                    .send_pex_message_direct(peer_key, &b)
                    .await;
            }
            if let Some(ref uri) = hop.uri_from_prev {
                cache
                    .lock()
                    .await
                    .metrics
                    .entry(uri.clone())
                    .or_default()
                    .record_drop(now_unix());
                cache_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            session_cooldowns
                .lock()
                .await
                .insert(peer_key, Instant::now() + FAIL_COOLDOWN);
            return;
        }

        let actual_ms = actual.unwrap().as_millis().max(1) as u64;
        if let Some(old) = active_shortcuts.lock().await.remove(&peer_key) {
            teardown_shortcut(core, peer_key, old, cancel).await;
        }
        core.set_active_relay_rtt(peer_key, Some(actual_ms));
        tracing::info!(
            "PEX activated 1-hop relay to {} via {} (measured {}ms vs baseline {}ms)",
            addr_for_key(&peer_key),
            addr_for_key(&hop.key),
            actual_ms,
            baseline_ms
        );
        active_shortcuts.lock().await.insert(
            peer_key,
            ActiveShortcut::DirectRelay {
                flow_id,
                relay_key: hop.key,
                relay_uri: hop.uri_from_prev.clone(),
                initial_rtt_ms: actual_ms,
                bad_streak: 0,
                last_ping_at: Instant::now(),
                dial_cancel: Some(dial_cancel),
            },
        );
        return;
    }

    // Multi-hop circuit (2 or 3 intermediate relays).
    let last_hop = plan.hops.last().unwrap().clone();
    let (ng_relays, go_bridge) = if !last_hop.is_ng {
        // Last hop is a Go public relay; penultimate yggdrasil-ng node bridges to `peer_key` via it.
        let ng_slice = &plan.hops[..plan.hops.len() - 1];
        if ng_slice.is_empty() {
            return;
        }
        let go_hint = GoBridgeHint {
            relay_key: last_hop.key,
            uri_from_prev: last_hop.uri_from_prev.clone(),
            uri_from_dst: plan.last_uri_from_dst.clone(),
        };
        (ng_slice.to_vec(), Some(go_hint))
    } else {
        (plan.hops.clone(), None)
    };

    let mut nodes = Vec::with_capacity(ng_relays.len() + 2);
    let mut node_uris = Vec::with_capacity(ng_relays.len() + 2);
    nodes.push(core.public_key);
    node_uris.push(None);
    for h in &ng_relays {
        nodes.push(h.key);
        node_uris.push(h.uri_from_prev.clone());
    }
    nodes.push(peer_key);
    node_uris.push(None);

    let flow_id: u64 = rand::random();
    let cid_0: u64 = rand::random();
    let first_hop = nodes[1];
    let dial_cancel = cancel.child_token();
    if let Some(ref uri) = node_uris[1] {
        ensure_ephemeral_link_ready(
            core,
            uri,
            Some(first_hop),
            dial_cancel.clone(),
            Duration::from_millis(2500),
        )
        .await;
    }

    core.relay_circuits()
        .insert_local(first_hop, cid_0, peer_key, CIRCUIT_TTL);

    let (ack_tx, ack_rx) = oneshot::channel();
    pending_circuit_acks.lock().await.insert(flow_id, ack_tx);

    let setup = PexMsg::CircuitSetup {
        v: PEX_VERSION,
        flow_id,
        src: core.public_key,
        dst: peer_key,
        nodes: nodes.clone(),
        node_uris,
        idx: 1,
        incoming_cid: cid_0,
        go_bridge,
        expected_rtt_ms: plan.est_rtt_ms,
    };
    if let Ok(b) = serde_json::to_vec(&setup) {
        let _ = core
            .proto_handler()
            .send_pex_message_direct(first_hop, &b)
            .await;
    }

    let ack_res = tokio::time::timeout(Duration::from_secs(6), ack_rx).await;
    pending_circuit_acks.lock().await.remove(&flow_id);

    let Ok(Ok((true, last_cid))) = ack_res else {
        tracing::debug!(
            "PEX circuit setup for {} via {} failed/timed out awaiting CircuitAck",
            addr_for_key(&peer_key),
            addr_for_key(&first_hop)
        );
        core.relay_circuits().remove(first_hop, cid_0);
        dial_cancel.cancel();
        session_cooldowns
            .lock()
            .await
            .insert(peer_key, Instant::now() + FAIL_COOLDOWN);
        return;
    };

    // Verify end-to-end RTT directly through the live circuit before switching traffic onto it.
    let actual = measure_pex_rtt(
        core,
        peer_key,
        pending_pings,
        true,
        PingRoute::Circuit(first_hop, cid_0, last_cid),
    )
    .await;
    let ok = actual.is_some_and(|d| {
        let ms = d.as_millis().max(1) as u64;
        ms < (baseline_ms.saturating_mul(9) / 10).max(1)
    });

    if !ok {
        tracing::debug!(
            "PEX dropping {}-hop circuit for {} (measured {:?} vs baseline {}ms)",
            nodes.len().saturating_sub(2),
            addr_for_key(&peer_key),
            actual,
            baseline_ms
        );
        core.relay_circuits().remove(first_hop, cid_0);
        if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitClose {
            v: PEX_VERSION,
            flow_id,
        }) {
            let _ = core
                .proto_handler()
                .send_pex_message_direct(first_hop, &b)
                .await;
        }
        dial_cancel.cancel();
        session_cooldowns
            .lock()
            .await
            .insert(peer_key, Instant::now() + FAIL_COOLDOWN);
        return;
    }

    let actual_ms = actual.unwrap().as_millis().max(1) as u64;
    if let Some(old) = active_shortcuts.lock().await.remove(&peer_key) {
        teardown_shortcut(core, peer_key, old, cancel).await;
    }
    if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitActivate {
        v: PEX_VERSION,
        flow_id,
    }) {
        let _ = core
            .proto_handler()
            .send_pex_message_direct(peer_key, &b)
            .await;
    }
    core.set_active_circuit(
        peer_key,
        Some(LocalCircuitRoute {
            next_hop: first_hop,
            cid: cid_0,
        }),
    );
    core.set_active_relay_rtt(peer_key, Some(actual_ms));
    tracing::info!(
        "PEX activated {}-hop circuit to {} (measured {}ms vs baseline {}ms)",
        nodes.len().saturating_sub(2),
        addr_for_key(&peer_key),
        actual_ms,
        baseline_ms
    );
    active_shortcuts.lock().await.insert(
        peer_key,
        ActiveShortcut::Circuit {
            flow_id,
            next_hop: first_hop,
            cid: cid_0,
            nodes,
            initial_rtt_ms: actual_ms,
            bad_streak: 0,
            last_ping_at: Instant::now(),
            dial_cancel: Some(dial_cancel),
        },
    );
}

#[allow(clippy::too_many_arguments)]
async fn handle_circuit_setup(
    core: &Arc<Core>,
    config: &PexConfig,
    from_key: [u8; 32],
    flow_id: u64,
    src: [u8; 32],
    dst: [u8; 32],
    nodes: Vec<[u8; 32]>,
    node_uris: Vec<Option<String>>,
    idx: usize,
    incoming_cid: u64,
    go_bridge: Option<GoBridgeHint>,
    _expected_rtt_ms: u64,
    transit_flows: &Arc<Mutex<HashMap<u64, TransitFlow>>>,
    remote_circuits: &Arc<Mutex<HashMap<u64, RemoteCircuitFlow>>>,
    cancel: &CancellationToken,
) {
    // Validate loop-free path invariants.
    if nodes.len() < 3 || nodes.len() > 5 || idx == 0 || idx >= nodes.len() {
        return;
    }
    if nodes[0] != src || *nodes.last().unwrap() != dst || nodes[idx] != core.public_key {
        return;
    }
    if nodes[idx - 1] != from_key {
        return;
    }
    let uniq: HashSet<[u8; 32]> = nodes.iter().copied().collect();
    if uniq.len() != nodes.len() {
        return;
    }

    let is_final_dest = idx == nodes.len() - 1;
    if is_final_dest {
        let mut go_relay_key: Option<[u8; 32]> = None;
        let dial_cancel = cancel.child_token();
        let mut dialed = false;
        if let Some(ref gb) = go_bridge {
            if let Some(ref u) = gb.uri_from_dst {
                if links::validate_peer_uri(u).is_ok() {
                    ensure_ephemeral_link_ready(
                        core,
                        u,
                        Some(gb.relay_key),
                        dial_cancel.clone(),
                        Duration::from_millis(2500),
                    )
                    .await;
                    dialed = true;
                }
            }
            core.set_relay_pin(core.public_key, from_key, Some(gb.relay_key), Some(PIN_TTL));
            let _ = core.force_lookup(from_key).await;
            go_relay_key = Some(gb.relay_key);
        }
        core.relay_circuits()
            .insert_local(from_key, incoming_cid, src, CIRCUIT_TTL);
        remote_circuits.lock().await.insert(
            flow_id,
            RemoteCircuitFlow {
                prev_peer: from_key,
                cid: incoming_cid,
                real_remote: src,
                go_relay: go_relay_key,
                expires_at: Instant::now() + CIRCUIT_TTL,
                dial_cancel: dialed.then_some(dial_cancel),
            },
        );
        if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitAck {
            v: PEX_VERSION,
            flow_id,
            ok: true,
            last_cid: incoming_cid,
        }) {
            let _ = core
                .proto_handler()
                .send_pex_message_direct(src, &b)
                .await;
        }
        return;
    }

    // Intermediate transit hop.
    if !config.allow_relay_transit {
        send_circuit_nack(core, src, flow_id).await;
        return;
    }
    if config.relay_transit_peers_only {
        let live_cfg = core.config.load();
        let allowed = live_cfg.allowed_keys();
        let in_allowed = allowed.contains(&src) || allowed.contains(&dst);
        let in_peers = core
            .get_peers()
            .await
            .iter()
            .any(|p| p.up && !p.ephemeral && (p.key == src || p.key == dst));
        if !in_allowed && !in_peers {
            send_circuit_nack(core, src, flow_id).await;
            return;
        }
    }

    let next_peer = nodes[idx + 1];
    let next_cid: u64 = rand::random();
    let dial_cancel = cancel.child_token();
    let mut dialed = false;
    let mut go_relay_key: Option<[u8; 32]> = None;

    if idx + 1 == nodes.len() - 1 {
        if let Some(ref gb) = go_bridge {
            if let Some(ref u) = gb.uri_from_prev {
                if links::validate_peer_uri(u).is_ok() {
                    ensure_ephemeral_link_ready(
                        core,
                        u,
                        Some(gb.relay_key),
                        dial_cancel.clone(),
                        Duration::from_millis(2500),
                    )
                    .await;
                    dialed = true;
                }
            }
            core.set_relay_pin(core.public_key, next_peer, Some(gb.relay_key), Some(PIN_TTL));
            let _ = core.force_lookup(next_peer).await;
            go_relay_key = Some(gb.relay_key);
        }
    } else if let Some(Some(u)) = node_uris.get(idx + 1) {
        if links::validate_peer_uri(u).is_ok() {
            ensure_ephemeral_link_ready(
                core,
                u,
                Some(next_peer),
                dial_cancel.clone(),
                Duration::from_millis(2500),
            )
            .await;
            dialed = true;
        }
    }

    core.relay_circuits()
        .insert_transit(from_key, incoming_cid, next_peer, next_cid, CIRCUIT_TTL);
    core.relay_circuits()
        .insert_transit(next_peer, next_cid, from_key, incoming_cid, CIRCUIT_TTL);
    transit_flows.lock().await.insert(
        flow_id,
        TransitFlow {
            prev_peer: from_key,
            prev_cid: incoming_cid,
            next_peer,
            next_cid,
            go_relay: go_relay_key,
            expires_at: Instant::now() + CIRCUIT_TTL,
            dial_cancel: dialed.then_some(dial_cancel),
        },
    );

    let fwd = PexMsg::CircuitSetup {
        v: PEX_VERSION,
        flow_id,
        src,
        dst,
        nodes,
        node_uris,
        idx: idx + 1,
        incoming_cid: next_cid,
        go_bridge,
        expected_rtt_ms: _expected_rtt_ms,
    };
    if let Ok(b) = serde_json::to_vec(&fwd) {
        let _ = core
            .proto_handler()
            .send_pex_message_direct(next_peer, &b)
            .await;
    }
}

async fn send_circuit_nack(core: &Core, src: [u8; 32], flow_id: u64) {
    if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitAck {
        v: PEX_VERSION,
        flow_id,
        ok: false,
        last_cid: 0,
    }) {
        let _ = core.proto_handler().send_pex_message_direct(src, &b).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn monitor_one_shortcut(
    core: &Arc<Core>,
    peer_key: [u8; 32],
    active_shortcuts: &Arc<Mutex<HashMap<[u8; 32], ActiveShortcut>>>,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    cache: &Arc<Mutex<PexCache>>,
    cache_dirty: &Arc<std::sync::atomic::AtomicBool>,
    session_cooldowns: &Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    cancel: &CancellationToken,
) {
    let ping_res = measure_pex_rtt(core, peer_key, pending_pings, true, PingRoute::Active).await;
    let mut remove_sc = false;
    let mut drop_uri: Option<String> = None;

    {
        let mut map = active_shortcuts.lock().await;
        if let Some(sc) = map.get_mut(&peer_key) {
            let (init_rtt, bad_streak, last_ping_at) = match sc {
                ActiveShortcut::DirectRelay {
                    initial_rtt_ms,
                    bad_streak,
                    last_ping_at,
                    ..
                }
                | ActiveShortcut::Circuit {
                    initial_rtt_ms,
                    bad_streak,
                    last_ping_at,
                    ..
                } => (*initial_rtt_ms, bad_streak, last_ping_at),
            };
            *last_ping_at = Instant::now();

            let degraded = match ping_res {
                None => true,
                Some(d) => (d.as_millis() as u64) > init_rtt.saturating_mul(2).saturating_add(40),
            };

            if degraded {
                *bad_streak += 1;
                if *bad_streak >= 2 {
                    remove_sc = true;
                    if let ActiveShortcut::DirectRelay {
                        relay_uri: Some(u), ..
                    } = sc
                    {
                        drop_uri = Some(u.clone());
                    }
                }
            } else {
                *bad_streak = 0;
                // Refresh keepalives along the active shortcut.
                match sc {
                    ActiveShortcut::DirectRelay {
                        flow_id, relay_key, ..
                    } => {
                        core.set_relay_pin(
                            core.public_key,
                            peer_key,
                            Some(*relay_key),
                            Some(PIN_TTL),
                        );
                        if let Ok(b) = serde_json::to_vec(&PexMsg::DirectRelayKeepalive {
                            v: PEX_VERSION,
                            flow_id: *flow_id,
                            relay_key: *relay_key,
                        }) {
                            let _ = core
                                .proto_handler()
                                .send_pex_message_direct(peer_key, &b)
                                .await;
                        }
                    }
                    ActiveShortcut::Circuit {
                        flow_id,
                        next_hop,
                        cid,
                        ..
                    } => {
                        core.relay_circuits().refresh(*next_hop, *cid, CIRCUIT_TTL);
                        if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitKeepalive {
                            v: PEX_VERSION,
                            flow_id: *flow_id,
                        }) {
                            let _ = core
                                .proto_handler()
                                .send_pex_message_direct(*next_hop, &b)
                                .await;
                        }
                    }
                }
            }
        }
    }

    if remove_sc {
        if let Some(sc) = active_shortcuts.lock().await.remove(&peer_key) {
            tracing::info!(
                "PEX closing degraded shortcut to {} (ping={:?})",
                addr_for_key(&peer_key),
                ping_res
            );
            teardown_shortcut(core, peer_key, sc, cancel).await;
            if let Some(u) = drop_uri {
                cache
                    .lock()
                    .await
                    .metrics
                    .entry(u)
                    .or_default()
                    .record_drop(now_unix());
                cache_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            session_cooldowns
                .lock()
                .await
                .insert(peer_key, Instant::now() + Duration::from_secs(20));
        }
    }
}

async fn teardown_shortcut(
    core: &Arc<Core>,
    peer_key: [u8; 32],
    sc: ActiveShortcut,
    _cancel: &CancellationToken,
) {
    core.set_active_relay_rtt(peer_key, None);
    match sc {
        ActiveShortcut::DirectRelay {
            flow_id,
            dial_cancel,
            ..
        } => {
            core.set_relay_pin(core.public_key, peer_key, None, None);
            if let Some(c) = dial_cancel {
                c.cancel();
            }
            if let Ok(b) = serde_json::to_vec(&PexMsg::DirectRelayClose {
                v: PEX_VERSION,
                flow_id,
            }) {
                let _ = core
                    .proto_handler()
                    .send_pex_message_direct(peer_key, &b)
                    .await;
            }
        }
        ActiveShortcut::Circuit {
            flow_id,
            next_hop,
            cid,
            dial_cancel,
            ..
        } => {
            core.set_active_circuit(peer_key, None);
            core.relay_circuits().remove(next_hop, cid);
            if let Some(c) = dial_cancel {
                c.cancel();
            }
            if let Ok(b) = serde_json::to_vec(&PexMsg::CircuitClose {
                v: PEX_VERSION,
                flow_id,
            }) {
                let _ = core
                    .proto_handler()
                    .send_pex_message_direct(next_hop, &b)
                    .await;
            }
        }
    }
}

enum PingRoute {
    Active,
    DirectPin,
    Circuit([u8; 32], u64, u64),
}

async fn measure_pex_rtt(
    core: &Arc<Core>,
    peer_key: [u8; 32],
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    tolerant: bool,
    route: PingRoute,
) -> Option<Duration> {
    let timeout = if tolerant {
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(900)
    };
    let reply_cid = match route {
        PingRoute::Circuit(_, _, rcid) => Some(rcid),
        _ => None,
    };
    let mut best: Option<Duration> = None;
    for i in 0..3 {
        let ping_id: u64 = rand::random();
        let (tx, rx) = oneshot::channel();
        pending_pings.lock().await.insert(ping_id, tx);
        let Ok(pkt) = serde_json::to_vec(&PexMsg::Ping {
            v: PEX_VERSION,
            ping_id,
            reply_cid,
        }) else {
            pending_pings.lock().await.remove(&ping_id);
            return best;
        };
        let start = Instant::now();
        let send_res = match route {
            PingRoute::Active => core.proto_handler().send_pex_message(peer_key, &pkt).await,
            PingRoute::DirectPin => {
                core.proto_handler()
                    .send_pex_message_direct(peer_key, &pkt)
                    .await
            }
            PingRoute::Circuit(nh, cid, _) => {
                core.send_pex_via_circuit(nh, cid, peer_key, &pkt).await
            }
        };
        if send_res.is_err() {
            pending_pings.lock().await.remove(&ping_id);
            if !tolerant && i == 0 {
                break;
            }
            continue;
        }
        if let Ok(Ok(())) = tokio::time::timeout(timeout, rx).await {
            let rtt = start.elapsed();
            best = Some(best.map_or(rtt, |b| b.min(rtt)));
        } else {
            pending_pings.lock().await.remove(&ping_id);
            if !tolerant && i == 0 {
                break;
            }
        }
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }
    best
}

async fn send_gossip_round(
    core: &Arc<Core>,
    cache: &Arc<Mutex<PexCache>>,
    ng_peers: &Arc<Mutex<HashMap<[u8; 32], bool>>>,
    own_card: Option<RelayCard>,
    allow_transit: bool,
    session_keys: &[[u8; 32]],
) {
    let peers = core.get_peers().await;
    let mut targets: HashSet<[u8; 32]> = session_keys.iter().copied().collect();

    // Check unknown up peers once via getNodeInfo so we only gossip to yggdrasil-ng nodes.
    for p in &peers {
        if !p.up || p.ephemeral {
            continue;
        }
        let known = ng_peers.lock().await.get(&p.key).copied();
        let is_ng = match known {
            Some(v) => v,
            None => {
                let detected = core
                    .proto_handler()
                    .send_nodeinfo_request(p.key)
                    .await
                    .is_ok_and(|val| {
                        val.get("pex").and_then(|v| v.as_bool()) == Some(true)
                            || val.get("buildname").and_then(|v| v.as_str()) == Some("yggdrasil")
                    });
                ng_peers.lock().await.insert(p.key, detected);
                detected
            }
        };
        if is_ng {
            targets.insert(p.key);
        }
    }

    if targets.is_empty() {
        return;
    }

    let mut cards: Vec<RelayCard> = Vec::new();
    if let Some(oc) = own_card {
        cards.push(oc);
    }
    {
        let cg = cache.lock().await;
        let mut all_cards: Vec<&RelayCard> = cg.cards.values().collect();
        all_cards.sort_by_key(|c| Reverse(c.timestamp));
        for c in all_cards.into_iter().take(20) {
            cards.push(c.clone());
        }
    }

    let neighbors = build_local_neighbor_links(core, cache, ng_peers).await;
    let gossip = PexMsg::Gossip {
        v: PEX_VERSION,
        cards,
        neighbors: neighbors.clone(),
        allow_transit,
    };
    let Ok(g_bytes) = serde_json::to_vec(&gossip) else {
        return;
    };

    for t in targets {
        let _ = core.proto_handler().send_pex_message_direct(t, &g_bytes).await;
    }
}

async fn build_local_neighbor_links(
    core: &Core,
    cache: &Arc<Mutex<PexCache>>,
    ng_peers: &Arc<Mutex<HashMap<[u8; 32], bool>>>,
) -> Vec<NeighborLink> {
    let now = now_unix();
    let cg = cache.lock().await;
    let ng_map = ng_peers.lock().await;
    let mut by_key: HashMap<[u8; 32], NeighborLink> = HashMap::new();

    for p in core.get_peers().await {
        if !p.up || p.ephemeral || p.latency_ms <= 0.0 {
            continue;
        }
        let rtt = p.latency_ms.round().max(1.0) as u64;
        let is_ng = ng_map.get(&p.key).copied().unwrap_or(false);
        let uri_opt = if !p.inbound && !is_link_local(&p.uri) {
            Some(p.uri.clone())
        } else {
            None
        };
        let score = uri_opt
            .as_deref()
            .and_then(|u| cg.metrics.get(u))
            .map(|m| m.score_ms(uri_opt.as_deref().unwrap_or(""), rtt, now))
            .unwrap_or(rtt);
        by_key.insert(
            p.key,
            NeighborLink {
                key: hex::encode(p.key),
                uri: uri_opt,
                rtt_ms: rtt,
                score_ms: score,
                is_ng,
            },
        );
    }

    for r in core.get_public_relays() {
        let Some(pk) = r.pub_key else {
            continue;
        };
        let score = cg
            .metrics
            .get(&r.uri)
            .map(|m| m.score_ms(&r.uri, r.rtt_ms, now))
            .unwrap_or_else(|| if r.uri.starts_with("quic://") { r.rtt_ms.saturating_sub(5).max(1) } else { r.rtt_ms });
        let is_ng = ng_map.get(&pk).copied().unwrap_or(false);
        by_key
            .entry(pk)
            .and_modify(|e| {
                if score < e.score_ms || e.uri.is_none() {
                    e.score_ms = e.score_ms.min(score);
                    e.rtt_ms = e.rtt_ms.min(r.rtt_ms);
                    if e.uri.is_none() {
                        e.uri = Some(r.uri.clone());
                    }
                }
            })
            .or_insert(NeighborLink {
                key: hex::encode(pk),
                uri: Some(r.uri),
                rtt_ms: r.rtt_ms,
                score_ms: score,
                is_ng,
            });
    }

    for card in cg.cards.values() {
        let Some(pk) = decode_hex_32(&card.key) else {
            continue;
        };
        if let Some((ep, score, rtt)) = best_card_endpoint(card, &cg.metrics, now) {
            by_key
                .entry(pk)
                .and_modify(|e| {
                    e.is_ng = true;
                    if score < e.score_ms {
                        e.score_ms = score;
                        e.rtt_ms = rtt;
                        e.uri = Some(ep.clone());
                    }
                })
                .or_insert(NeighborLink {
                    key: card.key.clone(),
                    uri: Some(ep),
                    rtt_ms: rtt,
                    score_ms: score,
                    is_ng: true,
                });
        }
    }

    let mut list: Vec<NeighborLink> = by_key.into_values().collect();
    list.sort_by_key(|l| l.score_ms);
    list.truncate(25);
    list
}

async fn build_local_planned_hops(
    core: &Core,
    cache: &Arc<Mutex<PexCache>>,
    ng_peers: &Arc<Mutex<HashMap<[u8; 32], bool>>>,
) -> Vec<PlannedHop> {
    build_local_neighbor_links(core, cache, ng_peers)
        .await
        .into_iter()
        .filter_map(|nl| {
            let key = decode_hex_32(&nl.key)?;
            Some(PlannedHop {
                key,
                uri_from_prev: nl.uri,
                is_ng: nl.is_ng,
                hop_cost_ms: nl.score_ms.max(1),
            })
        })
        .collect()
}

fn best_card_endpoint(
    card: &RelayCard,
    metrics: &HashMap<String, RelayMetrics>,
    now: u64,
) -> Option<(String, u64, u64)> {
    let mut best: Option<(String, u64, u64)> = None;
    for ep in &card.endpoints {
        let Some(m) = metrics.get(ep) else {
            continue;
        };
        let Some(rtt) = m.ewma_rtt_ms else {
            continue;
        };
        let score = m.score_ms(ep, rtt, now);
        if best.as_ref().is_none_or(|b| score < b.1) {
            best = Some((ep.clone(), score, rtt));
        }
    }
    best
}

fn pick_cards_to_probe(cache: &PexCache, limit: usize, now: u64) -> Vec<(String, [u8; 32])> {
    let mut out = Vec::new();
    for card in cache.cards.values() {
        let Some(pk) = decode_hex_32(&card.key) else {
            continue;
        };
        for ep in &card.endpoints {
            if out.len() >= limit {
                return out;
            }
            let due = cache
                .metrics
                .get(ep)
                .is_none_or(|m| now.saturating_sub(m.last_probe_unix) >= 600);
            if due {
                out.push((ep.clone(), pk));
            }
        }
    }
    out
}

async fn probe_relay_endpoint(
    uri: &str,
    core: &Core,
    expected_key: Option<[u8; 32]>,
) -> Result<u64, String> {
    let options = links::parse_uri_options(uri)?;
    let (mut stream, connect_rtt) =
        tokio::time::timeout(PROBE_TIMEOUT, links::dial_uri_stream_measured(uri, core))
            .await
            .map_err(|_| "probe connect timeout".to_string())??;

    let res = tokio::time::timeout(PROBE_TIMEOUT, async {
        let meta = Metadata::new(core.public_key, 0);
        let encoded = meta.encode(&core.signing_key, &options.password);
        let t0 = Instant::now();
        stream.write_all(&encoded).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 6];
        stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
        if &hdr[..4] != b"meta" {
            return Err("bad preamble".to_string());
        }
        let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
        if !(64..=4096).contains(&len) {
            return Err("bad metadata len".to_string());
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.map_err(|e| e.to_string())?;
        let meta_rtt = t0.elapsed().as_millis().max(1) as u64;
        let mut full = Vec::with_capacity(6 + len);
        full.extend_from_slice(&hdr);
        full.extend_from_slice(&body);
        let mut cursor = std::io::Cursor::new(&full);
        let remote = Metadata::decode(&mut cursor, &options.password).map_err(|e| e.to_string())?;
        if !remote.check() || remote.public_key == core.public_key {
            return Err("invalid remote meta".to_string());
        }
        if expected_key.is_some_and(|ek| ek != remote.public_key) {
            return Err("key mismatch".to_string());
        }
        let eff = if meta_rtt > connect_rtt.saturating_mul(4).saturating_add(20) {
            meta_rtt
        } else {
            connect_rtt
        };
        Ok(eff)
    })
    .await
    .map_err(|_| "probe handshake timeout".to_string())?;

    let _ = stream.shutdown().await;
    res
}

async fn ensure_ephemeral_link_ready(
    core: &Arc<Core>,
    uri: &str,
    expected_key: Option<[u8; 32]>,
    cancel: CancellationToken,
    wait_timeout: Duration,
) {
    if let Some(pk) = expected_key {
        if core.active_links.has_key(&pk).await {
            return;
        }
    }
    if core.get_peers().await.iter().any(|p| p.up && p.uri == uri) {
        return;
    }

    let core_c = core.clone();
    let uri_c = uri.to_string();
    let cancel_dial = cancel.clone();
    tokio::spawn(async move {
        let Ok(mut opts) = links::parse_uri_options(&uri_c) else {
            return;
        };
        if let Some(pk) = expected_key {
            if !opts.pinned_keys.contains(&pk) {
                opts.pinned_keys.push(pk);
            }
        }
        let stream = match tokio::select! {
            _ = cancel_dial.cancelled() => return,
            res = links::dial_uri_stream(&uri_c, &core_c) => res,
        } {
            Ok(s) => s,
            Err(_) => return,
        };
        let _ = links::handle_connection_cancellable(
            links::LinkType::Ephemeral,
            opts,
            stream,
            &core_c,
            &core_c.active_links,
            &uri_c,
            Some(cancel_dial),
        )
        .await;
    });

    if let Some(pk) = expected_key {
        let deadline = Instant::now() + wait_timeout;
        while Instant::now() < deadline {
            if cancel.is_cancelled() || core.active_links.has_key(&pk).await {
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }
}

async fn is_trusted_relay(
    core: &Core,
    cache: &Arc<Mutex<PexCache>>,
    uri: Option<&str>,
    relay_key: [u8; 32],
) -> bool {
    if core.active_links.has_key(&relay_key).await {
        return true;
    }
    if core
        .get_public_relays()
        .iter()
        .any(|r| r.pub_key == Some(relay_key) || uri.is_some_and(|u| r.uri == u))
    {
        return true;
    }
    let cg = cache.lock().await;
    let khex = hex::encode(relay_key);
    cg.cards.get(&khex).is_some_and(|c| {
        uri.is_none_or(|u| c.endpoints.iter().any(|ep| ep == u))
    })
}

fn is_link_local(uri: &str) -> bool {
    uri.contains("[fe80:") || uri.contains("[FE80:") || uri.contains('%')
}

fn is_inside_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

fn build_advertised_endpoints(
    cfg: &PexConfig,
    listen: &[String],
    stun_ips: &[IpAddr],
) -> Vec<String> {
    if !cfg.public_endpoints.is_empty() {
        return cfg.public_endpoints.clone();
    }
    let mut eps = Vec::new();
    for l in listen {
        let Ok(url) = Url::parse(l) else {
            continue;
        };
        if url.query_pairs().any(|(k, _)| k == "password") {
            continue;
        }
        let Some(port) = url.port() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let scheme = url.scheme();
        for ip in stun_ips {
            let formatted = match ip {
                IpAddr::V4(v4) => format!("{}://{}:{}", scheme, v4, port),
                IpAddr::V6(v6) => format!("{}://[{}]:{}", scheme, v6, port),
            };
            if !eps.contains(&formatted) {
                eps.push(formatted);
            }
        }
    }
    // Prefer QUIC endpoints first.
    eps.sort_by_key(|u| if u.starts_with("quic://") { 0 } else { 1 });
    eps
}

async fn discover_stun_external_ips() -> Vec<IpAddr> {
    let mut servers: Vec<&str> = DEFAULT_STUN_SERVERS.to_vec();
    servers.shuffle(&mut rand::thread_rng());
    let (v4, v6) = tokio::join!(stun_one(false, &servers), stun_one(true, &servers));
    let mut out = Vec::new();
    if let Some(ip) = v4 {
        out.push(ip);
    }
    if let Some(ip) = v6 {
        out.push(ip);
    }
    out
}

async fn stun_one(ipv6: bool, servers: &[&str]) -> Option<IpAddr> {
    let bind_addr: SocketAddr = if ipv6 {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let sock = Socket::new(
        if ipv6 { Domain::IPV6 } else { Domain::IPV4 },
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .ok()?;
    if ipv6 {
        let _ = sock.set_only_v6(true);
    }
    sock.bind(&bind_addr.into()).ok()?;
    sock.set_nonblocking(true).ok()?;
    let udp = UdpSocket::from_std(sock.into()).ok()?;

    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    let tx_id: [u8; 12] = rand::random();
    req[8..20].copy_from_slice(&tx_id);

    for srv in servers.iter().take(3) {
        if let Ok(addrs) = tokio::net::lookup_host(*srv).await {
            if let Some(target) = addrs.into_iter().find(|a| a.is_ipv6() == ipv6) {
                let _ = udp.send_to(&req, target).await;
            }
        }
    }

    let mut buf = [0u8; 256];
    let res = tokio::time::timeout(STUN_TIMEOUT, async {
        loop {
            if let Ok((n, _)) = udp.recv_from(&mut buf).await {
                if let Some(ip) = parse_stun_xor_ip(&buf[..n], &tx_id) {
                    return Some(ip);
                }
            }
        }
    })
    .await;
    res.ok().flatten()
}

fn parse_stun_xor_ip(buf: &[u8], expected_tx: &[u8; 12]) -> Option<IpAddr> {
    if buf.len() < 20 || &buf[4..8] != &0x2112_A442u32.to_be_bytes() || &buf[8..20] != expected_tx
    {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let end = (20 + msg_len).min(buf.len());
    let mut off = 20usize;
    let cookie = 0x2112_A442u32.to_be_bytes();

    while off + 4 <= end {
        let atype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let alen = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        let vs = off + 4;
        if vs + alen > end {
            break;
        }
        let val = &buf[vs..vs + alen];
        if (atype == 0x0020 || atype == 0x8020) && val.len() >= 4 {
            match val[1] {
                0x01 if val.len() >= 8 => {
                    let ip = [
                        val[4] ^ cookie[0],
                        val[5] ^ cookie[1],
                        val[6] ^ cookie[2],
                        val[7] ^ cookie[3],
                    ];
                    let v4 = Ipv4Addr::from(ip);
                    if !v4.is_private() && !v4.is_loopback() && !v4.is_unspecified() {
                        return Some(IpAddr::V4(v4));
                    }
                }
                0x02 if val.len() >= 20 => {
                    let mut pad = [0u8; 16];
                    pad[..4].copy_from_slice(&cookie);
                    pad[4..16].copy_from_slice(expected_tx);
                    let mut ip = [0u8; 16];
                    for i in 0..16 {
                        ip[i] = val[4 + i] ^ pad[i];
                    }
                    let v6 = Ipv6Addr::from(ip);
                    if !v6.is_loopback() && !v6.is_unspecified() {
                        return Some(IpAddr::V6(v6));
                    }
                }
                _ => {}
            }
        }
        off = vs + ((alen + 3) & !3);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn relay_card_sign_verify_and_tamper_rejection() {
        let sk = SigningKey::generate(&mut OsRng);
        let now = 1_750_000_000;
        let card = RelayCard::sign_new(
            &sk,
            vec!["quic://203.0.113.10:7776".to_string()],
            now,
        );
        assert_eq!(card.verify(now + 10), Some(sk.verifying_key().to_bytes()));
        assert!(card.verify(now + CARD_MAX_AGE_SECS + 10).is_none());

        let mut tampered = card.clone();
        tampered.endpoints[0] = "tcp://198.51.100.1:7772".to_string();
        assert!(tampered.verify(now + 10).is_none());
    }

    #[test]
    fn stability_score_penalizes_drops_and_favors_quic() {
        let now = 10_000;
        let mut flaky = RelayMetrics::default();
        flaky.record_probe_ok(35, None, now);
        flaky.record_drop(now);
        flaky.record_drop(now);

        let mut stable = RelayMetrics::default();
        stable.record_probe_ok(44, None, now);

        let s_flaky = flaky.score_ms("tcp://yg-tyo:32334", 35, now);
        let s_stable_tls = stable.score_ms("tls://133.18.201.69:54232", 44, now);
        let s_stable_quic = stable.score_ms("quic://133.18.201.69:54232", 44, now);
        assert!(s_stable_tls < s_flaky);
        assert!(s_stable_quic < s_stable_tls);
    }

    #[test]
    fn dijkstra_finds_2hop_and_3hop_paths_including_go_last_hop() {
        let pc = [1u8; 32];
        let nas = [2u8; 32];
        let ng2 = [3u8; 32];
        let go_relay = [4u8; 32];
        let jap = [5u8; 32];

        // PC -> NAS = 3ms (yggdrasil-ng), PC -> go_relay = 300ms (slow direct).
        let local_edges = vec![
            PlannedHop {
                key: nas,
                uri_from_prev: Some("tcp://nas:7772".into()),
                is_ng: true,
                hop_cost_ms: 3,
            },
            PlannedHop {
                key: go_relay,
                uri_from_prev: Some("tls://133.18.201.69:54232".into()),
                is_ng: false,
                hop_cost_ms: 300,
            },
        ];

        // NAS -> go_relay = 44ms; NAS -> ng2 = 20ms; ng2 -> go_relay = 10ms.
        let mut peer_graphs = HashMap::new();
        peer_graphs.insert(
            nas,
            RemoteGraphInfo {
                neighbors: vec![
                    NeighborLink {
                        key: hex::encode(go_relay),
                        uri: Some("tls://133.18.201.69:54232".into()),
                        rtt_ms: 44,
                        score_ms: 44,
                        is_ng: false,
                    },
                    NeighborLink {
                        key: hex::encode(ng2),
                        uri: Some("quic://ng2:7776".into()),
                        rtt_ms: 20,
                        score_ms: 15,
                        is_ng: true,
                    },
                ],
                allow_transit: true,
                updated_at: Instant::now(),
            },
        );
        peer_graphs.insert(
            ng2,
            RemoteGraphInfo {
                neighbors: vec![NeighborLink {
                    key: hex::encode(go_relay),
                    uri: Some("tls://133.18.201.69:54232".into()),
                    rtt_ms: 10,
                    score_ms: 10,
                    is_ng: false,
                }],
                allow_transit: true,
                updated_at: Instant::now(),
            },
        );

        let remote_edges = vec![NeighborLink {
            key: hex::encode(go_relay),
            uri: Some("tls://133.18.201.69:54232".into()),
            rtt_ms: 12,
            score_ms: 12,
            is_ng: false,
        }];

        // With 3-hop budget: PC -> NAS (3) -> ng2 (15) -> go_relay (10) -> jap (12) = 40ms!
        let plan3 = find_best_shortcut_path(
            pc,
            jap,
            3,
            &local_edges,
            &peer_graphs,
            &remote_edges,
            350,
        )
        .unwrap();
        assert_eq!(plan3.hops.len(), 3);
        assert_eq!(plan3.hops[0].key, nas);
        assert_eq!(plan3.hops[1].key, ng2);
        assert_eq!(plan3.hops[2].key, go_relay);
        assert_eq!(plan3.est_rtt_ms, 40);

        // With 2-hop budget: PC -> NAS (3) -> go_relay (44) -> jap (12) = 59ms!
        let plan2 = find_best_shortcut_path(
            pc,
            jap,
            2,
            &local_edges,
            &peer_graphs,
            &remote_edges,
            350,
        )
        .unwrap();
        assert_eq!(plan2.hops.len(), 2);
        assert_eq!(plan2.hops[0].key, nas);
        assert_eq!(plan2.hops[1].key, go_relay);
        assert_eq!(plan2.est_rtt_ms, 59);
    }

    #[test]
    fn advertise_endpoints_skips_password_and_ephemeral_ports() {
        let cfg = PexConfig::default();
        let listen = vec![
            "tcp://0.0.0.0:0".to_string(),
            "tcp://0.0.0.0:7772?password=secret".to_string(),
            "tcp://0.0.0.0:7773".to_string(),
            "quic://[::]:7776".to_string(),
        ];
        let eps = build_advertised_endpoints(&cfg, &listen, &["203.0.113.5".parse().unwrap()]);
        assert_eq!(
            eps,
            vec![
                "quic://203.0.113.5:7776".to_string(),
                "tcp://203.0.113.5:7773".to_string(),
            ]
        );
    }
}