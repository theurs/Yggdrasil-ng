//! Built-in P2P NAT traversal (Yggdrasil-Jumper).
//!
//! Monitors active encrypted sessions and establishes direct UDP/QUIC peerings
//! to bypass intermediary relay peers:
//! - Native mode (`yggdrasil-ng <-> yggdrasil-ng`): exchanges STUN-discovered
//!   external candidates over encrypted `TYPE_PROTO_JUMPER` (`proto.rs`) without
//!   requiring any open TUN firewall ports.
//! - Legacy compatibility mode (`legacy_compat = true`): speaks the UDP:4701
//!   `yggdrasil-jumper` v0.4 STUN/JSON signaling protocol over the Yggdrasil TUN
//!   interface (using QUIC transport, no KCP/proxy needed).

#![cfg(feature = "jumper")]

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::Ipv6Net;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::address::addr_for_key;
use crate::config::JumperConfig;
use crate::core::Core;
use crate::links::{self, LinkOptions, LinkType, Stream};
use crate::transport::quic;

const MONITOR_INTERVAL: Duration = Duration::from_secs(2);
const MIN_SESSION_UPTIME_SECS: f64 = 1.5;
const SECONDARY_INITIATE_UPTIME_SECS: f64 = 6.0;
const OFFER_ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_NATIVE_NO_ANSWER: u32 = 3;
const STUN_QUERY_TIMEOUT: Duration = Duration::from_millis(900);
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_XOR_MAPPED_ADDRESS2: u16 = 0x8020;

const NATIVE_PROTO_VERSION: u8 = 1;
const LEGACY_PREFIX: &[u8; 4] = b"jmpr";
const LEGACY_PROTO_VERSION: u8 = 4;
const LEGACY_HEADER_SEQ: u16 = 0;
const LEGACY_ALIGN_SECS: f64 = 20.0;

const INITIAL_RTT_FACTOR: f64 = 1.5;
const INITIAL_RTT_MARGIN: Duration = Duration::from_millis(30);
const RUNTIME_RTT_FACTOR: f64 = 2.0;
const RUNTIME_RTT_MARGIN: Duration = Duration::from_millis(50);
const QUALITY_CHECK_INTERVAL: Duration = Duration::from_secs(15);
const STABLE_BRIDGE_SECS: u64 = 120;
const MAX_BACKOFF_COOLDOWN_SECS: u64 = 3600;
const MAX_ACTIVE_RELAYS: usize = 4;
const RELAY_OFFER_INTERVAL: Duration = Duration::from_secs(20);
const RELAY_FAIL_COOLDOWN: Duration = Duration::from_secs(300);
const RELAY_VERIFY_DELAY: Duration = Duration::from_secs(4);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RelayCand {
    uri: String,
    rtt_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub_key: Option<String>,
    #[serde(default)]
    active: bool,
}

/// Native signaling message sent over `TYPE_PROTO_JUMPER`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum NativeSignal {
    Offer {
        v: u8,
        session_id: u64,
        secret: u64,
        tiebreak: u32,
        candidates: Vec<SocketAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mesh_rtt_ms: Option<u64>,
    },
    Answer {
        v: u8,
        session_id: u64,
        secret: u64,
        tiebreak: u32,
        candidates: Vec<SocketAddr>,
    },
    Decline {
        v: u8,
        session_id: u64,
    },
    Ping {
        v: u8,
        ping_id: u64,
    },
    Pong {
        v: u8,
        ping_id: u64,
    },
    #[serde(rename = "relay_offer")]
    RelayOffer {
        v: u8,
        relays: Vec<RelayCand>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_rtt_ms: Option<u64>,
    },
    #[serde(rename = "relay_use")]
    RelayUse {
        v: u8,
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub_key: Option<String>,
        expected_rtt_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        baseline_rtt_ms: Option<u64>,
    },
    #[serde(rename = "relay_close")]
    RelayClose {
        v: u8,
    },
}

/// Legacy `yggdrasil-jumper` v0.4 JSON header exchanged over Yggdrasil UDP:4701.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LegacyHeader {
    version: u8,
    rand: u32,
    secret_rand: u32,
    supported_protocols: Vec<String>,
    server_available: Vec<String>,
    candidates: Vec<SocketAddr>,
}

struct ActiveBridge {
    cancel: CancellationToken,
    session_ended: Arc<AtomicBool>,
}

struct ActiveRelay {
    uri: String,
    est_rtt_ms: u64,
    cancel: Option<CancellationToken>,
}

#[derive(Default)]
struct PeerRelayState {
    in_progress: bool,
    last_offer_at: Option<Instant>,
    cooldown_until: Option<Instant>,
    bad_relays: HashMap<String, Instant>,
}

#[derive(Default)]
struct PeerJumperState {
    in_progress: bool,
    cooldown_until: Option<Instant>,
    consecutive_failures: u32,
    consecutive_no_answer: u32,
    advertises_jumper: Option<bool>,
    native_unsupported: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BridgeOutcome {
    StableOrSessionEnded,
    Failed,
}

fn is_direct_worse(mesh_rtt: Duration, direct_rtt: Duration, factor: f64, margin: Duration) -> bool {
    let threshold = mesh_rtt.mul_f64(factor) + margin;
    direct_rtt > threshold
}

fn compute_cooldown(base_secs: u64, consecutive_failures: u32) -> Duration {
    if base_secs == 0 {
        return Duration::ZERO;
    }
    let shift = consecutive_failures.saturating_sub(1).min(4);
    let max_cd = base_secs.saturating_mul(12).min(MAX_BACKOFF_COOLDOWN_SECS).max(base_secs);
    let secs = base_secs.saturating_mul(1u64 << shift).min(max_cd);
    Duration::from_secs(secs)
}

fn apply_outcome(st: &mut PeerJumperState, outcome: BridgeOutcome, base_cooldown_secs: u64) {
    match outcome {
        BridgeOutcome::StableOrSessionEnded => {
            st.consecutive_failures = 0;
            st.cooldown_until = None;
        }
        BridgeOutcome::Failed => {
            st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            let cd = compute_cooldown(base_cooldown_secs, st.consecutive_failures);
            st.cooldown_until = (!cd.is_zero()).then(|| Instant::now() + cd);
        }
    }
}

/// Background manager for built-in P2P NAT traversal.
pub struct JumperManager {
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
    core: Arc<Core>,
}

impl JumperManager {
    pub fn spawn(core: Arc<Core>, config: JumperConfig, tun_enabled: bool) -> Self {
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let core_clone = core.clone();
        let handle = tokio::spawn(async move {
            run_manager(core_clone, config, tun_enabled, cancel_clone).await;
        });
        Self {
            cancel,
            handle: Some(handle),
            core,
        }
    }

    pub async fn stop(mut self) {
        self.cancel.cancel();
        self.core.proto_handler().set_jumper_tx(None);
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

struct Whitelist {
    addrs: HashSet<Ipv6Addr>,
    nets: Vec<Ipv6Net>,
}

impl Whitelist {
    fn from_config(entries: &[String]) -> Option<Self> {
        if entries.is_empty() {
            return None;
        }
        let mut addrs = HashSet::new();
        let mut nets = Vec::new();
        for e in entries {
            if let Ok(ip) = e.parse::<Ipv6Addr>() {
                addrs.insert(ip);
            } else if let Ok(net) = e.parse::<Ipv6Net>() {
                nets.push(net);
            }
        }
        Some(Self { addrs, nets })
    }

    fn contains(&self, ip: &Ipv6Addr) -> bool {
        self.addrs.contains(ip) || self.nets.iter().any(|n| n.contains(ip))
    }
}

struct PendingNativeOffer {
    tx: oneshot::Sender<NativeSignal>,
}

async fn run_manager(
    core: Arc<Core>,
    config: JumperConfig,
    tun_enabled: bool,
    cancel: CancellationToken,
) {
    let (proto_tx, mut proto_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(64);
    core.proto_handler().set_jumper_tx(Some(proto_tx));

    let whitelist = Arc::new(Whitelist::from_config(&config.whitelist));
    let peer_states: Arc<Mutex<HashMap<[u8; 32], PeerJumperState>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_bridges: Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_relays: Arc<Mutex<HashMap<[u8; 32], ActiveRelay>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let relay_states: Arc<Mutex<HashMap<[u8; 32], PeerRelayState>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let pending_offers: Arc<Mutex<HashMap<u64, PendingNativeOffer>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Legacy UDP:4701 listener (only if legacy_compat is enabled and TUN is active).
    let legacy_channels: Arc<Mutex<HashMap<Ipv6Addr, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let legacy_socket: Option<Arc<UdpSocket>> = if config.legacy_compat && tun_enabled {
        match bind_legacy_udp_socket(config.listen_port) {
            Ok(sock) => {
                let sock = Arc::new(sock);
                tracing::info!("Jumper legacy compatibility listening on UDP [::]:{}", config.listen_port);
                let s_clone = sock.clone();
                let chans = legacy_channels.clone();
                let cfg_clone = config.clone();
                let core_clone = core.clone();
                let wl_clone = whitelist.clone();
                let ps_clone = peer_states.clone();
                let ab_clone = active_bridges.clone();
                let c_clone = cancel.clone();
                tokio::spawn(async move {
                    legacy_udp_recv_loop(
                        s_clone,
                        chans,
                        cfg_clone,
                        core_clone,
                        wl_clone,
                        ps_clone,
                        ab_clone,
                        c_clone,
                    )
                    .await;
                });
                Some(sock)
            }
            Err(e) => {
                tracing::warn!(
                    "Jumper legacy UDP:{} bind failed ({}); continuing with native mode only",
                    config.listen_port,
                    e
                );
                None
            }
        }
    } else {
        None
    };

    tracing::info!(
        "Jumper enabled (native=true, legacy_compat={}, stun_servers={})",
        legacy_socket.is_some(),
        config.stun_servers.len()
    );

    let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,

            // Inbound native jumper signaling via TYPE_SESSION_PROTO
            Some((from_key, raw)) = proto_rx.recv() => {
                let Ok(sig) = serde_json::from_slice::<NativeSignal>(&raw) else {
                    continue;
                };
                match sig {
                    NativeSignal::Ping { v, ping_id } => {
                        if v == NATIVE_PROTO_VERSION {
                            let core_c = core.clone();
                            tokio::spawn(async move {
                                if let Ok(bytes) = serde_json::to_vec(&NativeSignal::Pong { v, ping_id }) {
                                    let _ = core_c.proto_handler().send_jumper_message(from_key, &bytes).await;
                                }
                            });
                        }
                    }
                    NativeSignal::Pong { ping_id, .. } => {
                        if let Some(waiter) = pending_pings.lock().await.remove(&ping_id) {
                            let _ = waiter.send(());
                        }
                    }
                    NativeSignal::Answer { session_id, .. } | NativeSignal::Decline { session_id, .. } => {
                        if let Some(waiter) = pending_offers.lock().await.remove(&session_id) {
                            let _ = waiter.tx.send(sig);
                        }
                    }
                    NativeSignal::RelayOffer {
                        v,
                        relays,
                        current_rtt_ms,
                    } => {
                        if v != NATIVE_PROTO_VERSION || relays.is_empty() {
                            continue;
                        }
                        let peer_ip = addr_to_ipv6(&from_key);
                        if let Some(ref wl) = *whitelist {
                            if !wl.contains(&peer_ip) {
                                continue;
                            }
                        }
                        if active_relays.lock().await.contains_key(&from_key) {
                            continue;
                        }
                        if active_relays.lock().await.len() >= MAX_ACTIVE_RELAYS {
                            continue;
                        }
                        let local_relays = to_relay_cands(&core.get_public_relays());
                        if local_relays.is_empty() {
                            continue;
                        }
                        let bad = relay_states
                            .lock()
                            .await
                            .get(&from_key)
                            .map(|s| s.bad_relays.clone())
                            .unwrap_or_default();
                        let Some((cand_a, cand_b, est_rtt)) =
                            pick_best_common_relay(&relays, &local_relays, current_rtt_ms, &bad)
                        else {
                            continue;
                        };

                        let relay_cancel = cancel.child_token();
                        let needs_dial = !cand_b.active
                            && !is_already_connected_relay(&core, &cand_b.uri, cand_b.pub_key.as_deref()).await;

                        {
                            let mut map = active_relays.lock().await;
                            if map.contains_key(&from_key) || map.len() >= MAX_ACTIVE_RELAYS {
                                continue;
                            }
                            map.insert(
                                from_key,
                                ActiveRelay {
                                    uri: cand_b.uri.clone(),
                                    est_rtt_ms: est_rtt,
                                    cancel: needs_dial.then(|| relay_cancel.clone()),
                                },
                            );
                        }

                        let pk_b_hint = decode_hex_key(cand_b.pub_key.as_deref());
                        if needs_dial {
                            spawn_ephemeral_relay_watcher(
                                core.clone(),
                                from_key,
                                cand_b.uri.clone(),
                                pk_b_hint,
                                relay_cancel.clone(),
                                active_relays.clone(),
                                relay_states.clone(),
                            );
                        }

                        // Activate relay_pin on our side too so return traffic uses the same relay.
                        let core_pin = core.clone();
                        let uri_pin = cand_b.uri.clone();
                        let ar_pin = active_relays.clone();
                        let rc_pin = relay_cancel.clone();
                        tokio::spawn(async move {
                            for _ in 0..20 {
                                if rc_pin.is_cancelled() || !ar_pin.lock().await.contains_key(&from_key) {
                                    return;
                                }
                                if let Some(rk) = resolve_connected_relay_key(&core_pin, &uri_pin, pk_b_hint).await {
                                    core_pin.set_relay_pin(from_key, Some(rk));
                                    let _ = core_pin.force_lookup(from_key).await;
                                    return;
                                }
                                tokio::select! {
                                    _ = rc_pin.cancelled() => return,
                                    _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                                }
                            }
                        });

                        let core_s = core.clone();
                        tokio::spawn(async move {
                            let use_msg = NativeSignal::RelayUse {
                                v: NATIVE_PROTO_VERSION,
                                uri: cand_a.uri,
                                pub_key: cand_a.pub_key,
                                expected_rtt_ms: est_rtt,
                                baseline_rtt_ms: current_rtt_ms,
                            };
                            if let Ok(bytes) = serde_json::to_vec(&use_msg) {
                                let _ = core_s
                                    .proto_handler()
                                    .send_jumper_message(from_key, &bytes)
                                    .await;
                            }
                        });
                    }
                    NativeSignal::RelayUse {
                        v,
                        uri,
                        pub_key,
                        expected_rtt_ms,
                        baseline_rtt_ms,
                    } => {
                        if v != NATIVE_PROTO_VERSION {
                            continue;
                        }
                        let local_trusted = core
                            .get_public_relays()
                            .into_iter()
                            .find(|r| r.uri == uri);
                        let Some(trusted) = local_trusted else {
                            tracing::debug!("RelayShortcut ignoring untrusted URI {}", uri);
                            continue;
                        };
                        {
                            let ar = active_relays.lock().await;
                            if ar.contains_key(&from_key) || ar.len() >= MAX_ACTIVE_RELAYS {
                                continue;
                            }
                        }
                        let pk_hex = pub_key.or_else(|| trusted.pub_key.map(hex::encode));
                        let pk_bytes = decode_hex_key(pk_hex.as_deref()).or(trusted.pub_key);
                        let needs_dial = !trusted.active
                            && !is_already_connected_relay(&core, &uri, pk_hex.as_deref()).await;
                        let relay_cancel = cancel.child_token();
                        active_relays.lock().await.insert(
                            from_key,
                            ActiveRelay {
                                uri: uri.clone(),
                                est_rtt_ms: expected_rtt_ms,
                                cancel: needs_dial.then(|| relay_cancel.clone()),
                            },
                        );
                        tracing::info!(
                            "RelayShortcut selected {} for {} (est RTT ~{}ms vs current {:?}ms)",
                            uri,
                            addr_for_key(&from_key),
                            expected_rtt_ms,
                            baseline_rtt_ms
                        );
                        if needs_dial {
                            spawn_ephemeral_relay_watcher(
                                core.clone(),
                                from_key,
                                uri.clone(),
                                pk_bytes,
                                relay_cancel.clone(),
                                active_relays.clone(),
                                relay_states.clone(),
                            );
                        }

                        spawn_relay_verifier(
                            core.clone(),
                            from_key,
                            uri,
                            pk_hex,
                            expected_rtt_ms,
                            baseline_rtt_ms,
                            relay_cancel,
                            pending_pings.clone(),
                            active_relays.clone(),
                            active_bridges.clone(),
                            relay_states.clone(),
                        );
                    }
                    NativeSignal::RelayClose { .. } => {
                        core.set_relay_pin(from_key, None);
                        if let Some(ar) = active_relays.lock().await.remove(&from_key) {
                            tracing::info!(
                                "RelayShortcut closing {} for {} (remote closed)",
                                ar.uri,
                                addr_for_key(&from_key)
                            );
                            if let Some(host) = relay_uri_host(&ar.uri) {
                                relay_states
                                    .lock()
                                    .await
                                    .entry(from_key)
                                    .or_default()
                                    .bad_relays
                                    .insert(host, Instant::now() + RELAY_FAIL_COOLDOWN);
                            }
                            if let Some(c) = ar.cancel {
                                c.cancel();
                            }
                        }
                    }
                    offer @ NativeSignal::Offer { session_id, .. } => {
                        let peer_ip = addr_to_ipv6(&from_key);
                        if let Some(ref wl) = *whitelist {
                            if !wl.contains(&peer_ip) {
                                send_native_decline(&core, from_key, session_id);
                                continue;
                            }
                        }
                        if active_bridges.lock().await.contains_key(&from_key) {
                            send_native_decline(&core, from_key, session_id);
                            continue;
                        }
                        if config.avoid_redundant_peering && core.active_links.has_key(&from_key).await {
                            send_native_decline(&core, from_key, session_id);
                            continue;
                        }
                        {
                            let mut states = peer_states.lock().await;
                            let st = states.entry(from_key).or_default();
                            if st.in_progress || st.cooldown_until.is_some_and(|t| t > Instant::now()) {
                                send_native_decline(&core, from_key, session_id);
                                continue;
                            }
                            st.in_progress = true;
                            st.native_unsupported = false;
                            st.consecutive_no_answer = 0;
                        }

                        let core = core.clone();
                        let config = config.clone();
                        let peer_states = peer_states.clone();
                        let active_bridges = active_bridges.clone();
                        let pending_pings = pending_pings.clone();
                        let cancel = cancel.clone();
                        tokio::spawn(async move {
                            let outcome = handle_native_offer(
                                &core,
                                &config,
                                from_key,
                                offer,
                                &active_bridges,
                                &pending_pings,
                                cancel,
                            )
                            .await;
                            let mut states = peer_states.lock().await;
                            let st = states.entry(from_key).or_default();
                            st.in_progress = false;
                            apply_outcome(st, outcome, config.retry_cooldown_secs);
                        });
                    }
                }
            }

            // Periodic session inspection
            _ = ticker.tick() => {
                let sessions = core.get_sessions().await;
                let active_session_keys: HashSet<[u8; 32]> =
                    sessions.iter().map(|s| s.key).collect();

                // Close bridges whose Yggdrasil session has expired.
                {
                    let mut bridges = active_bridges.lock().await;
                    let expired: Vec<[u8; 32]> = bridges
                        .keys()
                        .filter(|k| !active_session_keys.contains(*k))
                        .copied()
                        .collect();
                    for k in expired {
                        if let Some(b) = bridges.remove(&k) {
                            tracing::info!("Jumper closing P2P link to {} (session ended)", addr_for_key(&k));
                            b.session_ended.store(true, Ordering::Relaxed);
                            b.cancel.cancel();
                        }
                    }
                }
                {
                    let mut relays = active_relays.lock().await;
                    let expired_relays: Vec<[u8; 32]> = relays
                        .keys()
                        .filter(|k| !active_session_keys.contains(*k))
                        .copied()
                        .collect();
                    for k in expired_relays {
                        core.set_relay_pin(k, None);
                        if let Some(ar) = relays.remove(&k) {
                            tracing::info!(
                                "RelayShortcut closing {} for {} (session ended)",
                                ar.uri,
                                addr_for_key(&k)
                            );
                            if let Some(c) = ar.cancel {
                                c.cancel();
                            }
                        }
                    }
                }

                // Initiate Relay Shortcut offers from the lower-key side.
                for sess in &sessions {
                    let key = sess.key;
                    if core.public_key >= key || sess.uptime_seconds < 3.0 {
                        continue;
                    }
                    if let Some(ref wl) = *whitelist {
                        if !wl.contains(&addr_to_ipv6(&key)) {
                            continue;
                        }
                    }
                    {
                        let ar = active_relays.lock().await;
                        if ar.contains_key(&key) || ar.len() >= MAX_ACTIVE_RELAYS {
                            continue;
                        }
                    }
                    let my_relays = core.get_public_relays();
                    if my_relays.is_empty() {
                        continue;
                    }
                    let should_offer = {
                        let mut rs = relay_states.lock().await;
                        let st = rs.entry(key).or_default();
                        let now_i = Instant::now();
                        st.bad_relays.retain(|_, until| *until > now_i);
                        if st.in_progress
                            || st.cooldown_until.is_some_and(|t| t > now_i)
                            || st
                                .last_offer_at
                                .is_some_and(|t| t.elapsed() < RELAY_OFFER_INTERVAL)
                        {
                            false
                        } else {
                            st.in_progress = true;
                            st.last_offer_at = Some(now_i);
                            true
                        }
                    };
                    if !should_offer {
                        continue;
                    }
                    let core_r = core.clone();
                    let pp_r = pending_pings.clone();
                    let rs_r = relay_states.clone();
                    tokio::spawn(async move {
                        let current_rtt = measure_native_mesh_rtt(&core_r, key, &pp_r).await;
                        if let Some(rtt) = current_rtt {
                            let offer = NativeSignal::RelayOffer {
                                v: NATIVE_PROTO_VERSION,
                                relays: to_relay_cands(&my_relays),
                                current_rtt_ms: Some(rtt.as_millis().max(1) as u64),
                            };
                            if let Ok(bytes) = serde_json::to_vec(&offer) {
                                let _ = core_r
                                    .proto_handler()
                                    .send_jumper_message(key, &bytes)
                                    .await;
                            }
                        } else {
                            rs_r.lock().await.entry(key).or_default().cooldown_until =
                                Some(Instant::now() + RELAY_FAIL_COOLDOWN);
                        }
                        rs_r.lock().await.entry(key).or_default().in_progress = false;
                    });
                }

                // Initiate traversal for eligible active sessions.
                for sess in sessions {
                    let key = sess.key;
                    // Stagger initiation so both sides don't send Offers simultaneously
                    // and decline each other into cooldown.
                    let min_uptime = if core.public_key < key {
                        MIN_SESSION_UPTIME_SECS
                    } else {
                        SECONDARY_INITIATE_UPTIME_SECS
                    };
                    if sess.uptime_seconds < min_uptime {
                        continue;
                    }
                    let peer_ip = addr_to_ipv6(&key);

                    if let Some(ref wl) = *whitelist {
                        if !wl.contains(&peer_ip) {
                            continue;
                        }
                    }
                    if active_bridges.lock().await.contains_key(&key) {
                        continue;
                    }
                    if config.avoid_redundant_peering && core.active_links.has_key(&key).await {
                        continue;
                    }
                    if let Some(ar) = active_relays.lock().await.get(&key) {
                        if ar.est_rtt_ms <= 60 {
                            continue;
                        }
                    }
                    if let Some(ar) = active_relays.lock().await.get(&key) {
                        if ar.est_rtt_ms <= 60 {
                            continue;
                        }
                    }

                    let (skip, try_legacy_only) = {
                        let mut states = peer_states.lock().await;
                        let st = states.entry(key).or_default();
                        if st.in_progress {
                            (true, false)
                        } else if st.cooldown_until.is_some_and(|t| t > Instant::now()) {
                            (true, false)
                        } else {
                            st.cooldown_until = None;
                            (false, st.native_unsupported)
                        }
                    };
                    if skip {
                        continue;
                    }

                    // Optionally check node_info for `"jumper": true`
                    if config.only_peers_advertising_jumper {
                        let cached = peer_states
                            .lock()
                            .await
                            .get(&key)
                            .and_then(|s| s.advertises_jumper);
                        let supported = match cached {
                            Some(b) => b,
                            None => {
                                let ok = check_node_info_jumper(&core, key).await;
                                peer_states.lock().await.entry(key).or_default().advertises_jumper =
                                    Some(ok);
                                ok
                            }
                        };
                        if !supported {
                            let mut states = peer_states.lock().await;
                            let st = states.entry(key).or_default();
                            apply_outcome(st, BridgeOutcome::Failed, config.retry_cooldown_secs);
                            continue;
                        }
                    }

                    peer_states.lock().await.entry(key).or_default().in_progress = true;

                    let core = core.clone();
                    let config = config.clone();
                    let peer_states = peer_states.clone();
                    let active_bridges = active_bridges.clone();
                    let pending_offers = pending_offers.clone();
                    let pending_pings = pending_pings.clone();
                    let legacy_socket = legacy_socket.clone();
                    let legacy_channels = legacy_channels.clone();
                    let cancel = cancel.clone();
                    let uptime = sess.uptime_seconds;

                    tokio::spawn(async move {
                        let mut outcome: Option<BridgeOutcome> = None;
                        if !try_legacy_only {
                            match initiate_native_traversal(
                                &core,
                                &config,
                                key,
                                &pending_offers,
                                &pending_pings,
                                &active_bridges,
                                cancel.clone(),
                            )
                            .await
                            {
                                Ok(o) => {
                                    let mut states = peer_states.lock().await;
                                    let st = states.entry(key).or_default();
                                    st.consecutive_no_answer = 0;
                                    st.native_unsupported = false;
                                    outcome = Some(o);
                                }
                                Err(NativeErr::NoAnswer) => {
                                    let mut states = peer_states.lock().await;
                                    let st = states.entry(key).or_default();
                                    st.consecutive_no_answer =
                                        st.consecutive_no_answer.saturating_add(1);
                                    if st.consecutive_no_answer >= MAX_NATIVE_NO_ANSWER {
                                        st.native_unsupported = true;
                                    }
                                }
                                Err(NativeErr::Failed) => {
                                    outcome = Some(BridgeOutcome::Failed);
                                }
                            }
                        }

                        if outcome.is_none() && !cancel.is_cancelled() {
                            if let Some(ref lsock) = legacy_socket {
                                outcome = Some(
                                    initiate_legacy_traversal(
                                        &core,
                                        &config,
                                        key,
                                        peer_ip,
                                        uptime,
                                        lsock,
                                        &legacy_channels,
                                        &active_bridges,
                                        &pending_pings,
                                        cancel,
                                    )
                                    .await,
                                );
                            }
                        }

                        let mut states = peer_states.lock().await;
                        let st = states.entry(key).or_default();
                        st.in_progress = false;
                        apply_outcome(
                            st,
                            outcome.unwrap_or(BridgeOutcome::Failed),
                            config.retry_cooldown_secs,
                        );
                    });
                }
            }
        }
    }

    // Cancel all active P2P bridges and relay shortcuts on stop.
    let mut bridges = active_bridges.lock().await;
    for (_, b) in bridges.drain() {
        b.cancel.cancel();
    }
    let mut relays = active_relays.lock().await;
    for (k, ar) in relays.drain() {
        core.set_relay_pin(k, None);
        if let Some(c) = ar.cancel {
            c.cancel();
        }
    }
}

fn send_native_decline(core: &Arc<Core>, peer_key: [u8; 32], session_id: u64) {
    let core_c = core.clone();
    tokio::spawn(async move {
        if let Ok(bytes) = serde_json::to_vec(&NativeSignal::Decline {
            v: NATIVE_PROTO_VERSION,
            session_id,
        }) {
            let _ = core_c.proto_handler().send_jumper_message(peer_key, &bytes).await;
        }
    });
}

fn addr_to_ipv6(key: &[u8; 32]) -> Ipv6Addr {
    Ipv6Addr::from(addr_for_key(key).0)
}

fn relay_uri_host(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    let host = url.host_str()?;
    Some(
        host.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_ascii_lowercase(),
    )
}

fn decode_hex_key(pk_hex: Option<&str>) -> Option<[u8; 32]> {
    let bytes = hex::decode(pk_hex?).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn to_relay_cands(relays: &[crate::core::PublicRelayInfo]) -> Vec<RelayCand> {
    relays
        .iter()
        .map(|r| RelayCand {
            uri: r.uri.clone(),
            rtt_ms: r.rtt_ms,
            pub_key: r.pub_key.map(hex::encode),
            active: r.active,
        })
        .collect()
}

fn is_relay_worthwhile(est_rtt_ms: u64, current_rtt_ms: Option<u64>) -> bool {
    let Some(cur) = current_rtt_ms else {
        return false;
    };
    est_rtt_ms.saturating_add(25) <= cur && est_rtt_ms.saturating_mul(4) <= cur.saturating_mul(3)
}

fn pick_best_common_relay(
    remote: &[RelayCand],
    local: &[RelayCand],
    current_rtt_ms: Option<u64>,
    bad_hosts: &HashMap<String, Instant>,
) -> Option<(RelayCand, RelayCand, u64)> {
    let now = Instant::now();
    let mut best: Option<(u64, bool, RelayCand, RelayCand)> = None;

    for a in remote {
        let a_host = relay_uri_host(&a.uri);
        if a_host
            .as_ref()
            .is_some_and(|h| bad_hosts.get(h).is_some_and(|until| *until > now))
        {
            continue;
        }
        for b in local {
            let key_match = match (&a.pub_key, &b.pub_key) {
                (Some(ka), Some(kb)) => ka.eq_ignore_ascii_case(kb),
                _ => false,
            };
            let host_match = match (&a_host, relay_uri_host(&b.uri)) {
                (Some(ha), Some(hb)) => ha == &hb,
                _ => false,
            };
            if !key_match && !host_match {
                continue;
            }
            let est_rtt = a.rtt_ms.saturating_add(b.rtt_ms);
            if !is_relay_worthwhile(est_rtt, current_rtt_ms) {
                continue;
            }
            let either_active = a.active || b.active;
            let better = match &best {
                None => true,
                Some((best_rtt, best_active, _, _)) => {
                    est_rtt < *best_rtt || (est_rtt == *best_rtt && either_active && !*best_active)
                }
            };
            if better {
                best = Some((est_rtt, either_active, a.clone(), b.clone()));
            }
        }
    }

    best.map(|(rtt, _, a, b)| (a, b, rtt))
}

async fn is_already_connected_relay(core: &Core, uri: &str, pub_key_hex: Option<&str>) -> bool {
    if let Some(pk) = decode_hex_key(pub_key_hex) {
        if core.active_links.has_key(&pk).await {
            return true;
        }
    }
    core.get_peers().await.iter().any(|p| p.up && p.uri == uri)
}

async fn resolve_connected_relay_key(
    core: &Core,
    uri: &str,
    hint: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    if let Some(pk) = hint {
        if core.active_links.has_key(&pk).await {
            return Some(pk);
        }
    }
    core.get_peers()
        .await
        .into_iter()
        .find(|p| p.up && p.uri == uri)
        .map(|p| p.key)
}

async fn run_ephemeral_relay_link(
    core: Arc<Core>,
    uri: String,
    expected_key: Option<[u8; 32]>,
    cancel: CancellationToken,
) {
    let Ok(mut opts) = links::parse_uri_options(&uri) else {
        return;
    };
    if let Some(pk) = expected_key {
        if !opts.pinned_keys.contains(&pk) {
            opts.pinned_keys.push(pk);
        }
    }
    let stream = match tokio::select! {
        _ = cancel.cancelled() => return,
        res = links::dial_uri_stream(&uri, &core) => res,
    } {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("RelayShortcut dial {} failed: {}", uri, e);
            return;
        }
    };
    let _ = links::handle_connection_cancellable(
        LinkType::Ephemeral,
        opts,
        stream,
        &core,
        &core.active_links,
        &uri,
        Some(cancel),
    )
    .await;
}

fn spawn_ephemeral_relay_watcher(
    core: Arc<Core>,
    peer_key: [u8; 32],
    uri: String,
    pk_bytes: Option<[u8; 32]>,
    relay_cancel: CancellationToken,
    active_relays: Arc<Mutex<HashMap<[u8; 32], ActiveRelay>>>,
    relay_states: Arc<Mutex<HashMap<[u8; 32], PeerRelayState>>>,
) {
    tokio::spawn(async move {
        run_ephemeral_relay_link(core.clone(), uri.clone(), pk_bytes, relay_cancel.clone()).await;
        core.set_relay_pin(peer_key, None);
        let removed = active_relays.lock().await.remove(&peer_key).is_some();
        if removed && !relay_cancel.is_cancelled() {
            if let Some(host) = relay_uri_host(&uri) {
                relay_states
                    .lock()
                    .await
                    .entry(peer_key)
                    .or_default()
                    .bad_relays
                    .insert(host, Instant::now() + RELAY_FAIL_COOLDOWN);
            }
            if let Ok(bytes) = serde_json::to_vec(&NativeSignal::RelayClose {
                v: NATIVE_PROTO_VERSION,
            }) {
                let _ = core.proto_handler().send_jumper_message(peer_key, &bytes).await;
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_relay_verifier(
    core: Arc<Core>,
    peer_key: [u8; 32],
    uri: String,
    pk_hex: Option<String>,
    expected_rtt_ms: u64,
    baseline_rtt_ms: Option<u64>,
    relay_cancel: CancellationToken,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    active_relays: Arc<Mutex<HashMap<[u8; 32], ActiveRelay>>>,
    active_bridges: Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    relay_states: Arc<Mutex<HashMap<[u8; 32], PeerRelayState>>>,
) {
    tokio::spawn(async move {
        let pk_hint = decode_hex_key(pk_hex.as_deref());
        let mut relay_key: Option<[u8; 32]> = None;

        // Wait until the relay peer connection is actually up (up to 3s).
        for _ in 0..20 {
            if relay_cancel.is_cancelled() {
                return;
            }
            relay_key = resolve_connected_relay_key(&core, &uri, pk_hint).await;
            if relay_key.is_some() {
                break;
            }
            tokio::select! {
                _ = relay_cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
        }

        if let Some(rk) = relay_key {
            core.set_relay_pin(peer_key, Some(rk));
            let _ = core.force_lookup(peer_key).await;
        }

        // If a direct P2P bridge is already open and noticeably slower than the selected relay,
        // close the direct bridge first so direct_peer_shortcut doesn't mask the relay path.
        if active_bridges.lock().await.contains_key(&peer_key) {
            let direct_ms = core
                .get_peers()
                .await
                .into_iter()
                .find(|p| p.up && p.key == peer_key && p.latency_ms > 0.0)
                .map(|p| Duration::from_secs_f64(p.latency_ms / 1000.0))
                .or_else(|| baseline_rtt_ms.map(Duration::from_millis));
            let est = Duration::from_millis(expected_rtt_ms);
            if direct_ms.is_some_and(|d| is_direct_worse(est, d, INITIAL_RTT_FACTOR, INITIAL_RTT_MARGIN)) {
                if let Some(b) = active_bridges.lock().await.remove(&peer_key) {
                    tracing::info!(
                        "RelayShortcut closing slower direct P2P link to {} (direct {:?} > relay est ~{}ms)",
                        addr_for_key(&peer_key),
                        direct_ms,
                        expected_rtt_ms
                    );
                    b.cancel.cancel();
                }
            }
        }

        tokio::select! {
            _ = relay_cancel.cancelled() => {
                core.set_relay_pin(peer_key, None);
                return;
            }
            _ = tokio::time::sleep(RELAY_VERIFY_DELAY) => {}
        }

        if !active_relays.lock().await.contains_key(&peer_key) {
            core.set_relay_pin(peer_key, None);
            return;
        }

        let actual = verify_relay_mesh_rtt(&core, peer_key, &pending_pings).await;
        let improved = match (actual, baseline_rtt_ms) {
            (Some(a), Some(base)) => {
                (a.as_millis() as u64) < (base.saturating_mul(9) / 10).max(1)
            }
            (Some(_), None) => true,
            (None, _) => false,
        };

        if !improved {
            tracing::info!(
                "RelayShortcut dropping {} for {} (measured {:?} vs baseline {:?}ms)",
                uri,
                addr_for_key(&peer_key),
                actual,
                baseline_rtt_ms
            );
            if let Some(ar) = active_relays.lock().await.remove(&peer_key) {
                if let Some(c) = ar.cancel {
                    c.cancel();
                }
            }
            if let Some(host) = relay_uri_host(&uri) {
                relay_states
                    .lock()
                    .await
                    .entry(peer_key)
                    .or_default()
                    .bad_relays
                    .insert(host, Instant::now() + RELAY_FAIL_COOLDOWN);
            }
            if let Ok(bytes) = serde_json::to_vec(&NativeSignal::RelayClose {
                v: NATIVE_PROTO_VERSION,
            }) {
                let _ = core.proto_handler().send_jumper_message(peer_key, &bytes).await;
            }
            return;
        }

        // Catch any concurrent direct P2P bridge that came up slower than the verified relay.
        if let Some(relay_rtt) = actual {
            if active_bridges.lock().await.contains_key(&peer_key) {
                let direct_ms = core
                    .get_peers()
                    .await
                    .into_iter()
                    .find(|p| p.up && p.key == peer_key && p.latency_ms > 0.0)
                    .map(|p| Duration::from_secs_f64(p.latency_ms / 1000.0));
                if direct_ms
                    .is_some_and(|d| is_direct_worse(relay_rtt, d, INITIAL_RTT_FACTOR, INITIAL_RTT_MARGIN))
                {
                    if let Some(b) = active_bridges.lock().await.remove(&peer_key) {
                        tracing::info!(
                            "RelayShortcut closing slower direct P2P link to {} (direct {:?} > relay {:?})",
                            addr_for_key(&peer_key),
                            direct_ms,
                            relay_rtt
                        );
                        b.cancel.cancel();
                    }
                }
            }
        }
    });
}

async fn check_node_info_jumper(core: &Core, key: [u8; 32]) -> bool {
    let Ok(val) = core.proto_handler().send_nodeinfo_request(key).await else {
        return false;
    };
    match val.get("jumper") {
        Some(serde_json::Value::Bool(true)) => true,
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(LEGACY_PROTO_VERSION as u64),
        _ => false,
    }
}

async fn send_native_ping(
    core: &Core,
    peer_key: [u8; 32],
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    timeout: Duration,
) -> Option<Duration> {
    let ping_id: u64 = rand::random();
    let (tx, rx) = oneshot::channel();
    pending_pings.lock().await.insert(ping_id, tx);

    let pkt = match serde_json::to_vec(&NativeSignal::Ping {
        v: NATIVE_PROTO_VERSION,
        ping_id,
    }) {
        Ok(b) => b,
        Err(_) => {
            pending_pings.lock().await.remove(&ping_id);
            return None;
        }
    };

    let start = Instant::now();
    if core
        .proto_handler()
        .send_jumper_message(peer_key, &pkt)
        .await
        .is_err()
    {
        pending_pings.lock().await.remove(&ping_id);
        return None;
    }

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(())) => Some(start.elapsed()),
        _ => {
            pending_pings.lock().await.remove(&ping_id);
            None
        }
    }
}

async fn measure_native_mesh_rtt(
    core: &Core,
    peer_key: [u8; 32],
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
) -> Option<Duration> {
    let mut samples = Vec::with_capacity(3);
    for i in 0..3 {
        if let Some(rtt) =
            send_native_ping(core, peer_key, pending_pings, Duration::from_millis(700)).await
        {
            samples.push(rtt);
        } else if i == 0 {
            // Older node without Ping support or stalled mesh path: don't delay Offer.
            break;
        }
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    samples.into_iter().min()
}

async fn verify_relay_mesh_rtt(
    core: &Core,
    peer_key: [u8; 32],
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
) -> Option<Duration> {
    let mut samples = Vec::with_capacity(3);
    for i in 0..3 {
        if let Some(rtt) =
            send_native_ping(core, peer_key, pending_pings, Duration::from_millis(1500)).await
        {
            samples.push(rtt);
        }
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    samples.into_iter().min()
}

enum NativeErr {
    NoAnswer,
    Failed,
}

async fn initiate_native_traversal(
    core: &Arc<Core>,
    config: &JumperConfig,
    peer_key: [u8; 32],
    pending_offers: &Arc<Mutex<HashMap<u64, PendingNativeOffer>>>,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    active_bridges: &Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    manager_cancel: CancellationToken,
) -> Result<BridgeOutcome, NativeErr> {
    let (mut sockets, mesh_rtt) = tokio::join!(
        discover_stun_candidates(config),
        measure_native_mesh_rtt(core, peer_key, pending_pings),
    );
    if sockets.is_empty() {
        return Err(NativeErr::Failed);
    }

    let session_id: u64 = rand::random();
    let secret: u64 = rand::random();
    let tiebreak: u32 = rand::random();
    let candidates: Vec<SocketAddr> = sockets.iter().map(|s| s.external).collect();

    let (tx, rx) = oneshot::channel();
    pending_offers.lock().await.insert(session_id, PendingNativeOffer { tx });

    let offer = NativeSignal::Offer {
        v: NATIVE_PROTO_VERSION,
        session_id,
        secret,
        tiebreak,
        candidates: candidates.clone(),
        mesh_rtt_ms: mesh_rtt.map(|d| d.as_millis().max(1) as u64),
    };
    let bytes = serde_json::to_vec(&offer).map_err(|_| NativeErr::Failed)?;
    if core
        .proto_handler()
        .send_jumper_message(peer_key, &bytes)
        .await
        .is_err()
    {
        pending_offers.lock().await.remove(&session_id);
        return Err(NativeErr::Failed);
    }

    let answer = match tokio::time::timeout(OFFER_ANSWER_TIMEOUT, rx).await {
        Ok(Ok(ans)) => ans,
        _ => {
            pending_offers.lock().await.remove(&session_id);
            return Err(NativeErr::NoAnswer);
        }
    };

    let NativeSignal::Answer {
        v,
        secret: remote_secret,
        tiebreak: remote_tiebreak,
        candidates: remote_cands,
        ..
    } = answer
    else {
        return Err(NativeErr::Failed);
    };
    if v != NATIVE_PROTO_VERSION {
        return Err(NativeErr::Failed);
    }

    let Some((local_sock, remote_cand)) = pick_matching_socket(&mut sockets, &remote_cands) else {
        return Err(NativeErr::Failed);
    };

    let shared_secret = format!("{:016x}", secret ^ remote_secret);
    let is_server = if tiebreak != remote_tiebreak {
        tiebreak < remote_tiebreak
    } else {
        core.public_key < peer_key
    };

    Ok(run_punch_and_bridge(
        core,
        config,
        peer_key,
        local_sock,
        remote_cand,
        session_id,
        &shared_secret,
        is_server,
        mesh_rtt,
        mesh_rtt.is_some(),
        pending_pings,
        active_bridges,
        manager_cancel,
    )
    .await)
}

async fn handle_native_offer(
    core: &Arc<Core>,
    config: &JumperConfig,
    peer_key: [u8; 32],
    offer: NativeSignal,
    active_bridges: &Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    manager_cancel: CancellationToken,
) -> BridgeOutcome {
    let NativeSignal::Offer {
        v,
        session_id,
        secret: remote_secret,
        tiebreak: remote_tiebreak,
        candidates: remote_cands,
        mesh_rtt_ms,
    } = offer
    else {
        return BridgeOutcome::Failed;
    };
    if v != NATIVE_PROTO_VERSION || remote_cands.is_empty() {
        return BridgeOutcome::Failed;
    }

    let mut sockets = discover_stun_candidates(config).await;
    if sockets.is_empty() {
        return BridgeOutcome::Failed;
    }
    let candidates: Vec<SocketAddr> = sockets.iter().map(|s| s.external).collect();
    let Some((local_sock, remote_cand)) = pick_matching_socket(&mut sockets, &remote_cands) else {
        return BridgeOutcome::Failed;
    };

    let my_secret: u64 = rand::random();
    let my_tiebreak: u32 = rand::random();
    let answer = NativeSignal::Answer {
        v: NATIVE_PROTO_VERSION,
        session_id,
        secret: my_secret,
        tiebreak: my_tiebreak,
        candidates,
    };
    let Ok(bytes) = serde_json::to_vec(&answer) else {
        return BridgeOutcome::Failed;
    };
    if core
        .proto_handler()
        .send_jumper_message(peer_key, &bytes)
        .await
        .is_err()
    {
        return BridgeOutcome::Failed;
    }

    let shared_secret = format!("{:016x}", my_secret ^ remote_secret);
    let is_server = if my_tiebreak != remote_tiebreak {
        my_tiebreak < remote_tiebreak
    } else {
        core.public_key < peer_key
    };
    let mesh_rtt = mesh_rtt_ms.map(Duration::from_millis);

    run_punch_and_bridge(
        core,
        config,
        peer_key,
        local_sock,
        remote_cand,
        session_id,
        &shared_secret,
        is_server,
        mesh_rtt,
        mesh_rtt.is_some(),
        pending_pings,
        active_bridges,
        manager_cancel,
    )
    .await
}

// ── Legacy yggdrasil-jumper v0.4 compatibility (UDP:4701 + QUIC) ─────────

fn bind_legacy_udp_socket(port: u16) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_only_v6(true)?;
    sock.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

#[allow(clippy::too_many_arguments)]
async fn legacy_udp_recv_loop(
    sock: Arc<UdpSocket>,
    channels: Arc<Mutex<HashMap<Ipv6Addr, mpsc::Sender<Vec<u8>>>>>,
    config: JumperConfig,
    core: Arc<Core>,
    whitelist: Arc<Option<Whitelist>>,
    peer_states: Arc<Mutex<HashMap<[u8; 32], PeerJumperState>>>,
    active_bridges: Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    cancel: CancellationToken,
) {
    let mut buf = [0u8; 2048];
    loop {
        let (n, from) = tokio::select! {
            _ = cancel.cancelled() => break,
            res = sock.recv_from(&mut buf) => match res {
                Ok(r) => r,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        let SocketAddr::V6(from_v6) = from else {
            continue;
        };
        let peer_ip = *from_v6.ip();
        let pkt = buf[..n].to_vec();

        if let Some(tx) = channels.lock().await.get(&peer_ip).cloned() {
            let _ = tx.try_send(pkt);
            continue;
        }

        // Only accept unsolicited legacy probes from peers we have an active session with.
        if from_v6.port() != config.listen_port {
            continue;
        }
        if let Some(ref wl) = *whitelist {
            if !wl.contains(&peer_ip) {
                continue;
            }
        }
        let sessions = core.get_sessions().await;
        let Some(sess) = sessions.into_iter().find(|s| addr_to_ipv6(&s.key) == peer_ip) else {
            continue;
        };
        let peer_key = sess.key;
        if !core.is_key_allowed(&peer_key) {
            continue;
        }
        if active_bridges.lock().await.contains_key(&peer_key) {
            continue;
        }
        if config.avoid_redundant_peering && core.active_links.has_key(&peer_key).await {
            continue;
        }

        {
            let mut states = peer_states.lock().await;
            let st = states.entry(peer_key).or_default();
            if st.in_progress || st.cooldown_until.is_some_and(|t| t > Instant::now()) {
                continue;
            }
            st.in_progress = true;
            st.native_unsupported = true;
        }

        let (tx, rx) = mpsc::channel(32);
        let _ = tx.try_send(pkt);
        channels.lock().await.insert(peer_ip, tx);

        let sock_c = sock.clone();
        let chans_c = channels.clone();
        let cfg_c = config.clone();
        let core_c = core.clone();
        let ps_c = peer_states.clone();
        let ab_c = active_bridges.clone();
        let cancel_c = cancel.clone();
        let dummy_pings = Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            let outcome = run_legacy_session(
                &core_c,
                &cfg_c,
                peer_key,
                peer_ip,
                &sock_c,
                rx,
                &ab_c,
                &dummy_pings,
                cancel_c,
            )
            .await;
            chans_c.lock().await.remove(&peer_ip);
            let mut states = ps_c.lock().await;
            let st = states.entry(peer_key).or_default();
            st.in_progress = false;
            apply_outcome(st, outcome, cfg_c.retry_cooldown_secs);
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn initiate_legacy_traversal(
    core: &Arc<Core>,
    config: &JumperConfig,
    peer_key: [u8; 32],
    peer_ip: Ipv6Addr,
    uptime_secs: f64,
    sock: &Arc<UdpSocket>,
    channels: &Arc<Mutex<HashMap<Ipv6Addr, mpsc::Sender<Vec<u8>>>>>,
    active_bridges: &Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    cancel: CancellationToken,
) -> BridgeOutcome {
    // Align attempt timing with session uptime (mod 20s) to match yggdrasil-jumper,
    // ensuring both nodes punch the Yggdrasil UDP:4701 stateful firewall together.
    let delay = LEGACY_ALIGN_SECS - (uptime_secs % LEGACY_ALIGN_SECS);
    tokio::select! {
        _ = cancel.cancelled() => return BridgeOutcome::Failed,
        _ = tokio::time::sleep(Duration::from_secs_f64(delay)) => {}
    }

    let (tx, rx) = mpsc::channel(32);
    {
        let mut map = channels.lock().await;
        if map.contains_key(&peer_ip) {
            return BridgeOutcome::Failed;
        }
        map.insert(peer_ip, tx);
    }

    let outcome = run_legacy_session(
        core,
        config,
        peer_key,
        peer_ip,
        sock,
        rx,
        active_bridges,
        pending_pings,
        cancel,
    )
    .await;

    channels.lock().await.remove(&peer_ip);
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn run_legacy_session(
    core: &Arc<Core>,
    config: &JumperConfig,
    peer_key: [u8; 32],
    peer_ip: Ipv6Addr,
    sock: &Arc<UdpSocket>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    active_bridges: &Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    cancel: CancellationToken,
) -> BridgeOutcome {
    let remote_ygg = SocketAddr::V6(SocketAddrV6::new(peer_ip, config.listen_port, 0, 0));

    // Phase 1: STUN probe over Yggdrasil UDP:4701 (firewall traversal)
    let mut tx_id = [0u8; 12];
    tx_id[..4].copy_from_slice(LEGACY_PREFIX);

    let mut send_ack = false;
    let mut got_remote_ack = false;
    let mut retries = 5u32;

    while retries > 0 {
        retries -= 1;
        let pkt = if send_ack {
            encode_stun_binding_response(tx_id, Some(remote_ygg), None)
        } else {
            encode_stun_binding_request(tx_id, None)
        };
        let _ = sock.send_to(&pkt, remote_ygg).await;

        let deadline = tokio::time::sleep(Duration::from_secs(1));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return BridgeOutcome::Failed,
                _ = &mut deadline => break,
                msg = rx.recv() => {
                    let Some(data) = msg else { return BridgeOutcome::Failed };
                    if data.starts_with(LEGACY_PREFIX) {
                        // Peer already advanced to header exchange; put packet back by breaking.
                        got_remote_ack = true;
                        break;
                    }
                    if let Some((msg_type, tid, _)) = decode_stun_basic(&data) {
                        if !tid.starts_with(LEGACY_PREFIX) {
                            continue;
                        }
                        if msg_type == STUN_BINDING_REQUEST && !send_ack {
                            send_ack = true;
                            retries += 1;
                            let resp = encode_stun_binding_response(tid, Some(remote_ygg), None);
                            let _ = sock.send_to(&resp, remote_ygg).await;
                        } else if msg_type == STUN_BINDING_RESPONSE && !got_remote_ack {
                            send_ack = true;
                            got_remote_ack = true;
                            retries = 1;
                        }
                    }
                }
            }
        }
        if got_remote_ack && retries == 0 {
            break;
        }
    }

    if !got_remote_ack {
        return BridgeOutcome::Failed;
    }

    // Phase 2: STUN external discovery + LegacyHeader JSON exchange
    let mut sockets = discover_stun_candidates(config).await;
    if sockets.is_empty() {
        return BridgeOutcome::Failed;
    }

    let self_rand: u32 = rand::random();
    let self_secret: u32 = rand::random();
    let self_header = LegacyHeader {
        version: LEGACY_PROTO_VERSION,
        rand: self_rand,
        secret_rand: self_secret,
        supported_protocols: vec!["quic".to_string()],
        server_available: vec!["quic".to_string()],
        candidates: sockets.iter().map(|s| s.external).collect(),
    };

    let Ok((remote_header, mesh_rtt)) =
        legacy_exchange_header(sock, &mut rx, remote_ygg, &self_header, &cancel).await
    else {
        return BridgeOutcome::Failed;
    };

    if remote_header.version != LEGACY_PROTO_VERSION {
        return BridgeOutcome::Failed;
    }
    if !remote_header.supported_protocols.iter().any(|p| p == "quic") {
        tracing::debug!("Legacy peer {} does not support QUIC", peer_ip);
        return BridgeOutcome::Failed;
    }

    let mut rands = [self_rand, remote_header.rand];
    rands.sort();
    let session_id = ((rands[1] as u64) << 32) | (rands[0] as u64);

    let mut secrets = [self_secret, remote_header.secret_rand];
    secrets.sort();
    let secret_u64 = ((secrets[0] as u64) << 32) | (secrets[1] as u64);
    let shared_secret = format!("{:016x}", secret_u64);

    let Some((local_sock, remote_cand)) =
        pick_matching_socket(&mut sockets, &remote_header.candidates)
    else {
        return BridgeOutcome::Failed;
    };

    // Match yggdrasil-jumper `bridge.rs::protocol_supported` role assignment:
    // if both have "quic" in server_available, smaller rand is ToEndpoint (QUIC server);
    // if only we have "quic" in server_available, we are ToEndpoint (QUIC server).
    let remote_serv = remote_header.server_available.iter().any(|p| p == "quic");
    let is_server = if remote_serv {
        self_rand < remote_header.rand
    } else {
        true
    };

    run_punch_and_bridge(
        core,
        config,
        peer_key,
        local_sock,
        remote_cand,
        session_id,
        &shared_secret,
        is_server,
        mesh_rtt,
        false,
        pending_pings,
        active_bridges,
        cancel,
    )
    .await
}

async fn legacy_exchange_header(
    sock: &UdpSocket,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    remote_ygg: SocketAddr,
    header: &LegacyHeader,
    cancel: &CancellationToken,
) -> Result<(LegacyHeader, Option<Duration>), ()> {
    let mut ack = Vec::with_capacity(6);
    ack.extend_from_slice(LEGACY_PREFIX);
    ack.extend_from_slice(&LEGACY_HEADER_SEQ.to_le_bytes());

    let mut pkt = ack.clone();
    serde_json::to_writer(&mut pkt, header).map_err(|_| ())?;

    let mut remote_header: Option<LegacyHeader> = None;
    let mut got_ack = false;
    let mut resent = false;
    let mut mesh_rtt: Option<Duration> = None;

    let first_sent = Instant::now();
    let _ = sock.send_to(&pkt, remote_ygg).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut next_rto = tokio::time::Instant::now() + Duration::from_millis(400);

    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        tokio::select! {
            _ = cancel.cancelled() => return Err(()),
            _ = tokio::time::sleep_until(next_rto), if !got_ack => {
                resent = true;
                let _ = sock.send_to(&pkt, remote_ygg).await;
                next_rto = tokio::time::Instant::now() + Duration::from_millis(400);
            }
            msg = rx.recv() => {
                let Some(data) = msg else { return Err(()) };
                if !data.starts_with(&ack) {
                    continue;
                }
                if data == ack {
                    got_ack = true;
                    if !resent && mesh_rtt.is_none() {
                        mesh_rtt = Some(first_sent.elapsed());
                    }
                } else if let Ok(h) = serde_json::from_slice::<LegacyHeader>(&data[ack.len()..]) {
                    remote_header = Some(h);
                    let _ = sock.send_to(&ack, remote_ygg).await;
                }
                if got_ack {
                    if let Some(h) = remote_header {
                        return Ok((h, mesh_rtt));
                    }
                }
            }
        }
    }
}

// ── UDP NAT punch + direct QUIC handoff ──────────────────────────────────

struct BoundCandidate {
    socket: UdpSocket,
    external: SocketAddr,
}

async fn discover_stun_candidates(config: &JumperConfig) -> Vec<BoundCandidate> {
    let mut servers = config.stun_servers.clone();
    servers.shuffle(&mut rand::thread_rng());

    let (v4, v6) = tokio::join!(
        async {
            if config.allow_ipv4 {
                stun_discover_family(false, &servers).await
            } else {
                None
            }
        },
        async {
            if config.allow_ipv6 {
                stun_discover_family(true, &servers).await
            } else {
                None
            }
        }
    );

    let mut out = Vec::new();
    if let Some(c) = v4 {
        out.push(c);
    }
    if let Some(c) = v6 {
        out.push(c);
    }
    out
}

async fn stun_discover_family(ipv6: bool, servers: &[String]) -> Option<BoundCandidate> {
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
    let std_sock: std::net::UdpSocket = sock.into();
    let udp = UdpSocket::from_std(std_sock).ok()?;

    let mut dns_set = tokio::task::JoinSet::new();
    for srv in servers.iter().take(4) {
        let srv = srv.clone();
        dns_set.spawn(async move {
            tokio::net::lookup_host(srv.as_str())
                .await
                .ok()?
                .into_iter()
                .find(|a| a.is_ipv6() == ipv6)
        });
    }

    let mut pending_ids: Vec<[u8; 12]> = Vec::with_capacity(4);
    let mut buf = [0u8; 256];
    let mut dns_done = false;

    let res = tokio::time::timeout(STUN_QUERY_TIMEOUT, async {
        loop {
            tokio::select! {
                res = dns_set.join_next(), if !dns_done => {
                    match res {
                        Some(Ok(Some(target))) => {
                            let tx_id: [u8; 12] = rand::random();
                            let req = encode_stun_binding_request(tx_id, None);
                            if udp.send_to(&req, target).await.is_ok() {
                                pending_ids.push(tx_id);
                            }
                        }
                        Some(_) => {}
                        None => {
                            dns_done = true;
                            if pending_ids.is_empty() {
                                return None;
                            }
                        }
                    }
                }
                recv = udp.recv_from(&mut buf), if !pending_ids.is_empty() => {
                    // Ignore transient ICMP unreachable (WSAECONNRESET on Windows) from one STUN server.
                    if let Ok((n, _from)) = recv {
                        if let Some((mtype, rtid, Some(addr))) = decode_stun_basic(&buf[..n]) {
                            if mtype == STUN_BINDING_RESPONSE && pending_ids.contains(&rtid) {
                                return Some(addr);
                            }
                        }
                    }
                }
            }
        }
    })
    .await;

    if let Ok(Some(ext)) = res {
        return Some(BoundCandidate {
            socket: udp,
            external: ext,
        });
    }
    None
}

fn pick_matching_socket(
    local: &mut Vec<BoundCandidate>,
    remote_cands: &[SocketAddr],
) -> Option<(UdpSocket, SocketAddr)> {
    // Prefer IPv4 first (widely traversed), then IPv6.
    for want_v4 in [true, false] {
        if let Some(rc) = remote_cands.iter().find(|a| a.is_ipv4() == want_v4) {
            if let Some(pos) = local.iter().position(|c| c.external.is_ipv4() == want_v4) {
                let cand = local.remove(pos);
                return Some((cand.socket, *rc));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn run_punch_and_bridge(
    core: &Arc<Core>,
    config: &JumperConfig,
    peer_key: [u8; 32],
    udp: UdpSocket,
    mut remote_cand: SocketAddr,
    session_id: u64,
    shared_secret: &str,
    is_server: bool,
    mesh_rtt: Option<Duration>,
    use_native_pings: bool,
    pending_pings: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    active_bridges: &Arc<Mutex<HashMap<[u8; 32], ActiveBridge>>>,
    manager_cancel: CancellationToken,
) -> BridgeOutcome {
    let mut tx_id = [0u8; 12];
    tx_id[..4].copy_from_slice(LEGACY_PREFIX);
    tx_id[4..12].copy_from_slice(&session_id.to_le_bytes());

    let mut send_ack = false;
    let mut got_remote_ack = false;
    let mut retries = 15u32;
    let mut buf = [0u8; 256];

    while retries > 0 {
        retries -= 1;
        let pkt = if send_ack {
            encode_stun_binding_response(tx_id, Some(remote_cand), Some(shared_secret.as_bytes()))
        } else {
            encode_stun_binding_request(tx_id, Some(shared_secret.as_bytes()))
        };
        let _ = udp.send_to(&pkt, remote_cand).await;

        let delay = tokio::time::sleep(Duration::from_millis(450));
        tokio::pin!(delay);

        loop {
            tokio::select! {
                _ = manager_cancel.cancelled() => return BridgeOutcome::Failed,
                _ = &mut delay => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, from)) = res else { continue };
                    if from.ip() != remote_cand.ip() {
                        continue;
                    }
                    let Some((mtype, rtid, _)) = decode_stun_with_integrity(&buf[..n], shared_secret.as_bytes()) else {
                        continue;
                    };
                    if rtid != tx_id {
                        continue;
                    }
                    if from != remote_cand {
                        remote_cand = from;
                    }
                    match mtype {
                        STUN_BINDING_REQUEST if !send_ack => {
                            send_ack = true;
                            retries += 3;
                            let resp = encode_stun_binding_response(tx_id, Some(remote_cand), Some(shared_secret.as_bytes()));
                            let _ = udp.send_to(&resp, remote_cand).await;
                        }
                        STUN_BINDING_RESPONSE if !got_remote_ack => {
                            send_ack = true;
                            got_remote_ack = true;
                            retries = 2;
                            let resp = encode_stun_binding_response(tx_id, Some(remote_cand), Some(shared_secret.as_bytes()));
                            let _ = udp.send_to(&resp, remote_cand).await;
                        }
                        _ => {}
                    }
                }
            }
        }
        if got_remote_ack && retries == 0 {
            break;
        }
    }

    if !got_remote_ack {
        tracing::info!("Jumper NAT traversal failed for {} ({})", addr_for_key(&peer_key), remote_cand);
        return BridgeOutcome::Failed;
    }

    let Ok(std_sock) = udp.into_std() else {
        return BridgeOutcome::Failed;
    };
    let qs = if is_server {
        let server_cfg = core.tls_server_config.read().await.clone();
        match quic::quic_accept_on_socket(std_sock, remote_cand.ip(), server_cfg).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("Jumper QUIC accept failed ({}): {}", remote_cand, e);
                return BridgeOutcome::Failed;
            }
        }
    } else {
        let client_cfg = core.tls_client_config.read().await.clone();
        match quic::quic_connect_on_socket(std_sock, remote_cand, "localhost", client_cfg).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("Jumper QUIC connect failed ({}): {}", remote_cand, e);
                return BridgeOutcome::Failed;
            }
        }
    };

    let bridge_cancel = manager_cancel.child_token();
    let session_ended = Arc::new(AtomicBool::new(false));
    {
        let mut bridges = active_bridges.lock().await;
        if bridges.contains_key(&peer_key) {
            return BridgeOutcome::StableOrSessionEnded;
        }
        bridges.insert(
            peer_key,
            ActiveBridge {
                cancel: bridge_cancel.clone(),
                session_ended: session_ended.clone(),
            },
        );
    }

    let uri = format!("quic://{}?priority={}", remote_cand, config.priority);
    tracing::info!(
        "Jumper established direct P2P QUIC link to {} via {} ({})",
        addr_for_key(&peer_key),
        remote_cand,
        if is_server { "server" } else { "client" }
    );

    let degraded_by_quality = Arc::new(AtomicBool::new(false));
    let monitor_cancel = bridge_cancel.child_token();
    if let Some(mesh) = mesh_rtt {
        let core_m = core.clone();
        let uri_m = uri.clone();
        let pings_m = pending_pings.clone();
        let bridge_cancel_m = bridge_cancel.clone();
        let monitor_cancel_m = monitor_cancel.clone();
        let degraded_m = degraded_by_quality.clone();
        tokio::spawn(async move {
            monitor_bridge_quality(
                core_m,
                peer_key,
                uri_m,
                mesh,
                use_native_pings,
                pings_m,
                bridge_cancel_m,
                monitor_cancel_m,
                degraded_m,
            )
            .await;
        });
    }

    let opts = LinkOptions {
        pinned_keys: vec![peer_key],
        priority: config.priority,
        password: Vec::new(),
        max_backoff: Duration::from_secs(5),
        tls_sni: None,
    };

    let bridge_start = Instant::now();
    let bridge_cancel_check = bridge_cancel.clone();
    let res = links::handle_connection_cancellable(
        LinkType::Ephemeral,
        opts,
        Stream::Quic(qs),
        core,
        &core.active_links,
        &uri,
        Some(bridge_cancel),
    )
    .await;

    monitor_cancel.cancel();
    active_bridges.lock().await.remove(&peer_key);

    if let Err(ref e) = res {
        tracing::debug!("Jumper P2P link to {} ended: {}", addr_for_key(&peer_key), e);
    }

    if session_ended.load(Ordering::Relaxed) || manager_cancel.is_cancelled() {
        BridgeOutcome::StableOrSessionEnded
    } else if degraded_by_quality.load(Ordering::Relaxed)
        || bridge_cancel_check.is_cancelled()
        || (res.is_err() && bridge_start.elapsed() < Duration::from_secs(STABLE_BRIDGE_SECS))
    {
        BridgeOutcome::Failed
    } else {
        BridgeOutcome::StableOrSessionEnded
    }
}

#[allow(clippy::too_many_arguments)]
async fn monitor_bridge_quality(
    core: Arc<Core>,
    peer_key: [u8; 32],
    uri: String,
    mesh_rtt: Duration,
    use_native_pings: bool,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    bridge_cancel: CancellationToken,
    monitor_cancel: CancellationToken,
    degraded: Arc<AtomicBool>,
) {
    // Wait until the direct link completes Yggdrasil handshake and is registered.
    let mut ready = false;
    for _ in 0..30 {
        if monitor_cancel.is_cancelled() {
            return;
        }
        if core.active_links.has_key(&peer_key).await {
            ready = true;
            break;
        }
        tokio::select! {
            _ = monitor_cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
    if !ready {
        return;
    }

    // Give ironwood a moment to switch direct_peer_shortcut & measure SigReq/SigRes.
    tokio::select! {
        _ = monitor_cancel.cancelled() => return,
        _ = tokio::time::sleep(Duration::from_millis(350)) => {}
    }

    if use_native_pings {
        let mut samples = Vec::with_capacity(3);
        for i in 0..3 {
            if monitor_cancel.is_cancelled() {
                return;
            }
            if let Some(rtt) =
                send_native_ping(&core, peer_key, &pending_pings, Duration::from_millis(1200))
                    .await
            {
                samples.push(rtt);
            }
            if i < 2 {
                tokio::select! {
                    _ = monitor_cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(80)) => {}
                }
            }
        }
        samples.sort_unstable();
        let lost = 3 - samples.len();
        let median = samples.get(samples.len() / 2).copied();
        let too_slow = median
            .is_some_and(|med| is_direct_worse(mesh_rtt, med, INITIAL_RTT_FACTOR, INITIAL_RTT_MARGIN));
        if lost >= 2 || too_slow {
            tracing::info!(
                "Jumper closing P2P link to {} (direct RTT {:?}, loss {}/3 worse than mesh {:?})",
                addr_for_key(&peer_key),
                median,
                lost,
                mesh_rtt
            );
            degraded.store(true, Ordering::Relaxed);
            bridge_cancel.cancel();
            return;
        }
    } else {
        // Legacy peer: compare link's SigReq/SigRes latency from ironwood.
        let peers = core.get_peers().await;
        if let Some(p) = peers.iter().find(|p| p.uri == uri && p.up && p.latency_ms > 0.0) {
            let direct_rtt = Duration::from_secs_f64(p.latency_ms / 1000.0);
            if is_direct_worse(mesh_rtt, direct_rtt, INITIAL_RTT_FACTOR, INITIAL_RTT_MARGIN) {
                tracing::info!(
                    "Jumper closing legacy P2P link to {} (direct RTT {:?} worse than mesh {:?})",
                    addr_for_key(&peer_key),
                    direct_rtt,
                    mesh_rtt
                );
                degraded.store(true, Ordering::Relaxed);
                bridge_cancel.cancel();
                return;
            }
        }
        return;
    }

    // Ongoing runtime quality monitor: catch UDP shaping / reroutes under load.
    let mut bad_streak: u32 = 0;
    let mut interval = tokio::time::interval(QUALITY_CHECK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;

    loop {
        tokio::select! {
            _ = monitor_cancel.cancelled() => return,
            _ = interval.tick() => {}
        }

        let mut min_rtt: Option<Duration> = None;
        for i in 0..2 {
            if monitor_cancel.is_cancelled() {
                return;
            }
            if let Some(rtt) =
                send_native_ping(&core, peer_key, &pending_pings, Duration::from_millis(3000))
                    .await
            {
                min_rtt = Some(min_rtt.map_or(rtt, |m| m.min(rtt)));
            }
            if i == 0 {
                tokio::select! {
                    _ = monitor_cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        }

        let bad = match min_rtt {
            None => true,
            Some(rtt) => is_direct_worse(mesh_rtt, rtt, RUNTIME_RTT_FACTOR, RUNTIME_RTT_MARGIN),
        };
        if bad {
            bad_streak += 1;
            if bad_streak >= 3 {
                tracing::info!(
                    "Jumper closing P2P link to {} (sustained direct degradation {:?} vs mesh {:?})",
                    addr_for_key(&peer_key),
                    min_rtt,
                    mesh_rtt
                );
                degraded.store(true, Ordering::Relaxed);
                bridge_cancel.cancel();
                return;
            }
        } else {
            bad_streak = 0;
        }
    }
}

// ── Minimal RFC 5389 STUN + HMAC-SHA1 ────────────────────────────────────

fn encode_stun_binding_request(tx_id: [u8; 12], integrity_key: Option<&[u8]>) -> Vec<u8> {
    encode_stun_message(STUN_BINDING_REQUEST, tx_id, &[], integrity_key)
}

fn encode_stun_binding_response(
    tx_id: [u8; 12],
    mapped: Option<SocketAddr>,
    integrity_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut attrs = Vec::new();
    if let Some(addr) = mapped {
        encode_xor_mapped_address(&mut attrs, addr, &tx_id);
    }
    encode_stun_message(STUN_BINDING_RESPONSE, tx_id, &attrs, integrity_key)
}

fn encode_xor_mapped_address(out: &mut Vec<u8>, addr: SocketAddr, tx_id: &[u8; 12]) {
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let xport = addr.port() ^ (STUN_MAGIC_COOKIE >> 16) as u16;
    match addr {
        SocketAddr::V4(v4) => {
            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out.extend_from_slice(&8u16.to_be_bytes());
            out.push(0);
            out.push(0x01);
            out.extend_from_slice(&xport.to_be_bytes());
            let ip = v4.ip().octets();
            for i in 0..4 {
                out.push(ip[i] ^ cookie[i]);
            }
        }
        SocketAddr::V6(v6) => {
            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out.extend_from_slice(&20u16.to_be_bytes());
            out.push(0);
            out.push(0x02);
            out.extend_from_slice(&xport.to_be_bytes());
            let ip = v6.ip().octets();
            let mut pad = [0u8; 16];
            pad[..4].copy_from_slice(&cookie);
            pad[4..16].copy_from_slice(tx_id);
            for i in 0..16 {
                out.push(ip[i] ^ pad[i]);
            }
        }
    }
}

fn encode_stun_message(
    msg_type: u16,
    tx_id: [u8; 12],
    attrs: &[u8],
    integrity_key: Option<&[u8]>,
) -> Vec<u8> {
    let extra_integrity = if integrity_key.is_some() { 24 } else { 0 };
    let mut pkt = Vec::with_capacity(20 + attrs.len() + extra_integrity);
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    pkt.extend_from_slice(&((attrs.len() + extra_integrity) as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(attrs);

    if let Some(key) = integrity_key {
        let mac = hmac_sha1(key, &pkt);
        pkt.extend_from_slice(&STUN_ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        pkt.extend_from_slice(&20u16.to_be_bytes());
        pkt.extend_from_slice(&mac);
    }
    pkt
}

fn decode_stun_basic(buf: &[u8]) -> Option<(u16, [u8; 12], Option<SocketAddr>)> {
    decode_stun_inner(buf, None)
}

fn decode_stun_with_integrity(buf: &[u8], key: &[u8]) -> Option<(u16, [u8; 12], Option<SocketAddr>)> {
    decode_stun_inner(buf, Some(key))
}

fn decode_stun_inner(buf: &[u8], verify_key: Option<&[u8]>) -> Option<(u16, [u8; 12], Option<SocketAddr>)> {
    if buf.len() < 20 {
        return None;
    }
    // RFC 5389: top 2 bits of STUN message must be 00, magic cookie must match.
    if (buf[0] & 0b1100_0000) != 0 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE || 20 + msg_len > buf.len() {
        return None;
    }

    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);

    let mut mapped: Option<SocketAddr> = None;
    let mut xor_mapped: Option<SocketAddr> = None;
    let mut integrity_ok = verify_key.is_none();

    let mut off = 20usize;
    let end = 20 + msg_len;
    while off + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let attr_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        let val_start = off + 4;
        if val_start + attr_len > end {
            return None;
        }
        let val = &buf[val_start..val_start + attr_len];

        match attr_type {
            STUN_ATTR_MAPPED_ADDRESS => {
                mapped = parse_mapped_addr(val, None);
            }
            STUN_ATTR_XOR_MAPPED_ADDRESS | STUN_ATTR_XOR_MAPPED_ADDRESS2 => {
                xor_mapped = parse_mapped_addr(val, Some(&tx_id));
            }
            STUN_ATTR_MESSAGE_INTEGRITY => {
                if let Some(key) = verify_key {
                    if attr_len != 20 {
                        return None;
                    }
                    // RFC 5389 Section 15.4: length in header includes up to end of MESSAGE-INTEGRITY.
                    let adjusted_len = ((off + 24) - 20) as u16;
                    let mut signed_buf = Vec::with_capacity(off);
                    signed_buf.extend_from_slice(&buf[..2]);
                    signed_buf.extend_from_slice(&adjusted_len.to_be_bytes());
                    signed_buf.extend_from_slice(&buf[4..off]);
                    let expected = hmac_sha1(key, &signed_buf);
                    integrity_ok = constant_time_eq(&expected, val);
                }
            }
            _ => {}
        }

        let padded = (attr_len + 3) & !3;
        off = val_start + padded;
    }

    if !integrity_ok {
        return None;
    }

    Some((msg_type, tx_id, xor_mapped.or(mapped)))
}

fn parse_mapped_addr(val: &[u8], xor_tx_id: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let port = match xor_tx_id {
        Some(_) => raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16),
        None => raw_port,
    };

    match family {
        0x01 if val.len() >= 8 => {
            let mut ip = [val[4], val[5], val[6], val[7]];
            if xor_tx_id.is_some() {
                for i in 0..4 {
                    ip[i] ^= cookie[i];
                }
            }
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(
                Ipv4Addr::from(ip),
                port,
            )))
        }
        0x02 if val.len() >= 20 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&val[4..20]);
            if let Some(tx_id) = xor_tx_id {
                let mut pad = [0u8; 16];
                pad[..4].copy_from_slice(&cookie);
                pad[4..16].copy_from_slice(tx_id);
                for i in 0..16 {
                    ip[i] ^= pad[i];
                }
            }
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                port,
                0,
                0,
            )))
        }
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust HMAC-SHA1 (RFC 2104) for STUN MESSAGE-INTEGRITY (zero extra crates).
fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; 64 + 20];
    for (i, &b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha1_digest(&outer)
}

/// Pure-Rust SHA-1 (FIPS 180-4) used exclusively for STUN MESSAGE-INTEGRITY HMAC.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha1_matches_rfc2202_vector() {
        // RFC 2202 Test Case 1: key = 0x0b * 20, data = "Hi There"
        let key = [0x0bu8; 20];
        let mac = hmac_sha1(&key, b"Hi There");
        assert_eq!(hex::encode(mac), "b617318655057264e28bc0b6fb378c8ef146be00");

        // RFC 2202 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac2 = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(hex::encode(mac2), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn stun_roundtrip_v4_v6_with_integrity() {
        let tx_id: [u8; 12] = *b"jmpr12345678";
        let key = b"0011223344556677";

        let addr4: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        let pkt4 = encode_stun_binding_response(tx_id, Some(addr4), Some(key));
        let (mtype, rtid, mapped) = decode_stun_with_integrity(&pkt4, key).unwrap();
        assert_eq!(mtype, STUN_BINDING_RESPONSE);
        assert_eq!(rtid, tx_id);
        assert_eq!(mapped, Some(addr4));
        assert!(decode_stun_with_integrity(&pkt4, b"wrongkey00000000").is_none());

        let addr6: SocketAddr = "[2001:db8::42]:12345".parse().unwrap();
        let pkt6 = encode_stun_binding_response(tx_id, Some(addr6), Some(key));
        let (_, _, mapped6) = decode_stun_with_integrity(&pkt6, key).unwrap();
        assert_eq!(mapped6, Some(addr6));
    }

    #[test]
    fn legacy_header_json_compat() {
        let raw = r#"{
            "version": 4,
            "rand": 12345,
            "secret_rand": 67890,
            "supported_protocols": ["tcp", "quic"],
            "server_available": [],
            "candidates": ["198.51.100.1:40000"]
        }"#;
        let h: LegacyHeader = serde_json::from_str(raw).unwrap();
        assert_eq!(h.version, 4);
        assert!(h.supported_protocols.contains(&"quic".to_string()));
        assert_eq!(h.candidates.len(), 1);
    }

    #[test]
    fn whitelist_matches_exact_and_subnet() {
        let wl = Whitelist::from_config(&[
            "200:1111::1".to_string(),
            "300:abcd::/64".to_string(),
        ])
        .unwrap();
        assert!(wl.contains(&"200:1111::1".parse().unwrap()));
        assert!(!wl.contains(&"200:1111::2".parse().unwrap()));
        assert!(wl.contains(&"300:abcd::42".parse().unwrap()));
        assert!(!wl.contains(&"300:abce::42".parse().unwrap()));
    }

    #[test]
    fn direct_worse_thresholds() {
        let mesh = Duration::from_millis(40);
        // Initial threshold: 40 * 1.5 + 30 = 90ms
        assert!(!is_direct_worse(
            mesh,
            Duration::from_millis(85),
            INITIAL_RTT_FACTOR,
            INITIAL_RTT_MARGIN
        ));
        assert!(is_direct_worse(
            mesh,
            Duration::from_millis(95),
            INITIAL_RTT_FACTOR,
            INITIAL_RTT_MARGIN
        ));

        // Runtime threshold: 40 * 2.0 + 50 = 130ms
        assert!(!is_direct_worse(
            mesh,
            Duration::from_millis(125),
            RUNTIME_RTT_FACTOR,
            RUNTIME_RTT_MARGIN
        ));
        assert!(is_direct_worse(
            mesh,
            Duration::from_millis(135),
            RUNTIME_RTT_FACTOR,
            RUNTIME_RTT_MARGIN
        ));
    }

    #[test]
    fn exponential_cooldown_scales_and_caps() {
        assert_eq!(compute_cooldown(0, 3), Duration::ZERO);
        assert_eq!(compute_cooldown(300, 1), Duration::from_secs(300));
        assert_eq!(compute_cooldown(300, 2), Duration::from_secs(600));
        assert_eq!(compute_cooldown(300, 3), Duration::from_secs(1200));
        assert_eq!(compute_cooldown(300, 4), Duration::from_secs(2400));
        assert_eq!(compute_cooldown(300, 5), Duration::from_secs(3600));
        assert_eq!(compute_cooldown(300, 10), Duration::from_secs(3600));
    }

    #[test]
    fn native_signal_json_backward_compat() {
        // Legacy Offer without mesh_rtt_ms field must still parse.
        let old_offer = r#"{
            "kind":"offer",
            "v":1,
            "session_id":123,
            "secret":456,
            "tiebreak":789,
            "candidates":["198.51.100.1:40000"]
        }"#;
        let parsed: NativeSignal = serde_json::from_str(old_offer).unwrap();
        match parsed {
            NativeSignal::Offer { mesh_rtt_ms, .. } => assert_eq!(mesh_rtt_ms, None),
            _ => panic!("expected Offer"),
        }

        // Offer with None omits mesh_rtt_ms; Ping/Pong/Decline round-trip cleanly.
        let offer_none = NativeSignal::Offer {
            v: 1,
            session_id: 1,
            secret: 2,
            tiebreak: 3,
            candidates: vec![],
            mesh_rtt_ms: None,
        };
        assert!(!serde_json::to_string(&offer_none).unwrap().contains("mesh_rtt_ms"));

        for sig in [
            NativeSignal::Ping { v: 1, ping_id: 42 },
            NativeSignal::Pong { v: 1, ping_id: 42 },
            NativeSignal::Decline { v: 1, session_id: 99 },
            NativeSignal::RelayClose { v: 1 },
        ] {
            let s = serde_json::to_string(&sig).unwrap();
            let _: NativeSignal = serde_json::from_str(&s).unwrap();
        }
    }

    #[test]
    fn relay_shortcut_matches_by_pubkey_and_checks_gain() {
        let a = vec![RelayCand {
            uri: "quic://yg-tyo.magicum.net:32333".to_string(),
            rtt_ms: 35,
            pub_key: Some("aa".repeat(32)),
            active: false,
        }];
        let b = vec![RelayCand {
            uri: "tls://45.32.8.9:32333".to_string(),
            rtt_ms: 5,
            pub_key: Some("aa".repeat(32)),
            active: true,
        }];
        let bad = HashMap::new();

        // 40ms vs 350ms -> huge gain -> selected
        let picked = pick_best_common_relay(&a, &b, Some(350), &bad).unwrap();
        assert_eq!(picked.2, 40);
        assert_eq!(picked.0.uri, a[0].uri);
        assert_eq!(picked.1.uri, b[0].uri);

        // 40ms vs 50ms -> gain < 25ms and < 25% -> skipped
        assert!(pick_best_common_relay(&a, &b, Some(50), &bad).is_none());

        // Blacklisted host -> skipped
        let mut bad2 = HashMap::new();
        bad2.insert(
            "yg-tyo.magicum.net".to_string(),
            Instant::now() + Duration::from_secs(60),
        );
        assert!(pick_best_common_relay(&a, &b, Some(350), &bad2).is_none());
    }
}


