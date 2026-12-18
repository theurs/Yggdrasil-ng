//! Automatic public peer manager.
//!
//! Keeps the node connected to a target number of healthy, low-latency,
//! non-flapping global peers out of the box:
//! - Maintains an on-disk peer cache (`auto_peers.json`) next to the log/config/temp
//!   so restarts reconnect immediately to known fast peers.
//! - Uses an embedded current seed list as fallback when all remote sources
//!   are unreachable/blocked.
//! - Fetches peer lists from HTTP/HTTPS sources (clearnet or Yggdrasil-internal
//!   `http://[200:...]` sites), supporting HTML, JSON, and plain text.
//! - Probes candidates via real Yggdrasil `meta` handshake to measure RTT and
//!   check v0.5+ compatibility, deduplicating by host and public key.
//! - Evicts flapping/dead auto-peers into exponential cooldown and temporarily
//!   pauses flapping/dead manual `peers` without spamming logs.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::AutoPeersConfig;
use crate::core::Core;
use crate::links;
use crate::version::Metadata;

const LOOP_INTERVAL: Duration = Duration::from_secs(10);
const SOURCE_REFRESH_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const BG_FETCH_RETRY_INTERVAL: Duration = Duration::from_secs(60 * 60);
const INITIAL_FETCH_WAIT: Duration = Duration::from_secs(4);
const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
const PROBE_CONCURRENCY: usize = 24;
const PROBE_BATCH_SIZE: usize = 48;
const BG_PROBE_INTERVAL: Duration = Duration::from_secs(20);
const STALE_PROBE_INTERVAL: Duration = Duration::from_secs(10 * 60);
const STALE_RTT_SECS: u64 = 2 * 60 * 60;
const UPGRADE_MIN_UPTIME_SECS: f64 = 30.0;
const UPGRADE_COOLDOWN: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const AUTO_COOLDOWN_BASE_SECS: u64 = 30 * 60;
const AUTO_COOLDOWN_MAX_SECS: u64 = 24 * 60 * 60;
const CACHE_SAVE_INTERVAL: Duration = Duration::from_secs(60);
const CACHE_PRUNE_AFTER_SECS: u64 = 30 * 24 * 60 * 60;
const CACHE_PRUNE_MIN_FAILURES: u32 = 8;
const RELAY_PUBLISH_LIMIT: usize = 25;
const STABLE_SURPLUS_GRACE_SECS: f64 = 120.0;
const OFFLINE_RETRY_INTERVAL: Duration = Duration::from_secs(60);
const OFFLINE_PROBE_LIMIT: usize = 6;
const CACHE_FILENAME: &str = "auto_peers.json";
const CACHE_VERSION: u32 = 4;

/// Built-in fallback list of public peers (diverse regions and schemes).
/// Used on cold start or when all remote peer list URLs are unreachable.
const SEED_PEERS: &[&str] = &[
    // Japan & East Asia
    "tls://yg-tyo.magicum.net:32333",
    "tcp://yg-tyo.magicum.net:32334",
    "tls://133.18.201.69:54232",
    "tls://153.120.42.137:54232",
    "tls://longseason.1200bps.xyz:13122",
    "tcp://longseason.1200bps.xyz:13121",
    "tls://koishi.nadeko.net:44442",
    "tls://marisa.nadeko.net:44442",
    "tls://satori.nadeko.net:44442",
    "tls://daiyousei.nadeko.net:44442",
    "tls://ygg-tw.lxak.net:443",
    "tcp://ygg-tw.lxak.net:80",
    "tls://yg-vvo.magicum.net:29331",
    "tcp://yg-vvo.magicum.net:29330",
    // South / Southeast Asia & Oceania
    "tls://asia.deinfra.org:15015",
    "quic://asia.deinfra.org:15015",
    "tls://supanadit.com:15021",
    "quic://supanadit.com:15022",
    "tls://103.109.234.106:443?key=000000035621c71b5610434589df051aed2688510f904ae79860668dc0fbf182",
    "tls://159.195.4.143:9001",
    "tls://yg-syd.magicum.net:23700",
    "tcp://yg-syd.magicum.net:23701",
    "tls://yg-mel.magicum.net:23800",
    "tcp://yg-mel.magicum.net:23801",
    "tls://syd.joel.net.au:8443",
    // Americas
    "tls://ygg-wa.incognet.io:8884",
    "quic://ygg-wa.incognet.io:8885",
    "tls://ygg-kcmo.incognet.io:8884",
    "quic://ygg-kcmo.incognet.io:8885",
    "tls://ygg-pa.incognet.io:8884",
    "quic://ygg-pa.incognet.io:8885",
    "tls://ca.us.ygg.informatics.coop:443?key=0000000023fc6ffb62afb79448aefb0943df2e4472cf08bd489f5407378300a2",
    "tls://us.laerad.top:54001?key=c81bc11f522837d2def65768a2593e30cdfa65de856fa129f1aa18e55ba3a484",
    "quic://us.laerad.top:54001?key=c81bc11f522837d2def65768a2593e30cdfa65de856fa129f1aa18e55ba3a484",
    "tls://mn.us.ygg.triplebit.org:993",
    "quic://mn.us.ygg.triplebit.org:443",
    "tls://mo.us.ygg.triplebit.org:993",
    "quic://mo.us.ygg.triplebit.org:443",
    "tls://44.234.134.124:443",
    "tls://192.3.13.16:8118",
    "quic://yggdrasil-br.dynv6.net:64041",
    "tcp://yggdrasil-br.dynv6.net:64040",
    // Middle East & Armenia
    "tls://jed-peer.ygg.sy.sa:8442",
    "tls://ryd-peer.ygg.sy.sa:8442",
    "tls://37.186.113.100:1515",
    "quic://37.186.113.100:1515",
    "tcp://37.186.113.100:1514",
    "wss://ygg-evn-1.wgos.org:443",
    // Russia
    "tls://kursk.cleverfox.org:15015",
    "quic://kursk.cleverfox.org:15015",
    "ws://kursk.cleverfox.org:15016",
    "tcp://ygg-msk-1.averyan.ru:8363",
    "tls://ygg-msk-1.averyan.ru:8362",
    "quic://ygg-msk-1.averyan.ru:8364",
    "tls://kem.txlyre.website:14437",
    "quic://kem.txlyre.website:13337",
    "tcp://kem.txlyre.website:1337",
    "tls://box.paulll.cc:13338",
    "tcp://box.paulll.cc:13337",
    "tls://yg-ovb.magicum.net:32333",
    "tcp://yg-ovb.magicum.net:32332",
    "tcp://45.95.202.21:12403",
    "tls://45.95.202.21:443",
    // Europe
    "tls://dc.txlyre.website:1337",
    "quic://dc.txlyre.website:13371",
    "tcp://dc.txlyre.website:13372",
    "ws://dc.txlyre.website:13370",
    "tls://se.laerad.top:54001?key=29512833cbca43f1f0bb1833d0edcb45791e66f7955c577b57fd0fc78892e2f8",
    "quic://ygg.ace.ctrl-c.liu.se:9997?key=5636b3af4738c3998284c4805d91209cab38921159c66a6f359f3f692af1c908",
    "tcp://ygg.ace.ctrl-c.liu.se:9998?key=5636b3af4738c3998284c4805d91209cab38921159c66a6f359f3f692af1c908",
    "tls://sto01.yggdrasil.hosted-by.skhron.eu:8884?key=ce8cfa43b8c9e71c1fe31832b39403f23166f2bac12d52c755d9ac68f55da81c",
    "tls://109.176.250.101:65534",
    "tls://[2a02:1b8:10:147::1:1ea]:65534",
    "quic://ip4.fvm.mywire.org:443?key=000000000143db657d1d6f80b5066dd109a4cb31f7dc6cb5d56050fffb014217",
    "tcp://ip4.fvm.mywire.org:8080?key=000000000143db657d1d6f80b5066dd109a4cb31f7dc6cb5d56050fffb014217",
    "tcp://ip6.fvm.mywire.org:8080?key=000000000143db657d1d6f80b5066dd109a4cb31f7dc6cb5d56050fffb014217",
    "tls://[2001:470:1f13:e56::64]:39575",
    "tcp://[2001:470:1f13:e56::64]:39565",
    "ws://waw01.yggdrasil.hosted-by.skhron.eu:8886?key=030602cee88a761c68f5f14e1dad430f25238a703b69dc382321a38f833035b0",
    "tls://ygg1.mk16.de:1338?key=0000000087ee9949eeab56bd430ee8f324cad55abf3993ed9b9be63ce693e18a",
    "tls://uk-lon1.ygg-public-peers.h.wer.ee:17161",
    "tls://yggdrasil.neilalexander.dev:64648?key=ecbbcb3298e7d3b4196103333c3e839cfe47a6ca47602b94a6d596683f6bb358",
    "tls://sirsegv.moe:7676",
    "tcp://Yggdrasil.UnderEu.Net:37001",
    "quic://Yggdrasil.UnderEu.Net:37003",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PeerCache {
    #[serde(default)]
    cache_version: u32,
    #[serde(default)]
    last_fetch_unix: u64,
    #[serde(default)]
    peers: HashMap<String, CachedPeer>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CachedPeer {
    #[serde(default)]
    rtt_ms: Option<u64>,
    #[serde(default)]
    pub_key: Option<String>,
    #[serde(default)]
    last_ok_unix: u64,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    post_connect_failures: u32,
    #[serde(default)]
    cooldown_until_unix: u64,
}

/// Background manager for automatic public peers.
pub struct AutoPeersManager {
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl AutoPeersManager {
    pub fn spawn(core: Arc<Core>, config: AutoPeersConfig, cache_path: PathBuf) -> Self {
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let handle = tokio::spawn(async move {
            run_manager(core, config, cache_path, cancel_clone).await;
        });
        Self {
            cancel,
            handle: Some(handle),
        }
    }

    pub async fn stop(mut self) {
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

/// Resolve the persistent cache file location.
/// Priority: CLI override -> config `cache_file` -> next to `--logto` -> next to `--config` -> temp dir.
pub fn resolve_cache_path(
    cli_override: Option<&str>,
    cfg_cache_file: &str,
    logto: Option<&str>,
    config_path: Option<&str>,
) -> PathBuf {
    if let Some(p) = cli_override.filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if !cfg_cache_file.is_empty() {
        return PathBuf::from(cfg_cache_file);
    }
    if let Some(log_path) = logto.filter(|s| !s.is_empty()) {
        return sibling_cache_path(Path::new(log_path));
    }
    if let Some(cfg_path) = config_path.filter(|s| !s.is_empty()) {
        return sibling_cache_path(Path::new(cfg_path));
    }
    std::env::temp_dir().join("yggdrasil-auto-peers.json")
}

fn sibling_cache_path(path: &Path) -> PathBuf {
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir.join(CACHE_FILENAME),
        None => PathBuf::from(CACHE_FILENAME),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_scheme_compiled(scheme: &str) -> bool {
    match scheme {
        "tcp" | "tls" => true,
        "ws" | "wss" => cfg!(feature = "ws"),
        "quic" => cfg!(feature = "quic"),
        _ => false,
    }
}

fn uri_scheme(uri: &str) -> Option<String> {
    Url::parse(uri).ok().map(|u| u.scheme().to_ascii_lowercase())
}

fn uri_host(uri: &str) -> Option<String> {
    let url = Url::parse(uri).ok()?;
    let host = url.host_str()?;
    Some(
        host.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_ascii_lowercase(),
    )
}

fn is_link_local_uri(uri: &str) -> bool {
    uri.contains("[fe80:") || uri.contains("[FE80:") || uri.contains('%')
}

fn is_overlay_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.ends_with(".onion") || h.ends_with(".i2p") || h.ends_with(".loki")
}

fn scheme_allowed(uri: &str, allowed_schemes: &[String]) -> bool {
    let Some(s) = uri_scheme(uri) else {
        return false;
    };
    is_scheme_compiled(&s) && allowed_schemes.iter().any(|a| a.eq_ignore_ascii_case(&s))
}

fn scheme_priority(uri: &str, allowed_schemes: &[String]) -> usize {
    let Some(s) = uri_scheme(uri) else {
        return usize::MAX;
    };
    allowed_schemes
        .iter()
        .position(|a| a.eq_ignore_ascii_case(&s))
        .unwrap_or(usize::MAX)
}

fn load_cache(path: &Path) -> PeerCache {
    let mut cache: PeerCache = match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => PeerCache::default(),
    };
    migrate_cache(&mut cache);
    cache
}

fn migrate_cache(cache: &mut PeerCache) {
    // v3 re-probes peers to catch 1ms SYN-ACKs from local transparent proxies (e.g. sing-box).
    if cache.cache_version < CACHE_VERSION {
        for p in cache.peers.values_mut() {
            p.rtt_ms = None;
        }
        cache.cache_version = CACHE_VERSION;
    }
}

fn save_cache(path: &Path, cache: &PeerCache) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Err(e) = std::fs::create_dir_all(parent) {
            tracing::debug!("AutoPeers: failed to create cache dir: {}", e);
            return;
        }
    }
    let Ok(json) = serde_json::to_string_pretty(cache) else {
        return;
    };
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(CACHE_FILENAME),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    if let Err(e) = std::fs::write(&tmp_path, json) {
        tracing::debug!(
            "AutoPeers: failed to write temp cache {}: {}",
            tmp_path.display(),
            e
        );
        return;
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        tracing::debug!("AutoPeers: failed to rename cache {}: {}", path.display(), e);
    }
}

fn seed_cache(cache: &mut PeerCache) {
    for &uri in SEED_PEERS {
        cache.peers.entry(uri.to_string()).or_default();
    }
}

async fn run_manager(
    core: Arc<Core>,
    config: AutoPeersConfig,
    cache_path: PathBuf,
    cancel: CancellationToken,
) {
    let mut cache = load_cache(&cache_path);
    seed_cache(&mut cache);
    let mut cache_dirty = !cache_path.exists();
    if cache_dirty {
        save_cache(&cache_path, &cache);
        cache_dirty = false;
    }

    let mut peer_events = core.subscribe_peer_events();
    let mut last_bg_fetch: Option<Instant> = None;
    let mut bg_fetch_rx: Option<tokio::sync::oneshot::Receiver<Vec<String>>> = None;
    let mut last_bg_probe: Option<Instant> = None;
    let mut last_upgrade_at: Option<Instant> = None;
    let mut last_cache_save = Instant::now();
    let mut last_published_relays: Vec<crate::core::PublicRelayInfo> = Vec::new();
    let mut offline_until: Option<Instant> = None;
    let mut consecutive_offline_evictions: u32 = 0;

    tracing::info!(
        "AutoPeers enabled (target={}, cache={}, cached_peers={})",
        config.target_peers,
        cache_path.display(),
        cache.peers.len()
    );

    loop {
        if cancel.is_cancelled() {
            break;
        }

        // Collect background HTTP fetch results if ready.
        if let Some(mut rx) = bg_fetch_rx.take() {
            match rx.try_recv() {
                Ok(fetched) => {
                    if !fetched.is_empty() {
                        let added = merge_fetched_peers(&mut cache, fetched);
                        cache.last_fetch_unix = now_unix();
                        cache_dirty = true;
                        tracing::debug!(
                            "AutoPeers: merged {} new peer(s) from sources (total={})",
                            added,
                            cache.peers.len()
                        );
                    } else {
                        tracing::debug!(
                            "AutoPeers: background source fetch returned no peers, preserving previous refresh timestamp"
                        );
                    }
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                    bg_fetch_rx = Some(rx);
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {}
            }
        }

        // Kick off source refresh in background if stale (>= 7d) or never fetched.
        let now = now_unix();
        let should_fetch = !config.sources.is_empty()
            && offline_until.is_none()
            && bg_fetch_rx.is_none()
            && now.saturating_sub(cache.last_fetch_unix) >= SOURCE_REFRESH_INTERVAL.as_secs()
            && last_bg_fetch.map_or(true, |t| t.elapsed() >= BG_FETCH_RETRY_INTERVAL);
        if should_fetch {
            last_bg_fetch = Some(Instant::now());
            let sources = config.sources.clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            bg_fetch_rx = Some(rx);
            tokio::spawn(async move {
                let uris = fetch_all_sources(&sources).await;
                let _ = tx.send(uris);
            });
        }

        // On a cold start (never fetched yet and no measured RTTs in cache), wait briefly
        // for the initial HTTP fetch so regional peers from sources are in the pool on tick 1.
        if cache.last_fetch_unix == 0 && cache.peers.values().all(|p| p.rtt_ms.is_none()) {
            if let Some(mut rx) = bg_fetch_rx.take() {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = tokio::time::timeout(INITIAL_FETCH_WAIT, &mut rx) => {
                        match res {
                            Ok(Ok(fetched)) => {
                                let has_any = !fetched.is_empty();
                                let added = merge_fetched_peers(&mut cache, fetched);
                                if has_any {
                                    cache.last_fetch_unix = now_unix();
                                }
                                cache_dirty = true;
                                tracing::debug!(
                                    "AutoPeers: initial fetch merged {} new peer(s) (total={})",
                                    added,
                                    cache.peers.len()
                                );
                            }
                            Ok(Err(_)) => {}
                            Err(_) => {
                                // Still running in background; collect on a later tick.
                                bg_fetch_rx = Some(rx);
                            }
                        }
                    }
                }
            }
        }

        // 1. Evaluate current peers & handle flapping / dead peers.
        let health_map = core.get_peer_health_snapshot().await;
        let active_peers = core.get_peers().await;

        let mut active_hosts: HashSet<String> = HashSet::new();
        let mut active_keys: HashSet<[u8; 32]> = HashSet::new();
        let mut active_global_uris: HashSet<String> = HashSet::new();
        let mut active_auto_peers: Vec<(String, f64, u64)> = Vec::new();
        let mut healthy_manual_stable = 0usize;

        for p in &active_peers {
            if !p.inbound && !p.ephemeral && p.up && !is_link_local_uri(&p.uri) {
                active_global_uris.insert(p.uri.clone());
                active_keys.insert(p.key);
                if let Some(h) = uri_host(&p.uri) {
                    active_hosts.insert(h);
                }
                let is_auto = health_map.get(&p.uri).is_some_and(|h| h.is_auto);
                if is_auto {
                    let eff_rtt = effective_peer_rtt(cache.peers.get(&p.uri), p.latency_ms);
                    active_auto_peers.push((p.uri.clone(), p.uptime_secs, eff_rtt));
                } else if p.uptime_secs >= STABLE_SURPLUS_GRACE_SECS {
                    healthy_manual_stable += 1;
                }
            } else if p.ephemeral && p.up {
                // Keep direct jumper/multicast keys out of auto-peer selection,
                // without counting temporary links toward target_peers.
                active_keys.insert(p.key);
            }
        }

        let mut evicted_auto_uris: HashSet<String> = HashSet::new();
        for (uri, h) in &health_map {
            let is_flapping_or_dead = h.consecutive_failures >= 3 || h.recent_flaps.len() >= 3;
            if !is_flapping_or_dead {
                continue;
            }
            if h.is_auto {
                let _ = core.remove_peer(uri).await;
                active_global_uris.remove(uri);
                active_auto_peers.retain(|(u, _, _)| u != uri);
                evicted_auto_uris.insert(uri.clone());
                let entry = cache.peers.entry(uri.clone()).or_default();
                entry.rtt_ms = None;
                entry.post_connect_failures = entry.post_connect_failures.saturating_add(1);
                entry.failures = entry.failures.saturating_add(1).max(entry.post_connect_failures);
                let cd_secs = (AUTO_COOLDOWN_BASE_SECS
                    << entry.failures.saturating_sub(1).min(4))
                .min(AUTO_COOLDOWN_MAX_SECS);
                entry.cooldown_until_unix = now + cd_secs;
                cache_dirty = true;
                tracing::info!(
                    "AutoPeers: disconnected unstable/dead peer {} (cooldown {}m)",
                    uri,
                    cd_secs / 60
                );
            } else if config.manual_cooldown_secs > 0 && h.paused_until.is_none() {
                let cd = Duration::from_secs(config.manual_cooldown_secs);
                if core.pause_peer(uri, cd).await.is_ok() {
                    active_global_uris.remove(uri);
                    tracing::warn!(
                        "AutoPeers: temporarily pausing flapping/unreachable configured peer {} for {}s",
                        uri,
                        config.manual_cooldown_secs
                    );
                }
            }
        }

        // Update cache `last_ok_unix` for currently healthy auto-peers (and clear failure penalty).
        for (uri, uptime, _) in &active_auto_peers {
            if *uptime >= 30.0 {
                if let Some(c) = cache.peers.get_mut(uri) {
                    c.last_ok_unix = now;
                    c.failures = 0;
                    c.post_connect_failures = 0;
                    c.cooldown_until_unix = 0;
                }
            }
        }

        let pending_auto = collect_pending_auto_peers(
            &health_map,
            &active_global_uris,
            &evicted_auto_uris,
            &mut active_hosts,
        );

        // 2. Trim the slowest surplus auto-peer when manual peers satisfy target_peers
        // or after a faster upgrade peer finishes connecting.
        let total_global = active_global_uris.len();
        if total_global > config.target_peers
            && pending_auto == 0
            && (healthy_manual_stable >= config.target_peers || !active_auto_peers.is_empty())
        {
            if let Some(uri) = pick_slowest_auto_peer(&active_auto_peers) {
                let _ = core.remove_peer(&uri).await;
                active_global_uris.remove(&uri);
                active_auto_peers.retain(|(u, _, _)| u != &uri);
                evicted_auto_uris.insert(uri.clone());
                tracing::info!(
                    "AutoPeers: disconnected slower/surplus public peer {} (active={}, target={})",
                    uri,
                    active_global_uris.len(),
                    config.target_peers
                );
            }
        }

        // 3. If below target_peers, connect from cached fast peers or probe new candidates.
        // Include still-connecting/retrying auto-peers so wake-from-sleep or slow
        // handshakes don't cause a burst of surplus additions.
        let now_inst = Instant::now();
        if !active_global_uris.is_empty() {
            if offline_until.take().is_some() {
                core.retry_peers_now().await;
            }
            consecutive_offline_evictions = 0;
        } else if evicted_auto_uris.len() >= 2 && pending_auto == 0 {
            consecutive_offline_evictions = consecutive_offline_evictions.saturating_add(1);
            if consecutive_offline_evictions >= 2 && offline_until.is_none() {
                offline_until = Some(now_inst + OFFLINE_RETRY_INTERVAL);
                tracing::info!(
                    "AutoPeers: all peer attempts failing with no global links, pausing for {}s",
                    OFFLINE_RETRY_INTERVAL.as_secs()
                );
            }
        }

        let (skip_additions, offline_check_due) = match offline_until {
            Some(until) if now_inst < until && active_global_uris.is_empty() => (true, false),
            Some(_) => (false, true),
            None => (false, false),
        };

        let current_count = active_global_uris.len() + pending_auto;
        if !skip_additions && current_count < config.target_peers {
            let mut needed = config.target_peers - current_count;
            let fast_cached = collect_fast_cached(&cache, &health_map, &config.schemes, now);

            // 3a. Fast path: try already-measured cached peers (skipped during offline recovery probe).
            if !offline_check_due {
                for (uri, rtt, _) in &fast_cached {
                    if needed == 0 || cancel.is_cancelled() {
                        break;
                    }
                    if !can_use_candidate(uri, cache.peers.get(uri), &active_hosts, &active_keys) {
                        continue;
                    }
                    if core.add_auto_peer(uri).await.is_ok() {
                        tracing::info!("AutoPeers: added cached peer {} (rtt ~{}ms)", uri, rtt);
                        mark_candidate_used(uri, cache.peers.get(uri), &mut active_hosts, &mut active_keys);
                        needed -= 1;
                    }
                }
            }

            // 3b. Still short (or checking if internet returned): probe candidates concurrently.
            if needed > 0 && !cancel.is_cancelled() {
                let candidates = if offline_check_due && !fast_cached.is_empty() {
                    fast_cached
                        .iter()
                        .take(OFFLINE_PROBE_LIMIT)
                        .map(|(u, _, _)| u.clone())
                        .collect()
                } else {
                    pick_probe_candidates(
                        &cache,
                        &health_map,
                        &config.schemes,
                        &active_hosts,
                        now,
                        PROBE_BATCH_SIZE,
                        true,
                        now.saturating_sub(STALE_RTT_SECS),
                    )
                };

                if !candidates.is_empty() {
                    last_bg_probe = Some(Instant::now());
                    let results = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = probe_candidates(&core, candidates) => res,
                    };
                    let (outcome, modified) = apply_probe_results(
                        &mut cache,
                        results,
                        &config.schemes,
                        now,
                        active_global_uris.is_empty(),
                    );
                    if modified {
                        cache_dirty = true;
                    }
                    match outcome {
                        ProbeBatchOutcome::Offline => {
                            offline_until = Some(Instant::now() + OFFLINE_RETRY_INTERVAL);
                            tracing::debug!(
                                "AutoPeers: all probes failed (offline), preserving cache and retrying in {}s",
                                OFFLINE_RETRY_INTERVAL.as_secs()
                            );
                        }
                        ProbeBatchOutcome::Online(good) => {
                            let recovered = offline_until.take().is_some();
                            consecutive_offline_evictions = 0;
                            if recovered && !good.is_empty() {
                                core.retry_peers_now().await;
                            }
                            for (uri, rtt, _) in good {
                                if needed == 0 || cancel.is_cancelled() {
                                    break;
                                }
                                if !can_use_candidate(&uri, cache.peers.get(&uri), &active_hosts, &active_keys) {
                                    continue;
                                }
                                if core.add_auto_peer(&uri).await.is_ok() {
                                    tracing::info!("AutoPeers: selected public peer {} (rtt={}ms)", uri, rtt);
                                    mark_candidate_used(&uri, cache.peers.get(&uri), &mut active_hosts, &mut active_keys);
                                    needed -= 1;
                                }
                            }
                        }
                    }
                }
            }
        } else if !skip_additions && pending_auto == 0 && !active_auto_peers.is_empty() {
            // 4a. Background discovery: gradually probe remaining untested hosts in cache,
            // then periodically refresh stale RTT measurements.
            let has_untested =
                has_untested_candidates(&cache, &health_map, &config.schemes, &active_hosts, now);
            let probe_due = if has_untested {
                last_bg_probe.is_none_or(|t| t.elapsed() >= BG_PROBE_INTERVAL)
            } else {
                last_bg_probe.is_none_or(|t| t.elapsed() >= STALE_PROBE_INTERVAL)
            };

            if probe_due {
                let candidates = pick_probe_candidates(
                    &cache,
                    &health_map,
                    &config.schemes,
                    &active_hosts,
                    now,
                    PROBE_BATCH_SIZE,
                    !has_untested,
                    now.saturating_sub(STALE_RTT_SECS),
                );
                if !candidates.is_empty() {
                    last_bg_probe = Some(Instant::now());
                    let results = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = probe_candidates(&core, candidates) => res,
                    };
                    let (_, modified) = apply_probe_results(
                        &mut cache,
                        results,
                        &config.schemes,
                        now,
                        false,
                    );
                    if modified {
                        cache_dirty = true;
                    }
                } else {
                    last_bg_probe = Some(Instant::now());
                }
            }

            // 4b. Slow-peer replacement: if a cached candidate is significantly faster
            // than our slowest mature auto-peer, connect it first; Step 2 trims the slow one.
            if active_global_uris.len() == config.target_peers
                && last_upgrade_at.is_none_or(|t| t.elapsed() >= UPGRADE_COOLDOWN)
            {
                if let Some((worst_uri, _, worst_rtt)) =
                    pick_slowest_mature_auto_peer(&active_auto_peers)
                {
                    let fast_cached = collect_fast_cached(&cache, &health_map, &config.schemes, now);
                    for (cand_uri, cand_rtt, _) in fast_cached {
                        if !is_significantly_faster(cand_rtt, worst_rtt) {
                            break;
                        }
                        if !can_use_candidate(
                            &cand_uri,
                            cache.peers.get(&cand_uri),
                            &active_hosts,
                            &active_keys,
                        ) {
                            continue;
                        }
                        last_upgrade_at = Some(Instant::now());
                        let probe_res = tokio::select! {
                            _ = cancel.cancelled() => break,
                            res = probe_candidate(&cand_uri, &core) => res,
                        };
                        let live_cand_rtt = match probe_res {
                            Ok((rtt_ms, pk)) => {
                                let entry = cache.peers.entry(cand_uri.clone()).or_default();
                                record_probe_success(entry, rtt_ms, pk, now);
                                cache_dirty = true;
                                entry.rtt_ms.unwrap_or(rtt_ms)
                            }
                            Err(_) => {
                                let entry = cache.peers.entry(cand_uri.clone()).or_default();
                                record_probe_failure(entry, now);
                                cache_dirty = true;
                                continue;
                            }
                        };
                        if !is_significantly_faster(live_cand_rtt, worst_rtt) {
                            continue;
                        }
                        if core.add_auto_peer(&cand_uri).await.is_ok() {
                            tracing::info!(
                                "AutoPeers: upgrading slow peer {} (rtt ~{}ms) with faster {} (rtt ~{}ms)",
                                worst_uri,
                                worst_rtt,
                                cand_uri,
                                live_cand_rtt
                            );
                        }
                        break;
                    }
                }
            }
        }

        if prune_dead_peers(&mut cache, now) > 0 {
            cache_dirty = true;
        }

        let relays = collect_public_relays(&cache, &active_peers, &config.schemes, now);
        if relays != last_published_relays {
            core.set_public_relays(relays.clone());
            last_published_relays = relays;
        }

        if cache_dirty && last_cache_save.elapsed() >= CACHE_SAVE_INTERVAL {
            save_cache(&cache_path, &cache);
            cache_dirty = false;
            last_cache_save = Instant::now();
        }

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(LOOP_INTERVAL) => {}
            _ = peer_events.recv() => {
                // Coalesce burst connect/disconnect events slightly before evaluating.
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                while !matches!(
                    peer_events.try_recv(),
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty)
                        | Err(tokio::sync::broadcast::error::TryRecvError::Closed)
                ) {}
            }
        }
    }

    core.set_public_relays(Vec::new());
    save_cache(&cache_path, &cache);
}

enum ProbeBatchOutcome {
    Offline,
    Online(Vec<(String, u64, usize)>),
}

fn apply_probe_results(
    cache: &mut PeerCache,
    results: Vec<(String, Result<(u64, Option<[u8; 32]>), String>)>,
    schemes: &[String],
    now: u64,
    no_active_global_peers: bool,
) -> (ProbeBatchOutcome, bool) {
    let any_ok = results.iter().any(|(_, res)| res.is_ok());
    if results.len() >= 3 && !any_ok && no_active_global_peers {
        return (ProbeBatchOutcome::Offline, false);
    }

    let mut good: Vec<(String, u64, usize)> = Vec::new();
    let modified = !results.is_empty();
    for (uri, res) in results {
        let entry = cache.peers.entry(uri.clone()).or_default();
        match res {
            Ok((rtt_ms, pk)) => {
                record_probe_success(entry, rtt_ms, pk, now);
                let sp = scheme_priority(&uri, schemes);
                good.push((uri, entry.rtt_ms.unwrap_or(rtt_ms), sp));
            }
            Err(_) => {
                record_probe_failure(entry, now);
            }
        }
    }
    good.sort_by_key(|(_, rtt, sp)| (effective_rank_score(*rtt, *sp), *rtt, *sp));
    (ProbeBatchOutcome::Online(good), modified)
}

fn collect_pending_auto_peers(
    health_map: &HashMap<String, crate::links::PeerHealth>,
    active_global_uris: &HashSet<String>,
    evicted_auto_uris: &HashSet<String>,
    active_hosts: &mut HashSet<String>,
) -> usize {
    let mut pending = 0usize;
    for (uri, h) in health_map {
        if !h.is_auto
            || h.paused_until.is_some()
            || active_global_uris.contains(uri)
            || evicted_auto_uris.contains(uri)
            || is_link_local_uri(uri)
        {
            continue;
        }
        pending += 1;
        if let Some(host) = uri_host(uri) {
            active_hosts.insert(host);
        }
    }
    pending
}

fn record_probe_success(entry: &mut CachedPeer, rtt_ms: u64, pk: Option<[u8; 32]>, now: u64) {
    // Dampen single upward RTT spikes during stale refreshes while tracking faster routes immediately.
    let smoothed = match entry.rtt_ms {
        Some(prev) if rtt_ms > prev && entry.last_ok_unix > 0 => (prev * 3 + rtt_ms) / 4,
        _ => rtt_ms,
    };
    entry.rtt_ms = Some(smoothed);
    if let Some(key) = pk {
        entry.pub_key = Some(hex::encode(key));
    }
    entry.last_ok_unix = now;
    // Keep post_connect_failures until a real ironwood session stays up >= 30s.
    entry.failures = entry.post_connect_failures;
    entry.cooldown_until_unix = 0;
}

fn record_probe_failure(entry: &mut CachedPeer, now: u64) {
    entry.rtt_ms = None;
    entry.failures = entry.failures.saturating_add(1);
    let cd_secs = (AUTO_COOLDOWN_BASE_SECS << entry.failures.saturating_sub(1).min(5))
        .min(AUTO_COOLDOWN_MAX_SECS);
    entry.cooldown_until_unix = now + cd_secs;
}

fn prune_dead_peers(cache: &mut PeerCache, now: u64) -> usize {
    let before = cache.peers.len();
    cache.peers.retain(|uri, p| {
        if SEED_PEERS.contains(&uri.as_str()) {
            return true;
        }
        if p.failures < CACHE_PRUNE_MIN_FAILURES {
            return true;
        }
        p.last_ok_unix > 0 && now.saturating_sub(p.last_ok_unix) < CACHE_PRUNE_AFTER_SECS
    });
    before - cache.peers.len()
}

fn is_shareable_public_uri(uri: &str, schemes: &[String]) -> bool {
    if is_link_local_uri(uri) || !scheme_allowed(uri, schemes) {
        return false;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if url.query_pairs().any(|(k, _)| k == "password") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if is_overlay_host(bare) {
        return false;
    }
    let lower = bare.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".lan") {
        return false;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        let is_priv = match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if is_priv {
            return false;
        }
    }
    true
}

fn decode_pubkey_hex(pk_hex: Option<&str>) -> Option<[u8; 32]> {
    let bytes = hex::decode(pk_hex?).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn collect_public_relays(
    cache: &PeerCache,
    active_peers: &[crate::links::LinkPeerInfo],
    schemes: &[String],
    now: u64,
) -> Vec<crate::core::PublicRelayInfo> {
    let mut active_by_uri: std::collections::HashMap<&str, &crate::links::LinkPeerInfo> =
        std::collections::HashMap::default();
    for p in active_peers {
        if !p.inbound && !p.ephemeral && p.up {
            active_by_uri.insert(p.uri.as_str(), p);
        }
    }

    let mut ranked: Vec<(bool, u64, usize, crate::core::PublicRelayInfo)> = Vec::new();
    for (uri, info) in &cache.peers {
        if !is_shareable_public_uri(uri, schemes) {
            continue;
        }
        let active_peer = active_by_uri.get(uri.as_str()).copied();
        let active = active_peer.is_some();
        if !active && info.cooldown_until_unix > now {
            continue;
        }
        let live_ms = active_peer
            .filter(|p| p.latency_ms > 0.0)
            .map(|p| p.latency_ms.round().max(1.0) as u64);
        let Some(rtt_ms) = (match (info.rtt_ms, live_ms) {
            (Some(cached), Some(live)) if live > cached.saturating_mul(4).saturating_add(30) => {
                Some(live)
            }
            (Some(cached), _) => Some(cached),
            (None, Some(live)) => Some(live),
            (None, None) => None,
        }) else {
            continue;
        };
        let pub_key = active_peer
            .map(|p| p.key)
            .or_else(|| decode_pubkey_hex(info.pub_key.as_deref()));
        let sp = scheme_priority(uri, schemes);
        ranked.push((
            active,
            rtt_ms,
            sp,
            crate::core::PublicRelayInfo {
                uri: uri.clone(),
                rtt_ms,
                pub_key,
                active,
            },
        ));
    }

    // Active relays first, then fastest cached relays by RTT + preferred scheme.
    ranked.sort_by_key(|(active, rtt, sp, _)| {
        (!*active, effective_rank_score(*rtt, *sp), *rtt, *sp)
    });

    let mut out = Vec::with_capacity(RELAY_PUBLISH_LIMIT);
    let mut seen_keys: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    let mut seen_hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (_, _, _, item) in ranked {
        if out.len() >= RELAY_PUBLISH_LIMIT {
            break;
        }
        if let Some(pk) = item.pub_key {
            if !seen_keys.insert(pk) {
                continue;
            }
        }
        if let Some(h) = uri_host(&item.uri) {
            if !seen_hosts.insert(h) {
                continue;
            }
        }
        out.push(item);
    }
    out
}

fn merge_fetched_peers(cache: &mut PeerCache, fetched: Vec<String>) -> usize {
    let mut added = 0usize;
    for uri in fetched {
        if !cache.peers.contains_key(&uri) {
            cache.peers.insert(uri, CachedPeer::default());
            added += 1;
        }
    }
    added
}

fn effective_peer_rtt(cached: Option<&CachedPeer>, live_latency_ms: f64) -> u64 {
    if let Some(rtt) = cached.and_then(|c| c.rtt_ms) {
        rtt
    } else if live_latency_ms > 0.0 {
        live_latency_ms.round().max(1.0) as u64
    } else {
        u64::MAX
    }
}

fn pick_slowest_auto_peer(active_auto_peers: &[(String, f64, u64)]) -> Option<String> {
    active_auto_peers
        .iter()
        .filter(|(_, up, _)| *up >= UPGRADE_MIN_UPTIME_SECS)
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| a.1.total_cmp(&b.1)))
        .or_else(|| active_auto_peers.iter().max_by_key(|a| a.2))
        .map(|(uri, _, _)| uri.clone())
}

fn pick_slowest_mature_auto_peer(
    active_auto_peers: &[(String, f64, u64)],
) -> Option<(String, f64, u64)> {
    active_auto_peers
        .iter()
        .filter(|(_, up, rtt)| *up >= UPGRADE_MIN_UPTIME_SECS && *rtt < u64::MAX)
        .max_by(|a, b| a.2.cmp(&b.2).then_with(|| a.1.total_cmp(&b.1)))
        .cloned()
}

fn is_significantly_faster(candidate_rtt_ms: u64, current_worst_rtt_ms: u64) -> bool {
    candidate_rtt_ms.saturating_add(20) <= current_worst_rtt_ms
        && candidate_rtt_ms.saturating_mul(3) <= current_worst_rtt_ms.saturating_mul(2)
}

fn effective_rank_score(rtt_ms: u64, scheme_prio: usize) -> u64 {
    // Prefer tls/quic over plain tcp/ws when RTT difference is within a few milliseconds.
    rtt_ms.saturating_add((scheme_prio as u64).min(4) * 5)
}

fn effective_probe_rtt(connect_rtt_ms: u64, meta_rtt_ms: u64) -> u64 {
    // If TCP SYN-ACK completed locally (e.g. sing-box / transparent proxy / tun2socks)
    // while end-to-end meta handshake took much longer, record the real meta RTT.
    if meta_rtt_ms > connect_rtt_ms.saturating_mul(4).saturating_add(20) {
        meta_rtt_ms
    } else {
        connect_rtt_ms
    }
}

fn collect_fast_cached(
    cache: &PeerCache,
    health_map: &HashMap<String, crate::links::PeerHealth>,
    schemes: &[String],
    now: u64,
) -> Vec<(String, u64, usize)> {
    let mut fast_cached: Vec<(String, u64, usize)> = cache
        .peers
        .iter()
        .filter(|(uri, info)| {
            info.rtt_ms.is_some()
                && info.cooldown_until_unix <= now
                && !health_map.contains_key(*uri)
                && scheme_allowed(uri, schemes)
        })
        .map(|(uri, info)| {
            (
                uri.clone(),
                info.rtt_ms.unwrap_or(u64::MAX),
                scheme_priority(uri, schemes),
            )
        })
        .collect();
    fast_cached.sort_by_key(|(_, rtt, sp)| (effective_rank_score(*rtt, *sp), *rtt, *sp));
    fast_cached
}

fn has_untested_candidates(
    cache: &PeerCache,
    health_map: &HashMap<String, crate::links::PeerHealth>,
    schemes: &[String],
    active_hosts: &HashSet<String>,
    now: u64,
) -> bool {
    cache.peers.iter().any(|(uri, info)| {
        info.rtt_ms.is_none()
            && info.cooldown_until_unix <= now
            && !health_map.contains_key(uri)
            && scheme_allowed(uri, schemes)
            && uri_host(uri).is_some_and(|h| !is_overlay_host(&h) && !active_hosts.contains(&h))
    })
}

fn can_use_candidate(
    uri: &str,
    cached: Option<&CachedPeer>,
    active_hosts: &HashSet<String>,
    active_keys: &HashSet<[u8; 32]>,
) -> bool {
    if let Some(host) = uri_host(uri) {
        if is_overlay_host(&host) || active_hosts.contains(&host) {
            return false;
        }
    }
    if let Some(pk_hex) = cached.and_then(|c| c.pub_key.as_deref()) {
        if let Ok(bytes) = hex::decode(pk_hex) {
            if bytes.len() == 32 {
                let arr: [u8; 32] = bytes.try_into().unwrap();
                if active_keys.contains(&arr) {
                    return false;
                }
            }
        }
    }
    true
}

fn mark_candidate_used(
    uri: &str,
    cached: Option<&CachedPeer>,
    active_hosts: &mut HashSet<String>,
    active_keys: &mut HashSet<[u8; 32]>,
) {
    if let Some(host) = uri_host(uri) {
        active_hosts.insert(host);
    }
    if let Some(pk_hex) = cached.and_then(|c| c.pub_key.as_deref()) {
        if let Ok(bytes) = hex::decode(pk_hex) {
            if bytes.len() == 32 {
                let arr: [u8; 32] = bytes.try_into().unwrap();
                active_keys.insert(arr);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pick_probe_candidates(
    cache: &PeerCache,
    health_map: &HashMap<String, crate::links::PeerHealth>,
    schemes: &[String],
    active_hosts: &HashSet<String>,
    now: u64,
    limit: usize,
    include_stale: bool,
    stale_before_unix: u64,
) -> Vec<String> {
    use rand::seq::SliceRandom;

    let mut untested: Vec<String> = Vec::new();
    let mut tested_stale: Vec<(String, u64)> = Vec::new();

    for (uri, info) in &cache.peers {
        if info.cooldown_until_unix > now {
            continue;
        }
        if health_map.contains_key(uri) {
            continue;
        }
        if !scheme_allowed(uri, schemes) {
            continue;
        }
        if uri_host(uri).is_some_and(|h| is_overlay_host(&h) || active_hosts.contains(&h)) {
            continue;
        }
        if info.rtt_ms.is_none() {
            untested.push(uri.clone());
        } else if include_stale && info.last_ok_unix < stale_before_unix {
            tested_stale.push((uri.clone(), info.last_ok_unix));
        }
    }

    let mut rng = rand::thread_rng();
    untested.shuffle(&mut rng);
    // Prioritize preferred schemes among untested peers while keeping randomness across hosts.
    untested.sort_by_key(|u| scheme_priority(u, schemes));

    let mut picked: Vec<String> = Vec::with_capacity(limit);
    let mut seen_hosts: HashSet<String> = HashSet::new();

    for uri in untested {
        if picked.len() >= limit {
            break;
        }
        let host = uri_host(&uri).unwrap_or_default();
        if seen_hosts.insert(host) {
            picked.push(uri);
        }
    }

    if include_stale && picked.len() < limit {
        tested_stale.sort_by_key(|(_, ts)| *ts);
        for (uri, _) in tested_stale {
            if picked.len() >= limit {
                break;
            }
            let host = uri_host(&uri).unwrap_or_default();
            if seen_hosts.insert(host) {
                picked.push(uri);
            }
        }
    }

    picked
}

async fn probe_candidates(
    core: &Arc<Core>,
    candidates: Vec<String>,
) -> Vec<(String, Result<(u64, Option<[u8; 32]>), String>)> {
    let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let mut handles = Vec::with_capacity(candidates.len());

    for uri in candidates {
        let sem = sem.clone();
        let core = core.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let res = probe_candidate(&uri, &core).await;
            (uri, res)
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            out.push(item);
        }
    }
    out
}

async fn probe_candidate(uri: &str, core: &Core) -> Result<(u64, Option<[u8; 32]>), String> {
    let options = links::parse_uri_options(uri)?;
    let (mut stream, connect_rtt_ms) =
        tokio::time::timeout(PROBE_TIMEOUT, links::dial_uri_stream_measured(uri, core))
            .await
            .map_err(|_| "probe connect timed out".to_string())??;

    let handshake_res = tokio::time::timeout(PROBE_TIMEOUT, async {
        let meta = Metadata::new(core.public_key, 0);
        let encoded = meta.encode(&core.signing_key, &options.password);
        let meta_start = Instant::now();
        stream
            .write_all(&encoded)
            .await
            .map_err(|e| format!("write: {}", e))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush: {}", e))?;

        let mut header = [0u8; 6];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| format!("read header: {}", e))?;
        if &header[..4] != b"meta" {
            return Err("invalid preamble".to_string());
        }
        let length = u16::from_be_bytes([header[4], header[5]]) as usize;
        if !(64..=4096).contains(&length) {
            return Err("invalid metadata length".to_string());
        }
        let mut body = vec![0u8; length];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("read body: {}", e))?;
        let meta_rtt_ms = meta_start.elapsed().as_millis().max(1) as u64;

        let mut full = Vec::with_capacity(6 + length);
        full.extend_from_slice(&header);
        full.extend_from_slice(&body);
        let mut cursor = std::io::Cursor::new(&full);
        let remote_meta = Metadata::decode(&mut cursor, &options.password)
            .map_err(|e| format!("decode: {}", e))?;

        if !remote_meta.check() {
            return Err("incompatible version".to_string());
        }
        if remote_meta.public_key == core.public_key {
            return Err("self".to_string());
        }
        if !options.pinned_keys.is_empty()
            && !options.pinned_keys.contains(&remote_meta.public_key)
        {
            return Err("pinned key mismatch".to_string());
        }
        Ok((
            effective_probe_rtt(connect_rtt_ms, meta_rtt_ms),
            remote_meta.public_key,
        ))
    })
    .await
    .map_err(|_| "probe handshake timed out".to_string())?;

    let _ = stream.shutdown().await;
    handshake_res.map(|(rtt, pk)| (rtt, Some(pk)))
}

async fn fetch_all_sources(sources: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut all = Vec::new();
    for src in sources {
        match tokio::time::timeout(HTTP_TIMEOUT, fetch_url_text(src)).await {
            Ok(Ok(body)) => {
                let uris = extract_peer_uris(&body);
                tracing::debug!("AutoPeers: fetched {} peer URI(s) from {}", uris.len(), src);
                for u in uris {
                    if seen.insert(u.clone()) {
                        all.push(u);
                    }
                }
            }
            Ok(Err(e)) => {
                tracing::debug!("AutoPeers: source {} failed: {}", src, e);
            }
            Err(_) => {
                tracing::debug!("AutoPeers: source {} timed out", src);
            }
        }
    }
    all
}

fn https_client_config() -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid TLS versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Arc::new(config)
}

async fn fetch_url_text(initial_url: &str) -> Result<String, String> {
    let mut current = Url::parse(initial_url).map_err(|e| format!("invalid URL: {}", e))?;

    for _redirect in 0..4 {
        let is_https = match current.scheme() {
            "https" => true,
            "http" => false,
            other => return Err(format!("unsupported URL scheme: {}", other)),
        };

        let raw_host = current.host_str().ok_or("missing host")?;
        let bare_host = raw_host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(raw_host);
        let port = current
            .port_or_known_default()
            .ok_or("missing port")?;

        let host_header = if let Some(explicit_port) = current.port() {
            format!("{}:{}", raw_host, explicit_port)
        } else {
            raw_host.to_string()
        };

        let mut path_and_query = current.path().to_string();
        if path_and_query.is_empty() {
            path_and_query = "/".to_string();
        }
        if let Some(q) = current.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: yggdrasil-ng/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path_and_query,
            host_header,
            env!("CARGO_PKG_VERSION"),
        );

        let tcp = TcpStream::connect((bare_host, port))
            .await
            .map_err(|e| format!("connect: {}", e))?;
        let _ = tcp.set_nodelay(true);

        let raw_resp = if is_https {
            let connector = TlsConnector::from(https_client_config());
            let server_name = ServerName::try_from(bare_host.to_string()).map_err(|_| {
                format!("invalid TLS server name: {}", bare_host)
            })?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS: {}", e))?;
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write: {}", e))?;
            tls.flush().await.map_err(|e| format!("flush: {}", e))?;
            read_bounded(&mut tls).await?
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write: {}", e))?;
            tcp.flush().await.map_err(|e| format!("flush: {}", e))?;
            read_bounded(&mut tcp).await?
        };

        let Some(header_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("malformed HTTP response".to_string());
        };
        let headers_str = String::from_utf8_lossy(&raw_resp[..header_end]);
        let body_bytes = &raw_resp[header_end + 4..];

        let mut lines = headers_str.lines();
        let status_line = lines.next().ok_or("empty HTTP response")?;
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or("invalid HTTP status line")?;

        let mut location: Option<String> = None;
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                current = current
                    .join(&loc)
                    .map_err(|e| format!("bad redirect '{}': {}", loc, e))?;
                continue;
            }
        }

        if !(200..300).contains(&status_code) {
            return Err(format!("HTTP status {}", status_code));
        }

        let decoded = if is_chunked {
            decode_chunked(body_bytes)
        } else {
            body_bytes.to_vec()
        };
        return Ok(String::from_utf8_lossy(&decoded).into_owned());
    }

    Err("too many HTTP redirects".to_string())
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > MAX_HTTP_BODY_BYTES {
                    let take = MAX_HTTP_BODY_BYTES - out.len();
                    out.extend_from_slice(&buf[..take]);
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                if out.is_empty() {
                    return Err(format!("read: {}", e));
                }
                break;
            }
        }
    }
    Ok(out)
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(data.len());
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    out
}

/// Extract valid Yggdrasil peer URIs from HTML (`publicpeers.neilalexander.dev`),
/// JSON (`yggpeers`), or plain text/Markdown lists, filtering out entries marked offline.
pub(crate) fn extract_peer_uris(body: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
        collect_json_uris(&json, &mut seen, &mut out);
        if !out.is_empty() {
            return out;
        }
    }

    let trimmed = body.trim_start();
    if trimmed.contains("<tr") || trimmed.contains("<TR") {
        // HTML table (e.g. publicpeers.neilalexander.dev): split by table rows so offline rows are skipped.
        for chunk in body.split("<tr") {
            let lower = chunk.to_ascii_lowercase();
            let row_offline = lower.contains("statusoffline")
                || (lower.contains("offline") && !lower.contains("statusonline"));
            if row_offline {
                continue;
            }
            extract_uris_from_fragment(chunk, &mut seen, &mut out);
        }
        return out;
    }

    for line in body.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("offline") && !lower.contains("online") {
            continue;
        }
        extract_uris_from_fragment(line, &mut seen, &mut out);
    }

    out
}

fn collect_json_uris(
    val: &serde_json::Value,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    match val {
        serde_json::Value::String(s) => {
            extract_uris_from_fragment(s, seen, out);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_uris(item, seen, out);
            }
        }
        serde_json::Value::Object(map) => {
            let is_down = map.get("up").and_then(|v| v.as_bool()) == Some(false)
                || map.get("online").and_then(|v| v.as_bool()) == Some(false)
                || map
                    .get("status")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("offline"));
            if is_down {
                return;
            }
            for (k, v) in map {
                // Some yggpeers JSON formats key entries by their URI string.
                let v_is_down = v.as_object().is_some_and(|obj| {
                    obj.get("up").and_then(|x| x.as_bool()) == Some(false)
                        || obj.get("online").and_then(|x| x.as_bool()) == Some(false)
                });
                if !v_is_down {
                    extract_uris_from_fragment(k, seen, out);
                }
                collect_json_uris(v, seen, out);
            }
        }
        _ => {}
    }
}

fn extract_uris_from_fragment(
    text: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    const PREFIXES: &[&str] = &["tls://", "quic://", "tcp://", "wss://", "ws://"];
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let matched = PREFIXES
            .iter()
            .filter_map(|p| rest.find(p).map(|pos| (pos, *p)))
            .min_by_key(|(pos, _)| *pos);

        let Some((pos, _)) = matched else {
            break;
        };
        let start = i + pos;
        let tail = &text[start..];
        let end_rel = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | ')' | ',' | ';')
            })
            .unwrap_or(tail.len());
        let candidate = tail[..end_rel].trim_end_matches('.');
        if !uri_host(candidate).is_some_and(|h| is_overlay_host(&h))
            && links::validate_peer_uri(candidate).is_ok()
            && seen.insert(candidate.to_string())
        {
            out.push(candidate.to_string());
        }
        i = start + end_rel.max(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_cache_path_precedence() {
        assert_eq!(
            resolve_cache_path(
                Some("/custom/cache.json"),
                "/cfg/cache.json",
                Some("/var/log/ygg.log"),
                Some("/etc/ygg.toml")
            ),
            PathBuf::from("/custom/cache.json")
        );
        assert_eq!(
            resolve_cache_path(
                None,
                "/cfg/cache.json",
                Some("/var/log/ygg.log"),
                Some("/etc/ygg.toml")
            ),
            PathBuf::from("/cfg/cache.json")
        );
        assert_eq!(
            resolve_cache_path(
                None,
                "",
                Some("/var/log/ygg.log"),
                Some("/etc/ygg.toml")
            ),
            PathBuf::from("/var/log/auto_peers.json")
        );
        assert_eq!(
            resolve_cache_path(None, "", None, Some("/etc/yggdrasil/yggdrasil.toml")),
            PathBuf::from("/etc/yggdrasil/auto_peers.json")
        );
        assert_eq!(
            resolve_cache_path(None, "", None, None),
            std::env::temp_dir().join("yggdrasil-auto-peers.json")
        );
    }

    #[test]
    fn extract_peer_uris_filters_offline_html_json_and_text() {
        let html = r#"
        <table>
          <tr><td id="address">tls://good.example.com:1337</td><td class="statusonline">online</td></tr>
          <tr><td id="address">tcp://dead.example.com:1337</td><td class="statusoffline">offline</td></tr>
          <tr><td><a href="quic://[2001:db8::1]:443?key=000000000143db657d1d6f80b5066dd109a4cb31f7dc6cb5d56050fffb014217">quic</a></td><td class="statusonline">online</td></tr>
        </table>
        "#;
        let uris = extract_peer_uris(html);
        assert!(uris.contains(&"tls://good.example.com:1337".to_string()));
        assert!(!uris.contains(&"tcp://dead.example.com:1337".to_string()));
        assert!(uris.iter().any(|u| u.starts_with("quic://[2001:db8::1]:443")));

        let json = r#"{
            "ru": {
                "tcp://up.node:1234": { "up": true },
                "tcp://down.node:1234": { "up": false }
            }
        }"#;
        let j_uris = extract_peer_uris(json);
        assert_eq!(j_uris, vec!["tcp://up.node:1234".to_string()]);

        let txt = "tls://a.example:443\ntcp://b.example:80 offline\nws://c.example:8080/ygg\n";
        let t_uris = extract_peer_uris(txt);
        assert_eq!(
            t_uris,
            vec![
                "tls://a.example:443".to_string(),
                "ws://c.example:8080/ygg".to_string()
            ]
        );
    }

    #[test]
    fn seed_peers_all_valid_and_load_save_roundtrip() {
        for &uri in SEED_PEERS {
            assert!(links::validate_peer_uri(uri).is_ok(), "invalid seed URI: {}", uri);
        }

        let dir = std::env::temp_dir().join(format!("ygg_ap_test_{}", rand::random::<u64>()));
        let path = dir.join("sub").join("auto_peers.json");

        let mut cache = PeerCache::default();
        seed_cache(&mut cache);
        save_cache(&path, &cache);
        let loaded = load_cache(&path);
        assert_eq!(loaded.peers.len(), cache.peers.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_chunked_handles_standard_chunks() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), b"hello world");
    }

    #[test]
    fn pending_auto_peers_prevent_duplicate_selection() {
        let mut health_map = HashMap::new();
        health_map.insert(
            "tls://pending.example.com:1337".to_string(),
            crate::links::PeerHealth {
                is_auto: true,
                ..Default::default()
            },
        );
        health_map.insert(
            "tls://evicted.example.com:1337".to_string(),
            crate::links::PeerHealth {
                is_auto: true,
                consecutive_failures: 3,
                ..Default::default()
            },
        );
        health_map.insert(
            "tcp://manual.example.com:1337".to_string(),
            crate::links::PeerHealth {
                is_auto: false,
                ..Default::default()
            },
        );
        health_map.insert(
            "tls://up.example.com:1337".to_string(),
            crate::links::PeerHealth {
                is_auto: true,
                ..Default::default()
            },
        );

        let mut active_global_uris = HashSet::new();
        active_global_uris.insert("tls://up.example.com:1337".to_string());

        let mut evicted_auto_uris = HashSet::new();
        evicted_auto_uris.insert("tls://evicted.example.com:1337".to_string());

        let mut active_hosts = HashSet::new();
        active_hosts.insert("up.example.com".to_string());

        let pending = collect_pending_auto_peers(
            &health_map,
            &active_global_uris,
            &evicted_auto_uris,
            &mut active_hosts,
        );

        assert_eq!(pending, 1);
        assert!(active_hosts.contains("pending.example.com"));
        assert!(!active_hosts.contains("evicted.example.com"));
        assert!(!active_hosts.contains("manual.example.com"));
    }

    #[test]
    fn offline_probe_batch_preserves_cache_and_cooldowns() {
        let schemes = vec!["tls".to_string(), "tcp".to_string()];
        let mut cache = PeerCache::default();
        for host in ["a.example", "b.example", "c.example"] {
            cache.peers.insert(
                format!("tls://{}:1337", host),
                CachedPeer {
                    rtt_ms: Some(42),
                    pub_key: None,
                    last_ok_unix: 100,
                    failures: 0,
                    post_connect_failures: 0,
                    cooldown_until_unix: 0,
                },
            );
        }

        let all_failed = vec![
            ("tls://a.example:1337".to_string(), Err("NetworkUnreachable".into())),
            ("tls://b.example:1337".to_string(), Err("NetworkUnreachable".into())),
            ("tls://c.example:1337".to_string(), Err("NetworkUnreachable".into())),
        ];

        // When no global links are up and >=3 probes all fail, treat as offline:
        // do not wipe rtt_ms and do not apply 30m cooldowns.
        let (outcome, modified) = apply_probe_results(&mut cache, all_failed.clone(), &schemes, 1000, true);
        assert!(matches!(outcome, ProbeBatchOutcome::Offline));
        assert!(!modified);
        for p in cache.peers.values() {
            assert_eq!(p.rtt_ms, Some(42));
            assert_eq!(p.cooldown_until_unix, 0);
            assert_eq!(p.failures, 0);
        }

        // If at least one probe succeeds, failed peers are penalized normally.
        let mixed = vec![
            ("tls://a.example:1337".to_string(), Ok((25, None))),
            ("tls://b.example:1337".to_string(), Err("refused".into())),
            ("tls://c.example:1337".to_string(), Err("refused".into())),
        ];
        let (outcome2, modified2) = apply_probe_results(&mut cache, mixed, &schemes, 1000, true);
        assert!(modified2);
        match outcome2 {
            ProbeBatchOutcome::Online(good) => assert_eq!(good.len(), 1),
            ProbeBatchOutcome::Offline => panic!("expected Online"),
        }
        assert_eq!(cache.peers["tls://a.example:1337"].rtt_ms, Some(25));
        assert_eq!(cache.peers["tls://b.example:1337"].rtt_ms, None);
        assert!(cache.peers["tls://b.example:1337"].cooldown_until_unix > 1000);
    }

    #[test]
    fn upgrade_and_slowest_peer_selection_work_with_hysteresis() {
        assert!(is_significantly_faster(5, 250));
        assert!(is_significantly_faster(60, 106)); // 60+20<=106 and 180<=212
        assert!(!is_significantly_faster(20, 35)); // 20+20 = 40 > 35: avoid churn

        let peers = vec![
            ("tls://fast-new.example:443".to_string(), 5.0, 500),
            ("tls://fast-old.example:443".to_string(), 120.0, 20),
            ("tls://slow-old.example:443".to_string(), 120.0, 260),
        ];
        // Prefer mature slow peer instead of a brand-new or alphabetically-first one.
        assert_eq!(
            pick_slowest_auto_peer(&peers).as_deref(),
            Some("tls://slow-old.example:443")
        );
        assert_eq!(
            pick_slowest_mature_auto_peer(&peers).map(|(u, _, _)| u),
            Some("tls://slow-old.example:443".to_string())
        );
    }

    #[test]
    fn extract_peer_uris_skips_overlay_domains() {
        let txt = "tls://good.example:443\ntcp://hidden.onion:1234\ntcp://foo.loki:5000\ntls://bar.b32.i2p:1337\n";
        let uris = extract_peer_uris(txt);
        assert_eq!(uris, vec!["tls://good.example:443".to_string()]);
    }

    #[test]
    fn cache_v1_migrates_to_v2_and_clears_inflated_rtts() {
        let mut cache = PeerCache::default();
        cache.peers.insert(
            "tls://133.18.201.69:54232".to_string(),
            CachedPeer {
                rtt_ms: Some(276),
                pub_key: Some("abcd".to_string()),
                last_ok_unix: 100,
                failures: 0,
                post_connect_failures: 0,
                cooldown_until_unix: 0,
            },
        );
        migrate_cache(&mut cache);
        assert_eq!(cache.cache_version, CACHE_VERSION);
        assert_eq!(cache.peers["tls://133.18.201.69:54232"].rtt_ms, None);
        assert_eq!(
            cache.peers["tls://133.18.201.69:54232"].pub_key.as_deref(),
            Some("abcd")
        );
    }

    #[test]
    fn effective_rtt_prefers_probe_cache_over_inflated_sig_latency() {
        let cached = CachedPeer {
            rtt_ms: Some(3),
            ..Default::default()
        };
        assert_eq!(effective_peer_rtt(Some(&cached), 232.0), 3);
        assert_eq!(effective_peer_rtt(None, 232.0), 232);
    }

    #[test]
    fn probe_success_preserves_post_connect_failure_streak() {
        let schemes = vec!["tls".to_string()];
        let mut cache = PeerCache::default();
        cache.peers.insert(
            "tls://flaky.example:6221".to_string(),
            CachedPeer {
                rtt_ms: None,
                post_connect_failures: 2,
                failures: 2,
                ..Default::default()
            },
        );
        let res = vec![("tls://flaky.example:6221".to_string(), Ok((50, None)))];
        apply_probe_results(&mut cache, res, &schemes, 2000, false);
        assert_eq!(cache.peers["tls://flaky.example:6221"].failures, 2);
    }

    #[test]
    fn upward_rtt_spike_is_smoothed_while_improvements_apply_immediately() {
        let mut entry = CachedPeer {
            rtt_ms: Some(18),
            last_ok_unix: 1000,
            ..Default::default()
        };
        record_probe_success(&mut entry, 120, None, 2000);
        assert_eq!(entry.rtt_ms, Some(43));

        record_probe_success(&mut entry, 15, None, 3000);
        assert_eq!(entry.rtt_ms, Some(15));
    }

    #[test]
    fn prune_dead_peers_removes_stale_non_seeds_and_keeps_seeds() {
        let mut cache = PeerCache::default();
        let seed_uri = SEED_PEERS[0].to_string();
        cache.peers.insert(
            seed_uri.clone(),
            CachedPeer {
                failures: 20,
                last_ok_unix: 0,
                ..Default::default()
            },
        );
        cache.peers.insert(
            "tls://dead.example:443".to_string(),
            CachedPeer {
                failures: CACHE_PRUNE_MIN_FAILURES,
                last_ok_unix: 0,
                ..Default::default()
            },
        );
        cache.peers.insert(
            "tls://recent.example:443".to_string(),
            CachedPeer {
                failures: CACHE_PRUNE_MIN_FAILURES,
                last_ok_unix: 10_000_000,
                ..Default::default()
            },
        );
        let pruned = prune_dead_peers(&mut cache, 10_000_100);
        assert_eq!(pruned, 1);
        assert!(cache.peers.contains_key(&seed_uri));
        assert!(!cache.peers.contains_key("tls://dead.example:443"));
        assert!(cache.peers.contains_key("tls://recent.example:443"));
    }

    #[test]
    fn shareable_public_uri_filters_passwords_and_private_ips() {
        let schemes = vec!["tls".to_string(), "tcp".to_string()];
        assert!(is_shareable_public_uri("tls://153.120.42.137:54232", &schemes));
        assert!(!is_shareable_public_uri(
            "tls://peer.example:443?password=secret",
            &schemes
        ));
        assert!(!is_shareable_public_uri("tcp://192.168.1.10:1234", &schemes));
        assert!(!is_shareable_public_uri("tcp://10.0.0.1:1234", &schemes));
        assert!(!is_shareable_public_uri("tcp://127.0.0.1:1234", &schemes));
        assert!(!is_shareable_public_uri("tls://[fe80::1%eth0]:1234", &schemes));
    }

    #[test]
    fn proxy_intercepted_1ms_connect_uses_real_meta_rtt() {
        // Transparent local proxy (sing-box): 1ms TCP SYN-ACK, 240ms real remote meta RTT.
        assert_eq!(effective_probe_rtt(1, 240), 240);
        // Real local peer: 2ms connect, 4ms meta -> keep clean 2ms connect RTT.
        assert_eq!(effective_probe_rtt(2, 4), 2);
        // tls:// beats tcp:// when RTT difference is tiny (35ms vs 34ms).
        assert!(effective_rank_score(35, 0) < effective_rank_score(34, 2));
    }
}

