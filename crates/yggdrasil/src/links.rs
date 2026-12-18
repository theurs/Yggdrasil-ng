use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{ AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

use rustls::pki_types::CertificateDer;

use crate::core::Core;
use crate::transport::tls::extract_ed25519_pubkey_from_cert;
use crate::version::Metadata;

#[cfg(feature = "quic")]
use crate::transport::quic;
#[cfg(feature = "ws")]
use crate::transport::ws;

/// Enum to handle TCP, TLS, WebSocket and QUIC streams uniformly.
pub(crate) enum Stream {
    Tcp(TcpStream),
    Tls(tokio_rustls::server::TlsStream<TcpStream>),
    TlsClient(tokio_rustls::client::TlsStream<TcpStream>),
    #[cfg(feature = "ws")]
    Ws(ws::WsStream),
    #[cfg(feature = "quic")]
    Quic(quic::QuicStream),
}

impl Stream {
    fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Stream::Tcp(s) => s.peer_addr(),
            Stream::Tls(s) => s.get_ref().0.peer_addr(),
            Stream::TlsClient(s) => s.get_ref().0.peer_addr(),
            #[cfg(feature = "ws")]
            Stream::Ws(s) => Ok(s.peer_addr()),
            #[cfg(feature = "quic")]
            Stream::Quic(s) => Ok(s.peer_addr()),
        }
    }

    /// Extract the first peer certificate from a TLS-carrying connection
    /// (tls, wss, quic). Returns `None` for plain TCP/ws or if no peer
    /// certificate is available.
    fn peer_tls_cert(&self) -> Option<&CertificateDer<'static>> {
        match self {
            Stream::Tcp(_) => None,
            Stream::Tls(s) => {
                // Server-side: client cert available if client sent one (optional)
                s.get_ref().1.peer_certificates()?.first()
            }
            Stream::TlsClient(s) => {
                // Client-side: server's certificate
                s.get_ref().1.peer_certificates()?.first()
            }
            #[cfg(feature = "ws")]
            Stream::Ws(s) => s.peer_cert(),
            #[cfg(feature = "quic")]
            Stream::Quic(s) => s.peer_cert(),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Stream::TlsClient(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "ws")]
            Stream::Ws(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "quic")]
            Stream::Quic(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s).poll_write(cx, buf),
            Stream::TlsClient(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "ws")]
            Stream::Ws(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "quic")]
            Stream::Quic(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s).poll_flush(cx),
            Stream::TlsClient(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "ws")]
            Stream::Ws(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "quic")]
            Stream::Quic(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            Stream::TlsClient(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "ws")]
            Stream::Ws(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "quic")]
            Stream::Quic(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Format a peer URI for display, resolving numeric IPv6 scope IDs to interface names.
fn format_peer_uri(scheme: &str, addr: &SocketAddr) -> String {
    if let SocketAddr::V6(v6) = addr {
        let scope_id = v6.scope_id();
        if scope_id != 0 {
            if let Some(name) = scope_id_to_name(scope_id) {
                return format!("{}://[{}%{}]:{}", scheme, v6.ip(), name, v6.port());
            }
        }
    }
    format!("{}://{}", scheme, addr)
}

fn scope_id_to_name(scope_id: u32) -> Option<String> {
    let ifaces = getifaddrs::getifaddrs().ok()?;
    for iface in ifaces {
        if iface.index == Some(scope_id) {
            return Some(iface.name);
        }
    }
    None
}

const DEFAULT_BACKOFF_LIMIT: Duration = Duration::from_secs(4096);
const MINIMUM_BACKOFF_LIMIT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Outbound TLS handshake and WebSocket upgrade, each (matches yggdrasil-go's
/// TLSHandshakeTimeout / ResponseHeaderTimeout).
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

// Maximum shift for exponential backoff (dial wait = 1 << shift seconds),
// further clamped by options.max_backoff.
const BACKOFF_SHIFT_MAX: u32 = 16;

// If a peering stayed up at least this long, treat the disconnect as a
// network-jitter event and reset backoff — not a broken peer we should
// back off from.
const BACKOFF_RESET_UPTIME: Duration = Duration::from_secs(30);

// Maximum concurrent incoming connections being processed
const MAX_CONCURRENT_INCOMING: usize = 350;

// Connection throttling settings
const MAX_FAILED_ATTEMPTS: usize = 3; // Ban after this many failed handshakes
const BAN_DURATION: Duration = Duration::from_secs(900); // 15 minutes
const FAILED_ATTEMPT_WINDOW: Duration = Duration::from_secs(60); // Track failures within 1 minute

/// Type of link connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    Persistent,
    Ephemeral,
    DirectP2P,
    Incoming,
}

/// Options parsed from a peer URI.
#[derive(Clone, Debug)]
pub struct LinkOptions {
    pub pinned_keys: Vec<[u8; 32]>,
    pub priority: u8,
    pub password: Vec<u8>,
    pub max_backoff: Duration,
    pub tls_sni: Option<String>,
}

impl Default for LinkOptions {
    fn default() -> Self {
        Self {
            pinned_keys: Vec::new(),
            priority: 0,
            password: Vec::new(),
            max_backoff: DEFAULT_BACKOFF_LIMIT,
            tls_sni: None,
        }
    }
}

/// Track failed connection attempts for throttling/banning.
struct FailedAttempt {
    count: usize,
    last_attempt: Instant,
    banned_until: Option<Instant>,
}

/// IP-based connection throttling and banning.
#[derive(Clone)]
pub struct BanList(Arc<Mutex<HashMap<IpAddr, FailedAttempt>>>);

impl BanList {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }

    /// Check if an IP is currently banned.
    pub async fn is_banned(&self, ip: IpAddr) -> bool {
        let mut map = self.0.lock().await;
        if let Some(entry) = map.get_mut(&ip) {
            if let Some(banned_until) = entry.banned_until {
                if Instant::now() < banned_until {
                    return true;
                } else {
                    // Ban expired, clear it
                    entry.banned_until = None;
                    entry.count = 0;
                    return false;
                }
            }
        }
        false
    }

    /// Record a failed handshake attempt. Returns true if the IP should now be banned.
    pub async fn record_failure(&self, ip: IpAddr, reason: &str) -> bool {
        let mut map = self.0.lock().await;
        let now = Instant::now();

        let entry = map.entry(ip).or_insert(FailedAttempt {
            count: 0,
            last_attempt: now,
            banned_until: None,
        });

        // Reset count if last attempt was outside the window
        if now.duration_since(entry.last_attempt) > FAILED_ATTEMPT_WINDOW {
            entry.count = 0;
        }

        entry.count += 1;
        entry.last_attempt = now;

        if entry.count >= MAX_FAILED_ATTEMPTS {
            entry.banned_until = Some(now + BAN_DURATION);
            tracing::warn!(
                "Banned {} for {} seconds after {} failed attempts (reason: {})",
                ip,
                BAN_DURATION.as_secs(),
                entry.count,
                reason
            );
            true
        } else {
            false
        }
    }

    /// Clean up old entries (call periodically).
    pub async fn cleanup(&self) {
        let mut map = self.0.lock().await;
        let now = Instant::now();
        map.retain(|_, entry| {
            // Keep if banned or if recent failure
            if let Some(banned_until) = entry.banned_until {
                now < banned_until + Duration::from_secs(60)
            } else {
                now.duration_since(entry.last_attempt) < FAILED_ATTEMPT_WINDOW * 2
            }
        });
    }
}

/// Wrapper that counts bytes read/written from a stream.
/// Uses local buffering to minimize atomic operations.
struct CountingStream {
    inner: Stream,
    rx_counter: Arc<AtomicUsize>,
    tx_counter: Arc<AtomicUsize>,
    rx_buffer: usize,
    tx_buffer: usize,
}

const FLUSH_THRESHOLD: usize = 65536; // Flush to atomic counters every 64KB

impl CountingStream {
    fn new(stream: Stream, rx_counter: Arc<AtomicUsize>, tx_counter: Arc<AtomicUsize>) -> Self {
        Self {
            inner: stream,
            rx_counter,
            tx_counter,
            rx_buffer: 0,
            tx_buffer: 0,
        }
    }

    fn flush_rx(&mut self) {
        if self.rx_buffer > 0 {
            self.rx_counter.fetch_add(self.rx_buffer, Ordering::Relaxed);
            self.rx_buffer = 0;
        }
    }

    fn flush_tx(&mut self) {
        if self.tx_buffer > 0 {
            self.tx_counter.fetch_add(self.tx_buffer, Ordering::Relaxed);
            self.tx_buffer = 0;
        }
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(mut self: Pin<&mut Self>,cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let bytes_read = buf.filled().len() - before;
            self.rx_buffer += bytes_read;
            if self.rx_buffer >= FLUSH_THRESHOLD {
                self.flush_rx();
            }
        }
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(mut self: Pin<&mut Self>,cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.tx_buffer += *n;
            if self.tx_buffer >= FLUSH_THRESHOLD {
                self.flush_tx();
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        if let Poll::Ready(Ok(())) = &result {
            self.flush_tx(); // Flush buffered counts on stream flush
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_rx(); // Flush all buffered counts on shutdown
        self.flush_tx();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for CountingStream {
    fn drop(&mut self) {
        // Ensure any buffered counts are flushed when stream is dropped
        self.flush_rx();
        self.flush_tx();
    }
}

/// Snapshot of a link's current state (for admin API).
#[derive(Clone, Debug)]
pub struct LinkPeerInfo {
    pub uri: String,
    pub up: bool,
    pub inbound: bool,
    pub ephemeral: bool,
    pub key: [u8; 32],
    pub priority: u8,
    pub rx_bytes: usize,
    pub tx_bytes: usize,
    pub rx_rate: usize,
    pub tx_rate: usize,
    pub uptime_secs: f64,
    pub latency_ms: f64,
    pub cost: u64,
    pub last_error: Option<String>,
}

/// Fired when a peer connection is established or lost.
#[derive(Debug, Clone)]
pub enum PeerEvent {
    Connected    { key: [u8; 32], uri: String, inbound: bool },
    Disconnected { key: [u8; 32] },
}

/// Shared registry of active link connections.
/// This is separate from `Links` so spawned tasks can update it.
#[derive(Clone)]
pub struct ActiveLinks {
    inner: Arc<Mutex<ActiveLinksInner>>,
    pub ban_list: BanList,
    peer_tx: broadcast::Sender<PeerEvent>,
}

pub struct ActiveLinksInner {
    next_id: u64,
    connections: HashMap<u64, ActiveConn>,
}

struct ActiveConn {
    uri: String,
    inbound: bool,
    ephemeral: bool,
    key: [u8; 32],
    priority: u8,
    rx: Arc<AtomicUsize>,
    tx: Arc<AtomicUsize>,
    rx_rate: Arc<AtomicUsize>,
    tx_rate: Arc<AtomicUsize>,
    last_rx: usize,
    last_tx: usize,
    up: Instant,
    cancel: CancellationToken,
}

impl ActiveLinks {
    pub fn new() -> Self {
        let (peer_tx, _) = broadcast::channel(16);
        Self {
            inner: Arc::new(Mutex::new(ActiveLinksInner {
                next_id: 0,
                connections: HashMap::new(),
            })),
            ban_list: BanList::new(),
            peer_tx,
        }
    }

    async fn register(
        &self,
        uri: String,
        inbound: bool,
        ephemeral: bool,
        key: [u8; 32],
        priority: u8,
    ) -> Option<(u64, Arc<AtomicUsize>, Arc<AtomicUsize>, CancellationToken)> {
        let mut inner = self.inner.lock().await;
        // Reject duplicate: same key + same direction
        if inner.connections.values().any(|c| c.key == key && c.inbound == inbound) {
            return None;
        }
        let id = inner.next_id;
        inner.next_id += 1;
        let rx = Arc::new(AtomicUsize::new(0));
        let tx = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        inner.connections.insert(
            id,
            ActiveConn {
                uri: uri.clone(),
                inbound,
                ephemeral,
                key,
                priority,
                rx: rx.clone(),
                tx: tx.clone(),
                rx_rate: Arc::new(AtomicUsize::new(0)),
                tx_rate: Arc::new(AtomicUsize::new(0)),
                last_rx: 0,
                last_tx: 0,
                up: Instant::now(),
                cancel: cancel.clone(),
            },
        );
        drop(inner);
        let _ = self.peer_tx.send(PeerEvent::Connected { key, uri, inbound });
        Some((id, rx, tx, cancel))
    }

    /// Disconnect all active inbound connections whose key is not in `allowed`
    /// (when `allowed` is non-empty).
    pub async fn disconnect_disallowed_inbound(&self, allowed: &std::collections::HashSet<[u8; 32]>) {
        if allowed.is_empty() {
            return;
        }
        let to_cancel: Vec<CancellationToken> = {
            let inner = self.inner.lock().await;
            inner
                .connections
                .values()
                .filter(|c| c.inbound && !allowed.contains(&c.key))
                .map(|c| c.cancel.clone())
                .collect()
        };
        for cancel in to_cancel {
            cancel.cancel();
        }
    }

    async fn unregister(&self, id: u64) {
        let key = {
            let inner = self.inner.lock().await;
            inner.connections.get(&id).map(|c| c.key)
        };
        {
            let mut inner = self.inner.lock().await;
            inner.connections.remove(&id);
        }
        if let Some(key) = key {
            let _ = self.peer_tx.send(PeerEvent::Disconnected { key });
        }
    }

    /// Remove all active connections whose URI matches `uri`.
    /// Called by `remove_peer` to clean up entries that the aborted reconnect
    /// task can no longer clean up itself (task abort skips the `unregister` call).
    pub async fn unregister_by_uri(&self, uri: &str) {
        let ids_and_keys: Vec<(u64, [u8; 32])> = {
            let inner = self.inner.lock().await;
            inner.connections.iter()
                .filter(|(_, c)| c.uri == uri)
                .map(|(id, c)| (*id, c.key))
                .collect()
        };
        {
            let mut inner = self.inner.lock().await;
            for (id, _) in &ids_and_keys {
                inner.connections.remove(id);
            }
        }
        for (_, key) in ids_and_keys {
            let _ = self.peer_tx.send(PeerEvent::Disconnected { key });
        }
    }

    /// Update rate counters for all connections (call every ~1 second).
    pub async fn update_rates(&self) {
        let mut inner = self.inner.lock().await;
        for conn in inner.connections.values_mut() {
            let rx = conn.rx.load(Ordering::Relaxed);
            let tx = conn.tx.load(Ordering::Relaxed);
            conn.rx_rate.store(rx.saturating_sub(conn.last_rx), Ordering::Relaxed);
            conn.tx_rate.store(tx.saturating_sub(conn.last_tx), Ordering::Relaxed);
            conn.last_rx = rx;
            conn.last_tx = tx;
        }
    }

    /// Subscribe to peer connect/disconnect events.
    pub fn subscribe(&self) -> broadcast::Receiver<PeerEvent> {
        self.peer_tx.subscribe()
    }

    /// Check if there is an active connection to the given public key.
    pub async fn has_key(&self, key: &[u8; 32]) -> bool {
        let inner = self.inner.lock().await;
        inner.connections.values().any(|c| &c.key == key)
    }

    /// Get a snapshot of all active connections for the admin API.
    pub async fn get_peers(&self) -> Vec<LinkPeerInfo> {
        let inner = self.inner.lock().await;
        inner
            .connections
            .values()
            .map(|c| LinkPeerInfo {
                uri: c.uri.clone(),
                up: true,
                inbound: c.inbound,
                ephemeral: c.ephemeral,
                key: c.key,
                priority: c.priority,
                rx_bytes: c.rx.load(Ordering::Relaxed),
                tx_bytes: c.tx.load(Ordering::Relaxed),
                rx_rate: c.rx_rate.load(Ordering::Relaxed),
                tx_rate: c.tx_rate.load(Ordering::Relaxed),
                uptime_secs: c.up.elapsed().as_secs_f64(),
                latency_ms: 0.0,
                cost: 0,
                last_error: None,
            })
            .collect()
    }
}

/// Per-peer connection health telemetry (used by auto_peers and log throttling).
#[derive(Clone, Debug, Default)]
pub struct PeerHealth {
    pub is_auto: bool,
    pub consecutive_failures: u32,
    pub recent_flaps: VecDeque<Instant>,
    pub paused_until: Option<Instant>,
    pub last_error: Option<String>,
}

struct PeerEntry {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
    is_auto: bool,
    attempt_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>>,
    paused_until: Arc<std::sync::Mutex<Option<Instant>>>,
    pause_notify: Arc<Notify>,
}

/// Manages TCP peer connections and listeners.
pub struct Links {
    core: Option<Arc<Core>>,
    active: ActiveLinks,
    peers: HashMap<String, PeerEntry>,
    /// Track resolved IP:port to detect duplicate peers (e.g., same host via IP and domain)
    peer_addrs: HashMap<String, String>, // "IP:port" -> original URI
    listeners: HashMap<String, (CancellationToken, JoinHandle<()>)>,
    rate_handle: Option<JoinHandle<()>>,
    /// Notifier to wake all sleeping reconnect loops immediately.
    retry_notify: Arc<Notify>,
    /// Global semaphore shared across ALL listeners — enforces total incoming connection limit.
    connection_limiter: Arc<Semaphore>,
    /// Last error per configured peer URI (shared with reconnect tasks).
    peer_errors: Arc<Mutex<HashMap<String, Option<String>>>>,
    /// Health/flap tracking per peer URI.
    peer_health: Arc<std::sync::Mutex<HashMap<String, PeerHealth>>>,
}

impl Links {
    pub fn new(active: ActiveLinks) -> Self {
        Self {
            core: None,
            active,
            peers: HashMap::new(),
            peer_addrs: HashMap::new(),
            listeners: HashMap::new(),
            rate_handle: None,
            retry_notify: Arc::new(Notify::new()),
            connection_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_INCOMING)),
            peer_errors: Arc::new(Mutex::new(HashMap::new())),
            peer_health: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Wake all sleeping peer reconnect loops so they retry immediately.
    pub fn retry_peers_now(&self) {
        for entry in self.peers.values() {
            *entry.paused_until.lock().unwrap() = None;
        }
        {
            let mut health = self.peer_health.lock().unwrap();
            for h in health.values_mut() {
                h.paused_until = None;
            }
        }
        self.retry_notify.notify_waiters();
    }

    /// Get the list of all configured (outbound) peer URIs with their last errors.
    pub async fn get_configured_peers(&self) -> Vec<(String, Option<String>)> {
        let errors = self.peer_errors.lock().await;
        self.peers
            .keys()
            .map(|uri| {
                let err = errors.get(uri).cloned().flatten();
                (uri.clone(), err)
            })
            .collect()
    }

    /// Snapshot per-URI health telemetry for the auto-peer manager.
    pub fn get_peer_health_snapshot(&self) -> HashMap<String, PeerHealth> {
        self.peer_health.lock().unwrap().clone()
    }

    /// Temporarily pause a configured peer's reconnect loop and disconnect any active attempt.
    pub async fn pause_peer(&mut self, uri: &str, duration: Duration) -> Result<(), String> {
        let Some(entry) = self.peers.get(uri) else {
            return Err("peer not found".to_string());
        };
        let until = Instant::now() + duration;
        *entry.paused_until.lock().unwrap() = Some(until);
        if let Some(cancel) = entry.attempt_cancel.lock().unwrap().take() {
            cancel.cancel();
        }
        entry.pause_notify.notify_one();

        {
            let mut health = self.peer_health.lock().unwrap();
            if let Some(h) = health.get_mut(uri) {
                h.paused_until = Some(until);
                h.consecutive_failures = 0;
                h.recent_flaps.clear();
            }
        }
        self.peer_errors.lock().await.insert(
            uri.to_string(),
            Some(format!("paused for {}s (flapping/unreachable)", duration.as_secs())),
        );
        Ok(())
    }

    /// Remove all auto-managed peers (e.g. when `auto_peers.enable` is turned off).
    pub async fn remove_auto_peers(&mut self) {
        let auto_uris: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, e)| e.is_auto)
            .map(|(u, _)| u.clone())
            .collect();
        for uri in auto_uris {
            let _ = self.remove_peer(&uri).await;
        }
    }

    /// Set the core reference. Must be called before listen/add_peer.
    pub fn set_core(&mut self, core: Arc<Core>) {
        self.core = Some(core);
        // Start rate update and ban list cleanup tasks
        let active = self.active.clone();
        self.rate_handle = Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            let mut cleanup_counter = 0u32;
            loop {
                interval.tick().await;
                active.update_rates().await;

                // Clean up ban list every 60 seconds
                cleanup_counter += 1;
                if cleanup_counter >= 60 {
                    cleanup_counter = 0;
                    active.ban_list.cleanup().await;
                }
            }
        }));
    }

    fn core(&self) -> Result<Arc<Core>, String> {
        self.core.clone().ok_or_else(|| "core not initialized".to_string())
    }

    /// Start listening on an address (e.g. "tcp://0.0.0.0:1234", "tls://0.0.0.0:2345",
    /// "ws://0.0.0.0:80", "wss://0.0.0.0:443" or "quic://0.0.0.0:4567").
    pub async fn listen(&mut self, addr: &str) -> Result<(), String> {
        if self.listeners.contains_key(addr) {
            return Err("listener already exists".to_string());
        }

        let (scheme, host_port, use_tls, use_ws, options) = parse_listen_target(addr)?;
        let core = self.core()?;
        let active = self.active.clone();
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let addr_str = addr.to_string();

        // QUIC listens on a UDP endpoint with its own channel-based accept loop.
        #[cfg(feature = "quic")]
        if scheme == "quic" {
            let bind_addr: SocketAddr = host_port
                .parse()
                .map_err(|e| format!("invalid bind address {}: {}", host_port, e))?;
            let server_config = core.tls_server_config.read().await.clone();
            let listener =
                quic::quic_listen(bind_addr, server_config, self.connection_limiter.clone())
                    .await?;
            tracing::info!("Listening on quic://{}", listener.local_addr());

            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => {
                            listener.close();
                            break;
                        }
                        result = listener.accept() => {
                            let Ok(qs) = result else { break }; // listener closed
                            let remote = qs.peer_addr();
                            tracing::debug!("Accepted quic connection from {}", remote);
                            let core = core.clone();
                            let opts = options.clone();
                            let active = active.clone();
                            let remote_str = format_peer_uri("quic", &remote);
                            tokio::spawn(async move {
                                // The connection-limiter permit rides inside the
                                // QuicStream and is released when it drops.
                                let _ = handle_connection(
                                    LinkType::Incoming,
                                    opts,
                                    Stream::Quic(qs),
                                    &core,
                                    &active,
                                    &remote_str,
                                ).await;
                            });
                        }
                    }
                }
            });

            self.listeners.insert(addr_str, (cancel, handle));
            return Ok(());
        }

        let listener = TcpListener::bind(&host_port)
            .await
            .map_err(|e| format!("bind failed: {}", e))?;

        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {}", e))?;
        tracing::info!("Listening on {}://{}", scheme, actual_addr);

        let tls_acceptor = if use_tls {
            let server_config = core.tls_server_config.read().await.clone();
            Some(TlsAcceptor::from(server_config))
        } else {
            None
        };

        // Shared semaphore — global limit across all listeners
        let connection_limiter = self.connection_limiter.clone();

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_clone.cancelled() => break,
                    result = listener.accept() => {
                        match result {
                            Ok((stream, remote)) => {
                                // Try to acquire permit for new connection
                                let permit = match connection_limiter.clone().try_acquire_owned() {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        // Too many concurrent connections, reject immediately
                                        tracing::warn!(
                                            "Rejected connection from {} (too many concurrent connections: {}/{})",
                                            remote,
                                            MAX_CONCURRENT_INCOMING,
                                            MAX_CONCURRENT_INCOMING
                                        );
                                        drop(stream);  // Explicit close
                                        continue;
                                    }
                                };

                                stream.set_nodelay(true).ok();
                                tracing::debug!("Accepted connection from {}", remote);
                                let core = core.clone();
                                let opts = options.clone();
                                let active = active.clone();
                                let acceptor = tls_acceptor.clone();
                                let remote_str = format_peer_uri(&scheme, &remote);

                                tokio::spawn(async move {
                                    // Permit is held for the duration of this task

                                    // Perform TLS and/or WebSocket handshakes as needed
                                    // Bounded like the rest of the handshake so a client that
                                    // stalls mid-TLS/WebSocket can't hold its permit forever.
                                    let wrapped_stream = match tokio::time::timeout(
                                        HANDSHAKE_TIMEOUT,
                                        wrap_incoming(stream, acceptor, use_ws, remote),
                                    )
                                    .await
                                    .unwrap_or_else(|_| Err("TLS/WebSocket handshake timed out".to_string()))
                                    {
                                        Ok(s) => s,
                                        Err(e) => {
                                            tracing::debug!("{} from {}", e, remote);
                                            drop(permit);
                                            return;
                                        }
                                    };

                                    let _ = handle_connection(
                                        LinkType::Incoming,
                                        opts,
                                        wrapped_stream,
                                        &core,
                                        &active,
                                        &remote_str,
                                    ).await;
                                    // Permit automatically released when dropped
                                    drop(permit);
                                });
                            }
                            Err(e) => {
                                tracing::error!("Accept error: {}", e);
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        });

        self.listeners.insert(addr_str, (cancel, handle));
        Ok(())
    }

    /// Add a persistent peer to connect to.
    pub async fn add_peer(&mut self, uri: &str) -> Result<(), String> {
        self.add_peer_with_kind(uri, false).await
    }

    /// Add a persistent peer (`is_auto = true` for peers managed by AutoPeersManager).
    pub async fn add_peer_with_kind(&mut self, uri: &str, is_auto: bool) -> Result<(), String> {
        if self.peers.contains_key(uri) {
            return Err("peer already exists".to_string());
        }

        let (_url, _use_tls, _use_ws, _use_quic, host, port, options) = parse_peer_target(uri)?;
        let target = format!("{}:{}", host, port);

        // Attempt DNS resolution for duplicate detection.
        // If DNS fails (e.g. device is offline), skip the check and let the
        // reconnect loop retry DNS + connect with its own backoff.
        let addr_key: Option<String> = match tokio::net::lookup_host(&target).await {
            Ok(addrs) => {
                let mut resolved: Vec<_> = addrs.collect();
                resolved.sort();

                // Check if any resolved IP:port is already connected
                for addr in &resolved {
                    let ak = addr.to_string();
                    if let Some(existing_uri) = self.peer_addrs.get(&ak) {
                        return Err(format!("peer {} already connected as {} (resolves to same address {})", uri, existing_uri, ak));
                    }
                }
                resolved.first().map(|a| a.to_string())
            }
            Err(e) => {
                tracing::debug!("DNS lookup failed for {} ({}), skipping duplicate check — will retry in reconnect loop", target, e);
                None
            }
        };
        let core = self.core()?;
        let active = self.active.clone();
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let uri_str = uri.to_string();
        let retry_notify = self.retry_notify.clone();

        let peer_errors = self.peer_errors.clone();
        peer_errors.lock().await.insert(uri.to_string(), None);

        let peer_health = self.peer_health.clone();
        peer_health.lock().unwrap().insert(
            uri.to_string(),
            PeerHealth {
                is_auto,
                ..Default::default()
            },
        );

        let attempt_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>> =
            Arc::new(std::sync::Mutex::new(None));
        let attempt_cancel_task = attempt_cancel.clone();
        let paused_until: Arc<std::sync::Mutex<Option<Instant>>> =
            Arc::new(std::sync::Mutex::new(None));
        let paused_until_task = paused_until.clone();
        let pause_notify = Arc::new(Notify::new());
        let pause_notify_task = pause_notify.clone();

        let handle = tokio::spawn(async move {
            const FLAP_WINDOW: Duration = Duration::from_secs(600);
            const STABLE_RESET_UPTIME: Duration = Duration::from_secs(120);

            let mut backoff: u32 = 0;
            loop {
                if cancel_clone.is_cancelled() {
                    break;
                }

                // Honor temporary cooldown pause if set (for flapping manual peers).
                let pause_dur = {
                    let mut guard = paused_until_task.lock().unwrap();
                    match *guard {
                        Some(until) => {
                            let now = Instant::now();
                            if until > now {
                                Some(until - now)
                            } else {
                                *guard = None;
                                None
                            }
                        }
                        None => None,
                    }
                };
                if let Some(dur) = pause_dur {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => break,
                        _ = tokio::time::sleep(dur) => {
                            *paused_until_task.lock().unwrap() = None;
                            if let Some(h) = peer_health.lock().unwrap().get_mut(&uri_str) {
                                h.paused_until = None;
                            }
                            backoff = 0;
                        }
                        _ = retry_notify.notified() => {
                            *paused_until_task.lock().unwrap() = None;
                            if let Some(h) = peer_health.lock().unwrap().get_mut(&uri_str) {
                                h.paused_until = None;
                            }
                            backoff = 0;
                        }
                    }
                    continue;
                }

                let dial_result = dial_uri_stream(&uri_str, &core).await;

                match dial_result {
                    Ok(wrapped_stream) => {
                        peer_errors.lock().await.insert(uri_str.clone(), None);
                        {
                            let mut health = peer_health.lock().unwrap();
                            if let Some(h) = health.get_mut(&uri_str) {
                                h.last_error = None;
                            }
                        }

                        let conn_cancel = CancellationToken::new();
                        *attempt_cancel_task.lock().unwrap() = Some(conn_cancel.clone());

                        let conn_start = Instant::now();
                        let result = handle_connection_cancellable(
                            LinkType::Persistent,
                            options.clone(),
                            wrapped_stream,
                            &core,
                            &active,
                            &uri_str,
                            Some(conn_cancel),
                        )
                        .await;
                        *attempt_cancel_task.lock().unwrap() = None;

                        let uptime = conn_start.elapsed();
                        if result.is_ok() || uptime >= BACKOFF_RESET_UPTIME {
                            backoff = 0;
                        }

                        {
                            let now = Instant::now();
                            let mut health = peer_health.lock().unwrap();
                            if let Some(h) = health.get_mut(&uri_str) {
                                if result.is_ok() || uptime >= STABLE_RESET_UPTIME {
                                    h.consecutive_failures = 0;
                                    h.recent_flaps.clear();
                                } else {
                                    h.consecutive_failures += 1;
                                    h.recent_flaps.push_back(now);
                                }
                                while h
                                    .recent_flaps
                                    .front()
                                    .is_some_and(|t| now.duration_since(*t) > FLAP_WINDOW)
                                {
                                    h.recent_flaps.pop_front();
                                }
                                h.last_error = result.as_ref().err().cloned();
                            }
                        }

                        match result {
                            Ok(()) => {
                                peer_errors.lock().await.insert(uri_str.clone(), None);
                            }
                            Err(e) => {
                                peer_errors.lock().await.insert(uri_str.clone(), Some(e));
                            }
                        }
                    }
                    Err(err_msg) => {
                        let failures = {
                            let now = Instant::now();
                            let mut health = peer_health.lock().unwrap();
                            if let Some(h) = health.get_mut(&uri_str) {
                                h.consecutive_failures += 1;
                                h.recent_flaps.push_back(now);
                                while h
                                    .recent_flaps
                                    .front()
                                    .is_some_and(|t| now.duration_since(*t) > FLAP_WINDOW)
                                {
                                    h.recent_flaps.pop_front();
                                }
                                h.last_error = Some(err_msg.clone());
                                h.consecutive_failures
                            } else {
                                1
                            }
                        };
                        if failures == 1 {
                            tracing::info!("Peer {} connect failed: {} (subsequent retries at debug)", uri_str, err_msg);
                        } else {
                            tracing::debug!("{} to {}", err_msg, target);
                        }
                        peer_errors.lock().await.insert(uri_str.clone(), Some(err_msg));
                    }
                }

                if backoff < 32 {
                    backoff += 1;
                }
                let wait = Duration::from_secs(1u64 << backoff.min(BACKOFF_SHIFT_MAX))
                    .min(options.max_backoff);

                tokio::select! {
                    _ = cancel_clone.cancelled() => break,
                    _ = pause_notify_task.notified() => {}
                    _ = tokio::time::sleep(wait) => {}
                    _ = retry_notify.notified() => {
                        backoff = 0;
                    }
                }
            }
        });

        self.peers.insert(
            uri.to_string(),
            PeerEntry {
                cancel,
                handle,
                is_auto,
                attempt_cancel,
                paused_until,
                pause_notify,
            },
        );
        if let Some(ak) = addr_key {
            self.peer_addrs.insert(ak, uri.to_string());
        }
        Ok(())
    }

    /// Remove a listener by URI and wait for its socket to close.
    pub async fn remove_listener(&mut self, addr: &str) -> Result<(), String> {
        if let Some((cancel, mut handle)) = self.listeners.remove(addr) {
            cancel.cancel();
            if tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
            tracing::info!("Stopped listener on {}", addr);
            Ok(())
        } else {
            Err("listener not found".to_string())
        }
    }

    /// Remove a peer by URI.
    pub async fn remove_peer(&mut self, uri: &str) -> Result<(), String> {
        if let Some(entry) = self.peers.remove(uri) {
            entry.cancel.cancel();
            entry.handle.abort();
            let _ = entry.handle.await;

            // The reconnect task is cancelled at `handle_conn().await`, which means
            // the `active.unregister(conn_id)` line after it never runs.  Clean up
            // the active_links entry here so the peer disappears from get_peers_json.
            self.active.unregister_by_uri(uri).await;

            // Also remove from peer_addrs map
            self.peer_addrs.retain(|_, v| v != uri);
            // Remove error and health tracking entries
            self.peer_errors.lock().await.remove(uri);
            self.peer_health.lock().unwrap().remove(uri);

            Ok(())
        } else {
            Err("peer not found".to_string())
        }
    }

    /// Stop all listeners and peers.
    pub async fn close(&mut self) {
        if let Some(h) = self.rate_handle.take() {
            h.abort();
        }
        for (_, (cancel, handle)) in self.listeners.drain() {
            cancel.cancel();
            handle.abort();
        }
        for (_, entry) in self.peers.drain() {
            entry.cancel.cancel();
            entry.handle.abort();
        }
        self.peer_addrs.clear();
    }
}

/// Perform the Yggdrasil handshake over a stream (TCP or TLS), then hand off to ironwood.
pub(crate) async fn handle_connection(
    link_type: LinkType,
    options: LinkOptions,
    stream: Stream,
    core: &Arc<Core>,
    active: &ActiveLinks,
    uri: &str,
) -> Result<(), String> {
    handle_connection_cancellable(link_type, options, stream, core, active, uri, None).await
}

pub(crate) async fn handle_connection_cancellable(
    link_type: LinkType,
    options: LinkOptions,
    mut stream: Stream,
    core: &Arc<Core>,
    active: &ActiveLinks,
    uri: &str,
    external_cancel: Option<CancellationToken>,
) -> Result<(), String> {
    // Get peer IP address for ban checking
    let peer_ip = match stream.peer_addr() {
        Ok(addr) => Some(addr.ip()),
        Err(_) => None,
    };

    // Check if IP is banned
    if let Some(ip) = peer_ip {
        if active.ban_list.is_banned(ip).await {
            return Err(format!("IP {} is temporarily banned", ip));
        }
    }

    // 6 second handshake timeout
    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let meta = Metadata::new(core.public_key, options.priority);
        let encoded = meta.encode(&core.signing_key, &options.password);
        stream
            .write_all(&encoded)
            .await
            .map_err(|e| format!("write handshake: {}", e))?;
        // Flush is mandatory for buffered transports (WebSocket): `write_all`
        // only queues into the sink, so without this the metadata frame never
        // reaches the peer and both sides stall until the handshake times out.
        // No-op for raw TCP.
        stream
            .flush()
            .await
            .map_err(|e| format!("flush handshake: {}", e))?;

        // Read directly from stream without BufReader to avoid consuming
        // ironwood protocol data that arrives right after the handshake.
        let mut header = [0u8; 6];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| format!("read header: {}", e))?;

        if &header[..4] != b"meta" {
            return Err("invalid preamble".to_string());
        }

        let length = u16::from_be_bytes([header[4], header[5]]) as usize;
        if length < 64 {
            return Err("metadata too short".to_string());
        }

        let mut body = vec![0u8; length];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("read body: {}", e))?;

        let mut full = Vec::with_capacity(6 + length);
        full.extend_from_slice(&header);
        full.extend_from_slice(&body);

        let mut cursor = std::io::Cursor::new(&full);
        let remote_meta = Metadata::decode(&mut cursor, &options.password)
            .map_err(|e| format!("decode handshake: {}", e))?;

        Ok(remote_meta)
    })
    .await
    .map_err(|_| "handshake timed out".to_string())?;

    let remote_meta = result?;

    // Verify TLS certificate matches meta handshake pubkey (outbound/client-side only)
    if let Some(peer_cert) = stream.peer_tls_cert() {
        match extract_ed25519_pubkey_from_cert(peer_cert.as_ref()) {
            Some(tls_pubkey) if tls_pubkey != remote_meta.public_key => {
                let err_msg = "TLS certificate pubkey does not match meta handshake pubkey";
                tracing::warn!("{} from {}", err_msg, uri);
                if let Some(ip) = peer_ip {
                    active.ban_list.record_failure(ip, err_msg).await;
                }
                return Err(err_msg.to_string());
            }
            Some(_) => {
                tracing::debug!("TLS certificate pubkey verified for {}", uri);
            }
            None => {
                // Peer is using a non-ed25519 cert (e.g., older node). Allow for backwards compat.
                tracing::debug!(
                    "Peer {} TLS cert does not contain ed25519 key, skipping TLS verification",
                    uri
                );
            }
        }
    }

    if !remote_meta.check() {
        let err_msg = format!(
            "incompatible version {}.{} (local {}.{})",
            remote_meta.major_ver,
            remote_meta.minor_ver,
            crate::version::PROTOCOL_VERSION_MAJOR,
            crate::version::PROTOCOL_VERSION_MINOR
        );

        // Log incompatible version
        if let Some(ip) = peer_ip {
            tracing::info!("Rejected connection from {}: {}", ip, err_msg);
            // Record failure and potentially ban this IP
            active.ban_list.record_failure(ip, "incompatible version").await;
        } else {
            tracing::info!("Rejected connection: {}", err_msg);
        }

        return Err(err_msg);
    }

    // Log if version is newer than ours (but still compatible)
    if !remote_meta.is_exact_match() {
        tracing::debug!(
            "Connected with newer version {}.{} (local {}.{})",
            remote_meta.major_ver,
            remote_meta.minor_ver,
            crate::version::PROTOCOL_VERSION_MAJOR,
            crate::version::PROTOCOL_VERSION_MINOR
        );
    }

    if remote_meta.public_key == core.public_key {
        if let Some(ip) = peer_ip {
            tracing::debug!("Rejected connection from {}: connected to self", ip);
            // Don't ban for self-connection, it's usually a configuration issue
        }
        return Err("connected to self".to_string());
    }

    if !options.pinned_keys.is_empty()
        && !options.pinned_keys.contains(&remote_meta.public_key)
    {
        if let Some(ip) = peer_ip {
            tracing::debug!("Rejected connection from {}: key not in pinned keys", ip);
            // Don't ban for wrong pinned key - could be legitimate peering config mismatch
        }
        return Err("remote key not in pinned keys".to_string());
    }

    if link_type == LinkType::Incoming && !core.is_key_allowed(&remote_meta.public_key) {
        if let Some(ip) = peer_ip {
            tracing::debug!("Rejected connection from {}: key not in allowed list", ip);
            // Record failure for unauthorized keys
            active.ban_list.record_failure(ip, "key not allowed").await;
        }
        return Err("remote key not allowed".to_string());
    }

    let priority = options.priority.max(remote_meta.priority);

    let remote_addr = crate::address::addr_for_key(&remote_meta.public_key);
    let direction = if link_type == LinkType::Incoming {
        "inbound"
    } else {
        "outbound"
    };
    let peer_addr = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    tracing::info!(
        "Connected {}: {} @ {} (v{}.{})",
        direction,
        remote_addr,
        peer_addr,
        remote_meta.major_ver,
        remote_meta.minor_ver
    );

    // Register in active links (rejects duplicate key+direction)
    let inbound = link_type == LinkType::Incoming;
    let ephemeral = matches!(link_type, LinkType::Ephemeral | LinkType::DirectP2P);
    let direct_only = link_type == LinkType::DirectP2P;
    let (conn_id, rx_counter, tx_counter, conn_cancel) = match active
        .register(uri.to_string(), inbound, ephemeral, remote_meta.public_key, priority)
        .await
    {
        Some(r) => r,
        None => return Err("duplicate connection".to_string()),
    };

    let conn_start = Instant::now();

    #[cfg(feature = "quic")]
    let dgram: Option<Arc<dyn ironwood::DatagramChannel>> = match &stream {
        Stream::Quic(qs) => Some(Arc::new(quic::QuicDatagramChannel::new(
            qs.connection(),
            rx_counter.clone(),
            tx_counter.clone(),
        ))),
        _ => None,
    };
    #[cfg(not(feature = "quic"))]
    let dgram: Option<Arc<dyn ironwood::DatagramChannel>> = None;

    // Wrap stream to count bytes
    let counting_stream = CountingStream::new(stream, rx_counter, tx_counter);

    // Hand off to ironwood (blocks until peer disconnects, is paused, or evicted by config reload)
    let result = tokio::select! {
        _ = conn_cancel.cancelled() => Err("disconnected: key no longer allowed".to_string()),
        _ = async {
            match &external_cancel {
                Some(c) => c.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        } => Err("temporarily paused".to_string()),
        res = core.handle_conn_with_options(remote_meta.public_key, Box::new(counting_stream), priority, dgram, direct_only) => {
            res.map_err(|e| format!("ironwood: {}", e))
        }
    };

    // Unregister when done
    active.unregister(conn_id).await;

    // Log disconnection
    let uptime = conn_start.elapsed();
    match &result {
        Ok(()) => {
            tracing::info!(
                "Disconnected {}: {} @ {} (uptime: {:.1}s)",
                direction,
                remote_addr,
                peer_addr,
                uptime.as_secs_f64()
            );
        }
        Err(e) => {
            tracing::info!(
                "Disconnected {}: {} @ {} (uptime: {:.1}s, error: {})",
                direction,
                remote_addr,
                peer_addr,
                uptime.as_secs_f64(),
                e
            );
        }
    }

    result
}

/// Wrap an accepted TCP connection according to the listener's scheme:
/// optional TLS handshake (tls/wss), then optional WebSocket handshake (ws/wss).
async fn wrap_incoming(
    stream: TcpStream,
    acceptor: Option<TlsAcceptor>,
    use_ws: bool,
    remote: SocketAddr,
) -> Result<Stream, String> {
    #[cfg(not(feature = "ws"))]
    let _ = (use_ws, remote); // ws:// and wss:// are rejected at listen() time

    #[cfg(feature = "ws")]
    if use_ws {
        return match acceptor {
            Some(acceptor) => {
                let tls_stream = acceptor
                    .accept(stream)
                    .await
                    .map_err(|e| format!("TLS handshake failed: {}", e))?;
                // Client cert (if presented) for cert/identity binding in
                // handle_connection.
                let peer_cert = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first().cloned());
                let ws = ws::ws_server_handshake(Box::new(tls_stream), remote, peer_cert).await?;
                Ok(Stream::Ws(ws))
            }
            None => {
                let ws = ws::ws_server_handshake(Box::new(stream), remote, None).await?;
                Ok(Stream::Ws(ws))
            }
        };
    }

    match acceptor {
        Some(acceptor) => {
            let tls_stream = acceptor
                .accept(stream)
                .await
                .map_err(|e| format!("TLS handshake failed: {}", e))?;
            Ok(Stream::Tls(tls_stream))
        }
        None => Ok(Stream::Tcp(stream)),
    }
}

/// Dial a TCP-based peer (tcp/tls/ws/wss): resolves DNS first, times only the
/// winning TCP connect (1-RTT, excluding DNS and TLS/WS upgrades), then runs
/// any TLS/WebSocket handshake.
async fn dial_stream_measured(
    target: &str,
    host: &str,
    port: u16,
    path: &str,
    sni: Option<&str>,
    tls_connector: Option<&TlsConnector>,
    use_ws: bool,
) -> Result<(Stream, u64), String> {
    #[cfg(not(feature = "ws"))]
    let _ = (port, path, use_ws); // ws:// and wss:// are rejected at add_peer() time

    let addrs: Vec<SocketAddr> = if let Ok(sa) = target.parse::<SocketAddr>() {
        vec![sa]
    } else {
        tokio::time::timeout(DIAL_TIMEOUT, tokio::net::lookup_host(target))
            .await
            .map_err(|_| "Connection timed out".to_string())?
            .map_err(|e| format!("Failed to connect: {}", e))?
            .collect()
    };
    if addrs.is_empty() {
        return Err("Failed to connect: no address resolved".to_string());
    }

    let deadline = tokio::time::Instant::now() + DIAL_TIMEOUT;
    let mut connected: Option<(TcpStream, u64)> = None;
    let mut last_err = "Connection timed out".to_string();

    for addr in &addrs {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let per_addr = if addrs.len() > 1 {
            remaining.min(Duration::from_millis(2500))
        } else {
            remaining
        };
        let rtt_start = Instant::now();
        match tokio::time::timeout(per_addr, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                let rtt_ms = rtt_start.elapsed().as_millis().max(1) as u64;
                connected = Some((s, rtt_ms));
                break;
            }
            Ok(Err(e)) => last_err = format!("Failed to connect: {}", e),
            Err(_) => last_err = "Connection timed out".to_string(),
        }
    }

    let (stream, connect_rtt_ms) = connected.ok_or(last_err)?;
    stream.set_nodelay(true).ok();
    #[cfg(feature = "ws")]
    let remote_addr = stream
        .peer_addr()
        .map_err(|e| format!("peer_addr: {}", e))?;

    let bare_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);

    if let Some(connector) = tls_connector {
        // Use SNI from options (explicit ?sni= or hostname fallback), else bare host
        let sni_host = sni
            .map(str::to_string)
            .unwrap_or_else(|| bare_host.to_string());
        let server_name = rustls::pki_types::ServerName::try_from(sni_host.clone())
            .or_else(|_| {
                rustls::pki_types::IpAddr::try_from(bare_host)
                    .map(rustls::pki_types::ServerName::IpAddress)
            })
            .map_err(|_| format!("invalid TLS server name: {}", sni_host))?;
        let tls_stream = tokio::time::timeout(UPGRADE_TIMEOUT, connector.connect(server_name, stream))
            .await
            .map_err(|_| "TLS handshake timed out".to_string())?
            .map_err(|e| format!("TLS handshake failed: {}", e))?;
        #[cfg(feature = "ws")]
        if use_ws {
            // Server cert for cert/identity binding in handle_connection.
            let peer_cert = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first().cloned());
            let ws_start = Instant::now();
            let ws = tokio::time::timeout(
                UPGRADE_TIMEOUT,
                ws::ws_client_handshake(Box::new(tls_stream), bare_host, port, path, remote_addr, peer_cert),
            )
            .await
            .map_err(|_| "WebSocket handshake timed out".to_string())??;
            let ws_rtt_ms = ws_start.elapsed().as_millis().max(1) as u64;
            return Ok((Stream::Ws(ws), connect_rtt_ms.max(ws_rtt_ms)));
        }
        Ok((Stream::TlsClient(tls_stream), connect_rtt_ms))
    } else {
        #[cfg(feature = "ws")]
        if use_ws {
            let ws_start = Instant::now();
            let ws = tokio::time::timeout(
                UPGRADE_TIMEOUT,
                ws::ws_client_handshake(Box::new(stream), bare_host, port, path, remote_addr, None),
            )
            .await
            .map_err(|_| "WebSocket handshake timed out".to_string())??;
            let ws_rtt_ms = ws_start.elapsed().as_millis().max(1) as u64;
            return Ok((Stream::Ws(ws), connect_rtt_ms.max(ws_rtt_ms)));
        }
        Ok((Stream::Tcp(stream), connect_rtt_ms))
    }
}

/// Parse a duration string that accepts either plain seconds ("300") or
/// Go-style duration components ("5m", "1h30m", "2h30m15s").
fn parse_duration_string(s: &str) -> Result<Duration, String> {
    // Try plain integer seconds first (backwards compatibility)
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }

    let mut total_secs: u64 = 0;
    let mut current_num = String::new();
    let mut has_unit = false;

    for ch in s.chars() {
        if ch.is_ascii_digit() {
            current_num.push(ch);
        } else {
            let n: u64 = current_num
                .parse()
                .map_err(|_| format!("invalid duration: {}", s))?;
            current_num.clear();
            match ch {
                'h' => total_secs += n * 3600,
                'm' => total_secs += n * 60,
                's' => total_secs += n,
                _ => return Err(format!("invalid duration unit '{}' in: {}", ch, s)),
            }
            has_unit = true;
        }
    }

    if !current_num.is_empty() && !has_unit {
        return Err(format!("invalid duration: {}", s));
    }
    // Trailing number without unit (e.g., "5m30") is an error
    if !current_num.is_empty() {
        return Err(format!("trailing number without unit in duration: {}", s));
    }

    Ok(Duration::from_secs(total_secs))
}

/// Parse link options from a URL's query parameters.
fn parse_link_options(url: &Url) -> Result<LinkOptions, String> {
    let mut opts = LinkOptions::default();

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "key" => {
                let bytes =
                    hex::decode(value.as_ref()).map_err(|e| format!("invalid key hex: {}", e))?;
                if bytes.len() != 32 {
                    return Err("pinned key must be 32 bytes".to_string());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                opts.pinned_keys.push(arr);
            }
            "priority" => {
                opts.priority = value
                    .parse()
                    .map_err(|e| format!("invalid priority: {}", e))?;
            }
            "password" => {
                if value.len() > 64 {
                    return Err("password too long (max 64 chars)".to_string());
                }
                opts.password = value.as_bytes().to_vec();
            }
            "maxbackoff" => {
                let dur = parse_duration_string(value.as_ref())
                    .map_err(|e| format!("invalid maxbackoff: {}", e))?;
                if dur < MINIMUM_BACKOFF_LIMIT {
                    return Err(format!(
                        "maxbackoff must be at least {} seconds",
                        MINIMUM_BACKOFF_LIMIT.as_secs()
                    ));
                }
                opts.max_backoff = dur;
            }
            "sni" => {
                let sni = value.as_ref();
                // SNI must be a hostname, not an IP address
                if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
                    opts.tls_sni = Some(sni.to_string());
                }
            }
            _ => {}
        }
    }

    // If no explicit SNI was set, fall back to URI hostname (if not an IP)
    if opts.tls_sni.is_none() {
        if let Some(host) = url.host_str() {
            let bare_host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            if bare_host.parse::<std::net::IpAddr>().is_err() {
                opts.tls_sni = Some(bare_host.to_string());
            }
        }
    }

    Ok(opts)
}

fn parse_peer_target(uri: &str) -> Result<(Url, bool, bool, bool, String, u16, LinkOptions), String> {
    let url = Url::parse(uri).map_err(|e| format!("invalid URI: {}", e))?;
    let scheme = url.scheme();
    let (use_tls, use_ws, use_quic) = match scheme {
        "tcp" => (false, false, false),
        "tls" => (true, false, false),
        #[cfg(feature = "ws")]
        "ws" => (false, true, false),
        #[cfg(feature = "ws")]
        "wss" => (true, true, false),
        #[cfg(feature = "quic")]
        "quic" => (false, false, true),
        #[cfg(not(feature = "ws"))]
        "ws" | "wss" => {
            return Err("ws/wss support not compiled in (enable the `ws` feature)".to_string())
        }
        #[cfg(not(feature = "quic"))]
        "quic" => {
            return Err("quic support not compiled in (enable the `quic` feature)".to_string())
        }
        _ => return Err(format!("unsupported scheme: {}", scheme)),
    };

    let host = url.host_str().ok_or("missing host")?.to_string();
    // `port_or_known_default()` so `ws://host` / `wss://host` infer 80/443.
    let port = url.port_or_known_default().ok_or("missing port")?;
    let options = parse_link_options(&url)?;
    Ok((url, use_tls, use_ws, use_quic, host, port, options))
}

fn parse_listen_target(addr: &str) -> Result<(String, String, bool, bool, LinkOptions), String> {
    let url = Url::parse(addr).map_err(|e| format!("invalid URL: {}", e))?;
    let scheme = url.scheme().to_string();
    let (use_tls, use_ws) = match scheme.as_str() {
        "tcp" => (false, false),
        "tls" => (true, false),
        #[cfg(feature = "ws")]
        "ws" => (false, true),
        #[cfg(feature = "ws")]
        "wss" => (true, true),
        #[cfg(feature = "quic")]
        "quic" => (false, false),
        #[cfg(not(feature = "ws"))]
        "ws" | "wss" => {
            return Err("ws/wss support not compiled in (enable the `ws` feature)".to_string())
        }
        #[cfg(not(feature = "quic"))]
        "quic" => {
            return Err("quic support not compiled in (enable the `quic` feature)".to_string())
        }
        _ => return Err(format!("unsupported scheme: {}", scheme)),
    };

    let host_port = url
        .socket_addrs(|| Some(0))
        .map_err(|e| format!("invalid address: {}", e))?
        .first()
        .ok_or("no address resolved")?
        .to_string();
    let options = parse_link_options(&url)?;
    Ok((scheme, host_port, use_tls, use_ws, options))
}

/// Validate an outbound peer URI without connecting or resolving DNS.
pub(crate) fn validate_peer_uri(uri: &str) -> Result<(), String> {
    parse_peer_target(uri).map(|_| ())
}

/// Validate a listen address URI without binding a socket.
pub(crate) fn validate_listen_uri(addr: &str) -> Result<(), String> {
    parse_listen_target(addr).map(|_| ())
}

/// Dial an outbound peer URI (tcp/tls/ws/wss/quic) and also return a clean 1-RTT
/// network latency measurement in milliseconds (TCP connect or QUIC RTT).
pub(crate) async fn dial_uri_stream_measured(
    uri: &str,
    core: &Core,
) -> Result<(Stream, u64), String> {
    #[cfg_attr(not(feature = "quic"), allow(unused_variables))]
    let (url, use_tls, use_ws, use_quic, host, port, options) = parse_peer_target(uri)?;
    let target = format!("{}:{}", host, port);

    #[cfg(feature = "quic")]
    if use_quic {
        let quic_client_config = core.tls_client_config.read().await.clone();
        let qs = quic::quic_connect(&url, options.tls_sni.as_deref(), quic_client_config).await?;
        let rtt_ms = qs.rtt().as_millis().max(1) as u64;
        return Ok((Stream::Quic(qs), rtt_ms));
    }

    let tls_connector = if use_tls {
        let client_config = core.tls_client_config.read().await.clone();
        Some(TlsConnector::from(client_config))
    } else {
        None
    };

    dial_stream_measured(
        &target,
        &host,
        port,
        url.path(),
        options.tls_sni.as_deref(),
        tls_connector.as_ref(),
        use_ws,
    )
    .await
}

/// Dial an outbound peer URI (tcp/tls/ws/wss/quic) using the core's current TLS config.
pub(crate) async fn dial_uri_stream(uri: &str, core: &Core) -> Result<Stream, String> {
    dial_uri_stream_measured(uri, core).await.map(|(s, _)| s)
}

pub(crate) fn parse_uri_options(uri: &str) -> Result<LinkOptions, String> {
    let url = Url::parse(uri).map_err(|e| format!("invalid URI: {}", e))?;
    parse_link_options(&url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration_string_plain_seconds() {
        assert_eq!(parse_duration_string("300").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration_string("0").unwrap(), Duration::from_secs(0));
        assert_eq!(parse_duration_string("4096").unwrap(), Duration::from_secs(4096));
    }

    #[test]
    fn test_parse_duration_string_units() {
        assert_eq!(parse_duration_string("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration_string("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_duration_string("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration_string("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration_string("2h30m15s").unwrap(), Duration::from_secs(9015));
    }

    #[test]
    fn test_parse_duration_string_invalid() {
        assert!(parse_duration_string("abc").is_err());
        assert!(parse_duration_string("5x").is_err());
        assert!(parse_duration_string("5m30").is_err()); // trailing number without unit
    }

    #[test]
    fn test_parse_link_options_sni_hostname() {
        let url = Url::parse("tls://example.com:12345?sni=custom.host.com").unwrap();
        let opts = parse_link_options(&url).unwrap();
        assert_eq!(opts.tls_sni, Some("custom.host.com".to_string()));
    }

    #[test]
    fn test_parse_link_options_sni_ip_rejected() {
        let url = Url::parse("tls://example.com:12345?sni=1.2.3.4").unwrap();
        let opts = parse_link_options(&url).unwrap();
        // Explicit IP in sni is rejected, falls back to URI hostname
        assert_eq!(opts.tls_sni, Some("example.com".to_string()));
    }

    #[test]
    fn test_parse_link_options_sni_fallback_to_hostname() {
        let url = Url::parse("tls://peer.example.com:12345").unwrap();
        let opts = parse_link_options(&url).unwrap();
        assert_eq!(opts.tls_sni, Some("peer.example.com".to_string()));
    }

    #[test]
    fn test_parse_link_options_sni_no_fallback_for_ip() {
        let url = Url::parse("tls://192.168.1.1:12345").unwrap();
        let opts = parse_link_options(&url).unwrap();
        assert_eq!(opts.tls_sni, None);

        let url_v6 = Url::parse("tls://[2001:470:1f13:e56::64]:39575").unwrap();
        let opts_v6 = parse_link_options(&url_v6).unwrap();
        assert_eq!(opts_v6.tls_sni, None);
    }

    #[test]
    fn test_parse_link_options_maxbackoff_duration_string() {
        let url = Url::parse("tcp://example.com:12345?maxbackoff=5m").unwrap();
        let opts = parse_link_options(&url).unwrap();
        assert_eq!(opts.max_backoff, Duration::from_secs(300));
    }

    #[test]
    fn test_parse_link_options_maxbackoff_seconds() {
        let url = Url::parse("tcp://example.com:12345?maxbackoff=600").unwrap();
        let opts = parse_link_options(&url).unwrap();
        assert_eq!(opts.max_backoff, Duration::from_secs(600));
    }

    #[test]
    fn test_parse_link_options_maxbackoff_too_small() {
        let url = Url::parse("tcp://example.com:12345?maxbackoff=3s").unwrap();
        assert!(parse_link_options(&url).is_err());
    }
}
