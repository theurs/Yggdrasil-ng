use std::collections::HashSet;
use std::ops::Range;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use arc_swap::ArcSwap;
use ed25519_dalek::SigningKey;
use ironwood::{Addr, AtomicU64, Config as IwConfig, EncryptedPacketConn, PacketConn};
use tokio::sync::{mpsc, oneshot, watch, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::address::{addr_for_key, subnet_for_key, Address, Subnet};
use crate::config::Config;
use crate::ipv6rwc::ReadWriteCloser;
use crate::links::{ActiveLinks, Links, LinkPeerInfo};
use crate::multicast::{Multicast, NetworkInterface};
use crate::proto::ProtoHandler;
use crate::transport::tls;

/// Session type byte prefixed to ironwood payloads.
const TYPE_SESSION_TRAFFIC: u8 = 0x01;
const TYPE_SESSION_PROTO: u8 = 0x02;
const TYPE_SESSION_RELAY: u8 = 0x03;

/// Active local multi-hop circuit route (`real_dest -> (first_hop, cid)`).
#[derive(Clone, Debug)]
pub struct LocalCircuitRoute {
    pub next_hop: [u8; 32],
    pub cid: u64,
}

#[derive(Clone, Debug)]
enum CircuitEntry {
    /// Intermediate hop: swaps `(in_peer, in_cid)` to `(out_peer, out_cid)`.
    Transit {
        out_peer: [u8; 32],
        out_cid: u64,
        expires_at: std::time::Instant,
    },
    /// Local endpoint: decrypts E2E traffic from `real_remote` and sends replies via `(reply_peer, reply_cid)`.
    Local {
        real_remote: [u8; 32],
        expires_at: std::time::Instant,
    },
}

#[derive(Default)]
pub struct RelayCircuitTable {
    entries: std::sync::Mutex<std::collections::HashMap<([u8; 32], u64), CircuitEntry>>,
}

impl RelayCircuitTable {
    pub fn insert_transit(
        &self,
        in_peer: [u8; 32],
        in_cid: u64,
        out_peer: [u8; 32],
        out_cid: u64,
        ttl: std::time::Duration,
    ) {
        let now = std::time::Instant::now();
        let mut map = self.entries.lock().unwrap();
        map.retain(|_, v| match v {
            CircuitEntry::Transit { expires_at, .. } | CircuitEntry::Local { expires_at, .. } => {
                *expires_at > now
            }
        });
        map.insert(
            (in_peer, in_cid),
            CircuitEntry::Transit {
                out_peer,
                out_cid,
                expires_at: now + ttl,
            },
        );
    }

    pub fn insert_local(
        &self,
        link_peer: [u8; 32],
        cid: u64,
        real_remote: [u8; 32],
        ttl: std::time::Duration,
    ) {
        let now = std::time::Instant::now();
        let mut map = self.entries.lock().unwrap();
        map.retain(|_, v| match v {
            CircuitEntry::Transit { expires_at, .. } | CircuitEntry::Local { expires_at, .. } => {
                *expires_at > now
            }
        });
        map.insert(
            (link_peer, cid),
            CircuitEntry::Local {
                real_remote,
                expires_at: now + ttl,
            },
        );
    }

    pub fn refresh(&self, peer: [u8; 32], cid: u64, ttl: std::time::Duration) -> bool {
        let now = std::time::Instant::now();
        let mut map = self.entries.lock().unwrap();
        if let Some(entry) = map.get_mut(&(peer, cid)) {
            match entry {
                CircuitEntry::Transit { expires_at, .. }
                | CircuitEntry::Local { expires_at, .. } => {
                    *expires_at = now + ttl;
                }
            }
            true
        } else {
            false
        }
    }

    pub fn remove(&self, peer: [u8; 32], cid: u64) {
        self.entries.lock().unwrap().remove(&(peer, cid));
    }

    pub fn transit_count(&self) -> usize {
        let now = std::time::Instant::now();
        self.entries
            .lock()
            .unwrap()
            .values()
            .filter(|e| matches!(e, CircuitEntry::Transit { expires_at, .. } if *expires_at > now))
            .count()
    }

    fn lookup(&self, peer: [u8; 32], cid: u64) -> Option<CircuitEntry> {
        let now = std::time::Instant::now();
        let mut map = self.entries.lock().unwrap();
        let valid = match map.get(&(peer, cid)) {
            Some(CircuitEntry::Transit { expires_at, .. })
            | Some(CircuitEntry::Local { expires_at, .. }) => *expires_at > now,
            None => return None,
        };
        if valid {
            map.get(&(peer, cid)).cloned()
        } else {
            map.remove(&(peer, cid));
            None
        }
    }
}

/// Shared slot for path_notify callback target.
/// Filled in after Core and RWC are both created.
pub type PathNotifySlot = Arc<std::sync::Mutex<Option<Arc<ReadWriteCloser>>>>;

#[derive(Default)]
pub(crate) struct CoreCounters {
    pub tun_rx_packets: AtomicU64,
    pub tun_rx_zero: AtomicU64,
    pub tun_tx_packets: AtomicU64,
    pub tun_tx_overflow: AtomicU64,
    pub proto_in: AtomicU64,
    pub proto_out: AtomicU64,
}

#[derive(Clone, Debug, Default)]
pub struct CoreCounterSnapshot {
    pub tun_rx_packets: u64,
    pub tun_rx_zero: u64,
    pub tun_tx_packets: u64,
    pub tun_tx_overflow: u64,
    pub proto_in: u64,
    pub proto_out: u64,
}

/// Shareable public relay candidate published by AutoPeersManager for Relay Shortcut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicRelayInfo {
    pub uri: String,
    pub rtt_ms: u64,
    pub pub_key: Option<[u8; 32]>,
    pub active: bool,
}

/// Core wraps an ironwood EncryptedPacketConn with session type handling
/// and TCP link management.
pub struct Core {
    pub(crate) inner: Arc<EncryptedPacketConn>,
    pub(crate) counters: Arc<CoreCounters>,
    pub(crate) links: Mutex<Links>,
    pub(crate) active_links: ActiveLinks,
    pub(crate) signing_key: SigningKey,
    pub(crate) public_key: [u8; 32],
    pub(crate) address: Address,
    pub(crate) subnet: Subnet,
    pub(crate) allowed_keys: ArcSwap<HashSet<[u8; 32]>>,
    pub(crate) config: ArcSwap<Config>,
    cancel: CancellationToken,
    pub(crate) path_notify_slot: PathNotifySlot,
    pub(crate) proto_handler: Arc<ProtoHandler>,
    pub(crate) tls_server_config: Arc<RwLock<Arc<rustls::ServerConfig>>>,
    pub(crate) tls_client_config: Arc<RwLock<Arc<rustls::ClientConfig>>>,
    pub(crate) tls_cert_expiry: Arc<RwLock<time::OffsetDateTime>>,
    proto_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    /// Queue of inbound protocol messages, drained by a dedicated task so that
    /// handling them never blocks the traffic read path.
    proto_in_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    pub(crate) multicast: Mutex<Option<Arc<Multicast>>>,
    /// Name and MTU of the TUN interface, as assigned by the OS. Filled in
    /// after the adapter is created; `None` means there is no TUN.
    tun_info: std::sync::Mutex<Option<(String, u64)>>,
    public_relays: ArcSwap<Vec<PublicRelayInfo>>,
    active_circuits: Arc<arc_swap::ArcSwap<std::collections::HashMap<[u8; 32], LocalCircuitRoute>>>,
    relay_circuits: Arc<RelayCircuitTable>,
    relay_fwd_tx: mpsc::Sender<([u8; 32], u64, Vec<u8>, bool)>,
    relay_delivered_tx: mpsc::Sender<(Vec<u8>, Addr)>,
    relay_delivered_rx: Mutex<mpsc::Receiver<(Vec<u8>, Addr)>>,
    active_relay_rtts: std::sync::Mutex<std::collections::HashMap<[u8; 32], u64>>,
    clear_relay_tx: std::sync::Mutex<Option<mpsc::Sender<[u8; 32]>>>,
    pex_snapshot: ArcSwap<serde_json::Value>,
    update_tx: std::sync::Mutex<
        Option<mpsc::Sender<oneshot::Sender<Result<crate::auto_update::UpdateReport, String>>>>,
    >,
    update_restart_tx: watch::Sender<bool>,
    external_ifaces_tx: watch::Sender<Vec<NetworkInterface>>,
    external_ifaces_rx: watch::Receiver<Vec<NetworkInterface>>,
}

impl Core {
    /// Create a new Core from a signing key and configuration.
    /// Returns the Core and a PathNotifySlot that should be filled with
    /// the ReadWriteCloser after creation (call `set_path_notify`).
    pub fn new(signing_key: SigningKey, config: Config) -> Arc<Self> {
        let public_key = signing_key.verifying_key().to_bytes();
        let address = addr_for_key(&public_key);
        let subnet = subnet_for_key(&public_key);

        let allowed_keys: HashSet<[u8; 32]> = config.allowed_keys().into_iter().collect();

        // Create a shared slot for the path_notify target
        let path_notify_slot: PathNotifySlot = Arc::new(std::sync::Mutex::new(None));
        let slot_clone = path_notify_slot.clone();

        // Create ironwood config with bloom transform and path notify
        let iw_config = IwConfig::default()
            .with_bloom_transform(|key: [u8; 32]| -> [u8; 32] {
                let subnet = subnet_for_key(&key);
                subnet.get_key()
            })
            .with_peer_max_message_size(65535 * 2)
            .with_group_password(config.group_password.clone().into_bytes())
            .with_bandwidth(config.bandwidth.to_ironwood())
            .with_path_notify(move |key: [u8; 32]| {
                let rwc = {
                    let guard = slot_clone.lock().unwrap();
                    guard.clone()
                };
                if let Some(rwc) = rwc {
                    tokio::spawn(async move {
                        rwc.update_key(key).await;
                    });
                }
            });

        let inner = ironwood::new_encrypted_packet_conn(signing_key.clone(), iw_config);

        let active_links = ActiveLinks::new();

        // Generate self-signed TLS certificate
        let tls_material = tls::generate_self_signed_cert(&signing_key)
            .expect("failed to generate TLS certificate");
        let tls_server_config = tls::create_server_config(
            tls_material.cert_chain(),
            tls_material.private_key().expect("invalid private key"),
        ).expect("failed to create TLS server config");
        let tls_client_config = tls::create_client_config(
            tls_material.cert_chain(),
            tls_material.private_key().expect("invalid private key"),
        ).expect("failed to create TLS client config");
        let cert_expiry = tls_material.expiry;

        let tls_server_config = Arc::new(RwLock::new(tls_server_config));
        let tls_client_config = Arc::new(RwLock::new(tls_client_config));
        let tls_cert_expiry = Arc::new(RwLock::new(cert_expiry));

        // Create external interface watch channel (for Android multicast support)
        let (external_ifaces_tx, external_ifaces_rx) = watch::channel(Vec::new());
        let (update_restart_tx, _) = watch::channel(false);

        let cancel = CancellationToken::new();

        // Create protocol message channels (circuit-aware + direct control)
        let (proto_tx, mut proto_rx) = mpsc::channel::<(Addr, Vec<u8>)>(64);
        let (proto_direct_tx, mut proto_direct_rx) = mpsc::channel::<(Addr, Vec<u8>)>(64);
        let proto_handler = ProtoHandler::new(proto_tx.clone(), proto_direct_tx);

        let counters = Arc::new(CoreCounters::default());

        let active_circuits: Arc<arc_swap::ArcSwap<std::collections::HashMap<[u8; 32], LocalCircuitRoute>>> =
            Arc::new(arc_swap::ArcSwap::from_pointee(std::collections::HashMap::new()));
        let active_circuits_proto = active_circuits.clone();

        // Spawn proto sender task
        let inner_clone = inner.clone();
        let counters_out = counters.clone();
        let cancel_proto_out = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_proto_out.cancelled() => break,
                    item = proto_rx.recv() => {
                        let Some((addr, msg)) = item else { break };
                        counters_out.proto_out.fetch_add(1, Ordering::Relaxed);
                        let mut full_msg = Vec::with_capacity(1 + msg.len());
                        full_msg.push(TYPE_SESSION_PROTO);
                        full_msg.extend_from_slice(&msg);
                        if let Some(route) = active_circuits_proto.load().get(&addr.0).cloned() {
                            if let Ok(chunks) = inner_clone.seal_e2e(&addr.0, &full_msg) {
                                for e2e in chunks {
                                    let mut frame = Vec::with_capacity(9 + e2e.len());
                                    frame.push(TYPE_SESSION_RELAY);
                                    frame.extend_from_slice(&route.cid.to_le_bytes());
                                    frame.extend_from_slice(&e2e);
                                    let _ = inner_clone.write_to(&frame, &Addr(route.next_hop)).await;
                                }
                            }
                        } else {
                            let _ = inner_clone.write_to(&full_msg, &addr).await;
                        }
                    }
                    item = proto_direct_rx.recv() => {
                        let Some((addr, msg)) = item else { break };
                        counters_out.proto_out.fetch_add(1, Ordering::Relaxed);
                        let mut full_msg = Vec::with_capacity(1 + msg.len());
                        full_msg.push(TYPE_SESSION_PROTO);
                        full_msg.extend_from_slice(&msg);
                        let _ = inner_clone.write_to(&full_msg, &addr).await;
                    }
                }
            }
        });

        let relay_circuits = Arc::new(RelayCircuitTable::default());
        let (relay_fwd_tx, mut relay_fwd_rx) = mpsc::channel::<([u8; 32], u64, Vec<u8>, bool)>(1024);
        let (relay_delivered_tx, relay_delivered_rx) = mpsc::channel::<(Vec<u8>, Addr)>(256);

        let inner_fwd = inner.clone();
        let cancel_fwd = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_fwd.cancelled() => break,
                    item = relay_fwd_rx.recv() => {
                        let Some((next_peer, next_cid, payload, is_transit)) = item else { break };
                        let mut frame = Vec::with_capacity(9 + payload.len());
                        frame.push(TYPE_SESSION_RELAY);
                        frame.extend_from_slice(&next_cid.to_le_bytes());
                        frame.extend_from_slice(&payload);
                        if is_transit {
                            let _ = inner_fwd.write_to_transit(&frame, &Addr(next_peer)).await;
                        } else {
                            let _ = inner_fwd.write_to(&frame, &Addr(next_peer)).await;
                        }
                    }
                }
            }
        });

        // Create inbound protocol message channel
        let (proto_in_tx, mut proto_in_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(64);

        let core = Arc::new(Self {
            inner,
            counters,
            links: Mutex::new(Links::new(active_links.clone())),
            active_links,
            signing_key: signing_key.clone(),
            public_key,
            address,
            subnet,
            allowed_keys: ArcSwap::from_pointee(allowed_keys),
            config: ArcSwap::from_pointee(config),
            cancel: cancel.clone(),
            path_notify_slot,
            proto_handler,
            tls_server_config,
            tls_client_config,
            tls_cert_expiry,
            proto_tx,
            proto_in_tx,
            multicast: Mutex::new(None),
            tun_info: std::sync::Mutex::new(None),
            public_relays: ArcSwap::from_pointee(Vec::new()),
            active_circuits,
            relay_circuits,
            relay_fwd_tx,
            relay_delivered_tx,
            relay_delivered_rx: Mutex::new(relay_delivered_rx),
            active_relay_rtts: std::sync::Mutex::new(std::collections::HashMap::new()),
            clear_relay_tx: std::sync::Mutex::new(None),
            pex_snapshot: ArcSwap::from_pointee(serde_json::json!({})),
            update_tx: std::sync::Mutex::new(None),
            update_restart_tx,
            external_ifaces_tx,
            external_ifaces_rx,
        });

        // Spawn inbound proto handler task
        let core_clone = core.clone();
        let cancel_proto_in = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_proto_in.cancelled() => break,
                    item = proto_in_rx.recv() => {
                        let Some((from_key, payload)) = item else { break };
                        core_clone.handle_inbound_proto(from_key, &payload).await;
                    }
                }
            }
        });

        // Spawn TLS certificate renewal task
        let core_clone = core.clone();
        tokio::spawn(async move {
            core_clone.tls_renewal_task().await;
        });

        core
    }

    /// Wire up the path_notify callback to deliver to the given ReadWriteCloser.
    /// Must be called after both Core and RWC are created.
    pub fn set_path_notify(&self, rwc: Arc<ReadWriteCloser>) {
        let mut slot = self.path_notify_slot.lock().unwrap();
        *slot = Some(rwc);
    }

    /// Read a traffic packet from ironwood into `buf`, returning the range of
    /// `buf` holding the payload (i.e. the frame minus the session type byte).
    ///
    /// The frame is read in place, so the largest payload this can deliver is
    /// `buf.len() - 1`. A range is returned rather than a slice because the
    /// caller loops over this and would otherwise hold a borrow of `buf`
    /// across an iteration that reborrows it mutably.
    pub async fn read_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(Range<usize>, Addr), ironwood::Error> {
        let mut relay_rx = self.relay_delivered_rx.lock().await;
        loop {
            let item = tokio::select! {
                biased;
                delivered = relay_rx.recv() => {
                    if let Some((payload, real_addr)) = delivered {
                        let n = payload.len().min(buf.len());
                        buf[..n].copy_from_slice(&payload[..n]);
                        if n > 1 && buf[0] == TYPE_SESSION_TRAFFIC {
                            return Ok((1..n, real_addr));
                        }
                    }
                    continue;
                }
                res = self.inner.read_from(buf) => res?,
            };
            let (n, addr) = item;
            if n == 0 {
                continue;
            }
            tracing::debug!("Core read: {n} bytes with {} from {}", buf[0], &addr);
            match buf[0] {
                TYPE_SESSION_TRAFFIC => {
                    return Ok((1..n, addr));
                }
                TYPE_SESSION_PROTO => {
                    self.counters.proto_in.fetch_add(1, Ordering::Relaxed);
                    if self
                        .proto_in_tx
                        .try_send((addr.0, buf[1..n].to_vec()))
                        .is_err()
                    {
                        tracing::debug!("proto queue full, dropping message from {}", &addr);
                    }
                    continue;
                }
                TYPE_SESSION_RELAY => {
                    if n < 9 {
                        continue;
                    }
                    let cid = u64::from_le_bytes(buf[1..9].try_into().unwrap());
                    let payload = &buf[9..n];
                    match self.relay_circuits.lookup(addr.0, cid) {
                        Some(CircuitEntry::Transit { out_peer, out_cid, .. }) => {
                            let _ = self
                                .relay_fwd_tx
                                .try_send((out_peer, out_cid, payload.to_vec(), true));
                        }
                        Some(CircuitEntry::Local { real_remote, .. }) => {
                            let (replies, delivered) = self.inner.open_e2e(&real_remote, payload);
                            for r in replies {
                                let _ = self.relay_fwd_tx.try_send((addr.0, cid, r, false));
                            }
                            for pkt in delivered {
                                if pkt.is_empty() {
                                    continue;
                                }
                                match pkt[0] {
                                    TYPE_SESSION_TRAFFIC => {
                                        let _ = self
                                            .relay_delivered_tx
                                            .try_send((pkt, Addr(real_remote)));
                                    }
                                    TYPE_SESSION_PROTO => {
                                        self.counters.proto_in.fetch_add(1, Ordering::Relaxed);
                                        let _ = self
                                            .proto_in_tx
                                            .try_send((real_remote, pkt[1..].to_vec()));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        None => {}
                    }
                    continue;
                }
                _ => {
                    continue;
                }
            }
        }
    }

    /// Handle one inbound protocol message. Runs on the dedicated proto task,
    /// off the traffic read path, so blocking here is harmless.
    async fn handle_inbound_proto(&self, from_key: [u8; 32], payload: &[u8]) {
        let rwc = {
            let slot = self.path_notify_slot.lock().unwrap();
            slot.clone()
        };
        if let Some(rwc) = rwc {
            rwc.update_key(from_key).await;
        }

        // Each query below is a round-trip to the single router actor task, so
        // only ask for what this particular message will use.
        let needs = crate::proto::proto_needs(payload);
        let routing_entries = if needs.routing_entries {
            self.routing_entries().await
        } else {
            0
        };
        let peer_keys = if needs.peer_keys {
            self.get_peer_keys().await
        } else {
            Vec::new()
        };
        let tree_keys = if needs.tree_keys {
            self.get_tree_keys().await
        } else {
            Vec::new()
        };
        let our_key = self.public_key;
        let nodeinfo_json = self.node_info_json();

        if let Some((target, response)) = self.proto_handler.handle_proto_message(
            from_key,
            payload,
            &our_key,
            routing_entries,
            || peer_keys.clone(),
            || tree_keys.clone(),
            &nodeinfo_json,
        ).await {
            // Send response back through proto channel
            let _ = self.proto_tx.send((target, response)).await;
        }
    }

    /// Write a traffic packet to ironwood, prepending the session type byte.
    pub async fn write_to(&self, buf: &[u8], addr: &Addr) -> Result<usize, ironwood::Error> {
        let mut payload = Vec::with_capacity(1 + buf.len());
        payload.push(TYPE_SESSION_TRAFFIC);
        payload.extend_from_slice(buf);
        if let Some(route) = self.active_circuits.load().get(&addr.0).cloned() {
            let chunks = self.inner.seal_e2e(&addr.0, &payload)?;
            for e2e in chunks {
                let mut frame = Vec::with_capacity(9 + e2e.len());
                frame.push(TYPE_SESSION_RELAY);
                frame.extend_from_slice(&route.cid.to_le_bytes());
                frame.extend_from_slice(&e2e);
                let _ = self.inner.write_to(&frame, &Addr(route.next_hop)).await?;
            }
            return Ok(buf.len());
        }
        let n = self.inner.write_to(&payload, addr).await?;
        if n > 0 {
            Ok(n - 1)
        } else {
            Ok(0)
        }
    }

    /// Send a key lookup via ironwood.
    pub async fn send_lookup(&self, target: Addr) {
        self.inner.send_lookup(target).await;
    }

    /// Get the MTU (ironwood MTU minus session type overhead, capped at 65535).
    pub fn mtu(&self) -> u64 {
        let m = self.inner.mtu().saturating_sub(1);
        m.min(65535)
    }

    /// Get the local public key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Get the local Yggdrasil IPv6 address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Get the local Yggdrasil /64 subnet.
    pub fn subnet(&self) -> &Subnet {
        &self.subnet
    }

    /// Get the underlying encrypted packet connection.
    ///
    /// This allows integration with higher-level protocols like stream multiplexing
    /// (e.g., ygg_stream) that need direct access to the ironwood PacketConn.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use yggdrasil::core::Core;
    /// use ygg_stream::StreamManager;
    ///
    /// # async fn example(core: std::sync::Arc<Core>) {
    /// let stream_manager = StreamManager::new(core.packet_conn());
    /// # }
    /// ```
    pub fn packet_conn(&self) -> Arc<EncryptedPacketConn> {
        self.inner.clone()
    }

    /// Get node info JSON string from the current live config.
    pub fn node_info_json(&self) -> String {
        self.config.load().node_info_json()
    }

    /// Check if a public key is allowed to connect.
    pub fn is_key_allowed(&self, key: &[u8; 32]) -> bool {
        let allowed = self.allowed_keys.load();
        if allowed.is_empty() {
            return true;
        }
        allowed.contains(key)
    }

    /// Handle a new peer connection (delegate to ironwood).
    pub async fn handle_conn(&self, key: [u8; 32], conn: Box<dyn ironwood::types::AsyncConn>, priority: u8) -> Result<(), ironwood::Error> {
        self.inner.handle_conn(Addr(key), conn, priority).await
    }

    /// Handle a new peer connection with an optional unreliable datagram side-channel.
    pub async fn handle_conn_with_datagrams(
        &self,
        key: [u8; 32],
        conn: Box<dyn ironwood::types::AsyncConn>,
        priority: u8,
        dgram: Option<Arc<dyn ironwood::DatagramChannel>>,
    ) -> Result<(), ironwood::Error> {
        self.handle_conn_with_options(key, conn, priority, dgram, false)
            .await
    }

    /// Handle a new peer connection with optional datagrams and direct-only isolation.
    pub async fn handle_conn_with_options(
        &self,
        key: [u8; 32],
        conn: Box<dyn ironwood::types::AsyncConn>,
        priority: u8,
        dgram: Option<Arc<dyn ironwood::DatagramChannel>>,
        direct_only: bool,
    ) -> Result<(), ironwood::Error> {
        self.inner
            .handle_conn_with_options(Addr(key), conn, priority, dgram, direct_only)
            .await
    }

    /// Initialize the links with a reference to this core.
    pub async fn init_links(self: &Arc<Self>) {
        let mut links = self.links.lock().await;
        links.set_core(self.clone());
    }

    /// Close the core and all links.
    pub async fn close(&self) -> Result<(), ironwood::Error> {
        self.cancel.cancel();
        {
            let mut links = self.links.lock().await;
            links.close().await;
        }
        self.inner.close().await
    }

    /// Start listeners and connect to configured peers.
    pub async fn start(self: &Arc<Self>) {
        let config = self.config.load_full();

        for addr in &config.listen {
            if let Err(e) = self.listen(addr).await {
                tracing::error!("Failed to listen on {}: {}", addr, e);
            }
        }

        // Connect to configured peers in the background. Per-peer DNS resolution (see Links::add_peer) has no timeout of its own,
        // so doing it here synchronously stacks one resolver latency per domain-name peer and delays this function
        // returning -- which in turn delays the Type=notify readiness signal sent by run_node(). Spawning keeps the node
        // from being held up on startup while a peer resolves.
        let core = self.clone();
        tokio::spawn(async move {
            for uri in &config.peers {
                if core.cancel.is_cancelled() {
                    break;
                }
                if let Err(e) = core.add_peer(uri).await {
                    tracing::error!("Failed to add peer {}: {}", uri, e);
                }
            }
        });
    }

    /// Apply hot-reloadable configuration changes (node_info, allowed_public_keys,
    /// listen, peers, multicast_interfaces).
    pub async fn apply_config(self: &Arc<Self>, old: &Config, new: Config) {
        self.config.store(Arc::new(new.clone()));

        if old.bandwidth != new.bandwidth {
            self.set_bandwidth_limits(&new.bandwidth);
            tracing::info!(
                "Reloaded bandwidth limits (enable={}, total={}Mbps, transit={}Mbps, local={}Mbps)",
                new.bandwidth.enable,
                new.bandwidth.total_mbps,
                new.bandwidth.transit_mbps,
                new.bandwidth.local_mbps
            );
        }

        if old.allowed_public_keys != new.allowed_public_keys {
            let new_allowed: HashSet<[u8; 32]> = new.allowed_keys().into_iter().collect();
            self.allowed_keys.store(Arc::new(new_allowed.clone()));
            self.active_links.disconnect_disallowed_inbound(&new_allowed).await;
            tracing::info!(
                "Reloaded allowed_public_keys ({} key(s))",
                new_allowed.len()
            );
        }

        if old.listen != new.listen {
            let old_set: HashSet<&str> = old.listen.iter().map(|s| s.as_str()).collect();
            let new_set: HashSet<&str> = new.listen.iter().map(|s| s.as_str()).collect();

            for addr in &old.listen {
                if !new_set.contains(addr.as_str()) {
                    if let Err(e) = self.links.lock().await.remove_listener(addr).await {
                        tracing::debug!("Failed to remove listener {}: {}", addr, e);
                    }
                }
            }
            for addr in &new.listen {
                if !old_set.contains(addr.as_str()) {
                    if let Err(e) = self.listen(addr).await {
                        tracing::error!("Failed to listen on {}: {}", addr, e);
                    }
                }
            }
        }

        if old.peers != new.peers {
            let old_set: HashSet<&str> = old.peers.iter().map(|s| s.as_str()).collect();
            let new_set: HashSet<&str> = new.peers.iter().map(|s| s.as_str()).collect();

            for uri in &old.peers {
                if !new_set.contains(uri.as_str()) {
                    if let Err(e) = self.remove_peer(uri).await {
                        tracing::debug!("Failed to remove peer {}: {}", uri, e);
                    } else {
                        tracing::info!("Removed peer {} from config", uri);
                    }
                }
            }
            for uri in &new.peers {
                if !old_set.contains(uri.as_str()) {
                    if let Err(e) = self.add_peer(uri).await {
                        tracing::error!("Failed to add peer {}: {}", uri, e);
                    } else {
                        tracing::info!("Added peer {} from config", uri);
                    }
                }
            }
        }

        if old.multicast_interfaces != new.multicast_interfaces {
            self.close_multicast().await;
            if let Err(e) = self.start_multicast().await {
                tracing::info!("Multicast peer discovery disabled: {}", e);
            }
        }
    }

    /// Start listening on the given address.
    pub async fn listen(&self, addr: &str) -> Result<(), String> {
        let mut links = self.links.lock().await;
        links.listen(addr).await
    }

    /// Add a persistent peer.
    pub async fn add_peer(&self, uri: &str) -> Result<(), String> {
        let mut links = self.links.lock().await;
        links.add_peer(uri).await
    }

    /// Add an auto-managed public peer.
    pub async fn add_auto_peer(&self, uri: &str) -> Result<(), String> {
        let mut links = self.links.lock().await;
        links.add_peer_with_kind(uri, true).await
    }

    /// Remove all auto-managed public peers.
    pub async fn remove_auto_peers(&self) {
        let mut links = self.links.lock().await;
        links.remove_auto_peers().await;
    }

    /// Temporarily pause a peer's reconnect loop (e.g. flapping manual peer).
    pub async fn pause_peer(&self, uri: &str, duration: std::time::Duration) -> Result<(), String> {
        let mut links = self.links.lock().await;
        links.pause_peer(uri, duration).await
    }

    /// Get per-URI peer health telemetry.
    pub async fn get_peer_health_snapshot(
        &self,
    ) -> std::collections::HashMap<String, crate::links::PeerHealth> {
        let links = self.links.lock().await;
        links.get_peer_health_snapshot()
    }

    /// Remove a peer by URI.
    pub async fn remove_peer(&self, uri: &str) -> Result<(), String> {
        let mut links = self.links.lock().await;
        links.remove_peer(uri).await
    }

    /// Wake all sleeping peer reconnect loops so they retry immediately.
    pub async fn retry_peers_now(&self) {
        self.links.lock().await.retry_peers_now();
    }

    /// External nudge to force an immediate router refresh / re-announce.
    /// Used by mobile clients to keep the mesh view of us fresh during long
    /// suspend windows (Android Doze) where in-process timers can't fire.
    pub fn force_router_refresh(&self) {
        self.inner.force_refresh();
    }

    /// Pin or unpin an explicit relay peer for `(src, dest)` (used by PEX shortcuts).
    pub fn set_relay_pin(
        &self,
        src: [u8; 32],
        dest: [u8; 32],
        relay: Option<[u8; 32]>,
        ttl: Option<std::time::Duration>,
    ) {
        self.inner.set_relay_pin(src, dest, relay, ttl);
    }

    /// Register or remove an active multi-hop relay circuit route for `real_dest`.
    pub fn set_active_circuit(&self, real_dest: [u8; 32], route: Option<LocalCircuitRoute>) {
        let mut next = (**self.active_circuits.load()).clone();
        match route {
            Some(r) => {
                next.insert(real_dest, r);
            }
            None => {
                next.remove(&real_dest);
            }
        }
        self.active_circuits.store(Arc::new(next));
    }

    pub fn relay_circuits(&self) -> &Arc<RelayCircuitTable> {
        &self.relay_circuits
    }

    /// Send a PEX protocol packet explicitly through a specific circuit before activating it.
    pub async fn send_pex_via_circuit(
        &self,
        next_hop: [u8; 32],
        cid: u64,
        real_dest: [u8; 32],
        pex_payload: &[u8],
    ) -> Result<(), String> {
        let mut plain = Vec::with_capacity(2 + pex_payload.len());
        plain.push(TYPE_SESSION_PROTO);
        plain.push(crate::proto::TYPE_PROTO_PEX);
        plain.extend_from_slice(pex_payload);
        let chunks = self
            .inner
            .seal_e2e(&real_dest, &plain)
            .map_err(|e| format!("seal_e2e: {}", e))?;
        for e2e in chunks {
            let mut frame = Vec::with_capacity(9 + e2e.len());
            frame.push(TYPE_SESSION_RELAY);
            frame.extend_from_slice(&cid.to_le_bytes());
            frame.extend_from_slice(&e2e);
            self.inner
                .write_to(&frame, &Addr(next_hop))
                .await
                .map_err(|e| format!("write circuit: {}", e))?;
        }
        Ok(())
    }

    pub fn set_active_relay_rtt(&self, peer_key: [u8; 32], rtt_ms: Option<u64>) {
        let mut map = self.active_relay_rtts.lock().unwrap();
        match rtt_ms {
            Some(r) => {
                map.insert(peer_key, r);
            }
            None => {
                map.remove(&peer_key);
            }
        }
    }

    pub fn active_relay_rtt(&self, peer_key: &[u8; 32]) -> Option<u64> {
        self.active_relay_rtts.lock().unwrap().get(peer_key).copied()
    }

    pub(crate) fn set_clear_relay_tx(&self, tx: Option<mpsc::Sender<[u8; 32]>>) {
        *self.clear_relay_tx.lock().unwrap() = tx;
    }

    /// Ask PexManager to clear an active shortcut when a direct P2P link proves faster.
    pub fn clear_relay_shortcut(&self, peer_key: [u8; 32]) {
        self.set_active_relay_rtt(peer_key, None);
        self.set_active_circuit(peer_key, None);
        self.set_relay_pin(self.public_key, peer_key, None, None);
        if let Some(tx) = self.clear_relay_tx.lock().unwrap().clone() {
            let _ = tx.try_send(peer_key);
        }
    }

    pub fn set_bandwidth_limits(&self, bw: &crate::config::BandwidthConfig) {
        self.inner.set_bandwidth_limits(bw.to_ironwood());
    }

    pub(crate) fn set_pex_snapshot(&self, snap: serde_json::Value) {
        self.pex_snapshot.store(Arc::new(snap));
    }

    pub fn get_pex_snapshot(&self) -> serde_json::Value {
        (**self.pex_snapshot.load()).clone()
    }

    /// Update the snapshot of shareable public relays (called by AutoPeersManager).
    pub fn set_public_relays(&self, relays: Vec<PublicRelayInfo>) {
        self.public_relays.store(Arc::new(relays));
    }

    /// Read the current snapshot of shareable public relays.
    pub fn get_public_relays(&self) -> Vec<PublicRelayInfo> {
        (**self.public_relays.load()).clone()
    }

    pub(crate) fn set_update_tx(
        &self,
        tx: Option<mpsc::Sender<oneshot::Sender<Result<crate::auto_update::UpdateReport, String>>>>,
    ) {
        *self.update_tx.lock().unwrap() = tx;
    }

    pub fn update_restart_sender(&self) -> watch::Sender<bool> {
        self.update_restart_tx.clone()
    }

    pub fn subscribe_update_restart(&self) -> watch::Receiver<bool> {
        self.update_restart_tx.subscribe()
    }

    pub async fn trigger_update(&self) -> Result<crate::auto_update::UpdateReport, String> {
        let tx = self.update_tx.lock().unwrap().clone();
        if let Some(tx) = tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            tx.send(reply_tx)
                .await
                .map_err(|_| "auto_update task stopped".to_string())?;
            return reply_rx
                .await
                .map_err(|_| "auto_update reply dropped".to_string())?;
        }

        let cfg = self.config.load().auto_update.clone();
        let rep = crate::auto_update::check_and_apply_once(&cfg, true).await?;
        if rep.updated {
            let rt = self.update_restart_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                let _ = rt.send(true);
            });
        }
        Ok(rep)
    }

    /// Get link-level peer info merged with ironwood RTT/cost (for admin getPeers).
    /// Returns all configured peers (with up=false if disconnected) plus active inbound peers.
    pub async fn get_peers(&self) -> Vec<LinkPeerInfo> {
        let mut peers = self.active_links.get_peers().await;
        // Merge latency/cost from ironwood router
        let iw_peers = self.inner.get_peers().await;
        for p in &mut peers {
            if let Some(iw) = iw_peers.iter().find(|ip| ip.key == p.key) {
                p.latency_ms = iw.latency_ms;
                p.cost = iw.cost;
            }
        }

        // Add configured but currently disconnected peers
        let configured = self.links.lock().await.get_configured_peers().await;
        for (uri, last_error) in configured {
            if !peers.iter().any(|p| p.uri == uri) {
                peers.push(LinkPeerInfo {
                    uri,
                    up: false,
                    inbound: false,
                    ephemeral: false,
                    key: [0u8; 32],
                    priority: 0,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    rx_rate: 0,
                    tx_rate: 0,
                    uptime_secs: 0.0,
                    latency_ms: 0.0,
                    cost: 0,
                    last_error,
                });
            }
        }
        peers.sort_by(|a, b| a.uri.cmp(&b.uri));
        peers
    }

    /// Subscribe to peer connect/disconnect events.
    pub fn subscribe_peer_events(&self) -> tokio::sync::broadcast::Receiver<crate::links::PeerEvent> {
        self.active_links.subscribe()
    }

    /// Get spanning tree entries (from ironwood).
    pub async fn get_tree(&self) -> Vec<ironwood::TreeEntry> {
        self.inner.get_tree().await
    }

    /// Get the number of routing entries.
    pub async fn routing_entries(&self) -> usize {
        self.inner.routing_entries().await
    }

    /// Get our current tree coordinates (path from root).
    pub async fn tree_coordinates(&self) -> Vec<u64> {
        self.inner.tree_coordinates().await
    }

    /// Get all cached paths.
    pub async fn get_paths(&self) -> Vec<ironwood::PathEntry> {
        self.inner.get_paths().await
    }

    /// Get all active encrypted sessions.
    pub async fn get_sessions(&self) -> Vec<ironwood::SessionEntry> {
        self.inner.get_sessions().await
    }

    /// Get a diagnostic snapshot of internal routing state.
    pub async fn get_debug_snapshot(&self) -> ironwood::DebugSnapshot {
        self.inner.get_debug_snapshot().await
    }

    pub fn counters_snapshot(&self) -> CoreCounterSnapshot {
        CoreCounterSnapshot {
            tun_rx_packets: self.counters.tun_rx_packets.load(Ordering::Relaxed),
            tun_rx_zero: self.counters.tun_rx_zero.load(Ordering::Relaxed),
            tun_tx_packets: self.counters.tun_tx_packets.load(Ordering::Relaxed),
            tun_tx_overflow: self.counters.tun_tx_overflow.load(Ordering::Relaxed),
            proto_in: self.counters.proto_in.load(Ordering::Relaxed),
            proto_out: self.counters.proto_out.load(Ordering::Relaxed),
        }
    }

    pub fn diag_counters(&self) -> ironwood::EncryptedDiagSnapshot {
        self.inner.diag_counters()
    }

    pub async fn get_peer_diag(&self) -> Vec<ironwood::PeerDiagInfo> {
        self.inner.get_peer_diag().await
    }

    pub async fn rwc_diag_stats(&self) -> Option<crate::ipv6rwc::RwcDiagStats> {
        let rwc = {
            let slot = self.path_notify_slot.lock().unwrap();
            slot.clone()
        };
        match rwc {
            Some(rwc) => Some(rwc.diag_stats().await),
            None => None,
        }
    }

    /// Count how many on-tree peers' bloom filters cover the given destination key.
    /// Returns (xformed_key_hex, multicast_count).
    pub async fn count_lookup_targets(&self, dest: [u8; 32]) -> ([u8; 32], usize) {
        self.inner.count_lookup_targets(dest).await
    }

    /// Force a path lookup for the given destination, bypassing the rumor throttle.
    /// Returns the number of peers the lookup was sent to.
    pub async fn force_lookup(&self, dest: [u8; 32]) -> usize {
        self.inner.force_lookup(dest).await
    }

    /// Record the name and MTU of the TUN interface. Called once the adapter
    /// exists, since the OS may hand out different values than were requested.
    pub fn set_tun_info(&self, name: &str, mtu: u64) {
        let mut slot = self.tun_info.lock().unwrap();
        *slot = Some((name.to_string(), mtu));
    }

    /// Get TUN adapter status: (enabled, name, mtu). Without a TUN — disabled
    /// via `if_name = "none"`, or built without the `tun` feature — the name
    /// is empty, the MTU is 0 and `enabled` is false.
    pub fn get_tun_status(&self) -> (bool, String, u64) {
        match self.tun_info.lock().unwrap().clone() {
            Some((name, mtu)) => (true, name, mtu),
            None => (false, String::new(), 0),
        }
    }

    /// Set the multicast module reference (called after construction).
    pub async fn set_multicast(&self, m: Arc<Multicast>) {
        let mut slot = self.multicast.lock().await;
        *slot = Some(m);
    }

    /// Start multicast peer discovery using the current config.
    ///
    /// If external interfaces have been provided via `update_network_interfaces()`,
    /// they will be used instead of `getifaddrs()` (needed on Android).
    pub async fn start_multicast(self: &Arc<Self>) -> Result<(), String> {
        let config = self.config.load().multicast_interfaces.clone();
        if config.is_empty() {
            return Err("no multicast interfaces configured".to_string());
        }

        // If external interfaces have been set, pass the receiver to Multicast
        let external_rx = if !self.external_ifaces_rx.borrow().is_empty() {
            Some(self.external_ifaces_rx.clone())
        } else {
            None
        };

        let m = Multicast::new(self.clone(), config, external_rx).await?;
        let m = Arc::new(m);
        tracing::info!("Multicast peer discovery started");
        self.set_multicast(m).await;
        Ok(())
    }

    /// Provide network interface info from an external source (e.g. Android ConnectivityManager).
    ///
    /// When set, multicast discovery uses these interfaces instead of `getifaddrs()`.
    /// Call with an empty vec to clear external interfaces.
    pub fn update_network_interfaces(&self, ifaces: Vec<NetworkInterface>) {
        let _ = self.external_ifaces_tx.send(ifaces);
    }

    /// Stop multicast peer discovery (if running) and wait for its tasks to finish.
    pub async fn close_multicast(&self) {
        let m = {
            let mut slot = self.multicast.lock().await;
            slot.take()
        };
        if let Some(m) = m {
            m.close_wait().await;
        }
    }

    /// Get multicast interface info for admin API.
    pub async fn get_multicast_interfaces(&self) -> Vec<crate::multicast::MulticastInterfaceInfo> {
        let slot = self.multicast.lock().await;
        if let Some(m) = slot.as_ref() {
            m.get_interfaces().await
        } else {
            Vec::new()
        }
    }

    /// Get protocol handler (for admin debug commands).
    pub fn proto_handler(&self) -> &Arc<ProtoHandler> {
        &self.proto_handler
    }

    /// Get peer keys for protocol responses (returns routing peer keys).
    pub async fn get_peer_keys(&self) -> Vec<[u8; 32]> {
        self.inner.get_routing_peer_keys().await
    }

    /// Get tree keys for protocol responses.
    pub async fn get_tree_keys(&self) -> Vec<[u8; 32]> {
        let tree = self.get_tree().await;
        tree.iter().map(|t| t.key).collect()
    }

    /// Background task to renew TLS certificate before expiry.
    /// Checks every 12 hours and renews if certificate expires within 10 days.
    async fn tls_renewal_task(self: Arc<Self>) {
        loop {
            // Check every 12 hours
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(12 * 60 * 60)) => {}
            }

            let expiry = *self.tls_cert_expiry.read().await;
            let now = time::OffsetDateTime::now_utc();
            let days_until_expiry = (expiry - now).whole_days();

            if days_until_expiry <= 10 {
                tracing::info!("TLS certificate expires in {} days, renewing...", days_until_expiry);

                // Generate new certificate
                match tls::generate_self_signed_cert(&self.signing_key) {
                    Ok(material) => {
                        let server_result = tls::create_server_config(
                            material.cert_chain(),
                            material.private_key().unwrap(),
                        );
                        let client_result = tls::create_client_config(
                            material.cert_chain(),
                            material.private_key().unwrap(),
                        );
                        match (server_result, client_result) {
                            (Ok(server_config), Ok(client_config)) => {
                                // Update configs
                                *self.tls_server_config.write().await = server_config;
                                *self.tls_client_config.write().await = client_config;
                                *self.tls_cert_expiry.write().await = material.expiry;

                                tracing::info!("TLS certificate renewed successfully");
                            }
                            (Err(e), _) | (_, Err(e)) => {
                                tracing::error!("Failed to create TLS config during renewal: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!("Failed to generate new TLS certificate: {}", e);
                    }
                }
            }
        }
    }
}
