//! Userspace SOCKS5 proxy (no-auth) and TCP/UDP port forwarding powered by `smoltcp`.
//!
//! Attaches directly to `ReadWriteCloser` (in place of `TunAdapter`), so it works
//! without TUN privileges or root (e.g. on Android alongside another VPN) while
//! preserving full wire compatibility and all Yggdrasil-ng features.

#![cfg(feature = "socks")]

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::SocksConfig;
use crate::ipv6rwc::ReadWriteCloser;

const MAX_RX_QUEUE: usize = 512;
const MAX_TX_QUEUE: usize = 512;
const MAX_TCP_SESSIONS: usize = 256;
const MAX_UDP_SESSIONS: usize = 128;

const TCP_BUF_SIZE: usize = 64 * 1024;
const TCP_IO_CHUNK: usize = 16 * 1024;
const TCP_CHAN_CAP: usize = 16;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_SECS: u64 = 30;
const TCP_IDLE_TIMEOUT_SECS: u64 = 120;

const UDP_META_CAP: usize = 64;
const UDP_BUF_SIZE: usize = 64 * 1024;
const UDP_CHAN_CAP: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

const DEFAULT_POLL_IDLE: Duration = Duration::from_secs(60);
const TX_RETRY_DELAY: Duration = Duration::from_millis(1);

const SOCKS5_VER: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
const SOCKS5_REP_SUCCEEDED: u8 = 0x00;
const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
const SOCKS5_REP_HOST_UNREACHABLE: u8 = 0x04;
const SOCKS5_REP_CONN_REFUSED: u8 = 0x05;
const SOCKS5_REP_CMD_UNSUPPORTED: u8 = 0x07;
const SOCKS5_REP_ATYP_UNSUPPORTED: u8 = 0x08;

/// Validate `[socks]` configuration syntax without binding sockets.
pub fn validate_config(cfg: &SocksConfig) -> Result<(), String> {
    if !cfg.listen.trim().is_empty() {
        cfg.listen
            .trim()
            .parse::<SocketAddr>()
            .map_err(|e| format!("socks.listen invalid address '{}': {}", cfg.listen, e))?;
    }
    for entry in &cfg.local_tcp {
        parse_addr_pair(entry).map_err(|e| format!("socks.local_tcp: {}", e))?;
    }
    for entry in &cfg.local_udp {
        parse_addr_pair(entry).map_err(|e| format!("socks.local_udp: {}", e))?;
    }
    for entry in &cfg.remote_tcp {
        parse_port_target(entry).map_err(|e| format!("socks.remote_tcp: {}", e))?;
    }
    for entry in &cfg.remote_udp {
        parse_port_target(entry).map_err(|e| format!("socks.remote_udp: {}", e))?;
    }
    Ok(())
}

/// Parse `"local_addr=remote_host:port"`.
fn parse_addr_pair(raw: &str) -> Result<(SocketAddr, String), String> {
    let (lhs, rhs) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected 'local_addr=remote_addr', got '{}'", raw))?;
    let local: SocketAddr = lhs
        .trim()
        .parse()
        .map_err(|e| format!("invalid local address '{}': {}", lhs.trim(), e))?;
    let remote = rhs.trim();
    if remote.is_empty() {
        return Err(format!("empty remote address in '{}'", raw));
    }
    // Validate host:port syntax without DNS lookup.
    validate_host_port(remote)?;
    Ok((local, remote.to_string()))
}

/// Parse `"mesh_port=local_addr"`.
fn parse_port_target(raw: &str) -> Result<(u16, SocketAddr), String> {
    let (lhs, rhs) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected 'port=local_addr', got '{}'", raw))?;
    let port: u16 = lhs
        .trim()
        .parse()
        .map_err(|e| format!("invalid port '{}': {}", lhs.trim(), e))?;
    if port == 0 {
        return Err(format!("port must be 1..=65535 in '{}'", raw));
    }
    let target: SocketAddr = rhs
        .trim()
        .parse()
        .map_err(|e| format!("invalid target address '{}': {}", rhs.trim(), e))?;
    Ok((port, target))
}

fn validate_host_port(s: &str) -> Result<(), String> {
    if s.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid remote address '{}' (expected host:port)", s))?;
    if host.trim().is_empty() {
        return Err(format!("missing host in '{}'", s));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid port in '{}': {}", s, e))?;
    if port == 0 {
        return Err(format!("port must be 1..=65535 in '{}'", s));
    }
    Ok(())
}

/// Running userspace SOCKS5 + port-forwarding instance.
pub struct SocksProxy {
    cancel: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

impl SocksProxy {
    /// Start the `smoltcp` userspace stack, SOCKS5 listener, and configured port forwards.
    pub async fn start(
        rwc: Arc<ReadWriteCloser>,
        cfg: &SocksConfig,
        ygg_addr: Ipv6Addr,
        extra_addrs: Vec<(IpAddr, u8)>,
    ) -> Result<Self, String> {
        validate_config(cfg)?;

        let listen_addr: Option<SocketAddr> = if !cfg.listen.trim().is_empty() {
            Some(
                cfg.listen
                    .trim()
                    .parse()
                    .map_err(|e| format!("socks.listen: {}", e))?,
            )
        } else {
            None
        };

        let mut local_tcp = Vec::with_capacity(cfg.local_tcp.len());
        for entry in &cfg.local_tcp {
            local_tcp.push(parse_addr_pair(entry)?);
        }
        let mut local_udp = Vec::with_capacity(cfg.local_udp.len());
        for entry in &cfg.local_udp {
            local_udp.push(parse_addr_pair(entry)?);
        }
        let mut remote_tcp = Vec::with_capacity(cfg.remote_tcp.len());
        for entry in &cfg.remote_tcp {
            remote_tcp.push(parse_port_target(entry)?);
        }
        let mut remote_udp = Vec::with_capacity(cfg.remote_udp.len());
        for entry in &cfg.remote_udp {
            remote_udp.push(parse_port_target(entry)?);
        }

        // Pre-bind all local sockets before spawning tasks so startup errors fail fast.
        let socks_listener = match listen_addr {
            Some(addr) => {
                let l = TcpListener::bind(addr)
                    .await
                    .map_err(|e| format!("socks bind {}: {}", addr, e))?;
                let actual = l.local_addr().map_err(|e| format!("socks local_addr: {}", e))?;
                tracing::info!("SOCKS5 proxy listening on socks5://{} (no-auth)", actual);
                Some((l, actual))
            }
            None => None,
        };

        let mut local_tcp_listeners = Vec::with_capacity(local_tcp.len());
        for (local, remote) in local_tcp {
            let l = TcpListener::bind(local)
                .await
                .map_err(|e| format!("socks local_tcp bind {}: {}", local, e))?;
            tracing::info!("SOCKS local_tcp forwarding {} -> {}", local, remote);
            local_tcp_listeners.push((l, remote));
        }

        let mut local_udp_sockets = Vec::with_capacity(local_udp.len());
        for (local, remote) in local_udp {
            let s = UdpSocket::bind(local)
                .await
                .map_err(|e| format!("socks local_udp bind {}: {}", local, e))?;
            tracing::info!("SOCKS local_udp forwarding {} -> {}", local, remote);
            local_udp_sockets.push((s, remote));
        }

        let cancel = CancellationToken::new();
        let wake = Arc::new(Notify::new());
        let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(MAX_RX_QUEUE);
        let (tx_tx, tx_rx) = mpsc::channel::<Vec<u8>>(MAX_TX_QUEUE);
        let (cmd_tx, cmd_rx) = mpsc::channel::<StackCmd>(128);

        let mtu = (rwc.mtu() as usize).clamp(1280, 65535);
        let mut handles = Vec::new();

        // RWC -> stack RX pump
        {
            let rwc = rwc.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(rwc_rx_loop(rwc, rx_tx, cancel)));
        }

        // stack -> RWC TX pump
        {
            let rwc = rwc.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(rwc_tx_loop(rwc, tx_rx, cancel)));
        }

        // remote_udp tokio relays
        let mut remote_udp_relays = Vec::with_capacity(remote_udp.len());
        for (mesh_port, local_target) in remote_udp {
            let (in_tx, in_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_CHAN_CAP);
            let (out_tx, out_rx) = mpsc::channel::<(IpEndpoint, Vec<u8>)>(UDP_CHAN_CAP);
            tracing::info!("SOCKS remote_udp forwarding mesh:{} -> {}", mesh_port, local_target);
            let cancel_c = cancel.clone();
            let wake_c = wake.clone();
            handles.push(tokio::spawn(remote_udp_relay_loop(
                local_target,
                in_rx,
                out_tx,
                wake_c,
                cancel_c,
            )));
            remote_udp_relays.push((mesh_port, in_tx, out_rx));
        }

        // smoltcp stack actor
        {
            let cancel_c = cancel.clone();
            let wake_c = wake.clone();
            let remote_tcp_c = remote_tcp.clone();
            handles.push(tokio::spawn(stack_loop(
                ygg_addr,
                extra_addrs,
                mtu,
                rx_rx,
                tx_tx,
                cmd_rx,
                wake_c,
                remote_tcp_c,
                remote_udp_relays,
                cancel_c,
            )));
        }

        for (mesh_port, local_target) in &remote_tcp {
            tracing::info!("SOCKS remote_tcp forwarding mesh:{} -> {}", mesh_port, local_target);
        }

        // SOCKS5 listener
        if let Some((listener, actual_addr)) = socks_listener {
            let cmd_tx = cmd_tx.clone();
            let wake = wake.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(socks5_accept_loop(
                listener,
                actual_addr.ip(),
                cmd_tx,
                wake,
                cancel,
            )));
        }

        // local_tcp listeners
        for (listener, remote) in local_tcp_listeners {
            let cmd_tx = cmd_tx.clone();
            let wake = wake.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(local_tcp_loop(
                listener, remote, cmd_tx, wake, cancel,
            )));
        }

        // local_udp forwarders
        for (udp, remote) in local_udp_sockets {
            let cmd_tx = cmd_tx.clone();
            let wake = wake.clone();
            let cancel = cancel.clone();
            handles.push(tokio::spawn(local_udp_loop(
                udp, remote, cmd_tx, wake, cancel,
            )));
        }

        Ok(Self { cancel, handles })
    }

    /// Stop all SOCKS5 listeners, port forwards, and the `smoltcp` stack task.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        for mut h in self.handles {
            if tokio::time::timeout(Duration::from_millis(500), &mut h)
                .await
                .is_err()
            {
                h.abort();
                let _ = h.await;
            }
        }
    }
}

// ── RWC packet pumps ────────────────────────────────────────────────────

async fn rwc_rx_loop(
    rwc: Arc<ReadWriteCloser>,
    rx_tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        let pkt = tokio::select! {
            _ = cancel.cancelled() => break,
            res = rwc.read(&mut buf) => match res {
                Ok(p) => p.to_vec(),
                Err(e) => {
                    tracing::debug!("SOCKS RWC read ended: {}", e);
                    break;
                }
            }
        };
        if rx_tx.send(pkt).await.is_err() {
            break;
        }
    }
}

async fn rwc_tx_loop(
    rwc: Arc<ReadWriteCloser>,
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    cancel: CancellationToken,
) {
    loop {
        let pkt = tokio::select! {
            _ = cancel.cancelled() => break,
            p = tx_rx.recv() => match p {
                Some(p) => p,
                None => break,
            }
        };
        if let Err(e) = rwc.write(&pkt).await {
            tracing::trace!("SOCKS RWC write error: {}", e);
        }
    }
}

// ── smoltcp virtual IP device ───────────────────────────────────────────

struct ChannelDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

struct ChannelRxToken(Vec<u8>);

impl RxToken for ChannelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for ChannelTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = ChannelRxToken where Self: 'a;
    type TxToken<'a> = ChannelTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= MAX_TX_QUEUE {
            return None;
        }
        let pkt = self.rx_queue.pop_front()?;
        Some((ChannelRxToken(pkt), ChannelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TX_QUEUE {
            return None;
        }
        Some(ChannelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(64);
        caps
    }
}

// ── Stack actor commands & state ────────────────────────────────────────

enum StackCmd {
    TcpConnect {
        remote: IpEndpoint,
        from_client_rx: mpsc::Receiver<Vec<u8>>,
        to_client_tx: mpsc::Sender<Vec<u8>>,
        reply: oneshot::Sender<Result<(), u8>>,
    },
    UdpOpen {
        family_v6: bool,
        from_client_rx: mpsc::Receiver<(IpEndpoint, Vec<u8>)>,
        to_client_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
        idle_timeout: Option<Duration>,
        reply: oneshot::Sender<Result<(), u8>>,
    },
}

struct TcpSession {
    handle: SocketHandle,
    from_client_rx: mpsc::Receiver<Vec<u8>>,
    to_client_tx: Option<mpsc::Sender<Vec<u8>>>,
    pending_to_mesh: Vec<u8>,
    pending_off: usize,
    client_eof: bool,
    close_sent: bool,
    connect_reply: Option<oneshot::Sender<Result<(), u8>>>,
    created_at: Instant,
}

struct UdpSession {
    handle: SocketHandle,
    from_client_rx: mpsc::Receiver<(IpEndpoint, Vec<u8>)>,
    to_client_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: Instant,
    idle_timeout: Option<Duration>,
    closed: bool,
}

struct RemoteTcpListener {
    handle: SocketHandle,
    mesh_port: u16,
    local_target: SocketAddr,
}

fn make_tcp_socket() -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEPALIVE_SECS)));
    sock.set_timeout(Some(SmolDuration::from_secs(TCP_IDLE_TIMEOUT_SECS)));
    sock
}

fn make_udp_socket() -> udp::Socket<'static> {
    let rx = udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_META_CAP],
        vec![0u8; UDP_BUF_SIZE],
    );
    let tx = udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_META_CAP],
        vec![0u8; UDP_BUF_SIZE],
    );
    udp::Socket::new(rx, tx)
}

fn alloc_ephemeral_port(next_port: &mut u16, used: &SocketSet<'_>) -> u16 {
    for _ in 0..16384 {
        let p = *next_port;
        *next_port = if *next_port >= 65534 { 49152 } else { *next_port + 1 };
        let in_use = used.iter().any(|(_, s)| match s {
            smoltcp::socket::Socket::Tcp(t) => t.local_endpoint().map_or(false, |ep| ep.port == p),
            smoltcp::socket::Socket::Udp(u) => u.endpoint().port == p,
            _ => false,
        });
        if !in_use {
            return p;
        }
    }
    let p = *next_port;
    *next_port = if *next_port >= 65534 { 49152 } else { *next_port + 1 };
    p
}

#[allow(clippy::too_many_arguments)]
async fn stack_loop(
    ygg_addr: Ipv6Addr,
    extra_addrs: Vec<(IpAddr, u8)>,
    mtu: usize,
    mut rx_rx: mpsc::Receiver<Vec<u8>>,
    tx_tx: mpsc::Sender<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<StackCmd>,
    wake: Arc<Notify>,
    remote_tcp_cfg: Vec<(u16, SocketAddr)>,
    remote_udp_relays: Vec<(
        u16,
        mpsc::Sender<(SocketAddr, Vec<u8>)>,
        mpsc::Receiver<(IpEndpoint, Vec<u8>)>,
    )>,
    cancel: CancellationToken,
) {
    let started = Instant::now();
    let smol_now = || SmolInstant::from_micros(started.elapsed().as_micros() as i64);

    let mut device = ChannelDevice {
        mtu,
        rx_queue: VecDeque::new(),
        tx_queue: VecDeque::new(),
    };

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now());

    let mut local_v4: Option<Ipv4Addr> = None;
    iface.update_ip_addrs(|addrs| {
        if addrs.push(IpCidr::new(IpAddress::Ipv6(ygg_addr), 7)).is_err() {
            tracing::warn!("SOCKS stack: failed to add Yggdrasil IPv6 address");
        }
        for (ip, prefix) in &extra_addrs {
            let smol_ip = match *ip {
                IpAddr::V4(v4) => {
                    if local_v4.is_none() {
                        local_v4 = Some(v4);
                    }
                    IpAddress::Ipv4(v4)
                }
                IpAddr::V6(v6) => IpAddress::Ipv6(v6),
            };
            if addrs.push(IpCidr::new(smol_ip, *prefix)).is_err() {
                tracing::warn!(
                    "SOCKS stack: IP address table full, skipped {}/{}",
                    ip,
                    prefix
                );
            }
        }
    });

    // On Medium::Ip there is no ARP/NDP, so dummy gateways steer all non-on-link
    // destinations (e.g. CKR subnets) straight into `Device::transmit` -> RWC.
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    if local_v4.is_some() {
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1));
    }

    let mut sockets = SocketSet::new(vec![]);
    let mut next_port: u16 = 49152;
    let mut tcp_sessions: Vec<TcpSession> = Vec::new();
    let mut udp_sessions: Vec<UdpSession> = Vec::new();
    let mut remote_listeners: Vec<RemoteTcpListener> = Vec::new();

    for (mesh_port, local_target) in remote_tcp_cfg {
        let mut sock = make_tcp_socket();
        if let Err(e) = sock.listen(mesh_port) {
            tracing::error!("SOCKS remote_tcp listen {} failed: {:?}", mesh_port, e);
            continue;
        }
        let handle = sockets.add(sock);
        remote_listeners.push(RemoteTcpListener {
            handle,
            mesh_port,
            local_target,
        });
    }

    for (mesh_port, to_client_tx, from_client_rx) in remote_udp_relays {
        let mut sock = make_udp_socket();
        if let Err(e) = sock.bind(mesh_port) {
            tracing::error!("SOCKS remote_udp bind {} failed: {:?}", mesh_port, e);
            continue;
        }
        let handle = sockets.add(sock);
        udp_sessions.push(UdpSession {
            handle,
            from_client_rx,
            to_client_tx,
            last_active: Instant::now(),
            idle_timeout: None,
            closed: false,
        });
    }

    let mut recv_buf = vec![0u8; TCP_IO_CHUNK];
    let mut udp_buf = vec![0u8; 65535];

    loop {
        // 1. Drain inbound packets from RWC into smoltcp device queue.
        while device.rx_queue.len() < MAX_RX_QUEUE {
            match rx_rx.try_recv() {
                Ok(pkt) => device.rx_queue.push_back(pkt),
                Err(_) => break,
            }
        }

        // 2. Drain pending commands.
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                StackCmd::TcpConnect {
                    remote,
                    from_client_rx,
                    to_client_tx,
                    reply,
                } => {
                    if tcp_sessions.len() >= MAX_TCP_SESSIONS {
                        let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                        continue;
                    }
                    let local_ip = match remote.addr {
                        IpAddress::Ipv6(_) => IpAddress::Ipv6(ygg_addr),
                        IpAddress::Ipv4(_) => match local_v4 {
                            Some(v4) => IpAddress::Ipv4(v4),
                            None => {
                                let _ = reply.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                                continue;
                            }
                        },
                    };
                    let port = alloc_ephemeral_port(&mut next_port, &sockets);
                    let mut sock = make_tcp_socket();
                    if let Err(e) = sock.connect(iface.context(), remote, (local_ip, port)) {
                        tracing::debug!("SOCKS tcp connect {} failed: {:?}", remote, e);
                        let _ = reply.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                        continue;
                    }
                    let handle = sockets.add(sock);
                    tcp_sessions.push(TcpSession {
                        handle,
                        from_client_rx,
                        to_client_tx: Some(to_client_tx),
                        pending_to_mesh: Vec::new(),
                        pending_off: 0,
                        client_eof: false,
                        close_sent: false,
                        connect_reply: Some(reply),
                        created_at: Instant::now(),
                    });
                }
                StackCmd::UdpOpen {
                    family_v6,
                    from_client_rx,
                    to_client_tx,
                    idle_timeout,
                    reply,
                } => {
                    if udp_sessions.len() >= MAX_UDP_SESSIONS {
                        let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                        continue;
                    }
                    let bind_ip = if family_v6 {
                        IpAddress::Ipv6(ygg_addr)
                    } else {
                        match local_v4 {
                            Some(v4) => IpAddress::Ipv4(v4),
                            None => {
                                let _ = reply.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                                continue;
                            }
                        }
                    };
                    let port = alloc_ephemeral_port(&mut next_port, &sockets);
                    let mut sock = make_udp_socket();
                    if let Err(e) = sock.bind(IpListenEndpoint {
                        addr: Some(bind_ip),
                        port,
                    }) {
                        tracing::debug!("SOCKS udp bind {} failed: {:?}", port, e);
                        let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                        continue;
                    }
                    let handle = sockets.add(sock);
                    udp_sessions.push(UdpSession {
                        handle,
                        from_client_rx,
                        to_client_tx,
                        last_active: Instant::now(),
                        idle_timeout,
                        closed: false,
                    });
                    let _ = reply.send(Ok(()));
                }
            }
        }

        // 3. Poll smoltcp (first pass processes incoming packets).
        let now = smol_now();
        let _ = iface.poll(now, &mut device, &mut sockets);

        // 4. Promote any accepted remote_tcp listener sockets into active sessions.
        for lst in &mut remote_listeners {
            let active = sockets.get::<tcp::Socket>(lst.handle).is_active();
            if !active {
                continue;
            }
            let accepted_handle = lst.handle;
            let mut replacement = make_tcp_socket();
            if let Err(e) = replacement.listen(lst.mesh_port) {
                tracing::error!(
                    "SOCKS remote_tcp re-listen {} failed: {:?}",
                    lst.mesh_port,
                    e
                );
            }
            lst.handle = sockets.add(replacement);

            if tcp_sessions.len() >= MAX_TCP_SESSIONS {
                sockets.get_mut::<tcp::Socket>(accepted_handle).abort();
                sockets.remove(accepted_handle);
                continue;
            }

            let (from_client_tx, from_client_rx) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let (to_client_tx, to_client_rx) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let target = lst.local_target;
            let wake_c = wake.clone();
            tokio::spawn(async move {
                match TcpStream::connect(target).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        bridge_tcp_stream(stream, from_client_tx, to_client_rx, wake_c).await;
                    }
                    Err(e) => {
                        tracing::debug!("SOCKS remote_tcp connect {} failed: {}", target, e);
                        wake_c.notify_one();
                    }
                }
            });

            tcp_sessions.push(TcpSession {
                handle: accepted_handle,
                from_client_rx,
                to_client_tx: Some(to_client_tx),
                pending_to_mesh: Vec::new(),
                pending_off: 0,
                client_eof: false,
                close_sent: false,
                connect_reply: None,
                created_at: Instant::now(),
            });
        }

        // 5. Pump TCP sessions.
        let mut need_repoll = false;
        let mut idx = 0;
        while idx < tcp_sessions.len() {
            let mut remove = false;
            {
                let sess = &mut tcp_sessions[idx];
                let sock = sockets.get_mut::<tcp::Socket>(sess.handle);

                if sess.connect_reply.is_some() {
                    if sock.may_send() {
                        if let Some(tx) = sess.connect_reply.take() {
                            let _ = tx.send(Ok(()));
                        }
                    } else if sock.state() == tcp::State::Closed {
                        if let Some(tx) = sess.connect_reply.take() {
                            let _ = tx.send(Err(SOCKS5_REP_CONN_REFUSED));
                        }
                        remove = true;
                    } else if sess.created_at.elapsed() >= TCP_CONNECT_TIMEOUT {
                        if let Some(tx) = sess.connect_reply.take() {
                            let _ = tx.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                        }
                        sock.abort();
                        remove = true;
                    }
                }

                if !remove {
                    // client -> mesh
                    if sess.pending_off >= sess.pending_to_mesh.len() {
                        sess.pending_to_mesh.clear();
                        sess.pending_off = 0;
                    }
                    while sock.can_send() {
                        if sess.pending_off < sess.pending_to_mesh.len() {
                            match sock.send_slice(&sess.pending_to_mesh[sess.pending_off..]) {
                                Ok(n) if n > 0 => {
                                    sess.pending_off += n;
                                    need_repoll = true;
                                    if sess.pending_off >= sess.pending_to_mesh.len() {
                                        sess.pending_to_mesh.clear();
                                        sess.pending_off = 0;
                                    }
                                }
                                _ => break,
                            }
                        } else if !sess.client_eof {
                            match sess.from_client_rx.try_recv() {
                                Ok(chunk) => {
                                    sess.pending_to_mesh = chunk;
                                    sess.pending_off = 0;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    sess.client_eof = true;
                                    break;
                                }
                            }
                        } else {
                            break;
                        }
                    }

                    if sess.client_eof
                        && sess.pending_off >= sess.pending_to_mesh.len()
                        && !sess.close_sent
                    {
                        sock.close();
                        sess.close_sent = true;
                        need_repoll = true;
                    }

                    // mesh -> client
                    if let Some(tx) = sess.to_client_tx.as_ref() {
                        while sock.can_recv() && tx.capacity() > 0 {
                            match sock.recv_slice(&mut recv_buf) {
                                Ok(n) if n > 0 => {
                                    if tx.try_send(recv_buf[..n].to_vec()).is_err() {
                                        sock.abort();
                                        sess.to_client_tx = None;
                                        need_repoll = true;
                                        break;
                                    }
                                    need_repoll = true;
                                }
                                _ => break,
                            }
                        }
                    }
                    if !sock.may_recv() && sess.to_client_tx.is_some() {
                        sess.to_client_tx = None;
                    }

                    if sock.state() == tcp::State::Closed && sess.connect_reply.is_none() {
                        sess.to_client_tx = None;
                        remove = true;
                    }
                }
            }

            if remove {
                let sess = tcp_sessions.swap_remove(idx);
                sockets.remove(sess.handle);
            } else {
                idx += 1;
            }
        }

        // 6. Pump UDP sessions.
        let mut uidx = 0;
        while uidx < udp_sessions.len() {
            let mut remove = false;
            {
                let sess = &mut udp_sessions[uidx];
                let sock = sockets.get_mut::<udp::Socket>(sess.handle);

                // client -> mesh
                while sock.can_send() {
                    match sess.from_client_rx.try_recv() {
                        Ok((remote_ep, payload)) => {
                            sess.last_active = Instant::now();
                            if sock.send_slice(&payload, remote_ep).is_ok() {
                                need_repoll = true;
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            sess.closed = true;
                            break;
                        }
                    }
                }

                // mesh -> client
                while sock.can_recv() && sess.to_client_tx.capacity() > 0 {
                    match sock.recv_slice(&mut udp_buf) {
                        Ok((n, meta)) => {
                            sess.last_active = Instant::now();
                            let src = SocketAddr::new(
                                ip_from_smol(meta.endpoint.addr),
                                meta.endpoint.port,
                            );
                            if sess.to_client_tx.try_send((src, udp_buf[..n].to_vec())).is_err() {
                                sess.closed = true;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }

                if sess.closed {
                    remove = true;
                } else if let Some(timeout) = sess.idle_timeout {
                    if sess.last_active.elapsed() >= timeout {
                        remove = true;
                    }
                }
            }

            if remove {
                let sess = udp_sessions.swap_remove(uidx);
                sockets.remove(sess.handle);
            } else {
                uidx += 1;
            }
        }

        // 7. Second poll if we queued outbound data/FINs.
        if need_repoll {
            let _ = iface.poll(smol_now(), &mut device, &mut sockets);
        }

        // 8. Flush smoltcp TX queue to RWC pump without dropping packets.
        while let Some(pkt) = device.tx_queue.front() {
            match tx_tx.try_send(pkt.clone()) {
                Ok(()) => {
                    device.tx_queue.pop_front();
                }
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    device.tx_queue.clear();
                    break;
                }
            }
        }

        // 9. Sleep until next packet, command, wake signal, timer, or shutdown.
        let mut wait = iface
            .poll_delay(smol_now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(DEFAULT_POLL_IDLE);
        if !device.tx_queue.is_empty() {
            wait = wait.min(TX_RETRY_DELAY);
        }
        // Ensure connect/idle timeouts fire even when smoltcp has no internal timer.
        for sess in &tcp_sessions {
            if sess.connect_reply.is_some() {
                let rem = TCP_CONNECT_TIMEOUT.saturating_sub(sess.created_at.elapsed());
                wait = wait.min(rem);
            }
        }
        for sess in &udp_sessions {
            if let Some(timeout) = sess.idle_timeout {
                let rem = timeout.saturating_sub(sess.last_active.elapsed());
                wait = wait.min(rem);
            }
        }
        if wait > DEFAULT_POLL_IDLE {
            wait = DEFAULT_POLL_IDLE;
        }

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = wake.notified() => {}
            pkt = rx_rx.recv() => {
                if let Some(p) = pkt {
                    if device.rx_queue.len() < MAX_RX_QUEUE {
                        device.rx_queue.push_back(p);
                    }
                } else {
                    break;
                }
            }
            cmd = cmd_rx.recv() => {
                if let Some(c) = cmd {
                    // Re-process via a quick local handle on next iteration.
                    let _ = match c {
                        StackCmd::TcpConnect { remote, from_client_rx, to_client_tx, reply } => {
                            if tcp_sessions.len() >= MAX_TCP_SESSIONS {
                                let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                            } else {
                                let local_ip = match remote.addr {
                                    IpAddress::Ipv6(_) => Some(IpAddress::Ipv6(ygg_addr)),
                                    IpAddress::Ipv4(_) => local_v4.map(IpAddress::Ipv4),
                                };
                                match local_ip {
                                    None => {
                                        let _ = reply.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                                    }
                                    Some(lip) => {
                                        let port = alloc_ephemeral_port(&mut next_port, &sockets);
                                        let mut sock = make_tcp_socket();
                                        if sock.connect(iface.context(), remote, (lip, port)).is_ok() {
                                            let handle = sockets.add(sock);
                                            tcp_sessions.push(TcpSession {
                                                handle,
                                                from_client_rx,
                                                to_client_tx: Some(to_client_tx),
                                                pending_to_mesh: Vec::new(),
                                                pending_off: 0,
                                                client_eof: false,
                                                close_sent: false,
                                                connect_reply: Some(reply),
                                                created_at: Instant::now(),
                                            });
                                        } else {
                                            let _ = reply.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                                        }
                                    }
                                }
                            }
                        }
                        StackCmd::UdpOpen { family_v6, from_client_rx, to_client_tx, idle_timeout, reply } => {
                            if udp_sessions.len() >= MAX_UDP_SESSIONS {
                                let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                            } else {
                                let bind_ip = if family_v6 {
                                    Some(IpAddress::Ipv6(ygg_addr))
                                } else {
                                    local_v4.map(IpAddress::Ipv4)
                                };
                                match bind_ip {
                                    None => {
                                        let _ = reply.send(Err(SOCKS5_REP_HOST_UNREACHABLE));
                                    }
                                    Some(bip) => {
                                        let port = alloc_ephemeral_port(&mut next_port, &sockets);
                                        let mut sock = make_udp_socket();
                                        if sock.bind(IpListenEndpoint { addr: Some(bip), port }).is_ok() {
                                            let handle = sockets.add(sock);
                                            udp_sessions.push(UdpSession {
                                                handle,
                                                from_client_rx,
                                                to_client_tx,
                                                last_active: Instant::now(),
                                                idle_timeout,
                                                closed: false,
                                            });
                                            let _ = reply.send(Ok(()));
                                        } else {
                                            let _ = reply.send(Err(SOCKS5_REP_GENERAL_FAILURE));
                                        }
                                    }
                                }
                            }
                        }
                    };
                } else {
                    break;
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

fn ip_from_smol(addr: IpAddress) -> IpAddr {
    match addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}

fn ip_to_smol(addr: IpAddr) -> IpAddress {
    match addr {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

// ── Shared TCP stream bridge ────────────────────────────────────────────

async fn bridge_tcp_stream(
    stream: TcpStream,
    from_client_tx: mpsc::Sender<Vec<u8>>,
    mut to_client_rx: mpsc::Receiver<Vec<u8>>,
    wake: Arc<Notify>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let wake_r = wake.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; TCP_IO_CHUNK];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if from_client_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                    wake_r.notify_one();
                }
            }
        }
        drop(from_client_tx);
        wake_r.notify_one();
    });

    let write_task = tokio::spawn(async move {
        while let Some(chunk) = to_client_rx.recv().await {
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
            wake.notify_one();
        }
        let _ = writer.shutdown().await;
    });

    let _ = tokio::join!(read_task, write_task);
}

// ── SOCKS5 server (RFC 1928, no-auth) ───────────────────────────────────

async fn socks5_accept_loop(
    listener: TcpListener,
    bind_ip: IpAddr,
    cmd_tx: mpsc::Sender<StackCmd>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
) {
    loop {
        let (stream, _peer) = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => match res {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("SOCKS5 accept error: {}", e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let cmd_tx = cmd_tx.clone();
        let wake = wake.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            handle_socks5_client(stream, bind_ip, cmd_tx, wake, cancel).await;
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SocksTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

async fn resolve_target(target: SocksTarget) -> Result<SocketAddr, String> {
    match target {
        SocksTarget::Ip(addr) => Ok(addr),
        SocksTarget::Domain(host, port) => {
            let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| format!("dns {}: {}", host, e))?
                .collect();
            if addrs.is_empty() {
                return Err(format!("dns {}: no addresses", host));
            }
            // Prefer IPv6 (Yggdrasil addresses are IPv6).
            addrs.sort_by_key(|a| !a.is_ipv6());
            Ok(addrs[0])
        }
    }
}

async fn read_socks5_addr<R: AsyncReadExt + Unpin>(
    r: &mut R,
    atyp: u8,
) -> Result<SocksTarget, u8> {
    let target = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await.map_err(|_| SOCKS5_REP_GENERAL_FAILURE)?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            SocksTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await.map_err(|_| SOCKS5_REP_GENERAL_FAILURE)?;
            let ip_bytes: [u8; 16] = buf[..16].try_into().unwrap();
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            SocksTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            r.read_exact(&mut len_buf).await.map_err(|_| SOCKS5_REP_GENERAL_FAILURE)?;
            let len = len_buf[0] as usize;
            let mut buf = vec![0u8; len + 2];
            r.read_exact(&mut buf).await.map_err(|_| SOCKS5_REP_GENERAL_FAILURE)?;
            let host = String::from_utf8(buf[..len].to_vec())
                .map_err(|_| SOCKS5_REP_GENERAL_FAILURE)?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            SocksTarget::Domain(host, port)
        }
        _ => return Err(SOCKS5_REP_ATYP_UNSUPPORTED),
    };
    Ok(target)
}

async fn write_socks5_reply<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    rep: u8,
    bind: SocketAddr,
) -> std::io::Result<()> {
    let mut resp = Vec::with_capacity(22);
    resp.push(SOCKS5_VER);
    resp.push(rep);
    resp.push(0x00);
    encode_socks_addr(&mut resp, bind);
    w.write_all(&resp).await?;
    w.flush().await
}

fn encode_socks_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(SOCKS5_ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn encode_socks5_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG(0)
    encode_socks_addr(&mut out, src);
    out.extend_from_slice(payload);
    out
}

fn decode_socks5_udp_packet(pkt: &[u8]) -> Option<(SocksTarget, &[u8])> {
    if pkt.len() < 7 || pkt[2] != 0x00 {
        return None; // too short or fragmented (FRAG != 0)
    }
    let atyp = pkt[3];
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((SocksTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)), &pkt[10..]))
        }
        SOCKS5_ATYP_IPV6 => {
            if pkt.len() < 22 {
                return None;
            }
            let ip_bytes: [u8; 16] = pkt[4..20].try_into().ok()?;
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((SocksTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)), &pkt[22..]))
        }
        SOCKS5_ATYP_DOMAIN => {
            if pkt.len() < 5 {
                return None;
            }
            let len = pkt[4] as usize;
            let header_end = 5 + len + 2;
            if pkt.len() < header_end {
                return None;
            }
            let host = std::str::from_utf8(&pkt[5..5 + len]).ok()?.to_string();
            let port = u16::from_be_bytes([pkt[5 + len], pkt[5 + len + 1]]);
            Some((SocksTarget::Domain(host, port), &pkt[header_end..]))
        }
        _ => None,
    }
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    bind_ip: IpAddr,
    cmd_tx: mpsc::Sender<StackCmd>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
) {
    let zero_addr = SocketAddr::new(bind_ip, 0);

    // Greeting: [VER, NMETHODS, METHODS...]
    let mut hdr = [0u8; 2];
    if stream.read_exact(&mut hdr).await.is_err() || hdr[0] != SOCKS5_VER {
        return;
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    if stream.read_exact(&mut methods).await.is_err() {
        return;
    }
    if !methods.contains(&SOCKS5_AUTH_NONE) {
        let _ = stream.write_all(&[SOCKS5_VER, SOCKS5_AUTH_NO_ACCEPTABLE]).await;
        return;
    }
    if stream.write_all(&[SOCKS5_VER, SOCKS5_AUTH_NONE]).await.is_err() {
        return;
    }

    // Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut req = [0u8; 4];
    if stream.read_exact(&mut req).await.is_err() || req[0] != SOCKS5_VER || req[2] != 0x00 {
        return;
    }
    let cmd = req[1];
    let target = match read_socks5_addr(&mut stream, req[3]).await {
        Ok(t) => t,
        Err(rep) => {
            let _ = write_socks5_reply(&mut stream, rep, zero_addr).await;
            return;
        }
    };

    match cmd {
        SOCKS5_CMD_CONNECT => {
            let remote = match resolve_target(target).await {
                Ok(a) => IpEndpoint::new(ip_to_smol(a.ip()), a.port()),
                Err(e) => {
                    tracing::debug!("SOCKS5 resolve failed: {}", e);
                    let _ = write_socks5_reply(&mut stream, SOCKS5_REP_HOST_UNREACHABLE, zero_addr).await;
                    return;
                }
            };
            let (from_client_tx, from_client_rx) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let (to_client_tx, to_client_rx) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let (reply_tx, reply_rx) = oneshot::channel();
            if cmd_tx
                .send(StackCmd::TcpConnect {
                    remote,
                    from_client_rx,
                    to_client_tx,
                    reply: reply_tx,
                })
                .await
                .is_err()
            {
                let _ = write_socks5_reply(&mut stream, SOCKS5_REP_GENERAL_FAILURE, zero_addr).await;
                return;
            }
            wake.notify_one();

            match reply_rx.await {
                Ok(Ok(())) => {
                    if write_socks5_reply(&mut stream, SOCKS5_REP_SUCCEEDED, zero_addr)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    bridge_tcp_stream(stream, from_client_tx, to_client_rx, wake).await;
                }
                Ok(Err(rep)) => {
                    let _ = write_socks5_reply(&mut stream, rep, zero_addr).await;
                }
                Err(_) => {
                    let _ = write_socks5_reply(&mut stream, SOCKS5_REP_GENERAL_FAILURE, zero_addr).await;
                }
            }
        }
        SOCKS5_CMD_UDP_ASSOCIATE => {
            let udp_bind = SocketAddr::new(bind_ip, 0);
            let udp = match UdpSocket::bind(udp_bind).await {
                Ok(u) => u,
                Err(e) => {
                    tracing::debug!("SOCKS5 UDP bind failed: {}", e);
                    let _ = write_socks5_reply(&mut stream, SOCKS5_REP_GENERAL_FAILURE, zero_addr).await;
                    return;
                }
            };
            let local_udp_addr = match udp.local_addr() {
                Ok(a) => a,
                Err(_) => {
                    let _ = write_socks5_reply(&mut stream, SOCKS5_REP_GENERAL_FAILURE, zero_addr).await;
                    return;
                }
            };
            if write_socks5_reply(&mut stream, SOCKS5_REP_SUCCEEDED, local_udp_addr)
                .await
                .is_err()
            {
                return;
            }

            // Lazy-open IPv6 / IPv4 smoltcp UDP sockets as client sends datagrams.
            let mut v6_tx: Option<mpsc::Sender<(IpEndpoint, Vec<u8>)>> = None;
            let mut v4_tx: Option<mpsc::Sender<(IpEndpoint, Vec<u8>)>> = None;
            let (in_tx, mut in_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_CHAN_CAP);
            let mut client_udp: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65535];
            let mut ctl_buf = [0u8; 16];

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    r = stream.read(&mut ctl_buf) => {
                        if matches!(r, Ok(0) | Err(_)) {
                            break; // RFC 1928: association dies with control TCP stream.
                        }
                    }
                    msg = in_rx.recv() => {
                        let Some((src, payload)) = msg else { break };
                        if let Some(client_addr) = client_udp {
                            let frame = encode_socks5_udp_packet(src, &payload);
                            let _ = udp.send_to(&frame, client_addr).await;
                        }
                    }
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, from)) = res else { break };
                        if client_udp.is_none() {
                            client_udp = Some(from);
                        } else if client_udp != Some(from) {
                            continue;
                        }
                        let Some((dst_target, payload)) = decode_socks5_udp_packet(&buf[..n]) else {
                            continue;
                        };
                        let Ok(dst_addr) = resolve_target(dst_target).await else {
                            continue;
                        };
                        let ep = IpEndpoint::new(ip_to_smol(dst_addr.ip()), dst_addr.port());
                        let is_v6 = dst_addr.is_ipv6();
                        let slot = if is_v6 { &mut v6_tx } else { &mut v4_tx };
                        if slot.is_none() {
                            let (tx, rx) = mpsc::channel::<(IpEndpoint, Vec<u8>)>(UDP_CHAN_CAP);
                            let (rep_tx, rep_rx) = oneshot::channel();
                            if cmd_tx
                                .send(StackCmd::UdpOpen {
                                    family_v6: is_v6,
                                    from_client_rx: rx,
                                    to_client_tx: in_tx.clone(),
                                    idle_timeout: Some(UDP_IDLE_TIMEOUT),
                                    reply: rep_tx,
                                })
                                .await
                                .is_ok()
                            {
                                wake.notify_one();
                                if matches!(rep_rx.await, Ok(Ok(()))) {
                                    *slot = Some(tx);
                                }
                            }
                        }
                        if let Some(tx) = slot.as_ref() {
                            if tx.try_send((ep, payload.to_vec())).is_ok() {
                                wake.notify_one();
                            }
                        }
                    }
                }
            }
        }
        _ => {
            let _ = write_socks5_reply(&mut stream, SOCKS5_REP_CMD_UNSUPPORTED, zero_addr).await;
        }
    }
}

// ── Port forwarding helpers ─────────────────────────────────────────────

async fn local_tcp_loop(
    listener: TcpListener,
    remote_str: String,
    cmd_tx: mpsc::Sender<StackCmd>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
) {
    loop {
        let (stream, _) = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => match res {
                Ok(r) => r,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let remote_str = remote_str.clone();
        let cmd_tx = cmd_tx.clone();
        let wake = wake.clone();
        tokio::spawn(async move {
            let mut addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&remote_str).await {
                Ok(it) => it.collect(),
                Err(e) => {
                    tracing::debug!("SOCKS local_tcp resolve {} failed: {}", remote_str, e);
                    return;
                }
            };
            if addrs.is_empty() {
                return;
            }
            addrs.sort_by_key(|a| !a.is_ipv6());
            let dst = addrs[0];
            let remote = IpEndpoint::new(ip_to_smol(dst.ip()), dst.port());

            let (from_client_tx, from_client_rx) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let (to_client_tx, to_client_rx) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let (reply_tx, reply_rx) = oneshot::channel();
            if cmd_tx
                .send(StackCmd::TcpConnect {
                    remote,
                    from_client_rx,
                    to_client_tx,
                    reply: reply_tx,
                })
                .await
                .is_err()
            {
                return;
            }
            wake.notify_one();

            if matches!(reply_rx.await, Ok(Ok(()))) {
                bridge_tcp_stream(stream, from_client_tx, to_client_rx, wake).await;
            }
        });
    }
}

async fn local_udp_loop(
    udp: UdpSocket,
    remote_str: String,
    cmd_tx: mpsc::Sender<StackCmd>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
) {
    let udp = Arc::new(udp);
    let mut clients: HashMap<SocketAddr, (mpsc::Sender<(IpEndpoint, Vec<u8>)>, Instant)> =
        HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut gc = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = gc.tick() => {
                clients.retain(|_, (_, last)| last.elapsed() < UDP_IDLE_TIMEOUT);
            }
            res = udp.recv_from(&mut buf) => {
                let Ok((n, client_addr)) = res else { break };
                let payload = buf[..n].to_vec();

                let mut addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&remote_str).await {
                    Ok(it) => it.collect(),
                    Err(_) => continue,
                };
                if addrs.is_empty() {
                    continue;
                }
                addrs.sort_by_key(|a| !a.is_ipv6());
                let dst = addrs[0];
                let ep = IpEndpoint::new(ip_to_smol(dst.ip()), dst.port());

                let entry = clients.entry(client_addr);
                let tx = match entry {
                    std::collections::hash_map::Entry::Occupied(mut e) => {
                        if e.get().0.is_closed() {
                            e.remove();
                            None
                        } else {
                            e.get_mut().1 = Instant::now();
                            Some(e.get().0.clone())
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(_) => None,
                };

                let tx = match tx {
                    Some(t) => t,
                    None => {
                        let (from_tx, from_rx) = mpsc::channel::<(IpEndpoint, Vec<u8>)>(UDP_CHAN_CAP);
                        let (to_tx, mut to_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_CHAN_CAP);
                        let (rep_tx, rep_rx) = oneshot::channel();
                        if cmd_tx
                            .send(StackCmd::UdpOpen {
                                family_v6: dst.is_ipv6(),
                                from_client_rx: from_rx,
                                to_client_tx: to_tx,
                                idle_timeout: Some(UDP_IDLE_TIMEOUT),
                                reply: rep_tx,
                            })
                            .await
                            .is_err()
                        {
                            continue;
                        }
                        wake.notify_one();
                        if !matches!(rep_rx.await, Ok(Ok(()))) {
                            continue;
                        }
                        let udp_c = udp.clone();
                        let cancel_c = cancel.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = cancel_c.cancelled() => break,
                                    msg = to_rx.recv() => match msg {
                                        Some((_, data)) => {
                                            let _ = udp_c.send_to(&data, client_addr).await;
                                        }
                                        None => break,
                                    }
                                }
                            }
                        });
                        clients.insert(client_addr, (from_tx.clone(), Instant::now()));
                        from_tx
                    }
                };

                if tx.try_send((ep, payload)).is_ok() {
                    wake.notify_one();
                }
            }
        }
    }
}

async fn remote_udp_relay_loop(
    local_target: SocketAddr,
    mut in_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    out_tx: mpsc::Sender<(IpEndpoint, Vec<u8>)>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
) {
    let mut peers: HashMap<SocketAddr, (Arc<UdpSocket>, Instant)> = HashMap::new();
    let mut gc = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = gc.tick() => {
                peers.retain(|_, (_, last)| last.elapsed() < UDP_IDLE_TIMEOUT);
            }
            msg = in_rx.recv() => {
                let Some((remote_peer, payload)) = msg else { break };
                let sock = match peers.get_mut(&remote_peer) {
                    Some((s, last)) => {
                        *last = Instant::now();
                        s.clone()
                    }
                    None => {
                        let bind_addr = if local_target.is_ipv6() {
                            "[::]:0"
                        } else {
                            "0.0.0.0:0"
                        };
                        let Ok(s) = UdpSocket::bind(bind_addr).await else { continue };
                        if s.connect(local_target).await.is_err() {
                            continue;
                        }
                        let s = Arc::new(s);
                        let s_r = s.clone();
                        let out_c = out_tx.clone();
                        let wake_c = wake.clone();
                        let cancel_c = cancel.clone();
                        let ep = IpEndpoint::new(ip_to_smol(remote_peer.ip()), remote_peer.port());
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            loop {
                                tokio::select! {
                                    _ = cancel_c.cancelled() => break,
                                    res = tokio::time::timeout(UDP_IDLE_TIMEOUT, s_r.recv(&mut buf)) => {
                                        match res {
                                            Ok(Ok(n)) => {
                                                if out_c.try_send((ep, buf[..n].to_vec())).is_ok() {
                                                    wake_c.notify_one();
                                                }
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                            }
                        });
                        peers.insert(remote_peer, (s.clone(), Instant::now()));
                        s
                    }
                };
                let _ = sock.send(&payload).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_socks_config_accepts_valid_and_rejects_bad() {
        let ok = SocksConfig {
            listen: "127.0.0.1:1080".into(),
            local_tcp: vec!["127.0.0.1:8080=[200::1]:80".into()],
            remote_tcp: vec!["80=127.0.0.1:8080".into()],
            local_udp: vec!["127.0.0.1:5353=[200::1]:53".into()],
            remote_udp: vec!["53=127.0.0.1:5353".into()],
        };
        assert!(validate_config(&ok).is_ok());

        let mut bad = ok.clone();
        bad.listen = "not-an-addr".into();
        assert!(validate_config(&bad).is_err());

        let mut bad2 = ok.clone();
        bad2.remote_tcp = vec!["0=127.0.0.1:8080".into()];
        assert!(validate_config(&bad2).is_err());

        let mut bad3 = ok;
        bad3.local_tcp = vec!["127.0.0.1:8080".into()];
        assert!(validate_config(&bad3).is_err());
    }

    #[test]
    fn udp_packet_codec_roundtrip_v4_v6_and_domain() {
        let v4: SocketAddr = "10.0.0.2:5353".parse().unwrap();
        let pkt = encode_socks5_udp_packet(v4, b"hello");
        let (target, payload) = decode_socks5_udp_packet(&pkt).unwrap();
        assert_eq!(target, SocksTarget::Ip(v4));
        assert_eq!(payload, b"hello");

        let v6: SocketAddr = "[200:abcd::1]:443".parse().unwrap();
        let pkt6 = encode_socks5_udp_packet(v6, b"quic");
        let (target6, payload6) = decode_socks5_udp_packet(&pkt6).unwrap();
        assert_eq!(target6, SocksTarget::Ip(v6));
        assert_eq!(payload6, b"quic");

        // Domain ATYP=0x03
        let mut dom = vec![0x00, 0x00, 0x00, SOCKS5_ATYP_DOMAIN, 7];
        dom.extend_from_slice(b"foo.bar");
        dom.extend_from_slice(&8080u16.to_be_bytes());
        dom.extend_from_slice(b"abc");
        let (dt, dp) = decode_socks5_udp_packet(&dom).unwrap();
        assert_eq!(dt, SocksTarget::Domain("foo.bar".into(), 8080));
        assert_eq!(dp, b"abc");

        // Fragmented packets (FRAG != 0) must be dropped.
        let mut frag = pkt;
        frag[2] = 0x01;
        assert!(decode_socks5_udp_packet(&frag).is_none());
    }

    #[tokio::test]
    async fn socks5_rejects_missing_no_auth_and_unsupported_cmd() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cmd_tx, _cmd_rx) = mpsc::channel(4);
        let wake = Arc::new(Notify::new());
        let cancel = CancellationToken::new();

        let srv = tokio::spawn(socks5_accept_loop(
            listener,
            addr.ip(),
            cmd_tx,
            wake,
            cancel.clone(),
        ));

        // 1. Only offers user/pass auth (0x02) -> server replies 0xFF.
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut r1 = [0u8; 2];
        c1.read_exact(&mut r1).await.unwrap();
        assert_eq!(r1, [0x05, 0xFF]);

        // 2. Offers no-auth, sends unsupported BIND command (0x02) -> reply 0x07.
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut r2 = [0u8; 2];
        c2.read_exact(&mut r2).await.unwrap();
        assert_eq!(r2, [0x05, 0x00]);
        c2.write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut r3 = [0u8; 4];
        c2.read_exact(&mut r3).await.unwrap();
        assert_eq!(r3[1], SOCKS5_REP_CMD_UNSUPPORTED);

        cancel.cancel();
        srv.abort();
    }
}
