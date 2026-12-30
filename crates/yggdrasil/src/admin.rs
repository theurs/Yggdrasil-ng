use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

const LOG_RING_CAPACITY: usize = 500;
const LOG_BROADCAST_CAPACITY: usize = 256;
const DEFAULT_LOG_LINES: usize = 50;

struct LogHubState {
    ring: VecDeque<String>,
    dropped: usize,
}

struct LogHub {
    state: std::sync::Mutex<LogHubState>,
    tx: broadcast::Sender<String>,
}

impl LogHub {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(LOG_BROADCAST_CAPACITY);
        Self {
            state: std::sync::Mutex::new(LogHubState {
                ring: VecDeque::with_capacity(LOG_RING_CAPACITY),
                dropped: 0,
            }),
            tx,
        }
    }

    fn record(&self, line: &str) {
        let line = line.to_string();
        if let Ok(mut st) = self.state.lock() {
            if st.ring.len() >= LOG_RING_CAPACITY {
                st.ring.pop_front();
                st.dropped = st.dropped.saturating_add(1);
            }
            st.ring.push_back(line.clone());
            // Send under the lock so snapshot_and_subscribe never misses or duplicates a line.
            let _ = self.tx.send(line);
        }
    }

    fn snapshot(&self, max_lines: usize) -> Vec<String> {
        self.snapshot_with_dropped(max_lines).0
    }

    fn snapshot_with_dropped(&self, max_lines: usize) -> (Vec<String>, usize) {
        let Ok(st) = self.state.lock() else {
            return (Vec::new(), 0);
        };
        let skip = st.ring.len().saturating_sub(max_lines);
        let lines = st.ring.iter().skip(skip).cloned().collect();
        (lines, st.dropped.saturating_add(skip))
    }

    fn snapshot_and_subscribe(
        &self,
        max_lines: usize,
    ) -> (Vec<String>, broadcast::Receiver<String>) {
        let Ok(st) = self.state.lock() else {
            return (Vec::new(), self.tx.subscribe());
        };
        let skip = st.ring.len().saturating_sub(max_lines);
        let lines = st.ring.iter().skip(skip).cloned().collect();
        let rx = self.tx.subscribe();
        (lines, rx)
    }
}

fn redact_uri_password(uri: &str) -> String {
    let mut out = uri.to_string();
    let mut start = 0;
    while let Some(pos) = out[start..].find("password=") {
        let abs = start + pos;
        let is_param = abs > 0 && matches!(out.as_bytes()[abs - 1], b'?' | b'&');
        if !is_param {
            start = abs + "password=".len();
            continue;
        }
        let val_start = abs + "password=".len();
        let val_end = out[val_start..]
            .find('&')
            .map(|i| val_start + i)
            .unwrap_or(out.len());
        out.replace_range(val_start..val_end, "***");
        start = val_start + 3;
    }
    out
}

fn log_hub() -> &'static LogHub {
    static HUB: OnceLock<LogHub> = OnceLock::new();
    HUB.get_or_init(LogHub::new)
}

/// Append a log line to the in-memory ring buffer exposed via admin `getLogs`.
pub fn record_log_line(line: &str) {
    log_hub().record(line);
}

fn parse_log_lines(args: &serde_json::Value) -> usize {
    match args.get("lines") {
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().unwrap_or(DEFAULT_LOG_LINES as u64) as usize
        }
        Some(serde_json::Value::String(s)) => s.parse::<usize>().unwrap_or(DEFAULT_LOG_LINES),
        _ => DEFAULT_LOG_LINES,
    }
    .clamp(1, LOG_RING_CAPACITY)
}

use crate::address::{addr_for_key, subnet_for_key};
use crate::core::Core;

/// JSON-RPC request format.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AdminRequest {
    pub request: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
    #[serde(default)]
    pub keepalive: bool,
}

/// JSON-RPC response format.
#[derive(Debug, Serialize)]
pub struct AdminResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub request: AdminRequest,
    pub response: serde_json::Value,
}

/// Admin socket for monitoring and controlling the node.
pub struct AdminSocket {
    cancel: CancellationToken,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl AdminSocket {
    /// Start the admin socket on the given address.
    /// Address format: "tcp://host:port"
    pub async fn new(listen_addr: &str, core: Arc<Core>) -> Result<Self, String> {
        if listen_addr.is_empty() || listen_addr == "none" {
            return Ok(Self {
                cancel: CancellationToken::new(),
                handle: None,
            });
        }

        let addr = listen_addr
            .strip_prefix("tcp://")
            .ok_or_else(|| format!("admin listen must start with tcp://, got: {}", listen_addr))?;

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("admin socket bind failed: {}", e))?;

        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("admin local_addr: {}", e))?;
        tracing::info!("Admin socket listening on tcp://{}", actual_addr);

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_clone.cancelled() => break,
                    result = listener.accept() => {
                        match result {
                            Ok((stream, _)) => {
                                let _ = stream.set_nodelay(true);
                                let core = core.clone();
                                tokio::spawn(async move {
                                    handle_admin_conn(stream, core).await;
                                });
                            }
                            Err(e) => {
                                tracing::error!("Admin accept error: {}", e);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            cancel,
            handle: Some(handle),
        })
    }

    /// Stop the admin socket.
    pub fn close(&self) {
        self.cancel.cancel();
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }

    /// Stop the admin socket and wait for its accept task to release the port.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(mut handle) = self.handle.take() {
            if tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

/// Maximum size of a single admin request (matches yggdrasil-go: 1 MB).
const MAX_REQUEST_SIZE: u64 = 1024 * 1024;
/// How long to wait for a complete request (matches yggdrasil-go: 10 seconds).
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

async fn handle_admin_conn(stream: tokio::net::TcpStream, core: Arc<Core>) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    loop {
        let mut buf = Vec::new();
        let read = tokio::time::timeout(
            REQUEST_READ_TIMEOUT,
            (&mut reader).take(MAX_REQUEST_SIZE).read_until(b'\n', &mut buf),
        )
        .await;
        let read_err = match read {
            Ok(Ok(0)) => break,
            Ok(Ok(_)) if !buf.ends_with(b"\n") && buf.len() as u64 >= MAX_REQUEST_SIZE => {
                Some(format!("request exceeds {} bytes", MAX_REQUEST_SIZE))
            }
            Ok(Ok(_)) => None,
            Ok(Err(_)) => break,
            Err(_) => Some("timed out waiting for request".to_string()),
        };

        let parsed = match read_err {
            Some(e) => Err(e),
            None => {
                let line = String::from_utf8_lossy(&buf);
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                serde_json::from_str::<AdminRequest>(line)
                    .map_err(|e| format!("failed to parse request: {}", e))
            }
        };

        let req = match parsed {
            Ok(r) => r,
            Err(e) => {
                let resp = AdminResponse {
                    status: "error".to_string(),
                    error: Some(e),
                    request: AdminRequest {
                        request: String::new(),
                        arguments: serde_json::Value::Null,
                        keepalive: false,
                    },
                    response: serde_json::Value::Null,
                };
                let _ = write_response(&mut writer, &resp).await;
                break;
            }
        };

        let follow_logs = req.request.eq_ignore_ascii_case("getlogs")
            && req
                .arguments
                .get("follow")
                .and_then(|v| v.as_bool()
                    .or_else(|| v.as_str().map(|s| s.eq_ignore_ascii_case("true"))))
                .unwrap_or(false);
        if follow_logs {
            let lines = parse_log_lines(&req.arguments);
            let (initial, mut rx) = log_hub().snapshot_and_subscribe(lines);
            let resp = AdminResponse {
                status: "success".to_string(),
                error: None,
                request: req,
                response: serde_json::json!({ "lines": initial }),
            };
            if write_response(&mut writer, &resp).await.is_err() {
                break;
            }
            let mut client_eof = [0u8; 1];
            loop {
                tokio::select! {
                    r = reader.read(&mut client_eof) => {
                        if matches!(r, Ok(0) | Err(_)) {
                            break;
                        }
                    }
                    r = rx.recv() => {
                        let line = match r {
                            Ok(l) => l,
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                format!("... [skipped {} log line(s)]", n)
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        };
                        let json = serde_json::to_string(&serde_json::json!({ "line": line }))
                            .unwrap_or_default();
                        if writer.write_all(json.as_bytes()).await.is_err()
                            || writer.write_all(b"\n").await.is_err()
                            || writer.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
            break;
        }

        if req.request.eq_ignore_ascii_case("transfersend") {
            handle_transfer_send_conn(req, &core, reader, writer).await;
            break;
        }

        if req.request.eq_ignore_ascii_case("transferreceive") {
            handle_transfer_receive_conn(req, &core, reader, writer).await;
            break;
        }

        let keepalive = req.keepalive;
        let result = handle_request(&req, &core).await;

        let resp = match result {
            Ok(response) => AdminResponse {
                status: "success".to_string(),
                error: None,
                request: req,
                response,
            },
            Err(e) => AdminResponse {
                status: "error".to_string(),
                error: Some(e),
                request: req,
                response: serde_json::Value::Null,
            },
        };

        let _ = write_response(&mut writer, &resp).await;

        if !keepalive {
            break;
        }
    }
}

async fn handle_request(req: &AdminRequest, core: &Arc<Core>) -> Result<serde_json::Value, String> {
    match req.request.to_lowercase().as_str() {
        "list" => Ok(serde_json::json!({
            "list": ["list", "getself", "getpeers", "gettree", "getpaths", "getsessions", "gettun", "getmulticastinterfaces", "getlogs", "addpeer", "removepeer", "update", "getdebug", "dump", "dumplogs", "getlookup", "forcelookup", "getnodeinfo", "debug_remotegetself", "debug_remotegetpeers", "debug_remotegettree", "transferSend", "transferReceive"],
        })),

        "getlogs" => {
            let lines = parse_log_lines(&req.arguments);
            Ok(serde_json::json!({ "lines": log_hub().snapshot(lines) }))
        }

        "getself" => {
            let routing_entries = core.routing_entries().await;
            let coordinates = core.tree_coordinates().await;
            Ok(serde_json::json!({
                "build_name": env!("CARGO_PKG_NAME"),
                "build_version": env!("CARGO_PKG_VERSION"),
                "key": hex::encode(core.public_key()),
                "address": core.address().to_string(),
                "subnet": core.subnet().to_string(),
                "coordinates": coordinates,
                "routing_entries": routing_entries,
            }))
        }

        "getpeers" => {
            let peers = core.get_peers().await;
            let peers_json: Vec<serde_json::Value> = peers
                .iter()
                .map(|p| {
                    let (address, subnet, key) = if p.up {
                        (addr_for_key(&p.key).to_string(), subnet_for_key(&p.key).to_string(), hex::encode(p.key))
                    } else {
                        ("-".to_string(), "-".to_string(), "-".to_string())
                    };
                    serde_json::json!({
                        "uri": p.uri,
                        "up": p.up,
                        "inbound": p.inbound,
                        "key": key,
                        "address": address,
                        "subnet": subnet,
                        "priority": p.priority,
                        "cost": p.cost,
                        "latency": p.latency_ms,
                        "bytes_recvd": p.rx_bytes,
                        "bytes_sent": p.tx_bytes,
                        "rx_rate": p.rx_rate,
                        "tx_rate": p.tx_rate,
                        "uptime": p.uptime_secs,
                        "last_error": p.last_error,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "peers": peers_json }))
        }

        "gettree" => {
            let tree = core.get_tree().await;
            let tree_json: Vec<serde_json::Value> = tree
                .iter()
                .map(|t| {
                    let address = addr_for_key(&t.key);
                    serde_json::json!({
                        "key": hex::encode(t.key),
                        "address": address.to_string(),
                        "parent": hex::encode(t.parent),
                        "sequence": t.sequence,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "tree": tree_json }))
        }

        "addpeer" => {
            let uri = req
                .arguments
                .get("uri")
                .and_then(|v| v.as_str())
                .ok_or("missing 'uri' argument")?;
            core.add_peer(uri)
                .await
                .map_err(|e| format!("addPeer failed: {}", e))?;
            Ok(serde_json::json!({}))
        }

        "removepeer" => {
            let uri = req
                .arguments
                .get("uri")
                .and_then(|v| v.as_str())
                .ok_or("missing 'uri' argument")?;
            core.remove_peer(uri)
                .await
                .map_err(|e| format!("removePeer failed: {}", e))?;
            Ok(serde_json::json!({}))
        }

        "update" => {
            let cfg_path = core.config_path();
            let message = crate::auto_update::run_manual_update(cfg_path.as_deref()).await?;
            Ok(serde_json::json!({ "message": message }))
        }

        "getpaths" => {
            let paths = core.get_paths().await;
            let paths_json: Vec<serde_json::Value> = paths
                .iter()
                .map(|p| {
                    let address = addr_for_key(&p.key);
                    serde_json::json!({
                        "key": hex::encode(p.key),
                        "address": address.to_string(),
                        "path": p.path,
                        "sequence": p.sequence,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "paths": paths_json }))
        }

        "getsessions" => {
            let sessions = core.get_sessions().await;
            let relays = core.get_relay_overrides();
            let sessions_json: Vec<serde_json::Value> = sessions
                .iter()
                .map(|s| session_to_json(s, relays.get(&s.key)))
                .collect();
            Ok(serde_json::json!({ "sessions": sessions_json }))
        }

        "getmulticastinterfaces" => {
            let interfaces = core.get_multicast_interfaces().await;
            let ifaces_json: Vec<serde_json::Value> = interfaces
                .iter()
                .map(|i| serde_json::json!({
                    "name": i.name,
                    "beacon": i.beacon,
                    "listen": i.listen,
                    "port": i.port,
                    "password": i.password,
                }))
                .collect();
            Ok(serde_json::json!({ "multicast_interfaces": ifaces_json }))
        }

        "gettun" => {
            let (enabled, name, mtu) = core.get_tun_status();
            Ok(serde_json::json!({
                "enabled": enabled,
                "name": name,
                "mtu": mtu,
            }))
        }

        "getdebug" => {
            let snap = core.get_debug_snapshot().await;
            let sessions = core.get_sessions().await;
            let peers = core.get_peers().await;

            let peer_latencies: Vec<serde_json::Value> = snap.peer_latencies_ms
                .iter()
                .map(|(key, ms)| {
                    let address = addr_for_key(key);
                    serde_json::json!({
                        "key": hex::encode(key),
                        "address": address.to_string(),
                        "latency_ms": ms,
                    })
                })
                .collect();

            let peers_down: Vec<serde_json::Value> = peers
                .iter()
                .filter(|p| !p.up)
                .map(|p| serde_json::json!({
                    "uri": p.uri,
                    "last_error": p.last_error,
                }))
                .collect();

            let relays = core.get_relay_overrides();
            let sessions_json: Vec<serde_json::Value> = sessions
                .iter()
                .map(|s| session_to_json(s, relays.get(&s.key)))
                .collect();

            let pending_lookups: Vec<serde_json::Value> = snap.pending_lookups
                .iter()
                .map(|p| {
                    let dest_info = p.dest_key.map(|k| {
                        let address = addr_for_key(&k);
                        serde_json::json!({
                            "key": hex::encode(k),
                            "address": address.to_string(),
                        })
                    });
                    serde_json::json!({
                        "dest": dest_info,
                        "xformed_key": hex::encode(p.xformed_key),
                        "age_secs": p.age_secs,
                        "sent": p.sent,
                        "multicast_count": p.multicast_count,
                    })
                })
                .collect();

            Ok(serde_json::json!({
                "tree_node_count": snap.tree_node_count,
                "routing_peer_count": snap.routing_peer_count,
                "tree_root": hex::encode(snap.tree_root),
                "our_coords": snap.our_coords,
                "path_cache_count": snap.path_cache_count,
                "broken_path_count": snap.broken_path_count,
                "pending_lookups": pending_lookups,
                "unresponded_peers": snap.unresponded_peers,
                "delivery_queue_bytes": snap.delivery_queue_bytes,
                "peer_latencies": peer_latencies,
                "peers_down": peers_down,
                "sessions": sessions_json,
            }))
        }

        "dump" => {
            let default_path = {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                format!("/tmp/yggdrasil-dump-{}.json", ts)
            };
            let file_path = req
                .arguments
                .get("file")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&default_path)
                .to_string();
            let sample_ms = match req.arguments.get("sample_ms") {
                Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(1000),
                Some(serde_json::Value::String(s)) => s
                    .parse::<u64>()
                    .map_err(|_| "invalid 'sample_ms' argument")?,
                None => 1000,
                _ => return Err("invalid 'sample_ms' argument".to_string()),
            };
            let bytes = crate::diag::write_dump(core, &file_path, sample_ms).await?;
            Ok(serde_json::json!({ 
                "file": file_path,
                "bytes": bytes,
                "sample_ms": sample_ms.min(10_000),
            }))
        }

        "dumplogs" => {
            let ts_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let routing_entries = core.routing_entries().await;
            let coordinates = core.tree_coordinates().await;
            let (tun_enabled, tun_name, tun_mtu) = core.get_tun_status();
            let snap = core.get_debug_snapshot().await;
            let peers = core.get_peers().await;
            let sessions = core.get_sessions().await;
            let cfg = core.config.load();
            let (logs, logs_dropped) = log_hub().snapshot_with_dropped(LOG_RING_CAPACITY);

            let peers_json: Vec<serde_json::Value> = peers
                .iter()
                .map(|p| {
                    let (address, key) = if p.up {
                        (addr_for_key(&p.key).to_string(), hex::encode(p.key))
                    } else {
                        ("-".to_string(), "-".to_string())
                    };
                    serde_json::json!({
                        "uri": redact_uri_password(&p.uri),
                        "up": p.up,
                        "inbound": p.inbound,
                        "key": key,
                        "address": address,
                        "priority": p.priority,
                        "cost": p.cost,
                        "latency": p.latency_ms,
                        "bytes_recvd": p.rx_bytes,
                        "bytes_sent": p.tx_bytes,
                        "rx_rate": p.rx_rate,
                        "tx_rate": p.tx_rate,
                        "uptime": p.uptime_secs,
                        "last_error": p.last_error,
                    })
                })
                .collect();

            let relays = core.get_relay_overrides();
            let sessions_json: Vec<serde_json::Value> = sessions
                .iter()
                .map(|s| session_to_json(s, relays.get(&s.key)))
                .collect();

            let pending_lookups: Vec<serde_json::Value> = snap
                .pending_lookups
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "dest": p.dest_key.map(|k| addr_for_key(&k).to_string()),
                        "age_secs": p.age_secs,
                        "sent": p.sent,
                        "multicast_count": p.multicast_count,
                    })
                })
                .collect();

            Ok(serde_json::json!({
                "timestamp_unix": ts_unix,
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "self": {
                    "key": hex::encode(core.public_key()),
                    "address": core.address().to_string(),
                    "subnet": core.subnet().to_string(),
                    "coordinates": coordinates,
                    "routing_entries": routing_entries,
                },
                "tun": {
                    "enabled": tun_enabled,
                    "name": tun_name,
                    "mtu": tun_mtu,
                },
                "config": {
                    "if_name": cfg.if_name,
                    "if_mtu": cfg.if_mtu,
                    "auto_peers": cfg.auto_peers,
                    "auto_peers_count": cfg.auto_peers_count,
                    "advertise_public_peer": cfg.advertise_public_peer,
                    "jumper": cfg.jumper,
                    "firewall_enable": cfg.firewall.enable,
                    "node_info_privacy": cfg.node_info_privacy,
                    "auto_update": cfg.auto_update,
                },
                "debug": {
                    "tree_node_count": snap.tree_node_count,
                    "routing_peer_count": snap.routing_peer_count,
                    "tree_root": hex::encode(snap.tree_root),
                    "path_cache_count": snap.path_cache_count,
                    "broken_path_count": snap.broken_path_count,
                    "unresponded_peers": snap.unresponded_peers,
                    "delivery_queue_bytes": snap.delivery_queue_bytes,
                    "pending_lookups": pending_lookups,
                },
                "peers": peers_json,
                "sessions": sessions_json,
                "logs_dropped": logs_dropped,
                "logs": logs,
            }))
        }

        "getlookup" => {
            let key_str = req
                .arguments
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or("missing 'key' argument")?;
            let key_bytes = hex::decode(key_str)
                .map_err(|_| "invalid hex key")?;
            if key_bytes.len() != 32 {
                return Err("key must be 32 bytes".to_string());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);

            let address = addr_for_key(&key);
            let (xformed_key, multicast_count) = core.count_lookup_targets(key).await;

            Ok(serde_json::json!({
                "key": hex::encode(key),
                "address": address.to_string(),
                "xformed_key": hex::encode(xformed_key),
                "multicast_count": multicast_count,
            }))
        }

        "forcelookup" => {
            let key_str = req
                .arguments
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or("missing 'key' argument")?;
            let key_bytes = hex::decode(key_str)
                .map_err(|_| "invalid hex key")?;
            if key_bytes.len() != 32 {
                return Err("key must be 32 bytes".to_string());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);

            let address = addr_for_key(&key);
            let (xformed_key, bloom_targets) = core.count_lookup_targets(key).await;
            let sent_to = core.force_lookup(key).await;

            Ok(serde_json::json!({
                "key": hex::encode(key),
                "address": address.to_string(),
                "xformed_key": hex::encode(xformed_key),
                "bloom_targets": bloom_targets,
                "sent_to": sent_to,
            }))
        }

        "getnodeinfo" => {
            let key_str = req
                .arguments
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            // No key or our own key: answer locally (matches yggdrasil-go).
            let self_key = hex::encode(core.public_key());
            if key_str.is_empty() || key_str.eq_ignore_ascii_case(&self_key) {
                let own: serde_json::Value = serde_json::from_str(&core.node_info_json())
                    .unwrap_or_else(|_| serde_json::json!({}));
                return Ok(serde_json::json!({ self_key: own }));
            }
            let key_bytes = hex::decode(key_str)
                .map_err(|_| "invalid hex key")?;
            if key_bytes.len() != 32 {
                return Err("key must be 32 bytes".to_string());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);

            let response = core.proto_handler().send_nodeinfo_request(key).await
                .map_err(|e| format!("getNodeInfo failed: {}", e))?;

            Ok(serde_json::json!({
                hex::encode(key): response
            }))
        }

        "debug_remotegetself" => {
            let key_str = req
                .arguments
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or("missing 'key' argument")?;
            let key_bytes = hex::decode(key_str)
                .map_err(|_| "invalid hex key")?;
            if key_bytes.len() != 32 {
                return Err("key must be 32 bytes".to_string());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);

            let response = core.proto_handler().send_get_self_request(key).await
                .map_err(|e| format!("debug_remoteGetSelf failed: {}", e))?;

            let address = addr_for_key(&key);
            Ok(serde_json::json!({
                address.to_string(): response
            }))
        }

        "debug_remotegetpeers" => {
            let key_str = req
                .arguments
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or("missing 'key' argument")?;
            let key_bytes = hex::decode(key_str)
                .map_err(|_| "invalid hex key")?;
            if key_bytes.len() != 32 {
                return Err("key must be 32 bytes".to_string());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);

            let peer_keys = core.proto_handler().send_get_peers_request(key).await
                .map_err(|e| format!("debug_remoteGetPeers failed: {}", e))?;

            let keys_json: Vec<String> = peer_keys.iter()
                .map(|k| hex::encode(k))
                .collect();

            let address = addr_for_key(&key);
            Ok(serde_json::json!({
                address.to_string(): {
                    "keys": keys_json
                }
            }))
        }

        "debug_remotegettree" => {
            let key_str = req
                .arguments
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or("missing 'key' argument")?;
            let key_bytes = hex::decode(key_str)
                .map_err(|_| "invalid hex key")?;
            if key_bytes.len() != 32 {
                return Err("key must be 32 bytes".to_string());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes);

            let tree_keys = core.proto_handler().send_get_tree_request(key).await
                .map_err(|e| format!("debug_remoteGetTree failed: {}", e))?;

            let keys_json: Vec<String> = tree_keys.iter()
                .map(|k| hex::encode(k))
                .collect();

            let address = addr_for_key(&key);
            Ok(serde_json::json!({
                address.to_string(): {
                    "keys": keys_json
                }
            }))
        }

        other => Err(format!(
            "unknown action '{}', try 'list' for help",
            other
        )),
    }
}

fn session_to_json(
    s: &ironwood::SessionEntry,
    relay: Option<&crate::core::RelayRouteInfo>,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "key": hex::encode(s.key),
        "address": addr_for_key(&s.key).to_string(),
        "bytes_sent": s.bytes_sent,
        "bytes_recvd": s.bytes_recvd,
        "uptime": s.uptime_seconds,
    });
    if let (Some(r), Some(map)) = (relay, obj.as_object_mut()) {
        map.insert("relay".to_string(), serde_json::json!(hex::encode(r.relay_key)));
        map.insert("relay_role".to_string(), serde_json::json!(r.role));
        if let Some(ms) = r.rtt_ms {
            map.insert("relay_rtt_ms".to_string(), serde_json::json!(ms));
        }
        if let (Some(recv), Some(sent)) = (r.received, r.sent) {
            map.insert(
                "relay_probes".to_string(),
                serde_json::json!(format!("{}/{}", recv, sent)),
            );
        }
    }
    obj
}

async fn resolve_transfer_target(
    target: &str,
    core: &Core,
) -> Result<([u8; 32], std::net::Ipv6Addr), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("missing 'target' argument".to_string());
    }

    if trimmed.len() == 64 {
        if let Ok(bytes) = hex::decode(trimmed) {
            if let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) {
                if !ironwood::is_public_key_valid(&key) {
                    return Err("invalid destination public key".to_string());
                }
                if key == *core.public_key() {
                    return Err("cannot send to self".to_string());
                }
                let ip = std::net::Ipv6Addr::from(addr_for_key(&key).0);
                return Ok((key, ip));
            }
        }
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: std::net::Ipv6Addr = if let Ok(v6) = unbracketed.parse() {
        v6
    } else {
        let resolved = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((unbracketed, 0u16)),
        )
        .await
        .map_err(|_| format!("DNS lookup timed out for '{}'", trimmed))?
        .map_err(|e| format!("failed to resolve '{}': {}", trimmed, e))?;
        resolved
            .filter_map(|sa| match sa.ip() {
                std::net::IpAddr::V6(v6) if crate::address::is_valid_address(&v6.octets()) => {
                    Some(v6)
                }
                _ => None,
            })
            .next()
            .ok_or_else(|| format!("'{}' did not resolve to a Yggdrasil IPv6 address", trimmed))?
    };

    if !crate::address::is_valid_address(&ip.octets()) {
        return Err(format!("{} is not a Yggdrasil IPv6 address (expected 200::/8)", ip));
    }
    if ip.octets() == core.address().0 {
        return Err("cannot send to self".to_string());
    }

    let key = core
        .resolve_key_for_ipv6(ip, Duration::from_secs(6))
        .await
        .ok_or_else(|| format!("could not resolve public key for {} (lookup timed out)", ip))?;
    Ok((key, ip))
}

async fn run_transfer_relay_loop(
    core: &Arc<Core>,
    mut rx: tokio::sync::mpsc::Receiver<(u8, [u8; 32], Vec<u8>)>,
    pinned_peer: Option<[u8; 32]>,
    mut reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
) {
    let write_task = tokio::spawn(async move {
        let mut writer = tokio::io::BufWriter::with_capacity(256 * 1024, writer);
        while let Some((ipc_kind, peer_key, payload)) = rx.recv().await {
            let mut wrote = false;
            if pinned_peer.map_or(true, |pin| peer_key == pin) {
                if let Err(e) = crate::transfer::write_ipc_frame_parts(
                    &mut writer,
                    ipc_kind,
                    &peer_key,
                    &payload,
                )
                .await
                {
                    tracing::debug!("transfer relay write ended: {}", e);
                    break;
                }
                wrote = true;
            }
            // Batch any additional ready frames into one flush/syscall.
            for _ in 0..31 {
                match rx.try_recv() {
                    Ok((k2, pk2, p2)) => {
                        if pinned_peer.map_or(true, |pin| pk2 == pin) {
                            if let Err(e) =
                                crate::transfer::write_ipc_frame_parts(&mut writer, k2, &pk2, &p2)
                                    .await
                            {
                                tracing::debug!("transfer relay write ended: {}", e);
                                return;
                            }
                            wrote = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            if wrote {
                if let Err(e) = writer.flush().await {
                    tracing::debug!("transfer relay flush ended: {}", e);
                    break;
                }
            }
        }
    });

    let core_c = core.clone();
    let read_task = tokio::spawn(async move {
        loop {
            match crate::transfer::read_ipc_frame(&mut reader).await {
                Ok(Some((ipc_kind, frame))) => {
                    if frame.len() < 32 {
                        tracing::debug!("transfer relay short frame ({} bytes)", frame.len());
                        break;
                    }
                    let mut peer_key = [0u8; 32];
                    peer_key.copy_from_slice(&frame[..32]);
                    if let Some(pin) = pinned_peer {
                        if peer_key != pin {
                            continue;
                        }
                    }
                    if !core_c.is_key_allowed(&peer_key) {
                        continue;
                    }
                    let payload = &frame[32..];
                    match ipc_kind {
                        crate::transfer::IPC_FRAME_SIGNAL => {
                            let _ = core_c
                                .proto_handler()
                                .send_transfer_message(peer_key, payload.to_vec())
                                .await;
                        }
                        crate::transfer::IPC_FRAME_DATA => {
                            let _ = core_c.send_transfer_frame(peer_key, payload).await;
                        }
                        _ => {}
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("transfer relay read ended: {}", e);
                    break;
                }
            }
        }
    });

    let mut write_task = write_task;
    let mut read_task = read_task;
    tokio::select! {
        _ = &mut write_task => {
            read_task.abort();
        }
        _ = &mut read_task => {
            write_task.abort();
        }
    }
}

async fn handle_transfer_send_conn(
    req: AdminRequest,
    core: &Arc<Core>,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
) {
    let target = req
        .arguments
        .get("target")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let id = match req.arguments.get("id") {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.parse::<u64>().ok(),
        _ => None,
    };
    let Some(id) = id.filter(|&v| v != 0) else {
        let resp = AdminResponse {
            status: "error".to_string(),
            error: Some("missing or invalid transfer 'id'".to_string()),
            request: req,
            response: serde_json::Value::Null,
        };
        let _ = write_response(&mut writer, &resp).await;
        return;
    };

    let (target_key, target_ip) = match resolve_transfer_target(target, core).await {
        Ok(r) => r,
        Err(e) => {
            let resp = AdminResponse {
                status: "error".to_string(),
                error: Some(e),
                request: req,
                response: serde_json::Value::Null,
            };
            let _ = write_response(&mut writer, &resp).await;
            return;
        }
    };

    let (rx, _guard) = match core.transfer_hub().register_sender(id) {
        Ok(r) => r,
        Err(e) => {
            let resp = AdminResponse {
                status: "error".to_string(),
                error: Some(e),
                request: req,
                response: serde_json::Value::Null,
            };
            let _ = write_response(&mut writer, &resp).await;
            return;
        }
    };

    let resp = AdminResponse {
        status: "success".to_string(),
        error: None,
        request: req,
        response: serde_json::json!({
            "key": hex::encode(target_key),
            "address": target_ip.to_string(),
            "self_address": core.address().to_string(),
        }),
    };
    if write_response(&mut writer, &resp).await.is_err() {
        return;
    }

    run_transfer_relay_loop(core, rx, Some(target_key), reader, writer).await;
}

async fn handle_transfer_receive_conn(
    req: AdminRequest,
    core: &Arc<Core>,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
) {
    let (rx, _guard) = match core.transfer_hub().register_receiver() {
        Ok(r) => r,
        Err(e) => {
            let resp = AdminResponse {
                status: "error".to_string(),
                error: Some(e),
                request: req,
                response: serde_json::Value::Null,
            };
            let _ = write_response(&mut writer, &resp).await;
            return;
        }
    };

    let resp = AdminResponse {
        status: "success".to_string(),
        error: None,
        request: req,
        response: serde_json::json!({
            "self_address": core.address().to_string(),
        }),
    };
    if write_response(&mut writer, &resp).await.is_err() {
        return;
    }

    run_transfer_relay_loop(core, rx, None, reader, writer).await;
}

async fn write_response(writer: &mut tokio::net::tcp::OwnedWriteHalf, resp: &AdminResponse) -> Result<(), std::io::Error> {
    let json = serde_json::to_string(resp).unwrap_or_default();
    writer.write_all(json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_uri_password_masks_only_password() {
        assert_eq!(
            redact_uri_password("tls://host:443?password=secret&key=abcd"),
            "tls://host:443?password=***&key=abcd"
        );
        assert_eq!(
            redact_uri_password("tcp://host:1234?key=abcd&password=s3cr3t"),
            "tcp://host:1234?key=abcd&password=***"
        );
        assert_eq!(
            redact_uri_password("tls://host:443?key=abcd"),
            "tls://host:443?key=abcd"
        );
    }

    #[test]
    fn session_to_json_includes_optional_relay_metadata() {
        let s = ironwood::SessionEntry {
            key: [0x11u8; 32],
            uptime_seconds: 12.5,
            bytes_sent: 100,
            bytes_recvd: 200,
        };
        let plain = session_to_json(&s, None);
        assert!(plain.get("relay").is_none());

        let info = crate::core::RelayRouteInfo {
            relay_key: [0xabu8; 32],
            rtt_ms: Some(134.2),
            received: Some(3),
            sent: Some(3),
            role: "initiator",
        };
        let with_relay = session_to_json(&s, Some(&info));
        assert_eq!(with_relay["relay"], hex::encode([0xabu8; 32]));
        assert_eq!(with_relay["relay_role"], "initiator");
        assert_eq!(with_relay["relay_probes"], "3/3");
        assert!((with_relay["relay_rtt_ms"].as_f64().unwrap() - 134.2).abs() < 0.01);
    }
}
