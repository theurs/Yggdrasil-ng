use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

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

    /// Stop the admin socket and wait briefly for the listener task to drop the socket.
    pub async fn close_wait(&mut self) {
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
            "list": ["list", "getself", "getpeers", "gettree", "getpaths", "getsessions", "gettun", "getmulticastinterfaces", "getpex", "addpeer", "removepeer", "update", "getdebug", "getdump", "getlookup", "forcelookup", "getnodeinfo", "debug_remotegetself", "debug_remotegetpeers", "debug_remotegettree"],
        })),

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
            let sessions_json: Vec<serde_json::Value> = sessions
                .iter()
                .map(|s| {
                    let address = addr_for_key(&s.key);
                    serde_json::json!({
                        "key": hex::encode(s.key),
                        "address": address.to_string(),
                        "bytes_sent": s.bytes_sent,
                        "bytes_recvd": s.bytes_recvd,
                        "uptime": s.uptime_seconds,
                    })
                })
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

            let sessions_json: Vec<serde_json::Value> = sessions
                .iter()
                .map(|s| {
                    let address = addr_for_key(&s.key);
                    serde_json::json!({
                        "key": hex::encode(s.key),
                        "address": address.to_string(),
                        "uptime": s.uptime_seconds,
                        "bytes_sent": s.bytes_sent,
                        "bytes_recvd": s.bytes_recvd,
                    })
                })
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

        "getdump" => handle_get_dump(req, core).await,

        "getpex" => Ok(core.get_pex_snapshot()),

        "update" => {
            let rep = core.trigger_update().await?;
            Ok(serde_json::to_value(rep).unwrap_or_default())
        }

        other => Err(format!(
            "unknown action '{}', try 'list' for help",
            other
        )),
    }
}

async fn write_response(writer: &mut tokio::net::tcp::OwnedWriteHalf, resp: &AdminResponse) -> Result<(), std::io::Error> {
    let json = serde_json::to_string(resp).unwrap_or_default();
    writer.write_all(json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Default)]
struct CpuSample {
    process_secs: Option<f64>,
    #[cfg(target_os = "linux")]
    threads: std::collections::HashMap<u32, (String, u64)>,
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_ticks(stat_text: &str) -> Option<u64> {
    let rparen = stat_text.rfind(')')?;
    let after = stat_text.get(rparen + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

#[cfg(target_os = "linux")]
fn sample_cpu() -> CpuSample {
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let process_secs = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| parse_proc_stat_ticks(&s))
        .map(|ticks| ticks as f64 / clk_tck);

    let mut threads = std::collections::HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let path = entry.path();
            let Some(ticks) = std::fs::read_to_string(path.join("stat"))
                .ok()
                .and_then(|s| parse_proc_stat_ticks(&s))
            else {
                continue;
            };
            let name = std::fs::read_to_string(path.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "thread".to_string());
            threads.insert(tid, (name, ticks));
        }
    }
    CpuSample {
        process_secs,
        threads,
    }
}

#[cfg(windows)]
fn sample_cpu() -> CpuSample {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let res = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    let process_secs = if res.is_ok() {
        let to_u64 = |ft: FILETIME| ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
        Some(to_u64(kernel).saturating_add(to_u64(user)) as f64 / 10_000_000.0)
    } else {
        None
    };
    CpuSample { process_secs }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn sample_cpu() -> CpuSample {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let process_secs = if rc == 0 {
        let u = usage.ru_utime.tv_sec as f64 + usage.ru_utime.tv_usec as f64 / 1_000_000.0;
        let s = usage.ru_stime.tv_sec as f64 + usage.ru_stime.tv_usec as f64 / 1_000_000.0;
        Some(u + s)
    } else {
        None
    };
    CpuSample { process_secs }
}

#[cfg(not(any(unix, windows)))]
fn sample_cpu() -> CpuSample {
    CpuSample::default()
}

fn finalize_cpu_sample(s0: CpuSample, s1: CpuSample, elapsed_secs: f64) -> serde_json::Value {
    let process_pct = match (s0.process_secs, s1.process_secs) {
        (Some(a), Some(b)) if b >= a => Some(((b - a) / elapsed_secs) * 100.0),
        _ => None,
    };

    #[cfg(target_os = "linux")]
    let threads_json: Vec<serde_json::Value> = {
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        let mut items: Vec<(u32, String, f64)> = s1
            .threads
            .into_iter()
            .filter_map(|(tid, (name, t1))| {
                let t0 = s0.threads.get(&tid).map(|(_, t)| *t).unwrap_or(t1);
                let pct = ((t1.saturating_sub(t0) as f64 / clk_tck) / elapsed_secs) * 100.0;
                Some((tid, name, pct))
            })
            .collect();
        items.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        items.truncate(16);
        items
            .into_iter()
            .map(|(tid, name, cpu_pct)| {
                serde_json::json!({
                    "tid": tid,
                    "name": name,
                    "cpu_pct": cpu_pct,
                })
            })
            .collect()
    };
    #[cfg(not(target_os = "linux"))]
    let threads_json: Vec<serde_json::Value> = Vec::new();

    serde_json::json!({
        "process_core_pct": process_pct,
        "threads": threads_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_sample_produces_non_negative_report() {
        let s0 = sample_cpu();
        std::thread::sleep(Duration::from_millis(20));
        let s1 = sample_cpu();
        let report = finalize_cpu_sample(s0, s1, 0.02);
        if let Some(pct) = report.get("process_core_pct").and_then(|v| v.as_f64()) {
            assert!(pct >= 0.0);
        }
        assert!(report.get("threads").is_some());
    }
}

async fn handle_get_dump(req: &AdminRequest, core: &Arc<Core>) -> Result<serde_json::Value, String> {
    let sample_ms = req
        .arguments
        .get("seconds")
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
        })
        .map(|s| (s * 1000.0) as u64)
        .unwrap_or(1000)
        .clamp(100, 10_000);

    let t0 = std::time::Instant::now();
    let iw0 = core.diag_counters();
    let cc0 = core.counters_snapshot();
    let pd0 = core.get_peer_diag().await;
    let rwc0 = core.rwc_diag_stats().await.unwrap_or_default();
    let cpu0 = sample_cpu();

    tokio::time::sleep(Duration::from_millis(sample_ms)).await;

    let elapsed_secs = t0.elapsed().as_secs_f64().max(0.001);
    let iw1 = core.diag_counters();
    let cc1 = core.counters_snapshot();
    let pd1 = core.get_peer_diag().await;
    let rwc1 = core.rwc_diag_stats().await.unwrap_or_default();
    let cpu1 = sample_cpu();

    let snap = core.get_debug_snapshot().await;
    let peers = core.get_peers().await;
    let sessions = core.get_sessions().await;

    let rate = |a: u64, b: u64| -> f64 { b.saturating_sub(a) as f64 / elapsed_secs };

    let pd0_map: std::collections::HashMap<[u8; 32], (u64, u64, u64)> = pd0
        .into_iter()
        .map(|p| (p.key, (p.rx_frames, p.tx_frames, p.codel_drops)))
        .collect();
    let pd1_map: std::collections::HashMap<[u8; 32], ironwood::PeerDiagInfo> =
        pd1.into_iter().map(|p| (p.key, p)).collect();

    let mut total_codel_drops_sec = 0.0f64;
    let peers_json: Vec<serde_json::Value> = peers
        .iter()
        .filter(|p| p.up)
        .map(|p| {
            let cur = pd1_map.get(&p.key);
            let prev = pd0_map.get(&p.key);
            let rx_frames_sec = match (prev, cur) {
                (Some((pr, _, _)), Some(c)) => rate(*pr, c.rx_frames),
                _ => 0.0,
            };
            let tx_frames_sec = match (prev, cur) {
                (Some((_, pt, _)), Some(c)) => rate(*pt, c.tx_frames),
                _ => 0.0,
            };
            let codel_sec = match (prev, cur) {
                (Some((_, _, pc)), Some(c)) => rate(*pc, c.codel_drops),
                _ => 0.0,
            };
            total_codel_drops_sec += codel_sec;
            serde_json::json!({
                "uri": p.uri,
                "inbound": p.inbound,
                "latency_ms": p.latency_ms,
                "rx_rate_bytes": p.rx_rate,
                "tx_rate_bytes": p.tx_rate,
                "rx_frames_sec": rx_frames_sec,
                "tx_frames_sec": tx_frames_sec,
                "queue_packets": cur.map(|c| c.queue_packets).unwrap_or(0),
                "queue_bytes": cur.map(|c| c.queue_bytes).unwrap_or(0),
                "codel_drops_sec": codel_sec,
            })
        })
        .collect();

    let rt_metrics = tokio::runtime::Handle::current().metrics();
    let cpu_report = finalize_cpu_sample(cpu0, cpu1, elapsed_secs);

    Ok(serde_json::json!({
        "sample_secs": elapsed_secs,
        "cpu": cpu_report,
        "tokio": {
            "workers": rt_metrics.num_workers(),
            "alive_tasks": rt_metrics.num_alive_tasks(),
            "global_queue_depth": rt_metrics.global_queue_depth(),
        },
        "state": {
            "tree_nodes": snap.tree_node_count,
            "routing_peers": snap.routing_peer_count,
            "path_cache": snap.path_cache_count,
            "broken_paths": snap.broken_path_count,
            "pending_lookups": snap.pending_lookups.len(),
            "unresponded_peers": snap.unresponded_peers,
            "delivery_queue_bytes": snap.delivery_queue_bytes,
            "sessions": sessions.len(),
            "session_buffers": iw1.session.buffer_count,
            "rwc_key_store": rwc1.key_store_len,
            "rwc_addr_buffers": rwc1.addr_buffer_len,
            "rwc_subnet_buffers": rwc1.subnet_buffer_len,
            "fw_conntrack": rwc1.fw_conntrack_len,
        },
        "rates_per_sec": {
            "frames_in": rate(iw0.router.frames_in, iw1.router.frames_in),
            "empty_frames_in": rate(iw0.router.empty_frames_in, iw1.router.empty_frames_in),
            "keepalive_in": rate(iw0.router.keepalive_in, iw1.router.keepalive_in),
            "traffic_in": rate(iw0.router.traffic_in, iw1.router.traffic_in),
            "traffic_out": rate(iw0.router.traffic_out, iw1.router.traffic_out),
            "announce_in": rate(iw0.router.announce_in, iw1.router.announce_in),
            "announce_accepted": rate(iw0.router.announce_accepted, iw1.router.announce_accepted),
            "bloom_in": rate(iw0.router.bloom_in, iw1.router.bloom_in),
            "lookup_in": rate(iw0.router.lookup_in, iw1.router.lookup_in),
            "notify_in": rate(iw0.router.notify_in, iw1.router.notify_in),
            "broken_in": rate(iw0.router.broken_in, iw1.router.broken_in),
            "sig_req_in": rate(iw0.router.sig_req_in, iw1.router.sig_req_in),
            "sig_res_in": rate(iw0.router.sig_res_in, iw1.router.sig_res_in),
            "maint_passes": rate(iw0.router.maint_passes, iw1.router.maint_passes),
            "fix_changes": rate(iw0.router.fix_changes, iw1.router.fix_changes),
            "codel_drops": total_codel_drops_sec,
            "session_init_in": rate(iw0.session.session_init_in, iw1.session.session_init_in),
            "session_ack_in": rate(iw0.session.session_ack_in, iw1.session.session_ack_in),
            "session_traffic_in": rate(iw0.session.session_traffic_in, iw1.session.session_traffic_in),
            "session_init_sent": rate(iw0.session.session_init_sent, iw1.session.session_init_sent),
            "session_decrypt_fail": rate(iw0.session.session_decrypt_fail, iw1.session.session_decrypt_fail),
            "tun_rx_packets": rate(cc0.tun_rx_packets, cc1.tun_rx_packets),
            "tun_rx_zero": rate(cc0.tun_rx_zero, cc1.tun_rx_zero),
            "tun_tx_packets": rate(cc0.tun_tx_packets, cc1.tun_tx_packets),
            "tun_tx_overflow": rate(cc0.tun_tx_overflow, cc1.tun_tx_overflow),
            "fw_checked": rate(rwc0.fw_checked, rwc1.fw_checked),
            "fw_dropped": rate(rwc0.fw_dropped, rwc1.fw_dropped),
            "proto_in": rate(cc0.proto_in, cc1.proto_in),
            "proto_out": rate(cc0.proto_out, cc1.proto_out),
        },
        "peers": peers_json,
    }))
}
