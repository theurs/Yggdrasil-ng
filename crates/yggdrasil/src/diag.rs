//! Diagnostic dump generator (`dump` admin command).
//!
//! Captures two non-blocking snapshots separated by `sample_ms` and writes JSON
//! with raw state plus per-interval deltas (including Linux `/proc/self/task`
//! per-thread CPU ticks). Safe to call while the daemon is spinning.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ironwood::diag::{IronwoodDiag, PeerDiag};
use serde_json::{json, Value};

use crate::core::Core;

const PACKET_TYPE_NAMES: [&str; 10] = [
    "Dummy",
    "KeepAlive",
    "ProtoSigReq",
    "ProtoSigRes",
    "ProtoAnnounce",
    "ProtoBloomFilter",
    "ProtoPathLookup",
    "ProtoPathNotify",
    "ProtoPathBroken",
    "Traffic",
];

#[derive(Clone, Debug)]
struct ThreadStat {
    tid: u32,
    comm: String,
    state: String,
    utime: u64,
    stime: u64,
    processor: u32,
    wchan: Option<String>,
}

#[derive(Clone, Debug)]
struct ProcSnapshot {
    status: HashMap<String, String>,
    fd_count: Option<usize>,
    proc_utime: u64,
    proc_stime: u64,
    clk_tck: u64,
    threads: Vec<ThreadStat>,
}

struct Snapshot {
    iw: IronwoodDiag,
    recv_chan: (usize, usize),
    core_counters: CoreCountersSnap,
    proto_tx_chan: (usize, usize),
    proto_in_chan: (usize, usize),
    rwc: Option<crate::ipv6rwc::RwcDiag>,
    links: Value,
    alive_tasks: usize,
    workers: usize,
    proc_info: Option<ProcSnapshot>,
}

struct CoreCountersSnap {
    read_empty: u64,
    read_traffic: u64,
    read_proto: u64,
    read_other: u64,
    proto_in_dropped: u64,
    proto_in_handled: u64,
    write_traffic: u64,
}

fn frame_counts_json(arr: &[u64; 10]) -> Value {
    let mut m = serde_json::Map::new();
    for (i, &v) in arr.iter().enumerate() {
        m.insert(PACKET_TYPE_NAMES[i].to_string(), json!(v));
    }
    Value::Object(m)
}

fn frame_counts_delta(a: &[u64; 10], b: &[u64; 10]) -> Value {
    let mut m = serde_json::Map::new();
    for i in 0..10 {
        let d = b[i].saturating_sub(a[i]);
        if d != 0 {
            m.insert(PACKET_TYPE_NAMES[i].to_string(), json!(d));
        }
    }
    Value::Object(m)
}

fn peer_to_json(p: &PeerDiag) -> Value {
    json!({
        "id": p.id,
        "key": hex::encode(&p.key[..8]),
        "port": p.port,
        "prio": p.prio,
        "writer_chan_used": p.writer_chan_used,
        "writer_chan_max": p.writer_chan_max,
        "traffic_queue": {
            "locked": p.traffic_queue.locked,
            "bytes": p.traffic_queue.bytes,
            "packets": p.traffic_queue.packets,
            "flows": p.traffic_queue.flows,
            "active_flows": p.traffic_queue.active_flows,
        },
        "counters": {
            "rx_frames": frame_counts_json(&p.counters.rx_frames),
            "tx_frames": frame_counts_json(&p.counters.tx_frames),
            "rx_bytes": p.counters.rx_bytes,
            "tx_bytes": p.counters.tx_bytes,
            "reader_poll_wakeups": p.counters.reader_poll_wakeups,
            "reader_probes": p.counters.reader_probes,
            "reader_unknown_types": p.counters.reader_unknown_types,
            "reader_decode_errors": p.counters.reader_decode_errors,
            "writer_iters": p.counters.writer_iters,
            "writer_flushes": p.counters.writer_flushes,
            "writer_keepalives_sent": p.counters.writer_keepalives_sent,
            "writer_drain_batches": p.counters.writer_drain_batches,
            "writer_drain_packets": p.counters.writer_drain_packets,
            "writer_cap_renotifies": p.counters.writer_cap_renotifies,
            "writer_keepalive_loop_frames": p.counters.writer_keepalive_loop_frames,
            "writer_keepalive_loop_fail": p.counters.writer_keepalive_loop_fail,
            "last_recv_age_ms": p.counters.last_recv_age_ms,
            "last_write_age_ms": p.counters.last_write_age_ms,
            "probes_sent": p.counters.probes_sent,
            "deadline_armed": p.counters.deadline_armed,
            "keepalive_owed": p.counters.keepalive_owed,
        }
    })
}

fn iw_to_json(iw: &IronwoodDiag) -> Value {
    let g = &iw.global;
    let m = &g.router_msgs;
    let router_snap = iw.router_snapshot.as_ref().map(|s| {
        json!({
            "tree_node_count": s.tree_node_count,
            "routing_peer_count": s.routing_peer_count,
            "tree_root": hex::encode(&s.tree_root[..8]),
            "our_coords": s.our_coords,
            "path_cache_count": s.path_cache_count,
            "broken_path_count": s.broken_path_count,
            "pending_lookups_len": s.pending_lookups.len(),
            "unresponded_peers": s.unresponded_peers,
            "delivery_queue_bytes": s.delivery_queue_bytes,
        })
    });
    let enc = iw.encrypted.as_ref().map(|e| {
        json!({
            "sessions_locked": e.sessions_locked,
            "sessions_len": e.sessions_len,
            "buffers_locked": e.buffers_locked,
            "buffers_len": e.buffers_len,
            "read_packets": e.read_packets,
            "read_bytes": e.read_bytes,
            "write_packets": e.write_packets,
            "write_bytes": e.write_bytes,
            "rx_dummy": e.rx_dummy,
            "rx_init": e.rx_init,
            "rx_ack": e.rx_ack,
            "rx_traffic": e.rx_traffic,
            "rx_unknown": e.rx_unknown,
            "init_decrypt_err": e.init_decrypt_err,
            "ack_decrypt_err": e.ack_decrypt_err,
            "traffic_no_session": e.traffic_no_session,
            "traffic_snapshot_drop": e.traffic_snapshot_drop,
            "traffic_snapshot_send_init": e.traffic_snapshot_send_init,
            "traffic_decrypt_err": e.traffic_decrypt_err,
            "traffic_decrypt_drop": e.traffic_decrypt_drop,
            "ratchets": e.ratchets,
            "out_send_to_inner": e.out_send_to_inner,
            "out_deliver": e.out_deliver,
        })
    });

    json!({
        "uptime_ms": g.uptime_ms,
        "router_chan_used": iw.router_chan_used,
        "router_chan_max": iw.router_chan_max,
        "router_msgs_total": g.router_msgs_total,
        "router_msgs": {
            "add_peer": m.add_peer,
            "remove_peer": m.remove_peer,
            "handle_request": m.handle_request,
            "handle_response": m.handle_response,
            "handle_announce": m.handle_announce,
            "handle_bloom": m.handle_bloom,
            "handle_traffic": m.handle_traffic,
            "send_traffic": m.send_traffic,
            "handle_lookup": m.handle_lookup,
            "handle_notify": m.handle_notify,
            "handle_broken": m.handle_broken,
            "send_lookup": m.send_lookup,
            "force_refresh": m.force_refresh,
            "force_lookup": m.force_lookup,
            "query": m.query,
        },
        "router_maint_runs": g.router_maint_runs,
        "router_maint_idle_ticks": g.router_maint_idle_ticks,
        "router_maint_reschedules": g.router_maint_reschedules,
        "router_maint_actions": g.router_maint_actions,
        "router_wall_jump_refreshes": g.router_wall_jump_refreshes,
        "router_busy_us": g.router_busy_us,
        "router_send_overflow_spawns": g.router_send_overflow_spawns,
        "peer_send_overflow_spawns": g.peer_send_overflow_spawns,
        "delivery_queue": {
            "locked": iw.delivery_queue.queue.locked,
            "bytes": iw.delivery_queue.queue.bytes,
            "packets": iw.delivery_queue.queue.packets,
            "flows": iw.delivery_queue.queue.flows,
            "active_flows": iw.delivery_queue.queue.active_flows,
            "recv_ready": iw.delivery_queue.recv_ready,
        },
        "peers_locked": iw.peers_locked,
        "peers": iw.peers.iter().map(peer_to_json).collect::<Vec<_>>(),
        "router_snapshot_timed_out": iw.router_snapshot_timed_out,
        "router_snapshot": router_snap,
        "encrypted": enc,
    })
}

fn snapshot_to_json(s: &Snapshot) -> Value {
    let rwc = s.rwc.as_ref().map(|r| {
        json!({
            "key_to_info_len": r.key_to_info_len,
            "addr_to_info_len": r.addr_to_info_len,
            "subnet_to_info_len": r.subnet_to_info_len,
            "buffers_locked": r.buffers_locked,
            "addr_buffer_len": r.addr_buffer_len,
            "subnet_buffer_len": r.subnet_buffer_len,
            "rx_packets": r.rx_packets,
            "rx_bytes": r.rx_bytes,
            "rx_dropped_mtu": r.rx_dropped_mtu,
            "tx_packets": r.tx_packets,
            "tx_bytes": r.tx_bytes,
            "update_key_calls": r.update_key_calls,
            "update_key_writes": r.update_key_writes,
            "cleanup_runs": r.cleanup_runs,
        })
    });
    let proc_json = s.proc_info.as_ref().map(|p| {
        json!({
            "status": p.status,
            "fd_count": p.fd_count,
            "proc_utime": p.proc_utime,
            "proc_stime": p.proc_stime,
            "clk_tck": p.clk_tck,
            "threads": p.threads.iter().map(|t| json!({
                "tid": t.tid,
                "comm": t.comm,
                "state": t.state,
                "utime": t.utime,
                "stime": t.stime,
                "cpu": t.processor,
                "wchan": t.wchan,
            })).collect::<Vec<_>>(),
        })
    });
    json!({
        "runtime": {
            "alive_tasks": s.alive_tasks,
            "workers": s.workers,
            "encrypted_recv_chan_used": s.recv_chan.0,
            "encrypted_recv_chan_max": s.recv_chan.1,
            "proto_tx_chan_used": s.proto_tx_chan.0,
            "proto_tx_chan_max": s.proto_tx_chan.1,
            "proto_in_chan_used": s.proto_in_chan.0,
            "proto_in_chan_max": s.proto_in_chan.1,
        },
        "core_counters": {
            "read_empty": s.core_counters.read_empty,
            "read_traffic": s.core_counters.read_traffic,
            "read_proto": s.core_counters.read_proto,
            "read_other": s.core_counters.read_other,
            "proto_in_dropped": s.core_counters.proto_in_dropped,
            "proto_in_handled": s.core_counters.proto_in_handled,
            "write_traffic": s.core_counters.write_traffic,
        },
        "rwc": rwc,
        "links": s.links,
        "ironwood": iw_to_json(&s.iw),
        "proc": proc_json,
    })
}

fn compute_delta(a: &Snapshot, b: &Snapshot, elapsed: Duration) -> Value {
    let elapsed_s = elapsed.as_secs_f64().max(0.001);
    let ga = &a.iw.global;
    let gb = &b.iw.global;
    let ma = &ga.router_msgs;
    let mb = &gb.router_msgs;

    let mut peers_before: HashMap<u64, &PeerDiag> = HashMap::new();
    for p in &a.iw.peers {
        peers_before.insert(p.id, p);
    }
    let mut peer_deltas = Vec::new();
    for pb in &b.iw.peers {
        if let Some(pa) = peers_before.get(&pb.id) {
            let ca = &pa.counters;
            let cb = &pb.counters;
            peer_deltas.push(json!({
                "id": pb.id,
                "key": hex::encode(&pb.key[..8]),
                "rx_frames": frame_counts_delta(&ca.rx_frames, &cb.rx_frames),
                "tx_frames": frame_counts_delta(&ca.tx_frames, &cb.tx_frames),
                "rx_bytes": cb.rx_bytes.saturating_sub(ca.rx_bytes),
                "tx_bytes": cb.tx_bytes.saturating_sub(ca.tx_bytes),
                "reader_poll_wakeups": cb.reader_poll_wakeups.saturating_sub(ca.reader_poll_wakeups),
                "reader_probes": cb.reader_probes.saturating_sub(ca.reader_probes),
                "writer_iters": cb.writer_iters.saturating_sub(ca.writer_iters),
                "writer_flushes": cb.writer_flushes.saturating_sub(ca.writer_flushes),
                "writer_keepalives_sent": cb.writer_keepalives_sent.saturating_sub(ca.writer_keepalives_sent),
                "writer_drain_batches": cb.writer_drain_batches.saturating_sub(ca.writer_drain_batches),
                "writer_drain_packets": cb.writer_drain_packets.saturating_sub(ca.writer_drain_packets),
                "writer_cap_renotifies": cb.writer_cap_renotifies.saturating_sub(ca.writer_cap_renotifies),
                "writer_keepalive_loop_frames": cb.writer_keepalive_loop_frames.saturating_sub(ca.writer_keepalive_loop_frames),
                "writer_keepalive_loop_fail": cb.writer_keepalive_loop_fail.saturating_sub(ca.writer_keepalive_loop_fail),
            }));
        }
    }

    let enc_delta = match (&a.iw.encrypted, &b.iw.encrypted) {
        (Some(ea), Some(eb)) => json!({
            "read_packets": eb.read_packets.saturating_sub(ea.read_packets),
            "read_bytes": eb.read_bytes.saturating_sub(ea.read_bytes),
            "write_packets": eb.write_packets.saturating_sub(ea.write_packets),
            "write_bytes": eb.write_bytes.saturating_sub(ea.write_bytes),
            "rx_init": eb.rx_init.saturating_sub(ea.rx_init),
            "rx_ack": eb.rx_ack.saturating_sub(ea.rx_ack),
            "rx_traffic": eb.rx_traffic.saturating_sub(ea.rx_traffic),
            "init_decrypt_err": eb.init_decrypt_err.saturating_sub(ea.init_decrypt_err),
            "ack_decrypt_err": eb.ack_decrypt_err.saturating_sub(ea.ack_decrypt_err),
            "traffic_no_session": eb.traffic_no_session.saturating_sub(ea.traffic_no_session),
            "traffic_snapshot_drop": eb.traffic_snapshot_drop.saturating_sub(ea.traffic_snapshot_drop),
            "traffic_snapshot_send_init": eb.traffic_snapshot_send_init.saturating_sub(ea.traffic_snapshot_send_init),
            "traffic_decrypt_err": eb.traffic_decrypt_err.saturating_sub(ea.traffic_decrypt_err),
            "ratchets": eb.ratchets.saturating_sub(ea.ratchets),
            "out_send_to_inner": eb.out_send_to_inner.saturating_sub(ea.out_send_to_inner),
            "out_deliver": eb.out_deliver.saturating_sub(ea.out_deliver),
        }),
        _ => Value::Null,
    };

    let rwc_delta = match (&a.rwc, &b.rwc) {
        (Some(ra), Some(rb)) => json!({
            "rx_packets": rb.rx_packets.saturating_sub(ra.rx_packets),
            "rx_bytes": rb.rx_bytes.saturating_sub(ra.rx_bytes),
            "rx_dropped_mtu": rb.rx_dropped_mtu.saturating_sub(ra.rx_dropped_mtu),
            "tx_packets": rb.tx_packets.saturating_sub(ra.tx_packets),
            "tx_bytes": rb.tx_bytes.saturating_sub(ra.tx_bytes),
            "update_key_calls": rb.update_key_calls.saturating_sub(ra.update_key_calls),
            "update_key_writes": rb.update_key_writes.saturating_sub(ra.update_key_writes),
            "cleanup_runs": rb.cleanup_runs.saturating_sub(ra.cleanup_runs),
        }),
        _ => Value::Null,
    };

    let proc_delta = match (&a.proc_info, &b.proc_info) {
        (Some(pa), Some(pb)) => {
            let hz = pb.clk_tck.max(1) as f64;
            let ut = pb.proc_utime.saturating_sub(pa.proc_utime);
            let st = pb.proc_stime.saturating_sub(pa.proc_stime);
            let total_pct = ((ut + st) as f64 / (elapsed_s * hz)) * 100.0;

            let tmap: HashMap<u32, &ThreadStat> = pa.threads.iter().map(|t| (t.tid, t)).collect();
            let mut tdeltas: Vec<(u64, Value)> = Vec::new();
            for tb in &pb.threads {
                let (dut, dst) = match tmap.get(&tb.tid) {
                    Some(ta) => (
                        tb.utime.saturating_sub(ta.utime),
                        tb.stime.saturating_sub(ta.stime),
                    ),
                    None => (tb.utime, tb.stime),
                };
                let tot = dut + dst;
                let pct = (tot as f64 / (elapsed_s * hz)) * 100.0;
                tdeltas.push((
                    tot,
                    json!({
                        "tid": tb.tid,
                        "comm": tb.comm,
                        "state": tb.state,
                        "cpu": tb.processor,
                        "utime_ticks": dut,
                        "stime_ticks": dst,
                        "cpu_pct": (pct * 10.0).round() / 10.0,
                        "wchan": tb.wchan,
                    }),
                ));
            }
            tdeltas.sort_by(|x, y| y.0.cmp(&x.0));
            json!({
                "proc_utime_ticks": ut,
                "proc_stime_ticks": st,
                "proc_cpu_pct": (total_pct * 10.0).round() / 10.0,
                "threads": tdeltas.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            })
        }
        _ => Value::Null,
    };

    json!({
        "elapsed_ms": elapsed.as_millis() as u64,
        "alive_tasks_delta": b.alive_tasks as i64 - a.alive_tasks as i64,
        "core_counters": {
            "read_empty": b.core_counters.read_empty.saturating_sub(a.core_counters.read_empty),
            "read_traffic": b.core_counters.read_traffic.saturating_sub(a.core_counters.read_traffic),
            "read_proto": b.core_counters.read_proto.saturating_sub(a.core_counters.read_proto),
            "read_other": b.core_counters.read_other.saturating_sub(a.core_counters.read_other),
            "proto_in_dropped": b.core_counters.proto_in_dropped.saturating_sub(a.core_counters.proto_in_dropped),
            "proto_in_handled": b.core_counters.proto_in_handled.saturating_sub(a.core_counters.proto_in_handled),
            "write_traffic": b.core_counters.write_traffic.saturating_sub(a.core_counters.write_traffic),
        },
        "router_msgs_total": gb.router_msgs_total.saturating_sub(ga.router_msgs_total),
        "router_msgs": {
            "add_peer": mb.add_peer.saturating_sub(ma.add_peer),
            "remove_peer": mb.remove_peer.saturating_sub(ma.remove_peer),
            "handle_request": mb.handle_request.saturating_sub(ma.handle_request),
            "handle_response": mb.handle_response.saturating_sub(ma.handle_response),
            "handle_announce": mb.handle_announce.saturating_sub(ma.handle_announce),
            "handle_bloom": mb.handle_bloom.saturating_sub(ma.handle_bloom),
            "handle_traffic": mb.handle_traffic.saturating_sub(ma.handle_traffic),
            "send_traffic": mb.send_traffic.saturating_sub(ma.send_traffic),
            "handle_lookup": mb.handle_lookup.saturating_sub(ma.handle_lookup),
            "handle_notify": mb.handle_notify.saturating_sub(ma.handle_notify),
            "handle_broken": mb.handle_broken.saturating_sub(ma.handle_broken),
            "send_lookup": mb.send_lookup.saturating_sub(ma.send_lookup),
            "force_refresh": mb.force_refresh.saturating_sub(ma.force_refresh),
            "force_lookup": mb.force_lookup.saturating_sub(ma.force_lookup),
            "query": mb.query.saturating_sub(ma.query),
        },
        "router_maint_runs": gb.router_maint_runs.saturating_sub(ga.router_maint_runs),
        "router_maint_idle_ticks": gb.router_maint_idle_ticks.saturating_sub(ga.router_maint_idle_ticks),
        "router_maint_reschedules": gb.router_maint_reschedules.saturating_sub(ga.router_maint_reschedules),
        "router_maint_actions": gb.router_maint_actions.saturating_sub(ga.router_maint_actions),
        "router_wall_jump_refreshes": gb.router_wall_jump_refreshes.saturating_sub(ga.router_wall_jump_refreshes),
        "router_busy_us": gb.router_busy_us.saturating_sub(ga.router_busy_us),
        "router_send_overflow_spawns": gb.router_send_overflow_spawns.saturating_sub(ga.router_send_overflow_spawns),
        "peer_send_overflow_spawns": gb.peer_send_overflow_spawns.saturating_sub(ga.peer_send_overflow_spawns),
        "encrypted": enc_delta,
        "rwc": rwc_delta,
        "peers": peer_deltas,
        "proc": proc_delta,
    })
}

async fn take_snapshot(core: &Arc<Core>) -> Snapshot {
    let iw = core.inner.diag_collect(Duration::from_secs(2)).await;
    let recv_chan = core.inner.recv_chan_usage();
    let proto_tx_max = core.proto_tx.max_capacity();
    let proto_tx_chan = (proto_tx_max.saturating_sub(core.proto_tx.capacity()), proto_tx_max);
    let proto_in_max = core.proto_in_tx.max_capacity();
    let proto_in_chan = (proto_in_max.saturating_sub(core.proto_in_tx.capacity()), proto_in_max);
    let rwc = {
        let opt = match core.path_notify_slot.try_lock() {
            Ok(g) => g.clone(),
            Err(_) => None,
        };
        opt.map(|r| r.diag_stats())
    };
    let links = core.active_links.try_diag();
    let metrics = tokio::runtime::Handle::current().metrics();
    let proc_info = collect_proc();

    Snapshot {
        iw,
        recv_chan,
        core_counters: CoreCountersSnap {
            read_empty: core.core_read_empty.load(Ordering::Relaxed),
            read_traffic: core.core_read_traffic.load(Ordering::Relaxed),
            read_proto: core.core_read_proto.load(Ordering::Relaxed),
            read_other: core.core_read_other.load(Ordering::Relaxed),
            proto_in_dropped: core.proto_in_dropped.load(Ordering::Relaxed),
            proto_in_handled: core.proto_in_handled.load(Ordering::Relaxed),
            write_traffic: core.core_write_traffic.load(Ordering::Relaxed),
        },
        proto_tx_chan,
        proto_in_chan,
        rwc,
        links,
        alive_tasks: metrics.num_alive_tasks(),
        workers: metrics.num_workers(),
        proc_info,
    }
}

#[cfg(target_os = "linux")]
fn parse_stat(text: &str) -> Option<(String, u64, u64, u32)> {
    let rparen = text.rfind(')')?;
    let fields: Vec<&str> = text[rparen + 1..].split_whitespace().collect();
    if fields.len() <= 36 {
        return None;
    }
    let state = fields[0].to_string();
    let utime = fields[11].parse::<u64>().ok()?;
    let stime = fields[12].parse::<u64>().ok()?;
    let processor = fields[36].parse::<u32>().unwrap_or(0);
    Some((state, utime, stime, processor))
}

#[cfg(target_os = "linux")]
fn collect_proc() -> Option<ProcSnapshot> {
    use std::fs;

    let mut status = HashMap::new();
    if let Ok(text) = fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                if matches!(
                    k,
                    "State"
                        | "Threads"
                        | "VmSize"
                        | "VmRSS"
                        | "VmData"
                        | "voluntary_ctxt_switches"
                        | "nonvoluntary_ctxt_switches"
                ) {
                    status.insert(k.to_string(), v.trim().to_string());
                }
            }
        }
    }

    let fd_count = fs::read_dir("/proc/self/fd").ok().map(|it| it.count());
    let (proc_utime, proc_stime) = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| parse_stat(&s))
        .map(|(_, u, s, _)| (u, s))
        .unwrap_or((0, 0));

    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let clk_tck = if clk_tck > 0 { clk_tck as u64 } else { 100 };

    let mut threads = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            let tid_str = entry.file_name().to_string_lossy().to_string();
            let Ok(tid) = tid_str.parse::<u32>() else {
                continue;
            };
            let base = entry.path();
            let comm = fs::read_to_string(base.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let Some((state, utime, stime, processor)) = fs::read_to_string(base.join("stat"))
                .ok()
                .and_then(|s| parse_stat(&s))
            else {
                continue;
            };
            let wchan = fs::read_to_string(base.join("wchan"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            threads.push(ThreadStat {
                tid,
                comm,
                state,
                utime,
                stime,
                processor,
                wchan,
            });
        }
    }

    Some(ProcSnapshot {
        status,
        fd_count,
        proc_utime,
        proc_stime,
        clk_tck,
        threads,
    })
}

#[cfg(not(target_os = "linux"))]
fn collect_proc() -> Option<ProcSnapshot> {
    None
}

/// Capture diagnostic dump (with optional delta sampling) and write JSON to `path`.
pub async fn write_dump(core: &Arc<Core>, path: &str, sample_ms: u64) -> Result<usize, String> {
    let sample_ms = sample_ms.min(10_000);
    let ts_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let t0 = Instant::now();
    let s1 = take_snapshot(core).await;

    let doc = if sample_ms > 0 {
        tokio::time::sleep(Duration::from_millis(sample_ms)).await;
        let s2 = take_snapshot(core).await;
        let elapsed = t0.elapsed();
        json!({
            "timestamp_unix": ts_unix,
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "sample_ms_requested": sample_ms,
            "sample_ms_actual": elapsed.as_millis() as u64,
            "delta": compute_delta(&s1, &s2, elapsed),
            "before": snapshot_to_json(&s1),
            "after": snapshot_to_json(&s2),
        })
    } else {
        json!({
            "timestamp_unix": ts_unix,
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "sample_ms_requested": 0,
            "snapshot": snapshot_to_json(&s1),
        })
    };

    let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| format!("serialize dump: {}", e))?;
    let len = bytes.len();
    let out_path = path.to_string();

    tokio::task::spawn_blocking(move || {
        if let Some(parent) = std::path::Path::new(&out_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
            }
        }
        std::fs::write(&out_path, bytes).map_err(|e| format!("write {}: {}", out_path, e))
    })
    .await
    .map_err(|e| format!("dump write task failed: {}", e))??;

    Ok(len)
}