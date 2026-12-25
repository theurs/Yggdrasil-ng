//! Lock-free diagnostic counters and non-blocking snapshots for diagnosing CPU spins.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Instant;

use crate::crypto::PublicKey;
use crate::router::PeerId;
use crate::wire::PeerPort;

#[cfg(target_has_atomic = "64")]
pub use std::sync::atomic::AtomicU64;

/// Fallback `AtomicU64` for 32-bit targets without 64-bit atomics (e.g. `mips`/`mipsel`).
#[cfg(not(target_has_atomic = "64"))]
#[derive(Default)]
pub struct AtomicU64(std::sync::Mutex<u64>);

#[cfg(not(target_has_atomic = "64"))]
impl AtomicU64 {
    #[inline]
    pub const fn new(val: u64) -> Self {
        Self(std::sync::Mutex::new(val))
    }

    #[inline]
    pub fn load(&self, _order: Ordering) -> u64 {
        *self.0.lock().unwrap()
    }

    #[inline]
    pub fn store(&self, val: u64, _order: Ordering) {
        *self.0.lock().unwrap() = val;
    }

    #[inline]
    pub fn fetch_add(&self, val: u64, _order: Ordering) -> u64 {
        let mut guard = self.0.lock().unwrap();
        let prev = *guard;
        *guard = prev.wrapping_add(val);
        prev
    }
}

#[inline]
pub(crate) fn inc(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

#[inline]
fn load(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

#[derive(Default)]
pub(crate) struct RouterMsgCountersRaw {
    pub add_peer: AtomicU64,
    pub remove_peer: AtomicU64,
    pub handle_request: AtomicU64,
    pub handle_response: AtomicU64,
    pub handle_announce: AtomicU64,
    pub handle_bloom: AtomicU64,
    pub handle_traffic: AtomicU64,
    pub send_traffic: AtomicU64,
    pub handle_lookup: AtomicU64,
    pub handle_notify: AtomicU64,
    pub handle_broken: AtomicU64,
    pub send_lookup: AtomicU64,
    pub force_refresh: AtomicU64,
    pub force_lookup: AtomicU64,
    pub query: AtomicU64,
}

#[derive(Clone, Debug, Default)]
pub struct RouterMsgCounters {
    pub add_peer: u64,
    pub remove_peer: u64,
    pub handle_request: u64,
    pub handle_response: u64,
    pub handle_announce: u64,
    pub handle_bloom: u64,
    pub handle_traffic: u64,
    pub send_traffic: u64,
    pub handle_lookup: u64,
    pub handle_notify: u64,
    pub handle_broken: u64,
    pub send_lookup: u64,
    pub force_refresh: u64,
    pub force_lookup: u64,
    pub query: u64,
}

impl RouterMsgCountersRaw {
    fn snapshot(&self) -> RouterMsgCounters {
        RouterMsgCounters {
            add_peer: load(&self.add_peer),
            remove_peer: load(&self.remove_peer),
            handle_request: load(&self.handle_request),
            handle_response: load(&self.handle_response),
            handle_announce: load(&self.handle_announce),
            handle_bloom: load(&self.handle_bloom),
            handle_traffic: load(&self.handle_traffic),
            send_traffic: load(&self.send_traffic),
            handle_lookup: load(&self.handle_lookup),
            handle_notify: load(&self.handle_notify),
            handle_broken: load(&self.handle_broken),
            send_lookup: load(&self.send_lookup),
            force_refresh: load(&self.force_refresh),
            force_lookup: load(&self.force_lookup),
            query: load(&self.query),
        }
    }
}

#[derive(Default)]
pub(crate) struct PeerCounters {
    pub rx_frames: [AtomicU64; 10],
    pub tx_frames: [AtomicU64; 10],
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub reader_poll_wakeups: AtomicU64,
    pub reader_probes: AtomicU64,
    pub reader_unknown_types: AtomicU64,
    pub reader_decode_errors: AtomicU64,
    pub writer_iters: AtomicU64,
    pub writer_flushes: AtomicU64,
    pub writer_keepalives_sent: AtomicU64,
    pub writer_drain_batches: AtomicU64,
    pub writer_drain_packets: AtomicU64,
    pub writer_cap_renotifies: AtomicU64,
    pub writer_keepalive_loop_frames: AtomicU64,
    pub writer_keepalive_loop_fail: AtomicU64,
    pub last_recv_ms: AtomicU64,
    pub last_write_ms: AtomicU64,
    pub probes_sent: AtomicU32,
    pub deadline_armed: AtomicBool,
    pub keepalive_owed: AtomicBool,
}

#[derive(Clone, Debug, Default)]
pub struct PeerCountersSnapshot {
    pub rx_frames: [u64; 10],
    pub tx_frames: [u64; 10],
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub reader_poll_wakeups: u64,
    pub reader_probes: u64,
    pub reader_unknown_types: u64,
    pub reader_decode_errors: u64,
    pub writer_iters: u64,
    pub writer_flushes: u64,
    pub writer_keepalives_sent: u64,
    pub writer_drain_batches: u64,
    pub writer_drain_packets: u64,
    pub writer_cap_renotifies: u64,
    pub writer_keepalive_loop_frames: u64,
    pub writer_keepalive_loop_fail: u64,
    pub last_recv_age_ms: Option<u64>,
    pub last_write_age_ms: Option<u64>,
    pub probes_sent: u32,
    pub deadline_armed: bool,
    pub keepalive_owed: bool,
}

impl PeerCounters {
    pub fn snapshot(&self, now_ms: u64) -> PeerCountersSnapshot {
        let mut rx_frames = [0u64; 10];
        let mut tx_frames = [0u64; 10];
        for i in 0..10 {
            rx_frames[i] = load(&self.rx_frames[i]);
            tx_frames[i] = load(&self.tx_frames[i]);
        }
        let lr = load(&self.last_recv_ms);
        let lw = load(&self.last_write_ms);
        PeerCountersSnapshot {
            rx_frames,
            tx_frames,
            rx_bytes: load(&self.rx_bytes),
            tx_bytes: load(&self.tx_bytes),
            reader_poll_wakeups: load(&self.reader_poll_wakeups),
            reader_probes: load(&self.reader_probes),
            reader_unknown_types: load(&self.reader_unknown_types),
            reader_decode_errors: load(&self.reader_decode_errors),
            writer_iters: load(&self.writer_iters),
            writer_flushes: load(&self.writer_flushes),
            writer_keepalives_sent: load(&self.writer_keepalives_sent),
            writer_drain_batches: load(&self.writer_drain_batches),
            writer_drain_packets: load(&self.writer_drain_packets),
            writer_cap_renotifies: load(&self.writer_cap_renotifies),
            writer_keepalive_loop_frames: load(&self.writer_keepalive_loop_frames),
            writer_keepalive_loop_fail: load(&self.writer_keepalive_loop_fail),
            last_recv_age_ms: (lr > 0).then(|| now_ms.saturating_sub(lr)),
            last_write_age_ms: (lw > 0).then(|| now_ms.saturating_sub(lw)),
            probes_sent: self.probes_sent.load(Ordering::Relaxed),
            deadline_armed: self.deadline_armed.load(Ordering::Relaxed),
            keepalive_owed: self.keepalive_owed.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct DiagCounters {
    pub started_at: Instant,
    pub router_msgs: RouterMsgCountersRaw,
    pub router_msgs_total: AtomicU64,
    pub router_maint_runs: AtomicU64,
    pub router_maint_idle_ticks: AtomicU64,
    pub router_maint_reschedules: AtomicU64,
    pub router_maint_actions: AtomicU64,
    pub router_wall_jump_refreshes: AtomicU64,
    pub router_send_overflow_spawns: AtomicU64,
    pub peer_send_overflow_spawns: AtomicU64,
    pub router_busy_us: AtomicU64,
}

impl DiagCounters {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            router_msgs: RouterMsgCountersRaw::default(),
            router_msgs_total: AtomicU64::new(0),
            router_maint_runs: AtomicU64::new(0),
            router_maint_idle_ticks: AtomicU64::new(0),
            router_maint_reschedules: AtomicU64::new(0),
            router_maint_actions: AtomicU64::new(0),
            router_wall_jump_refreshes: AtomicU64::new(0),
            router_send_overflow_spawns: AtomicU64::new(0),
            peer_send_overflow_spawns: AtomicU64::new(0),
            router_busy_us: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn uptime_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub fn snapshot_global(&self) -> GlobalDiag {
        GlobalDiag {
            uptime_ms: self.uptime_ms(),
            router_msgs: self.router_msgs.snapshot(),
            router_msgs_total: load(&self.router_msgs_total),
            router_maint_runs: load(&self.router_maint_runs),
            router_maint_idle_ticks: load(&self.router_maint_idle_ticks),
            router_maint_reschedules: load(&self.router_maint_reschedules),
            router_maint_actions: load(&self.router_maint_actions),
            router_wall_jump_refreshes: load(&self.router_wall_jump_refreshes),
            router_send_overflow_spawns: load(&self.router_send_overflow_spawns),
            peer_send_overflow_spawns: load(&self.peer_send_overflow_spawns),
            router_busy_us: load(&self.router_busy_us),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct GlobalDiag {
    pub uptime_ms: u64,
    pub router_msgs: RouterMsgCounters,
    pub router_msgs_total: u64,
    pub router_maint_runs: u64,
    pub router_maint_idle_ticks: u64,
    pub router_maint_reschedules: u64,
    pub router_maint_actions: u64,
    pub router_wall_jump_refreshes: u64,
    pub router_send_overflow_spawns: u64,
    pub peer_send_overflow_spawns: u64,
    pub router_busy_us: u64,
}

#[derive(Clone, Debug, Default)]
pub struct QueueDiag {
    pub locked: bool,
    pub bytes: u64,
    pub packets: usize,
    pub flows: usize,
    pub active_flows: usize,
}

#[derive(Clone, Debug, Default)]
pub struct DeliveryQueueDiag {
    pub queue: QueueDiag,
    pub recv_ready: usize,
}

#[derive(Clone, Debug)]
pub struct PeerDiag {
    pub id: PeerId,
    pub key: PublicKey,
    pub port: PeerPort,
    pub prio: u8,
    pub writer_chan_used: usize,
    pub writer_chan_max: usize,
    pub traffic_queue: QueueDiag,
    pub counters: PeerCountersSnapshot,
}

#[derive(Default)]
pub(crate) struct EncryptedCountersRaw {
    pub read_packets: AtomicU64,
    pub read_bytes: AtomicU64,
    pub write_packets: AtomicU64,
    pub write_bytes: AtomicU64,
    pub rx_dummy: AtomicU64,
    pub rx_init: AtomicU64,
    pub rx_ack: AtomicU64,
    pub rx_traffic: AtomicU64,
    pub rx_unknown: AtomicU64,
    pub init_decrypt_err: AtomicU64,
    pub ack_decrypt_err: AtomicU64,
    pub traffic_no_session: AtomicU64,
    pub traffic_snapshot_drop: AtomicU64,
    pub traffic_snapshot_send_init: AtomicU64,
    pub traffic_decrypt_err: AtomicU64,
    pub traffic_decrypt_drop: AtomicU64,
    pub ratchets: AtomicU64,
    pub out_send_to_inner: AtomicU64,
    pub out_deliver: AtomicU64,
}

#[derive(Clone, Debug, Default)]
pub struct EncryptedDiag {
    pub sessions_locked: bool,
    pub sessions_len: Option<usize>,
    pub buffers_locked: bool,
    pub buffers_len: Option<usize>,
    pub read_packets: u64,
    pub read_bytes: u64,
    pub write_packets: u64,
    pub write_bytes: u64,
    pub rx_dummy: u64,
    pub rx_init: u64,
    pub rx_ack: u64,
    pub rx_traffic: u64,
    pub rx_unknown: u64,
    pub init_decrypt_err: u64,
    pub ack_decrypt_err: u64,
    pub traffic_no_session: u64,
    pub traffic_snapshot_drop: u64,
    pub traffic_snapshot_send_init: u64,
    pub traffic_decrypt_err: u64,
    pub traffic_decrypt_drop: u64,
    pub ratchets: u64,
    pub out_send_to_inner: u64,
    pub out_deliver: u64,
}

impl EncryptedCountersRaw {
    pub fn snapshot(
        &self,
        sessions_locked: bool,
        sessions_len: Option<usize>,
        buffers_locked: bool,
        buffers_len: Option<usize>,
    ) -> EncryptedDiag {
        EncryptedDiag {
            sessions_locked,
            sessions_len,
            buffers_locked,
            buffers_len,
            read_packets: load(&self.read_packets),
            read_bytes: load(&self.read_bytes),
            write_packets: load(&self.write_packets),
            write_bytes: load(&self.write_bytes),
            rx_dummy: load(&self.rx_dummy),
            rx_init: load(&self.rx_init),
            rx_ack: load(&self.rx_ack),
            rx_traffic: load(&self.rx_traffic),
            rx_unknown: load(&self.rx_unknown),
            init_decrypt_err: load(&self.init_decrypt_err),
            ack_decrypt_err: load(&self.ack_decrypt_err),
            traffic_no_session: load(&self.traffic_no_session),
            traffic_snapshot_drop: load(&self.traffic_snapshot_drop),
            traffic_snapshot_send_init: load(&self.traffic_snapshot_send_init),
            traffic_decrypt_err: load(&self.traffic_decrypt_err),
            traffic_decrypt_drop: load(&self.traffic_decrypt_drop),
            ratchets: load(&self.ratchets),
            out_send_to_inner: load(&self.out_send_to_inner),
            out_deliver: load(&self.out_deliver),
        }
    }
}

#[derive(Clone, Debug)]
pub struct IronwoodDiag {
    pub global: GlobalDiag,
    pub router_chan_used: usize,
    pub router_chan_max: usize,
    pub delivery_queue: DeliveryQueueDiag,
    pub peers_locked: bool,
    pub peers: Vec<PeerDiag>,
    pub router_snapshot_timed_out: bool,
    pub router_snapshot: Option<crate::core::DebugSnapshot>,
    pub encrypted: Option<EncryptedDiag>,
}