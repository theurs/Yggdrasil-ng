//! In-band encrypted file and folder transfer (`yggdrasil send` / `receive`).
//!
//! Signaling (`Offer`/`Accept`/`Reject`/`Cancel`/`Done`) runs over `proto.rs`
//! (`TYPE_PROTO_TRANSFER`), while chunked data and selective ACKs run over the
//! existing encrypted session (`TYPE_SESSION_TRANSFER`) with a simple sliding
//! window — no extra TCP ports or OS firewall rules required, works with or
//! without TUN (`if_name = "none"`).
//!
//! Supports automatic, backward-compatible per-chunk LZ4 block compression
//! (negotiated in `Offer`/`Accept`, with auto-bypass for incompressible data).
//!
//! File I/O and SHA-256 hashing execute in dedicated blocking threads inside
//! the CLI process (`run_send`/`run_receive`), while the daemon relays frames
//! over the local `admin_listen` socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

pub(crate) const IPC_FRAME_SIGNAL: u8 = 1;
pub(crate) const IPC_FRAME_DATA: u8 = 2;
const MAX_IPC_FRAME: usize = 128 * 1024;
const RELAY_CHAN_CAP: usize = 64;

#[cfg(any(feature = "ctl", test))]
const DATA_KIND_DATA: u8 = 1;
const DATA_KIND_ACK: u8 = 2;
#[cfg(any(feature = "ctl", test))]
const DATA_KIND_DATA_LZ4: u8 = 3;
#[cfg(any(feature = "ctl", test))]
const DATA_HDR_LEN: usize = 1 + 8 + 4; // kind(1) + id(8) + seq(4)
#[cfg(any(feature = "ctl", test))]
const DATA_LZ4_HDR_LEN: usize = DATA_HDR_LEN + 4; // + orig_len(4)
#[cfg(any(feature = "ctl", test))]
const ACK_FRAME_LEN: usize = 1 + 8 + 4 + 4; // kind(1) + id(8) + base(4) + bitmap(4)
#[cfg(any(feature = "ctl", test))]
const MAX_DECOMPRESSED_CHUNK: usize = 128 * 1024;

#[cfg(any(feature = "ctl", test))]
const TRANSFER_CHUNK_SIZE: usize = 48 * 1024;
#[cfg(any(feature = "ctl", test))]
const TRANSFER_WINDOW: usize = 24; // <= 32 to fit in u32 selective-ACK bitmap (1.125 MiB in flight, gentler on ironwood CoDel)
#[cfg(any(feature = "ctl", test))]
const TRANSFER_RETRANSMIT_AFTER: std::time::Duration = std::time::Duration::from_millis(1500);
#[cfg(any(feature = "ctl", test))]
const FAST_RETRANSMIT_THRESHOLD: u32 = 3;
#[cfg(any(feature = "ctl", test))]
const TRANSFER_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(feature = "ctl")]
const TRANSFER_OFFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
#[cfg(feature = "ctl")]
const TRANSFER_OFFER_RETRY: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(any(feature = "ctl", test))]
const ACK_COALESCE_COUNT: u32 = 4;
#[cfg(any(feature = "ctl", test))]
const ACK_COALESCE_DELAY: std::time::Duration = std::time::Duration::from_millis(5);
#[cfg(feature = "ctl")]
const RECV_ORDERED_CHAN_CAP: usize = 256; // ~12 MiB buffer before disk backpressure pauses ACKs
#[cfg(feature = "ctl")]
const FILE_IO_BUF_SIZE: usize = 1024 * 1024;
#[cfg(all(test, not(feature = "ctl")))]
const FILE_IO_BUF_SIZE: usize = 1024 * 1024;

#[cfg(feature = "ctl")]
const CODEC_LZ4: &str = "lz4";
#[cfg(feature = "ctl")]
const LZ4_MIN_CHUNK_SIZE: usize = 256;
#[cfg(feature = "ctl")]
const LZ4_INCOMP_STREAK_LIMIT: u32 = 4;
#[cfg(feature = "ctl")]
const LZ4_SKIP_PROBE_INIT: u32 = 16;
#[cfg(feature = "ctl")]
const LZ4_SKIP_PROBE_MAX: u32 = 256;

#[cfg(any(feature = "ctl", test))]
const STREAM_TAG_EOF: u8 = 0x00;
#[cfg(any(feature = "ctl", test))]
const STREAM_TAG_FILE: u8 = 0x01;
#[cfg(any(feature = "ctl", test))]
const STREAM_TAG_DIR: u8 = 0x02;

pub type RelayItem = (u8, [u8; 32], Vec<u8>);

#[derive(Deserialize)]
struct SignalPeek {
    t: String,
    #[serde(default)]
    id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub(crate) enum TransferSignal {
    Offer {
        id: u64,
        name: String,
        is_dir: bool,
        file_count: u64,
        total_size: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        codecs: Vec<String>,
    },
    Accept {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codec: Option<String>,
    },
    Reject {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Cancel {
        id: u64,
    },
    Done {
        id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// Daemon-side router forwarding incoming transfer signals/data frames to
/// currently attached local `send`/`receive` admin socket sessions.
#[derive(Default)]
pub struct TransferHub {
    senders: Mutex<HashMap<u64, mpsc::Sender<RelayItem>>>,
    receiver: Mutex<Option<mpsc::Sender<RelayItem>>>,
    data_dropped: ironwood::diag::AtomicU64,
}

pub struct SenderGuard {
    hub: Arc<TransferHub>,
    id: u64,
}

impl Drop for SenderGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.hub.senders.lock() {
            map.remove(&self.id);
        }
    }
}

pub struct ReceiverGuard {
    hub: Arc<TransferHub>,
}

impl Drop for ReceiverGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.hub.receiver.lock() {
            *slot = None;
        }
    }
}

impl TransferHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_sender(
        self: &Arc<Self>,
        id: u64,
    ) -> Result<(mpsc::Receiver<RelayItem>, SenderGuard), String> {
        let mut map = self.senders.lock().map_err(|_| "transfer hub lock poisoned")?;
        if map.contains_key(&id) {
            return Err("transfer id already active".to_string());
        }
        let (tx, rx) = mpsc::channel(RELAY_CHAN_CAP);
        map.insert(id, tx);
        Ok((
            rx,
            SenderGuard {
                hub: self.clone(),
                id,
            },
        ))
    }

    pub fn register_receiver(
        self: &Arc<Self>,
    ) -> Result<(mpsc::Receiver<RelayItem>, ReceiverGuard), String> {
        let mut slot = self
            .receiver
            .lock()
            .map_err(|_| "transfer hub lock poisoned")?;
        if slot.is_some() {
            return Err("another receive session is already active".to_string());
        }
        let (tx, rx) = mpsc::channel(RELAY_CHAN_CAP);
        *slot = Some(tx);
        Ok((rx, ReceiverGuard { hub: self.clone() }))
    }

    pub fn dispatch_signal(&self, from_key: [u8; 32], payload: Vec<u8>) {
        let Ok(peek) = serde_json::from_slice::<SignalPeek>(&payload) else {
            return;
        };
        let item = (IPC_FRAME_SIGNAL, from_key, payload);
        match peek.t.as_str() {
            "offer" => {
                if let Ok(slot) = self.receiver.lock() {
                    if let Some(tx) = slot.as_ref() {
                        let _ = tx.try_send(item);
                    }
                }
            }
            "cancel" => {
                if let Ok(slot) = self.receiver.lock() {
                    if let Some(tx) = slot.as_ref() {
                        let _ = tx.try_send(item.clone());
                    }
                }
                if let Ok(map) = self.senders.lock() {
                    if let Some(tx) = map.get(&peek.id) {
                        let _ = tx.try_send(item);
                    }
                }
            }
            "accept" | "reject" | "done" => {
                if let Ok(map) = self.senders.lock() {
                    if let Some(tx) = map.get(&peek.id) {
                        let _ = tx.try_send(item);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn dispatch_data(&self, from_key: [u8; 32], payload: Vec<u8>) {
        if payload.len() < 9 {
            return;
        }
        let kind = payload[0];
        let id = u64::from_be_bytes(payload[1..9].try_into().unwrap());
        let item = (IPC_FRAME_DATA, from_key, payload);
        if kind == DATA_KIND_ACK {
            if let Ok(map) = self.senders.lock() {
                if let Some(tx) = map.get(&id) {
                    let _ = tx.try_send(item);
                }
            }
        } else if let Ok(slot) = self.receiver.lock() {
            if let Some(tx) = slot.as_ref() {
                if tx.try_send(item).is_err() {
                    let d = self
                        .data_dropped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1;
                    if d == 1 || d % 50 == 0 {
                        tracing::warn!(
                            "transfer hub receiver queue full, dropped {} frame(s) so far",
                            d
                        );
                    }
                }
            }
        }
    }
}

/// Write one length-prefixed IPC frame (`[kind: u8][len: u32 BE][payload]`)
/// in a single write call to avoid splitting header and payload across TCP segments.
#[cfg(test)]
pub async fn write_ipc_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > MAX_IPC_FRAME {
        return Err(format!("ipc frame too large: {} bytes", payload.len()));
    }
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    writer
        .write_all(&buf)
        .await
        .map_err(|e| format!("ipc write: {}", e))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("ipc flush: {}", e))?;
    Ok(())
}

/// Write one length-prefixed IPC frame with a 32-byte peer key prefix without
/// allocating a combined buffer or flushing (caller batches flushes via `BufWriter`).
pub async fn write_ipc_frame_parts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    peer_key: &[u8; 32],
    payload: &[u8],
) -> Result<(), String> {
    let total = 32usize
        .checked_add(payload.len())
        .ok_or_else(|| "ipc frame overflow".to_string())?;
    if total > MAX_IPC_FRAME {
        return Err(format!("ipc frame too large: {} bytes", total));
    }
    let mut hdr = [0u8; 5 + 32];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(total as u32).to_be_bytes());
    hdr[5..37].copy_from_slice(peer_key);
    writer
        .write_all(&hdr)
        .await
        .map_err(|e| format!("ipc write header: {}", e))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .await
            .map_err(|e| format!("ipc write payload: {}", e))?;
    }
    Ok(())
}

/// Read one length-prefixed IPC frame. Returns `Ok(None)` on clean EOF.
pub async fn read_ipc_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(u8, Vec<u8>)>, String> {
    let mut hdr = [0u8; 5];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("ipc read header: {}", e)),
    }
    let kind = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_IPC_FRAME {
        return Err(format!("ipc frame too large: {} bytes", len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("ipc read payload: {}", e))?;
    }
    Ok(Some((kind, payload)))
}

// ---------------------------------------------------------------------------
// Data/ACK wire codec + optional LZ4 auto-bypass + reliable sliding window
// ---------------------------------------------------------------------------

#[cfg(any(feature = "ctl", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct DataFrame {
    id: u64,
    seq: u32,
    payload: Vec<u8>,
}

#[cfg(any(feature = "ctl", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AckFrame {
    id: u64,
    base: u32,
    bitmap: u32,
}

#[cfg(any(feature = "ctl", test))]
#[derive(Clone, Copy, Debug, Default)]
struct TransferStats {
    wire_bytes: u64,
    compressed_chunks: u64,
    raw_chunks: u64,
}

#[cfg(any(feature = "ctl", test))]
#[derive(Default)]
struct SenderDiag {
    retx: ironwood::diag::AtomicU64,
    fretx: ironwood::diag::AtomicU64,
    sack: ironwood::diag::AtomicU64,
    lz4: ironwood::diag::AtomicU64,
    raw: ironwood::diag::AtomicU64,
    wait_us: ironwood::diag::AtomicU64,
}

#[cfg(feature = "ctl")]
impl SenderDiag {
    fn format(&self) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        let lz4 = self.lz4.load(Relaxed);
        let total = lz4 + self.raw.load(Relaxed);
        format!(
            "[retx={} fretx={} sack={} lz4={}/{}]",
            self.retx.load(Relaxed),
            self.fretx.load(Relaxed),
            self.sack.load(Relaxed),
            lz4,
            total
        )
    }
}

#[cfg(any(feature = "ctl", test))]
#[derive(Default)]
struct ReceiverDiag {
    drop: ironwood::diag::AtomicU64,
    dup: ironwood::diag::AtomicU64,
    ooo: ironwood::diag::AtomicU64,
    oow: ironwood::diag::AtomicU64,
    bad: ironwood::diag::AtomicU64,
}

#[cfg(feature = "ctl")]
impl ReceiverDiag {
    fn format(&self) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        format!(
            "[drop={} dup={} ooo={} oow={} bad={}]",
            self.drop.load(Relaxed),
            self.dup.load(Relaxed),
            self.ooo.load(Relaxed),
            self.oow.load(Relaxed),
            self.bad.load(Relaxed)
        )
    }
}

#[cfg(any(feature = "ctl", test))]
fn encode_data_frame(id: u64, seq: u32, payload: &[u8]) -> Arc<Vec<u8>> {
    let mut out = Vec::with_capacity(DATA_HDR_LEN + payload.len());
    out.push(DATA_KIND_DATA);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    Arc::new(out)
}

#[cfg(feature = "ctl")]
struct Lz4Compressor {
    enabled: bool,
    scratch: Vec<u8>,
    incomp_streak: u32,
    skip_interval: u32,
    skip_left: u32,
}

#[cfg(feature = "ctl")]
impl Lz4Compressor {
    fn new(enabled: bool) -> Self {
        let cap = if enabled {
            lz4_flex::block::get_maximum_output_size(TRANSFER_CHUNK_SIZE)
        } else {
            0
        };
        Self {
            enabled,
            scratch: vec![0u8; cap],
            incomp_streak: 0,
            skip_interval: 0,
            skip_left: 0,
        }
    }

    /// Encode `chunk` as LZ4 (`DATA_KIND_DATA_LZ4`) if it shrinks by >= 6.25%
    /// (including the 4-byte `orig_len` header); otherwise fall back to raw.
    /// After `LZ4_INCOMP_STREAK_LIMIT` misses, backs off exponentially
    /// (`16 -> 32 -> ... -> 256` chunks) probing a single chunk per interval.
    /// Returns `(frame, was_compressed)`.
    fn encode_frame(&mut self, id: u64, seq: u32, chunk: &[u8]) -> (Arc<Vec<u8>>, bool) {
        if !self.enabled || chunk.len() < LZ4_MIN_CHUNK_SIZE || chunk.len() > MAX_DECOMPRESSED_CHUNK
        {
            return (encode_data_frame(id, seq, chunk), false);
        }
        if self.skip_left > 0 {
            self.skip_left -= 1;
            return (encode_data_frame(id, seq, chunk), false);
        }
        let max_out = lz4_flex::block::get_maximum_output_size(chunk.len());
        if self.scratch.len() < max_out {
            self.scratch.resize(max_out, 0);
        }
        if let Ok(comp_len) = lz4_flex::block::compress_into(chunk, &mut self.scratch[..max_out]) {
            let min_save = chunk.len() / 16; // >= 6.25% savings
            if comp_len + 4 < chunk.len().saturating_sub(min_save) {
                self.incomp_streak = 0;
                self.skip_interval = 0;
                self.skip_left = 0;
                let mut out = Vec::with_capacity(DATA_LZ4_HDR_LEN + comp_len);
                out.push(DATA_KIND_DATA_LZ4);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
                out.extend_from_slice(&self.scratch[..comp_len]);
                return (Arc::new(out), true);
            }
        }
        if self.skip_interval > 0 {
            self.skip_interval = (self.skip_interval * 2).min(LZ4_SKIP_PROBE_MAX);
            self.skip_left = self.skip_interval;
        } else {
            self.incomp_streak = self.incomp_streak.saturating_add(1);
            if self.incomp_streak >= LZ4_INCOMP_STREAK_LIMIT {
                self.skip_interval = LZ4_SKIP_PROBE_INIT;
                self.skip_left = self.skip_interval;
            }
        }
        (encode_data_frame(id, seq, chunk), false)
    }
}

#[cfg(any(feature = "ctl", test))]
fn decode_data_frame_with(raw: &[u8], allow_lz4: bool) -> Option<DataFrame> {
    if raw.len() < DATA_HDR_LEN {
        return None;
    }
    let kind = raw[0];
    let id = u64::from_be_bytes(raw[1..9].try_into().ok()?);
    let seq = u32::from_be_bytes(raw[9..13].try_into().ok()?);
    match kind {
        DATA_KIND_DATA => Some(DataFrame {
            id,
            seq,
            payload: raw[DATA_HDR_LEN..].to_vec(),
        }),
        DATA_KIND_DATA_LZ4 if allow_lz4 => {
            #[cfg(feature = "ctl")]
            {
                if raw.len() < DATA_LZ4_HDR_LEN {
                    return None;
                }
                let orig_len = u32::from_be_bytes(raw[13..17].try_into().ok()?) as usize;
                if orig_len == 0 || orig_len > MAX_DECOMPRESSED_CHUNK {
                    return None;
                }
                let mut out = vec![0u8; orig_len];
                let written =
                    lz4_flex::block::decompress_into(&raw[DATA_LZ4_HDR_LEN..], &mut out).ok()?;
                if written != orig_len {
                    return None;
                }
                Some(DataFrame {
                    id,
                    seq,
                    payload: out,
                })
            }
            #[cfg(not(feature = "ctl"))]
            {
                let _ = (id, seq);
                None
            }
        }
        _ => None,
    }
}

#[cfg(any(feature = "ctl", test))]
fn encode_ack_frame(id: u64, base: u32, bitmap: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(ACK_FRAME_LEN);
    out.push(DATA_KIND_ACK);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&base.to_be_bytes());
    out.extend_from_slice(&bitmap.to_be_bytes());
    out
}

#[cfg(any(feature = "ctl", test))]
fn decode_ack_frame(raw: &[u8]) -> Option<AckFrame> {
    if raw.len() != ACK_FRAME_LEN || raw[0] != DATA_KIND_ACK {
        return None;
    }
    let id = u64::from_be_bytes(raw[1..9].try_into().ok()?);
    let base = u32::from_be_bytes(raw[9..13].try_into().ok()?);
    let bitmap = u32::from_be_bytes(raw[13..17].try_into().ok()?);
    Some(AckFrame { id, base, bitmap })
}

#[cfg(any(feature = "ctl", test))]
fn build_ack_bitmap(base: u32, reorder: &std::collections::BTreeMap<u32, Vec<u8>>) -> u32 {
    let mut bitmap = 0u32;
    for &seq in reorder.keys() {
        let offset = seq.wrapping_sub(base);
        if offset > 0 && offset < 32 {
            bitmap |= 1u32 << offset;
        }
    }
    bitmap
}

#[cfg(any(feature = "ctl", test))]
trait ChunkSource {
    async fn next_chunk(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, String>;
}

#[cfg(any(feature = "ctl", test))]
async fn send_stream_reliable<S, F, Fut, FL, FlFut, P>(
    transfer_id: u64,
    compress_lz4: bool,
    source: &mut S,
    mut send_frame: F,
    mut flush_frames: FL,
    ack_rx: &mut mpsc::Receiver<AckFrame>,
    sig_rx: &mut mpsc::Receiver<TransferSignal>,
    diag: &SenderDiag,
    on_progress: P,
) -> Result<TransferStats, String>
where
    S: ChunkSource,
    F: FnMut(Arc<Vec<u8>>) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
    FL: FnMut() -> FlFut,
    FlFut: std::future::Future<Output = Result<(), String>>,
    P: Fn(u64),
{
    use std::collections::BTreeMap;
    use std::time::Instant;

    let mut base: u32 = 0;
    let mut next_seq: u32 = 0;
    let mut eof = false;
    // seq -> (wire_frame, sent_at, gap_hits, uncompressed_len, fast_retxed)
    let mut in_flight: BTreeMap<u32, (Arc<Vec<u8>>, Instant, u32, u64, bool)> = BTreeMap::new();
    let mut bytes_acked: u64 = 0;
    let mut last_progress = Instant::now();
    let mut stats = TransferStats::default();
    #[cfg(feature = "ctl")]
    let mut compressor = Lz4Compressor::new(compress_lz4);
    #[cfg(not(feature = "ctl"))]
    let _ = compress_lz4;

    let apply_ack = |ack: AckFrame,
                     in_flight: &mut BTreeMap<u32, (Arc<Vec<u8>>, Instant, u32, u64, bool)>,
                     base: &mut u32,
                     bytes_acked: &mut u64,
                     fast_retx: &mut Vec<Arc<Vec<u8>>>|
     -> bool {
        if ack.id != transfer_id {
            return false;
        }
        if ack.bitmap != 0 {
            diag.sack.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let mut progressed = false;
        let mut newly_sacked = false;
        let mut max_acked = ack.base.checked_sub(1);
        while let Some((&seq, _)) = in_flight.first_key_value() {
            if seq < ack.base {
                let (_, (_, _, _, orig_len, _)) = in_flight.pop_first().unwrap();
                *bytes_acked = bytes_acked.saturating_add(orig_len);
                progressed = true;
            } else {
                break;
            }
        }
        if ack.base > *base {
            *base = ack.base;
            progressed = true;
        }
        for offset in 1..32u32 {
            if (ack.bitmap & (1u32 << offset)) != 0 {
                let seq = ack.base.wrapping_add(offset);
                max_acked = Some(max_acked.map_or(seq, |m| m.max(seq)));
                if let Some((_, _, _, orig_len, _)) = in_flight.remove(&seq) {
                    *bytes_acked = bytes_acked.saturating_add(orig_len);
                    progressed = true;
                    newly_sacked = true;
                }
            }
        }
        if newly_sacked {
            if let Some(hi) = max_acked {
                let now = Instant::now();
                for (&seq, (frame, sent_at, gap_hits, _, fast_retxed)) in in_flight.iter_mut() {
                    if seq < hi && !*fast_retxed {
                        *gap_hits = gap_hits.saturating_add(1);
                        if *gap_hits >= FAST_RETRANSMIT_THRESHOLD {
                            fast_retx.push(Arc::clone(frame));
                            *sent_at = now;
                            *gap_hits = 0;
                            *fast_retxed = true;
                        }
                    }
                }
            }
        }
        progressed
    };

    loop {
        while let Ok(sig) = sig_rx.try_recv() {
            match sig {
                TransferSignal::Done { id, ok: true, .. } if id == transfer_id => {
                    on_progress(bytes_acked);
                    return Ok(stats);
                }
                TransferSignal::Done { id, ok: false, error } if id == transfer_id => {
                    return Err(error.unwrap_or_else(|| "receiver reported error".to_string()));
                }
                TransferSignal::Cancel { id } if id == transfer_id => {
                    return Err("transfer cancelled by receiver".to_string());
                }
                TransferSignal::Reject { id, reason } if id == transfer_id => {
                    return Err(reason.unwrap_or_else(|| "transfer rejected".to_string()));
                }
                _ => {}
            }
        }

        // Fill the sliding window, flushing once after the burst.
        let mut need_flush = false;
        while !eof
            && in_flight.len() < TRANSFER_WINDOW
            && next_seq.saturating_sub(base) < TRANSFER_WINDOW as u32
        {
            match source.next_chunk(TRANSFER_CHUNK_SIZE).await? {
                Some(chunk) if !chunk.is_empty() => {
                    let orig_len = chunk.len() as u64;
                    #[cfg(feature = "ctl")]
                    let (frame, compressed) = compressor.encode_frame(transfer_id, next_seq, &chunk);
                    #[cfg(not(feature = "ctl"))]
                    let (frame, compressed) = (encode_data_frame(transfer_id, next_seq, &chunk), false);
                    if compressed {
                        stats.compressed_chunks += 1;
                        diag.lz4.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        stats.raw_chunks += 1;
                        diag.raw.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    stats.wire_bytes = stats.wire_bytes.saturating_add(frame.len() as u64);
                    send_frame(Arc::clone(&frame)).await?;
                    need_flush = true;
                    in_flight.insert(next_seq, (frame, Instant::now(), 0, orig_len, false));
                    next_seq = next_seq.wrapping_add(1);
                }
                _ => {
                    eof = true;
                    break;
                }
            }
        }

        let now = Instant::now();
        if now.duration_since(last_progress) >= TRANSFER_IDLE_TIMEOUT {
            return Err("transfer timed out waiting for receiver".to_string());
        }

        // On timeout, retransmit only the oldest unacked chunk (avoiding a
        // full-window retransmit storm that overflows receiver queues).
        let mut next_deadline = now + std::time::Duration::from_millis(250);
        if let Some((frame, sent_at, gap_hits, _, _)) = in_flight.values_mut().next() {
            let due = *sent_at + TRANSFER_RETRANSMIT_AFTER;
            if now >= due {
                diag.retx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                send_frame(Arc::clone(frame)).await?;
                need_flush = true;
                *sent_at = now;
                *gap_hits = 0;
                let new_due = now + TRANSFER_RETRANSMIT_AFTER;
                if new_due < next_deadline {
                    next_deadline = new_due;
                }
            } else if due < next_deadline {
                next_deadline = due;
            }
        }
        if need_flush {
            flush_frames().await?;
        }

        let wait_started = Instant::now();
        tokio::select! {
            maybe_ack = ack_rx.recv() => {
                diag.wait_us.fetch_add(
                    wait_started.elapsed().as_micros() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                let Some(ack) = maybe_ack else {
                    return Err("connection to daemon closed".to_string());
                };
                let mut fast_retx = Vec::new();
                let mut progressed = apply_ack(
                    ack,
                    &mut in_flight,
                    &mut base,
                    &mut bytes_acked,
                    &mut fast_retx,
                );
                while let Ok(more) = ack_rx.try_recv() {
                    progressed |= apply_ack(
                        more,
                        &mut in_flight,
                        &mut base,
                        &mut bytes_acked,
                        &mut fast_retx,
                    );
                }
                if !fast_retx.is_empty() {
                    diag.fretx
                        .fetch_add(fast_retx.len() as u64, std::sync::atomic::Ordering::Relaxed);
                    for frame in fast_retx {
                        send_frame(frame).await?;
                    }
                    flush_frames().await?;
                }
                if progressed {
                    last_progress = Instant::now();
                    on_progress(bytes_acked);
                }
            }
            maybe_sig = sig_rx.recv() => {
                let Some(sig) = maybe_sig else {
                    return Err("connection to daemon closed".to_string());
                };
                match sig {
                    TransferSignal::Done { id, ok: true, .. } if id == transfer_id => {
                        on_progress(bytes_acked);
                        return Ok(stats);
                    }
                    TransferSignal::Done { id, ok: false, error } if id == transfer_id => {
                        return Err(error.unwrap_or_else(|| "receiver reported error".to_string()));
                    }
                    TransferSignal::Cancel { id } if id == transfer_id => {
                        return Err("transfer cancelled by receiver".to_string());
                    }
                    TransferSignal::Reject { id, reason } if id == transfer_id => {
                        return Err(reason.unwrap_or_else(|| "transfer rejected".to_string()));
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_deadline)) => {}
        }
    }
}

#[cfg(any(feature = "ctl", test))]
async fn recv_stream_reliable<F, Fut>(
    transfer_id: u64,
    data_rx: &mut mpsc::Receiver<DataFrame>,
    ordered_tx: mpsc::Sender<Vec<u8>>,
    diag: &ReceiverDiag,
    mut send_ack: F,
) -> Result<(), String>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    use std::collections::BTreeMap;
    use std::time::Instant;

    let mut base: u32 = 0;
    let mut reorder: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut since_ack: u32 = 0;
    let mut last_progress = Instant::now();

    loop {
        let wait = if since_ack > 0 {
            ACK_COALESCE_DELAY
        } else {
            std::time::Duration::from_millis(250)
        };
        let msg = tokio::select! {
            m = data_rx.recv() => Some(m),
            _ = tokio::time::sleep(wait) => None,
        };

        match msg {
            Some(None) => {
                return Err("connection to daemon closed".to_string());
            }
            Some(Some(df)) => {
                if df.id != transfer_id {
                    continue;
                }
                if df.seq < base {
                    diag.dup.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    // Duplicate already delivered: re-ACK so sender recovers lost ACK.
                    let ack = encode_ack_frame(transfer_id, base, build_ack_bitmap(base, &reorder));
                    let _ = send_ack(ack).await;
                    continue;
                }
                let offset = df.seq.wrapping_sub(base) as usize;
                if offset >= TRANSFER_WINDOW {
                    diag.oow.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let ack = encode_ack_frame(transfer_id, base, build_ack_bitmap(base, &reorder));
                    let _ = send_ack(ack).await;
                    continue;
                }

                last_progress = Instant::now();
                let was_in_order = df.seq == base;
                if !was_in_order {
                    diag.ooo.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                reorder.entry(df.seq).or_insert(df.payload);

                let mut closed = false;
                while let Some(chunk) = reorder.remove(&base) {
                    if ordered_tx.send(chunk).await.is_err() {
                        closed = true;
                        base = base.wrapping_add(1);
                        break;
                    }
                    base = base.wrapping_add(1);
                    since_ack = since_ack.saturating_add(1);
                }

                if closed {
                    let ack = encode_ack_frame(transfer_id, base, 0);
                    let _ = send_ack(ack).await;
                    return Ok(());
                }

                if !was_in_order || since_ack >= ACK_COALESCE_COUNT {
                    let ack = encode_ack_frame(transfer_id, base, build_ack_bitmap(base, &reorder));
                    send_ack(ack).await?;
                    since_ack = 0;
                }
            }
            None => {
                if ordered_tx.is_closed() {
                    let ack = encode_ack_frame(transfer_id, base, 0);
                    let _ = send_ack(ack).await;
                    return Ok(());
                }
                if since_ack > 0 {
                    let ack = encode_ack_frame(transfer_id, base, build_ack_bitmap(base, &reorder));
                    send_ack(ack).await?;
                    since_ack = 0;
                } else if last_progress.elapsed() >= TRANSFER_IDLE_TIMEOUT {
                    return Err("transfer timed out waiting for data".to_string());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// File/folder manifest streaming, path safety & collision suffixing
// ---------------------------------------------------------------------------

#[cfg(any(feature = "ctl", test))]
enum ManifestItem {
    Dir {
        rel_path: String,
    },
    File {
        rel_path: String,
        disk_path: std::path::PathBuf,
        size: u64,
    },
}

#[cfg(any(feature = "ctl", test))]
struct TransferManifest {
    name: String,
    is_dir: bool,
    file_count: u64,
    total_size: u64,
    items: Vec<ManifestItem>,
}

#[cfg(any(feature = "ctl", test))]
fn collect_manifest(path: &std::path::Path) -> Result<TransferManifest, String> {
    let abs = path
        .canonicalize()
        .map_err(|e| format!("cannot access '{}': {}", path.display(), e))?;
    let meta = std::fs::symlink_metadata(&abs)
        .map_err(|e| format!("cannot stat '{}': {}", abs.display(), e))?;
    let root_name = abs
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("cannot determine UTF-8 name for '{}'", abs.display()))?
        .to_string();
    sanitize_relative_path(&root_name)?;

    if meta.file_type().is_file() {
        let size = meta.len();
        return Ok(TransferManifest {
            name: root_name.clone(),
            is_dir: false,
            file_count: 1,
            total_size: size,
            items: vec![ManifestItem::File {
                rel_path: root_name,
                disk_path: abs,
                size,
            }],
        });
    }

    if !meta.file_type().is_dir() {
        return Err(format!("'{}' is neither a regular file nor a directory", path.display()));
    }

    let mut items = Vec::new();
    let mut file_count = 0u64;
    let mut total_size = 0u64;
    walk_dir(&abs, &root_name, &mut items, &mut file_count, &mut total_size)?;

    Ok(TransferManifest {
        name: root_name,
        is_dir: true,
        file_count,
        total_size,
        items,
    })
}

#[cfg(any(feature = "ctl", test))]
fn walk_dir(
    disk_dir: &std::path::Path,
    rel_prefix: &str,
    items: &mut Vec<ManifestItem>,
    file_count: &mut u64,
    total_size: &mut u64,
) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(disk_dir)
        .map_err(|e| format!("read_dir '{}': {}", disk_dir.display(), e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read_dir entry '{}': {}", disk_dir.display(), e))?;
    entries.sort_by_key(|e| e.file_name());

    let mut had_child = false;
    for entry in entries {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            eprintln!("Skipping non-UTF-8 entry in '{}'", disk_dir.display());
            continue;
        };
        let entry_path = entry.path();
        let meta = std::fs::symlink_metadata(&entry_path)
            .map_err(|e| format!("stat '{}': {}", entry_path.display(), e))?;
        let rel = format!("{}/{}", rel_prefix, name);
        sanitize_relative_path(&rel)?;

        if meta.file_type().is_symlink() {
            eprintln!("Skipping symlink: {}", entry_path.display());
            continue;
        }
        had_child = true;
        if meta.file_type().is_dir() {
            walk_dir(&entry_path, &rel, items, file_count, total_size)?;
        } else if meta.file_type().is_file() {
            let size = meta.len();
            *file_count += 1;
            *total_size = total_size.saturating_add(size);
            items.push(ManifestItem::File {
                rel_path: rel,
                disk_path: entry_path,
                size,
            });
        }
    }

    if !had_child {
        items.push(ManifestItem::Dir {
            rel_path: rel_prefix.to_string(),
        });
    }
    Ok(())
}

#[cfg(any(feature = "ctl", test))]
fn sanitize_relative_path(raw: &str) -> Result<std::path::PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(format!("unsafe path '{}'", raw));
    }
    let mut out = std::path::PathBuf::new();
    for (idx, comp) in raw.split('/').enumerate() {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(format!("unsafe path component in '{}'", raw));
        }
        if idx == 0
            && comp.len() >= 2
            && comp.as_bytes()[0].is_ascii_alphabetic()
            && comp.as_bytes()[1] == b':'
        {
            return Err(format!("unsafe drive prefix in '{}'", raw));
        }
        #[cfg(windows)]
        if comp
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return Err(format!("invalid Windows filename character in '{}'", raw));
        }
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        return Err(format!("empty path '{}'", raw));
    }
    Ok(out)
}

#[cfg(any(feature = "ctl", test))]
fn unique_dest_path(base: &std::path::Path, is_dir: bool) -> std::path::PathBuf {
    if std::fs::symlink_metadata(base).is_err() {
        return base.to_path_buf();
    }
    let parent = base.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = base
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let (stem, ext) = if is_dir {
        (file_name, None)
    } else {
        match file_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
            _ => (file_name, None),
        }
    };
    for n in 1u32..=10_000 {
        let candidate_name = match ext {
            Some(e) => format!("{} ({}).{}", stem, n, e),
            None => format!("{} ({})", stem, n),
        };
        let candidate = parent.join(candidate_name);
        if std::fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    parent.join(format!("{} ({})", file_name, rand::random::<u32>()))
}

#[cfg(any(feature = "ctl", test))]
#[derive(Default)]
struct ManifestReport {
    grown: Vec<String>,
    skipped: Vec<(String, String)>,
}

/// Runs manifest reading + buffered disk I/O + SHA-256 on a dedicated blocking
/// thread so it overlaps cleanly with network send and never zeros chunk buffers.
#[cfg(any(feature = "ctl", test))]
struct ManifestStreamer {
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(feature = "ctl", test))]
impl Drop for ManifestStreamer {
    fn drop(&mut self) {
        self.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(any(feature = "ctl", test))]
impl ManifestStreamer {
    fn new(items: Vec<ManifestItem>, is_dir: bool, report: Arc<Mutex<ManifestReport>>) -> Self {
        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, String>>(TRANSFER_WINDOW);
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_c = cancel.clone();
        std::thread::spawn(move || {
            if let Err(e) = stream_manifest_blocking(items, is_dir, &report, &tx, &cancel_c) {
                let _ = tx.blocking_send(Err(e));
            }
        });
        Self { rx, cancel }
    }
}

#[cfg(any(feature = "ctl", test))]
fn stream_manifest_blocking(
    items: Vec<ManifestItem>,
    is_dir: bool,
    report: &Mutex<ManifestReport>,
    tx: &mpsc::Sender<Result<Vec<u8>, String>>,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    use sha2::Digest;
    use std::io::Read;
    use std::sync::atomic::Ordering;

    let mut read_buf = vec![0u8; TRANSFER_CHUNK_SIZE];
    let mut pending = Vec::<u8>::with_capacity(TRANSFER_CHUNK_SIZE);
    let mut pending_off = 0usize;

    let flush_pending = |pending: &mut Vec<u8>,
                         pending_off: &mut usize,
                         tx: &mpsc::Sender<Result<Vec<u8>, String>>|
     -> Result<(), String> {
        while *pending_off < pending.len() {
            let take = (pending.len() - *pending_off).min(TRANSFER_CHUNK_SIZE);
            let chunk = pending[*pending_off..*pending_off + take].to_vec();
            *pending_off += take;
            if tx.blocking_send(Ok(chunk)).is_err() {
                return Ok(());
            }
        }
        pending.clear();
        *pending_off = 0;
        Ok(())
    };

    for item in items {
        if cancel.load(Ordering::Relaxed) || tx.is_closed() {
            return Ok(());
        }
        match item {
            ManifestItem::Dir { rel_path } => {
                let bytes = rel_path.as_bytes();
                if bytes.len() > u16::MAX as usize {
                    return Err(format!("path too long: '{}'", rel_path));
                }
                pending.push(STREAM_TAG_DIR);
                pending.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                pending.extend_from_slice(bytes);
                if pending.len() - pending_off >= TRANSFER_CHUNK_SIZE {
                    flush_pending(&mut pending, &mut pending_off, tx)?;
                }
            }
            ManifestItem::File {
                rel_path,
                disk_path,
                size,
            } => {
                let bytes = rel_path.as_bytes();
                if bytes.len() > u16::MAX as usize {
                    return Err(format!("path too long: '{}'", rel_path));
                }
                let file = match std::fs::File::open(&disk_path) {
                    Ok(f) => f,
                    Err(e) => {
                        if is_dir {
                            if let Ok(mut r) = report.lock() {
                                r.skipped.push((rel_path, format!("open failed: {}", e)));
                            }
                            continue;
                        }
                        return Err(format!("open '{}': {}", disk_path.display(), e));
                    }
                };
                let actual_size = match file.metadata() {
                    Ok(m) => m.len(),
                    Err(e) => {
                        if is_dir {
                            if let Ok(mut r) = report.lock() {
                                r.skipped.push((rel_path, format!("stat failed: {}", e)));
                            }
                            continue;
                        }
                        return Err(format!("stat '{}': {}", disk_path.display(), e));
                    }
                };
                if actual_size < size {
                    if is_dir {
                        if let Ok(mut r) = report.lock() {
                            r.skipped.push((
                                rel_path,
                                format!("file shrank ({} -> {} bytes)", size, actual_size),
                            ));
                        }
                        continue;
                    }
                    return Err(format!(
                        "file '{}' shrank while sending ({} -> {} bytes)",
                        disk_path.display(),
                        size,
                        actual_size
                    ));
                }
                if actual_size > size {
                    // Live file grew since manifest scan: send the initial `size`-byte
                    // snapshot so framing and SHA-256 stay valid without aborting.
                    if let Ok(mut r) = report.lock() {
                        r.grown.push(rel_path.clone());
                    }
                }
                pending.push(STREAM_TAG_FILE);
                pending.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                pending.extend_from_slice(bytes);
                pending.extend_from_slice(&size.to_be_bytes());

                let mut reader = std::io::BufReader::with_capacity(FILE_IO_BUF_SIZE, file);
                let mut hasher = sha2::Sha256::new();
                let mut remaining = size;
                let mut out_chunk = Vec::with_capacity(TRANSFER_CHUNK_SIZE);

                while remaining > 0 {
                    if cancel.load(Ordering::Relaxed) || tx.is_closed() {
                        return Ok(());
                    }
                    let want = remaining.min(TRANSFER_CHUNK_SIZE as u64) as usize;
                    let n = reader
                        .read(&mut read_buf[..want])
                        .map_err(|e| format!("read file: {}", e))?;
                    if n == 0 {
                        return Err("file truncated while sending".to_string());
                    }
                    hasher.update(&read_buf[..n]);
                    remaining -= n as u64;

                    let mut src_off = 0usize;
                    while src_off < n {
                        out_chunk.clear();
                        if pending_off < pending.len() {
                            let take = (pending.len() - pending_off).min(TRANSFER_CHUNK_SIZE);
                            out_chunk.extend_from_slice(&pending[pending_off..pending_off + take]);
                            pending_off += take;
                            if pending_off >= pending.len() {
                                pending.clear();
                                pending_off = 0;
                            }
                        }
                        let room = TRANSFER_CHUNK_SIZE - out_chunk.len();
                        let take = (n - src_off).min(room);
                        out_chunk.extend_from_slice(&read_buf[src_off..src_off + take]);
                        src_off += take;
                        if out_chunk.len() == TRANSFER_CHUNK_SIZE {
                            let send = std::mem::replace(
                                &mut out_chunk,
                                Vec::with_capacity(TRANSFER_CHUNK_SIZE),
                            );
                            if tx.blocking_send(Ok(send)).is_err() {
                                return Ok(());
                            }
                        } else {
                            // Keep partial tail in `pending` so headers/next file pack tightly.
                            pending.extend_from_slice(&out_chunk);
                        }
                    }
                }
                let digest = hasher.finalize();
                pending.extend_from_slice(&digest);
                if pending.len() - pending_off >= TRANSFER_CHUNK_SIZE {
                    let full = pending[pending_off..pending_off + TRANSFER_CHUNK_SIZE].to_vec();
                    pending_off += TRANSFER_CHUNK_SIZE;
                    if pending_off >= pending.len() {
                        pending.clear();
                        pending_off = 0;
                    }
                    if tx.blocking_send(Ok(full)).is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }

    pending.push(STREAM_TAG_EOF);
    flush_pending(&mut pending, &mut pending_off, tx)?;
    Ok(())
}

#[cfg(any(feature = "ctl", test))]
impl ChunkSource for ManifestStreamer {
    async fn next_chunk(&mut self, _max_len: usize) -> Result<Option<Vec<u8>>, String> {
        match self.rx.recv().await {
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }
}

#[cfg(any(feature = "ctl", test))]
struct SyncOrderedReader<'a> {
    rx: mpsc::Receiver<Vec<u8>>,
    cancel: &'a std::sync::atomic::AtomicBool,
    buf: Vec<u8>,
    off: usize,
}

#[cfg(any(feature = "ctl", test))]
impl<'a> SyncOrderedReader<'a> {
    fn new(rx: mpsc::Receiver<Vec<u8>>, cancel: &'a std::sync::atomic::AtomicBool) -> Self {
        Self {
            rx,
            cancel,
            buf: Vec::new(),
            off: 0,
        }
    }

    fn refill(&mut self) -> Result<(), String> {
        if self.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        self.buf = self
            .rx
            .blocking_recv()
            .ok_or_else(|| "unexpected end of transfer stream".to_string())?;
        self.off = 0;
        Ok(())
    }

    fn read_exact(&mut self, dst: &mut [u8]) -> Result<(), String> {
        let mut filled = 0usize;
        while filled < dst.len() {
            if self.off >= self.buf.len() {
                self.refill()?;
            }
            let take = (self.buf.len() - self.off).min(dst.len() - filled);
            dst[filled..filled + take].copy_from_slice(&self.buf[self.off..self.off + take]);
            self.off += take;
            filled += take;
        }
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let mut b = [0u8; 2];
        self.read_exact(&mut b)?;
        Ok(u16::from_be_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let mut b = [0u8; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_be_bytes(b))
    }

    fn read_to_writer_and_hash<W: std::io::Write>(
        &mut self,
        writer: &mut W,
        mut remaining: u64,
        hasher: &mut sha2::Sha256,
        total_received: &mut u64,
        on_progress: &(impl Fn(u64) + Send),
    ) -> Result<(), String> {
        use sha2::Digest;

        while remaining > 0 {
            if self.off >= self.buf.len() {
                self.refill()?;
            }
            let avail = self.buf.len() - self.off;
            let take = (avail as u64).min(remaining) as usize;
            let slice = &self.buf[self.off..self.off + take];
            writer
                .write_all(slice)
                .map_err(|e| format!("write file: {}", e))?;
            hasher.update(slice);
            self.off += take;
            remaining -= take as u64;
            *total_received = total_received.saturating_add(take as u64);
            on_progress(*total_received);
        }
        Ok(())
    }
}

#[cfg(any(feature = "ctl", test))]
fn ensure_no_symlink_ancestors(root: &std::path::Path, rel: &std::path::Path) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to follow symlink '{}'", cur.display()));
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "ctl", test))]
async fn receive_manifest_stream(
    transfer_id: u64,
    dest_dir: &std::path::Path,
    offer_name: &str,
    is_dir: bool,
    ordered_rx: mpsc::Receiver<Vec<u8>>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    on_progress: impl Fn(u64) + Send + 'static,
) -> Result<std::path::PathBuf, String> {
    let dest_dir = dest_dir.to_path_buf();
    let offer_name = offer_name.to_string();
    tokio::task::spawn_blocking(move || {
        receive_manifest_stream_blocking(
            transfer_id,
            &dest_dir,
            &offer_name,
            is_dir,
            ordered_rx,
            &cancel,
            on_progress,
        )
    })
    .await
    .map_err(|e| format!("receiver disk task failed: {}", e))?
}

#[cfg(any(feature = "ctl", test))]
fn receive_manifest_stream_blocking(
    transfer_id: u64,
    dest_dir: &std::path::Path,
    offer_name: &str,
    is_dir: bool,
    ordered_rx: mpsc::Receiver<Vec<u8>>,
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: impl Fn(u64) + Send,
) -> Result<std::path::PathBuf, String> {
    use sha2::Digest;
    use std::io::Write;

    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create dir '{}': {}", dest_dir.display(), e))?;
    let safe_root = sanitize_relative_path(offer_name)?;
    if safe_root.components().count() != 1 {
        return Err(format!("invalid offer name '{}'", offer_name));
    }

    let final_root = unique_dest_path(&dest_dir.join(&safe_root), is_dir);
    let root_renamed_name = final_root
        .file_name()
        .ok_or_else(|| "invalid destination path".to_string())?
        .to_os_string();

    if is_dir {
        std::fs::create_dir_all(&final_root)
            .map_err(|e| format!("create dir '{}': {}", final_root.display(), e))?;
    }

    let remap_path = |raw: &str| -> Result<std::path::PathBuf, String> {
        let rel = sanitize_relative_path(raw)?;
        let mut comps = rel.components();
        let first = comps
            .next()
            .ok_or_else(|| format!("empty path '{}'", raw))?;
        if first.as_os_str() != safe_root.as_os_str() {
            return Err(format!(
                "path '{}' escapes offered root '{}'",
                raw, offer_name
            ));
        }
        if !is_dir && comps.clone().next().is_some() {
            return Err(format!("unexpected nested path '{}' for single file", raw));
        }
        let mut mapped = std::path::PathBuf::from(&root_renamed_name);
        for c in comps {
            mapped.push(c);
        }
        Ok(mapped)
    };

    let mut reader = SyncOrderedReader::new(ordered_rx, cancel);
    let mut total_received = 0u64;
    let mut file_seq = 0u64;

    loop {
        let tag = reader.read_u8()?;
        match tag {
            STREAM_TAG_EOF => {
                return Ok(final_root);
            }
            STREAM_TAG_DIR => {
                let len = reader.read_u16()? as usize;
                let mut name_bytes = vec![0u8; len];
                reader.read_exact(&mut name_bytes)?;
                let raw = std::str::from_utf8(&name_bytes)
                    .map_err(|_| "invalid UTF-8 directory path".to_string())?;
                let mapped = remap_path(raw)?;
                ensure_no_symlink_ancestors(dest_dir, &mapped)?;
                let target = dest_dir.join(mapped);
                std::fs::create_dir_all(&target)
                    .map_err(|e| format!("create dir '{}': {}", target.display(), e))?;
            }
            STREAM_TAG_FILE => {
                let len = reader.read_u16()? as usize;
                let mut name_bytes = vec![0u8; len];
                reader.read_exact(&mut name_bytes)?;
                let raw = std::str::from_utf8(&name_bytes)
                    .map_err(|_| "invalid UTF-8 file path".to_string())?;
                let size = reader.read_u64()?;
                let mapped = remap_path(raw)?;
                ensure_no_symlink_ancestors(dest_dir, &mapped)?;

                let target = if is_dir {
                    unique_dest_path(&dest_dir.join(&mapped), false)
                } else {
                    final_root.clone()
                };
                let parent = target.parent().unwrap_or(dest_dir);
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create dir '{}': {}", parent.display(), e))?;

                let tmp_path = parent.join(format!(".ygg-transfer-{}-{}.part", transfer_id, file_seq));
                file_seq += 1;

                let file = std::fs::File::create(&tmp_path)
                    .map_err(|e| format!("create temp file '{}': {}", tmp_path.display(), e))?;
                let mut writer = std::io::BufWriter::with_capacity(FILE_IO_BUF_SIZE, file);
                let mut hasher = sha2::Sha256::new();
                let res = reader.read_to_writer_and_hash(
                    &mut writer,
                    size,
                    &mut hasher,
                    &mut total_received,
                    &on_progress,
                );
                if let Err(e) = res {
                    drop(writer);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
                if let Err(e) = writer.flush() {
                    drop(writer);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!("flush '{}': {}", tmp_path.display(), e));
                }
                drop(writer);

                let mut expected_sha = [0u8; 32];
                if let Err(e) = reader.read_exact(&mut expected_sha) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
                let actual_sha = hasher.finalize();
                if actual_sha.as_slice() != expected_sha {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!("SHA-256 mismatch for '{}'", raw));
                }

                std::fs::rename(&tmp_path, &target)
                    .map_err(|e| format!("rename '{}' -> '{}': {}", tmp_path.display(), target.display(), e))?;
            }
            other => {
                return Err(format!("invalid transfer stream tag: {}", other));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CLI client entrypoints (feature `ctl`)
// ---------------------------------------------------------------------------

#[cfg(feature = "ctl")]
fn fmt_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut size = bytes as f64;
    let mut idx = 0usize;
    while size >= 1024.0 && idx + 1 < UNITS.len() {
        size /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.2} {}", size, UNITS[idx])
    }
}

#[cfg(feature = "ctl")]
fn make_progress_printer(
    label: &'static str,
    name: String,
    total: u64,
    extra: impl Fn() -> String + Send + Sync + 'static,
) -> impl Fn(u64) + Send + Sync + 'static {
    use ironwood::diag::AtomicU64;
    use std::io::Write;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    let started = Instant::now();
    let last_print_ms = AtomicU64::new(0); // 0 = never printed; stores elapsed_ms + 1
    move |done: u64| {
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let done_clamped = if total > 0 { done.min(total) } else { done };
        let is_final = total > 0 && done_clamped >= total;
        if !is_final {
            let prev = last_print_ms.load(Ordering::Relaxed);
            if prev != 0 && elapsed_ms.saturating_sub(prev - 1) < 200 {
                return;
            }
        }
        last_print_ms.store(elapsed_ms.saturating_add(1), Ordering::Relaxed);
        let elapsed = (elapsed_ms as f64 / 1000.0).max(0.001);
        let speed = (done_clamped as f64 / elapsed) as u64;
        let pct = if total > 0 {
            (done_clamped as f64 / total as f64 * 100.0).min(100.0)
        } else {
            100.0
        };
        let suffix = extra();
        let mut stderr = std::io::stderr().lock();
        let _ = write!(
            stderr,
            "\r{} {}: {:5.1}% ({} / {}, {}/s) {}   ",
            label,
            name,
            pct,
            fmt_bytes(done_clamped),
            fmt_bytes(total),
            fmt_bytes(speed),
            suffix
        );
        let _ = stderr.flush();
    }
}

#[cfg(feature = "ctl")]
async fn send_ipc_signal<W: AsyncWrite + Unpin>(
    writer: &mut W,
    peer_key: &[u8; 32],
    sig: &TransferSignal,
) -> Result<(), String> {
    let json = serde_json::to_vec(sig).map_err(|e| format!("serialize signal: {}", e))?;
    write_ipc_frame_parts(writer, IPC_FRAME_SIGNAL, peer_key, &json).await?;
    writer
        .flush()
        .await
        .map_err(|e| format!("ipc flush: {}", e))
}

#[cfg(feature = "ctl")]
async fn connect_admin_transfer(
    endpoint: &str,
    request_json: serde_json::Value,
) -> Result<
    (
        serde_json::Value,
        tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
        tokio::io::BufWriter<tokio::net::tcp::OwnedWriteHalf>,
    ),
    String,
> {
    use tokio::io::AsyncBufReadExt;

    let addr = endpoint.strip_prefix("tcp://").unwrap_or(endpoint);
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("Failed to connect to admin socket at {}: {}", endpoint, e))?;
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, read_half);

    let line = format!("{}\n", serde_json::to_string(&request_json).unwrap());
    write_half
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write admin request: {}", e))?;
    write_half
        .flush()
        .await
        .map_err(|e| format!("flush admin request: {}", e))?;

    let mut resp_line = String::new();
    if reader
        .read_line(&mut resp_line)
        .await
        .map_err(|e| format!("read admin response: {}", e))?
        == 0
    {
        return Err("Empty response from admin socket".to_string());
    }
    let resp: serde_json::Value = serde_json::from_str(resp_line.trim())
        .map_err(|e| format!("invalid admin response: {}", e))?;
    if resp.get("status").and_then(|v| v.as_str()) != Some("success") {
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        return Err(err.to_string());
    }
    // Sized for one full IPC frame so header + payload coalesce into one syscall.
    let writer = tokio::io::BufWriter::with_capacity(64 * 1024, write_half);
    Ok((resp["response"].clone(), reader, writer))
}

#[cfg(feature = "ctl")]
fn parse_key_32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid key hex: {}", e))?;
    bytes
        .try_into()
        .map_err(|_| "invalid public key length".to_string())
}

#[cfg(any(feature = "ctl", test))]
fn looks_like_transfer_target(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::Ipv6Addr>()
        .map_or(false, |ip| crate::address::is_valid_address(&ip.octets()))
}

/// Accept both `send <path> <target>` and `send <target> <path>`.
#[cfg(any(feature = "ctl", test))]
pub fn order_send_args<'a>(first: &'a str, second: &'a str) -> (&'a str, &'a str) {
    let first_exists = std::path::Path::new(first).exists();
    let second_exists = std::path::Path::new(second).exists();
    if first_exists && !second_exists {
        return (first, second);
    }
    if !first_exists && second_exists {
        return (second, first);
    }
    if looks_like_transfer_target(first) && !looks_like_transfer_target(second) {
        (second, first)
    } else {
        (first, second)
    }
}

#[cfg(feature = "ctl")]
pub async fn run_send(endpoint: &str, path_str: &str, target: &str) -> Result<(), String> {
    let manifest = collect_manifest(std::path::Path::new(path_str))?;
    let mut transfer_id: u64 = rand::random();
    if transfer_id == 0 {
        transfer_id = 1;
    }

    eprintln!(
        "Resolving {} and preparing '{}' ({} file(s), {})...",
        target,
        manifest.name,
        manifest.file_count,
        fmt_bytes(manifest.total_size)
    );

    let req = serde_json::json!({
        "request": "transferSend",
        "arguments": {
            "target": target,
            "id": transfer_id,
        },
        "keepalive": false,
    });
    let (info, mut reader, writer) = connect_admin_transfer(endpoint, req).await?;
    let peer_key_hex = info
        .get("key")
        .and_then(|v| v.as_str())
        .ok_or("missing key in daemon response")?;
    let peer_addr = info
        .get("address")
        .and_then(|v| v.as_str())
        .unwrap_or(target)
        .to_string();
    let peer_key = parse_key_32(peer_key_hex)?;

    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let (ack_tx, mut ack_rx) = mpsc::channel::<AckFrame>(128);
    let (sig_tx, mut sig_rx) = mpsc::channel::<TransferSignal>(32);

    let relay_task = tokio::spawn(async move {
        loop {
            let Ok(Some((kind, frame))) = read_ipc_frame(&mut reader).await else {
                break;
            };
            if frame.len() < 32 {
                continue;
            }
            if &frame[..32] != &peer_key[..] {
                continue;
            }
            let body = &frame[32..];
            match kind {
                IPC_FRAME_SIGNAL => {
                    if let Ok(sig) = serde_json::from_slice::<TransferSignal>(body) {
                        let _ = sig_tx.send(sig).await;
                    }
                }
                IPC_FRAME_DATA => {
                    if let Some(ack) = decode_ack_frame(body) {
                        let _ = ack_tx.try_send(ack);
                    }
                }
                _ => {}
            }
        }
    });

    let offer = TransferSignal::Offer {
        id: transfer_id,
        name: manifest.name.clone(),
        is_dir: manifest.is_dir,
        file_count: manifest.file_count,
        total_size: manifest.total_size,
        codecs: vec![CODEC_LZ4.to_string()],
    };

    eprintln!("Waiting for {} to accept (run `yggdrasil receive` on target)...", peer_addr);
    let offer_deadline = std::time::Instant::now() + TRANSFER_OFFER_TIMEOUT;
    let mut use_lz4 = false;
    let mut accepted = false;
    while std::time::Instant::now() < offer_deadline {
        {
            let mut w = writer.lock().await;
            send_ipc_signal(&mut *w, &peer_key, &offer).await?;
        }
        let wait = tokio::time::sleep(TRANSFER_OFFER_RETRY);
        tokio::pin!(wait);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let mut w = writer.lock().await;
                let _ = send_ipc_signal(&mut *w, &peer_key, &TransferSignal::Cancel { id: transfer_id }).await;
                relay_task.abort();
                return Err("cancelled".to_string());
            }
            sig = sig_rx.recv() => {
                match sig {
                    Some(TransferSignal::Accept { id, codec }) if id == transfer_id => {
                        use_lz4 = codec.as_deref() == Some(CODEC_LZ4);
                        accepted = true;
                        break;
                    }
                    Some(TransferSignal::Reject { id, reason }) if id == transfer_id => {
                        relay_task.abort();
                        return Err(reason.unwrap_or_else(|| "rejected by receiver".to_string()));
                    }
                    Some(TransferSignal::Cancel { id }) if id == transfer_id => {
                        relay_task.abort();
                        return Err("cancelled by receiver".to_string());
                    }
                    None => {
                        relay_task.abort();
                        return Err("connection to daemon closed".to_string());
                    }
                    _ => {}
                }
            }
            _ = &mut wait => {}
        }
    }
    if !accepted {
        let mut w = writer.lock().await;
        let _ = send_ipc_signal(&mut *w, &peer_key, &TransferSignal::Cancel { id: transfer_id }).await;
        relay_task.abort();
        return Err("timed out waiting for receiver to accept".to_string());
    }

    let started = std::time::Instant::now();
    let diag = Arc::new(SenderDiag::default());
    let diag_p = diag.clone();
    let report = Arc::new(Mutex::new(ManifestReport::default()));
    let mut streamer = ManifestStreamer::new(manifest.items, manifest.is_dir, report.clone());
    let progress = make_progress_printer(
        "Sending",
        manifest.name.clone(),
        manifest.total_size,
        move || diag_p.format(),
    );
    let writer_c = writer.clone();
    let res = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(&mut *w, &peer_key, &TransferSignal::Cancel { id: transfer_id }).await;
            Err("cancelled".to_string())
        }
        r = send_stream_reliable(
            transfer_id,
            use_lz4,
            &mut streamer,
            move |frame| {
                let writer_c = writer_c.clone();
                async move {
                    let mut w = writer_c.lock().await;
                    write_ipc_frame_parts(&mut *w, IPC_FRAME_DATA, &peer_key, &frame).await?;
                    w.flush().await.map_err(|e| format!("ipc flush: {}", e))
                }
            },
            || async { Ok(()) },
            &mut ack_rx,
            &mut sig_rx,
            &diag,
            progress,
        ) => r,
    };

    relay_task.abort();
    eprintln!();
    match res {
        Ok(stats) => {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            if stats.compressed_chunks > 0 && stats.wire_bytes < manifest.total_size {
                let ratio = manifest.total_size as f64 / stats.wire_bytes.max(1) as f64;
                eprintln!(
                    "Sent '{}' ({}) in {:.1}s ({}/s, wire {} via lz4, {:.2}x) {}.",
                    manifest.name,
                    fmt_bytes(manifest.total_size),
                    elapsed,
                    fmt_bytes((manifest.total_size as f64 / elapsed) as u64),
                    fmt_bytes(stats.wire_bytes),
                    ratio,
                    diag.format()
                );
            } else {
                eprintln!(
                    "Sent '{}' ({}) in {:.1}s ({}/s) {}.",
                    manifest.name,
                    fmt_bytes(manifest.total_size),
                    elapsed,
                    fmt_bytes((manifest.total_size as f64 / elapsed) as u64),
                    diag.format()
                );
            }
            if let Ok(r) = report.lock() {
                if !r.grown.is_empty() {
                    eprintln!(
                        "Note: {} file(s) grew during transfer; sent initial snapshot bytes.",
                        r.grown.len()
                    );
                }
                if !r.skipped.is_empty() {
                    eprintln!("Warning: skipped {} file(s):", r.skipped.len());
                    for (path, reason) in r.skipped.iter().take(10) {
                        eprintln!("  - {}: {}", path, reason);
                    }
                    if r.skipped.len() > 10 {
                        eprintln!("  ... and {} more", r.skipped.len() - 10);
                    }
                }
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(feature = "ctl")]
pub async fn run_receive(endpoint: &str, out_dir: &str, auto_yes: bool) -> Result<(), String> {
    let dest_dir = std::path::Path::new(out_dir);
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("cannot create destination '{}': {}", dest_dir.display(), e))?;

    let req = serde_json::json!({
        "request": "transferReceive",
        "arguments": {},
        "keepalive": false,
    });
    let (info, mut reader, writer) = connect_admin_transfer(endpoint, req).await?;
    let self_addr = info
        .get("self_address")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    eprintln!(
        "Waiting for incoming transfer on {} (saving to '{}')...",
        self_addr,
        dest_dir.display()
    );
    eprintln!("Send files with: yggdrasil send {} <path>", self_addr);

    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let (data_tx, mut data_rx) = mpsc::channel::<DataFrame>(RELAY_CHAN_CAP * 2);
    let (sig_tx, mut sig_rx) = mpsc::channel::<([u8; 32], TransferSignal)>(32);
    let allow_lz4 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let allow_lz4_c = allow_lz4.clone();
    let diag = Arc::new(ReceiverDiag::default());
    let diag_r = diag.clone();

    let relay_task = tokio::spawn(async move {
        loop {
            let Ok(Some((kind, frame))) = read_ipc_frame(&mut reader).await else {
                break;
            };
            if frame.len() < 32 {
                continue;
            }
            let mut from_key = [0u8; 32];
            from_key.copy_from_slice(&frame[..32]);
            let body = &frame[32..];
            match kind {
                IPC_FRAME_SIGNAL => {
                    if let Ok(sig) = serde_json::from_slice::<TransferSignal>(body) {
                        let _ = sig_tx.send((from_key, sig)).await;
                    }
                }
                IPC_FRAME_DATA => {
                    let lz4_ok = allow_lz4_c.load(std::sync::atomic::Ordering::Relaxed);
                    match decode_data_frame_with(body, lz4_ok) {
                        Some(df) => {
                            if data_tx.send(df).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            diag_r.bad.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let mut seen_rejected: Option<([u8; 32], u64)> = None;
    let (sender_key, transfer_id, offer_name, is_dir, total_size, use_lz4) = loop {
        let (from_key, sig) = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                relay_task.abort();
                return Err("cancelled".to_string());
            }
            item = sig_rx.recv() => match item {
                Some(v) => v,
                None => {
                    relay_task.abort();
                    return Err("connection to daemon closed".to_string());
                }
            }
        };
        let TransferSignal::Offer {
            id,
            name,
            is_dir,
            file_count,
            total_size,
            codecs,
        } = sig
        else {
            continue;
        };
        if seen_rejected == Some((from_key, id)) {
            continue;
        }
        let use_lz4 = codecs.iter().any(|c| c == CODEC_LZ4);
        let sender_ip = crate::address::addr_for_key(&from_key);
        let kind_label = if is_dir { "folder" } else { "file" };
        if auto_yes {
            eprintln!(
                "Accepting {} '{}' ({} file(s), {}) from {}...",
                kind_label,
                name,
                file_count,
                fmt_bytes(total_size),
                sender_ip
            );
            break (from_key, id, name, is_dir, total_size, use_lz4);
        }

        let prompt = format!(
            "Accept {} '{}' ({} file(s), {}) from {}? [y/N]: ",
            kind_label,
            name,
            file_count,
            fmt_bytes(total_size),
            sender_ip
        );
        let accepted = tokio::task::spawn_blocking(move || -> bool {
            use std::io::Write;
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "{}", prompt);
            let _ = stderr.flush();
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_err() {
                return false;
            }
            matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        })
        .await
        .unwrap_or(false);

        if accepted {
            break (from_key, id, name, is_dir, total_size, use_lz4);
        }
        seen_rejected = Some((from_key, id));
        let mut w = writer.lock().await;
        let _ = send_ipc_signal(
            &mut *w,
            &from_key,
            &TransferSignal::Reject {
                id,
                reason: Some("rejected by user".to_string()),
            },
        )
        .await;
        eprintln!("Rejected. Continuing to wait...");
    };

    allow_lz4.store(use_lz4, std::sync::atomic::Ordering::Relaxed);
    {
        let mut w = writer.lock().await;
        send_ipc_signal(
            &mut *w,
            &sender_key,
            &TransferSignal::Accept {
                id: transfer_id,
                codec: use_lz4.then(|| CODEC_LZ4.to_string()),
            },
        )
        .await?;
    }

    let started = std::time::Instant::now();
    let (ordered_tx, ordered_rx) = mpsc::channel::<Vec<u8>>(RECV_ORDERED_CHAN_CAP);
    let writer_ack = writer.clone();
    let diag_net = diag.clone();
    let recv_net_task = tokio::spawn(async move {
        recv_stream_reliable(transfer_id, &mut data_rx, ordered_tx, &diag_net, move |ack| {
            let writer_ack = writer_ack.clone();
            async move {
                let mut w = writer_ack.lock().await;
                write_ipc_frame_parts(&mut *w, IPC_FRAME_DATA, &sender_key, &ack).await?;
                w.flush().await.map_err(|e| format!("ipc flush: {}", e))
            }
        })
        .await
    });

    let cancel_io = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let diag_p = diag.clone();
    let progress = make_progress_printer(
        "Receiving",
        offer_name.clone(),
        total_size,
        move || diag_p.format(),
    );
    let parse_res = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            cancel_io.store(true, std::sync::atomic::Ordering::Relaxed);
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(&mut *w, &sender_key, &TransferSignal::Cancel { id: transfer_id }).await;
            Err("cancelled".to_string())
        }
        maybe_sig = async {
            loop {
                match sig_rx.recv().await {
                    Some((k, TransferSignal::Cancel { id })) if k == sender_key && id == transfer_id => {
                        cancel_io.store(true, std::sync::atomic::Ordering::Relaxed);
                        return Err("transfer cancelled by sender".to_string());
                    }
                    None => {
                        cancel_io.store(true, std::sync::atomic::Ordering::Relaxed);
                        return Err("connection to daemon closed".to_string());
                    }
                    _ => {}
                }
            }
        } => maybe_sig,
        r = receive_manifest_stream(
            transfer_id,
            dest_dir,
            &offer_name,
            is_dir,
            ordered_rx,
            cancel_io.clone(),
            progress,
        ) => r,
    };

    match &parse_res {
        Ok(_) => {
            let done = TransferSignal::Done {
                id: transfer_id,
                ok: true,
                error: None,
            };
            // Send Done twice to guard against single-packet loss over proto.
            for i in 0..2 {
                {
                    let mut w = writer.lock().await;
                    let _ = send_ipc_signal(&mut *w, &sender_key, &done).await;
                }
                if i == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                }
            }
        }
        Err(err) => {
            let done = TransferSignal::Done {
                id: transfer_id,
                ok: false,
                error: Some(err.clone()),
            };
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(&mut *w, &sender_key, &done).await;
        }
    }

    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), recv_net_task).await;
    relay_task.abort();
    eprintln!();

    match parse_res {
        Ok(saved_path) => {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            eprintln!(
                "Received '{}' ({}) in {:.1}s ({}/s) {}.",
                saved_path.display(),
                fmt_bytes(total_size),
                elapsed,
                fmt_bytes((total_size as f64 / elapsed) as u64),
                diag.format()
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(feature = "ctl")]
const BENCH_OFFER_NAME: &str = "__bench__";

#[cfg(feature = "ctl")]
struct BenchChunkSource {
    remaining: u64,
    pattern: Vec<u8>,
}

#[cfg(feature = "ctl")]
impl BenchChunkSource {
    fn new(total_bytes: u64) -> Self {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let pattern: Vec<u8> = (0..TRANSFER_CHUNK_SIZE)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        Self {
            remaining: total_bytes,
            pattern,
        }
    }
}

#[cfg(feature = "ctl")]
impl ChunkSource for BenchChunkSource {
    async fn next_chunk(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, String> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let take = self
            .remaining
            .min(max_len as u64)
            .min(self.pattern.len() as u64) as usize;
        self.remaining -= take as u64;
        Ok(Some(self.pattern[..take].to_vec()))
    }
}

/// Pure in-memory transfer benchmark (no disk I/O, no SHA-256, no LZ4).
#[cfg(feature = "ctl")]
pub async fn run_send_bench(endpoint: &str, target: &str, mb: u64) -> Result<(), String> {
    if mb == 0 {
        return Err("benchmark size must be > 0 MiB".to_string());
    }
    let total_size = mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| "benchmark size overflow".to_string())?;
    let mut transfer_id: u64 = rand::random();
    if transfer_id == 0 {
        transfer_id = 1;
    }

    eprintln!(
        "Bench: resolving {} for {} in-memory transfer (no disk, no SHA-256, no LZ4)...",
        target,
        fmt_bytes(total_size)
    );
    let req = serde_json::json!({
        "request": "transferSend",
        "arguments": {
            "target": target,
            "id": transfer_id,
        },
        "keepalive": false,
    });
    let (info, mut reader, writer) = connect_admin_transfer(endpoint, req).await?;
    let peer_key_hex = info
        .get("key")
        .and_then(|v| v.as_str())
        .ok_or("missing key in daemon response")?;
    let peer_addr = info
        .get("address")
        .and_then(|v| v.as_str())
        .unwrap_or(target)
        .to_string();
    let peer_key = parse_key_32(peer_key_hex)?;

    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let (ack_tx, mut ack_rx) = mpsc::channel::<AckFrame>(128);
    let (sig_tx, mut sig_rx) = mpsc::channel::<TransferSignal>(32);

    let relay_task = tokio::spawn(async move {
        loop {
            let Ok(Some((kind, frame))) = read_ipc_frame(&mut reader).await else {
                break;
            };
            if frame.len() < 32 || &frame[..32] != &peer_key[..] {
                continue;
            }
            let body = &frame[32..];
            match kind {
                IPC_FRAME_SIGNAL => {
                    if let Ok(sig) = serde_json::from_slice::<TransferSignal>(body) {
                        let _ = sig_tx.send(sig).await;
                    }
                }
                IPC_FRAME_DATA => {
                    if let Some(ack) = decode_ack_frame(body) {
                        let _ = ack_tx.try_send(ack);
                    }
                }
                _ => {}
            }
        }
    });

    let offer = TransferSignal::Offer {
        id: transfer_id,
        name: BENCH_OFFER_NAME.to_string(),
        is_dir: false,
        file_count: 1,
        total_size,
        codecs: vec![],
    };

    eprintln!(
        "Waiting for {} (run `yggdrasil recvbench` on target)...",
        peer_addr
    );
    let offer_deadline = std::time::Instant::now() + TRANSFER_OFFER_TIMEOUT;
    let mut accepted = false;
    while std::time::Instant::now() < offer_deadline {
        {
            let mut w = writer.lock().await;
            send_ipc_signal(&mut *w, &peer_key, &offer).await?;
        }
        let wait = tokio::time::sleep(TRANSFER_OFFER_RETRY);
        tokio::pin!(wait);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let mut w = writer.lock().await;
                let _ = send_ipc_signal(&mut *w, &peer_key, &TransferSignal::Cancel { id: transfer_id }).await;
                relay_task.abort();
                return Err("cancelled".to_string());
            }
            sig = sig_rx.recv() => match sig {
                Some(TransferSignal::Accept { id, .. }) if id == transfer_id => {
                    accepted = true;
                    break;
                }
                Some(TransferSignal::Reject { id, reason }) if id == transfer_id => {
                    relay_task.abort();
                    return Err(reason.unwrap_or_else(|| "rejected by receiver".to_string()));
                }
                Some(TransferSignal::Cancel { id }) if id == transfer_id => {
                    relay_task.abort();
                    return Err("cancelled by receiver".to_string());
                }
                None => {
                    relay_task.abort();
                    return Err("connection to daemon closed".to_string());
                }
                _ => {}
            },
            _ = &mut wait => {}
        }
    }
    if !accepted {
        let mut w = writer.lock().await;
        let _ = send_ipc_signal(&mut *w, &peer_key, &TransferSignal::Cancel { id: transfer_id }).await;
        relay_task.abort();
        return Err("timed out waiting for receiver to accept".to_string());
    }

    let started = std::time::Instant::now();
    let diag = Arc::new(SenderDiag::default());
    let diag_p = diag.clone();
    let mut src = BenchChunkSource::new(total_size);
    let progress = make_progress_printer("Bench TX", format!("{} MiB", mb), total_size, move || {
        diag_p.format()
    });
    let writer_c = writer.clone();
    let res = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(&mut *w, &peer_key, &TransferSignal::Cancel { id: transfer_id }).await;
            Err("cancelled".to_string())
        }
        r = send_stream_reliable(
            transfer_id,
            false,
            &mut src,
            move |frame| {
                let writer_c = writer_c.clone();
                async move {
                    let mut w = writer_c.lock().await;
                    write_ipc_frame_parts(&mut *w, IPC_FRAME_DATA, &peer_key, &frame).await?;
                    w.flush().await.map_err(|e| format!("ipc flush: {}", e))
                }
            },
            || async { Ok(()) },
            &mut ack_rx,
            &mut sig_rx,
            &diag,
            progress,
        ) => r,
    };

    relay_task.abort();
    eprintln!();
    match res {
        Ok(_) => {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let wait_pct = (diag.wait_us.load(std::sync::atomic::Ordering::Relaxed) as f64
                / (started.elapsed().as_micros().max(1) as f64)
                * 100.0)
                .min(100.0);
            eprintln!(
                "Bench TX done: {} in {:.1}s ({}/s, window_wait={:.1}%) {}.",
                fmt_bytes(total_size),
                elapsed,
                fmt_bytes((total_size as f64 / elapsed) as u64),
                wait_pct,
                diag.format()
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Sink receiver for `sendbench` (drops payload in memory, no disk I/O or SHA-256).
#[cfg(feature = "ctl")]
pub async fn run_receive_bench(endpoint: &str) -> Result<(), String> {
    let req = serde_json::json!({
        "request": "transferReceive",
        "arguments": {},
        "keepalive": false,
    });
    let (info, mut reader, writer) = connect_admin_transfer(endpoint, req).await?;
    let self_addr = info
        .get("self_address")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    eprintln!("Bench RX waiting on {} (discarding to memory)...", self_addr);

    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let (data_tx, mut data_rx) = mpsc::channel::<DataFrame>(RELAY_CHAN_CAP * 2);
    let (sig_tx, mut sig_rx) = mpsc::channel::<([u8; 32], TransferSignal)>(32);
    let diag = Arc::new(ReceiverDiag::default());
    let diag_r = diag.clone();

    let relay_task = tokio::spawn(async move {
        loop {
            let Ok(Some((kind, frame))) = read_ipc_frame(&mut reader).await else {
                break;
            };
            if frame.len() < 32 {
                continue;
            }
            let mut from_key = [0u8; 32];
            from_key.copy_from_slice(&frame[..32]);
            let body = &frame[32..];
            match kind {
                IPC_FRAME_SIGNAL => {
                    if let Ok(sig) = serde_json::from_slice::<TransferSignal>(body) {
                        let _ = sig_tx.send((from_key, sig)).await;
                    }
                }
                IPC_FRAME_DATA => match decode_data_frame_with(body, false) {
                    Some(df) => {
                        if data_tx.send(df).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        diag_r.bad.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                },
                _ => {}
            }
        }
    });

    let (sender_key, transfer_id, total_size) = loop {
        let (from_key, sig) = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                relay_task.abort();
                return Err("cancelled".to_string());
            }
            item = sig_rx.recv() => match item {
                Some(v) => v,
                None => {
                    relay_task.abort();
                    return Err("connection to daemon closed".to_string());
                }
            }
        };
        let TransferSignal::Offer {
            id,
            name,
            total_size,
            ..
        } = sig
        else {
            continue;
        };
        if name != BENCH_OFFER_NAME {
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(
                &mut *w,
                &from_key,
                &TransferSignal::Reject {
                    id,
                    reason: Some("receiver is in recvbench mode".to_string()),
                },
            )
            .await;
            continue;
        }
        eprintln!(
            "Accepting bench {} from {}...",
            fmt_bytes(total_size),
            crate::address::addr_for_key(&from_key)
        );
        break (from_key, id, total_size);
    };

    {
        let mut w = writer.lock().await;
        send_ipc_signal(
            &mut *w,
            &sender_key,
            &TransferSignal::Accept {
                id: transfer_id,
                codec: None,
            },
        )
        .await?;
    }

    let started = std::time::Instant::now();
    let (ordered_tx, mut ordered_rx) = mpsc::channel::<Vec<u8>>(TRANSFER_WINDOW * 2);
    let writer_ack = writer.clone();
    let diag_net = diag.clone();
    let recv_net_task = tokio::spawn(async move {
        recv_stream_reliable(transfer_id, &mut data_rx, ordered_tx, &diag_net, move |ack| {
            let writer_ack = writer_ack.clone();
            async move {
                let mut w = writer_ack.lock().await;
                write_ipc_frame_parts(&mut *w, IPC_FRAME_DATA, &sender_key, &ack).await?;
                w.flush().await.map_err(|e| format!("ipc flush: {}", e))
            }
        })
        .await
    });

    let diag_p = diag.clone();
    let progress = make_progress_printer("Bench RX", fmt_bytes(total_size), total_size, move || {
        diag_p.format()
    });
    let sink_res = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(&mut *w, &sender_key, &TransferSignal::Cancel { id: transfer_id }).await;
            Err("cancelled".to_string())
        }
        maybe_sig = async {
            loop {
                match sig_rx.recv().await {
                    Some((k, TransferSignal::Cancel { id })) if k == sender_key && id == transfer_id => {
                        return Err("bench cancelled by sender".to_string());
                    }
                    None => {
                        return Err("connection to daemon closed".to_string());
                    }
                    _ => {}
                }
            }
        } => maybe_sig,
        r = async {
            let mut received = 0u64;
            while received < total_size {
                let Some(chunk) = ordered_rx.recv().await else {
                    return Err("unexpected end of bench stream".to_string());
                };
                received = received.saturating_add(chunk.len() as u64);
                progress(received);
            }
            Ok(received)
        } => r,
    };

    drop(ordered_rx);
    match &sink_res {
        Ok(_) => {
            let done = TransferSignal::Done {
                id: transfer_id,
                ok: true,
                error: None,
            };
            for i in 0..2 {
                {
                    let mut w = writer.lock().await;
                    let _ = send_ipc_signal(&mut *w, &sender_key, &done).await;
                }
                if i == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                }
            }
        }
        Err(err) => {
            let done = TransferSignal::Done {
                id: transfer_id,
                ok: false,
                error: Some(err.clone()),
            };
            let mut w = writer.lock().await;
            let _ = send_ipc_signal(&mut *w, &sender_key, &done).await;
        }
    }

    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), recv_net_task).await;
    relay_task.abort();
    eprintln!();

    match sink_res {
        Ok(bytes) => {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            eprintln!(
                "Bench RX done: {} in {:.1}s ({}/s) {}.",
                fmt_bytes(bytes),
                elapsed,
                fmt_bytes((bytes as f64 / elapsed) as u64),
                diag.format()
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipc_frame_roundtrip_and_limit() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_ipc_frame(&mut a, IPC_FRAME_DATA, b"hello").await.unwrap();
        let got = read_ipc_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(got, (IPC_FRAME_DATA, b"hello".to_vec()));
        drop(a);
        assert!(read_ipc_frame(&mut b).await.unwrap().is_none());

        let too_big = vec![0u8; MAX_IPC_FRAME + 1];
        let (mut c, _d) = tokio::io::duplex(1024);
        assert!(write_ipc_frame(&mut c, IPC_FRAME_DATA, &too_big).await.is_err());
    }

    #[tokio::test]
    async fn ipc_frame_parts_roundtrip() {
        let (a, mut b) = tokio::io::duplex(4096);
        let mut w = tokio::io::BufWriter::new(a);
        let key = [0x5au8; 32];
        write_ipc_frame_parts(&mut w, IPC_FRAME_DATA, &key, b"payload-1")
            .await
            .unwrap();
        write_ipc_frame_parts(&mut w, IPC_FRAME_SIGNAL, &key, b"sig-2")
            .await
            .unwrap();
        w.flush().await.unwrap();

        let (k1, f1) = read_ipc_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(k1, IPC_FRAME_DATA);
        assert_eq!(&f1[..32], &key);
        assert_eq!(&f1[32..], b"payload-1");

        let (k2, f2) = read_ipc_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(k2, IPC_FRAME_SIGNAL);
        assert_eq!(&f2[..32], &key);
        assert_eq!(&f2[32..], b"sig-2");
    }

    #[test]
    fn signal_offer_accept_backward_compat() {
        // Legacy JSON without codecs/codec fields must deserialize cleanly.
        let old_offer: TransferSignal = serde_json::from_str(
            r#"{"t":"offer","id":7,"name":"a.bin","is_dir":false,"file_count":1,"total_size":5}"#,
        )
        .unwrap();
        assert_eq!(
            old_offer,
            TransferSignal::Offer {
                id: 7,
                name: "a.bin".into(),
                is_dir: false,
                file_count: 1,
                total_size: 5,
                codecs: vec![],
            }
        );

        let old_accept: TransferSignal =
            serde_json::from_str(r#"{"t":"accept","id":7}"#).unwrap();
        assert_eq!(
            old_accept,
            TransferSignal::Accept {
                id: 7,
                codec: None,
            }
        );

        let new_accept = TransferSignal::Accept {
            id: 7,
            codec: Some("lz4".into()),
        };
        let encoded = serde_json::to_string(&new_accept).unwrap();
        assert_eq!(
            serde_json::from_str::<TransferSignal>(&encoded).unwrap(),
            new_accept
        );
    }

    #[test]
    fn data_and_ack_frame_codec_roundtrip() {
        let df = encode_data_frame(42, 7, b"chunk-bytes");
        let parsed = decode_data_frame_with(&df, false).unwrap();
        assert_eq!(parsed.id, 42);
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.payload, b"chunk-bytes");
        assert!(decode_ack_frame(&df).is_none());

        let af = encode_ack_frame(42, 5, 0b10110);
        let parsed_ack = decode_ack_frame(&af).unwrap();
        assert_eq!(parsed_ack.id, 42);
        assert_eq!(parsed_ack.base, 5);
        assert_eq!(parsed_ack.bitmap, 0b10110);
        assert!(decode_data_frame_with(&af, true).is_none());
    }

    #[cfg(feature = "ctl")]
    #[test]
    fn lz4_compressor_auto_bypass_and_recovery() {
        let mut comp = Lz4Compressor::new(true);

        // Highly compressible chunk -> compressed frame smaller than raw.
        let compressible = vec![b'A'; TRANSFER_CHUNK_SIZE];
        let (frame, was_comp) = comp.encode_frame(1, 0, &compressible);
        assert!(was_comp);
        assert_eq!(frame[0], DATA_KIND_DATA_LZ4);
        assert!(frame.len() < compressible.len());

        // Rejected when LZ4 was not negotiated.
        assert!(decode_data_frame_with(&frame, false).is_none());
        let decoded = decode_data_frame_with(&frame, true).unwrap();
        assert_eq!(decoded.payload, compressible);

        // Reject oversized orig_len header.
        let mut bad = frame.to_vec();
        bad[13..17].copy_from_slice(&((MAX_DECOMPRESSED_CHUNK as u32) + 1).to_be_bytes());
        assert!(decode_data_frame_with(&bad, true).is_none());

        // Incompressible pseudo-random chunk -> sent raw, triggers skip streak.
        let mut state = 0x1234_5678_9abc_def0u64;
        let random_chunk: Vec<u8> = (0..TRANSFER_CHUNK_SIZE)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 33) as u8
            })
            .collect();
        for seq in 1..=LZ4_INCOMP_STREAK_LIMIT {
            let (f, c) = comp.encode_frame(1, seq, &random_chunk);
            assert!(!c);
            assert_eq!(f[0], DATA_KIND_DATA);
        }
        assert_eq!(comp.skip_interval, LZ4_SKIP_PROBE_INIT);
        assert_eq!(comp.skip_left, LZ4_SKIP_PROBE_INIT);

        // During skip window, even compressible chunks pass through raw.
        let (_, c_skip) = comp.encode_frame(1, 10, &compressible);
        assert!(!c_skip);

        // Single failed probe doubles backoff (16 -> 32) without retrying 4x in a row.
        comp.skip_left = 0;
        let (_, c_probe) = comp.encode_frame(1, 11, &random_chunk);
        assert!(!c_probe);
        assert_eq!(comp.skip_interval, LZ4_SKIP_PROBE_INIT * 2);
        assert_eq!(comp.skip_left, LZ4_SKIP_PROBE_INIT * 2);

        // Backoff is capped at LZ4_SKIP_PROBE_MAX.
        comp.skip_interval = LZ4_SKIP_PROBE_MAX;
        comp.skip_left = 0;
        let (_, _) = comp.encode_frame(1, 12, &random_chunk);
        assert_eq!(comp.skip_interval, LZ4_SKIP_PROBE_MAX);

        // After skip expires, a compressible chunk resets backoff immediately.
        comp.skip_left = 0;
        let (_, c_rec) = comp.encode_frame(1, 20, &compressible);
        assert!(c_rec);
        assert_eq!(comp.skip_interval, 0);
        assert_eq!(comp.skip_left, 0);
        assert_eq!(comp.incomp_streak, 0);
    }

    #[test]
    fn sanitize_relative_path_blocks_traversal_and_absolute() {
        assert!(sanitize_relative_path("foo/bar.txt").is_ok());
        assert!(sanitize_relative_path("single.bin").is_ok());
        assert!(sanitize_relative_path("").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path("foo/../bar").is_err());
        assert!(sanitize_relative_path("../secret").is_err());
        assert!(sanitize_relative_path("foo/./bar").is_err());
        assert!(sanitize_relative_path("foo\\bar").is_err());
        assert!(sanitize_relative_path("C:/Windows/win.ini").is_err());
        assert!(sanitize_relative_path("foo//bar").is_err());
        assert!(sanitize_relative_path("foo\0bar").is_err());
    }

    #[test]
    fn unique_dest_path_adds_numbered_suffix() {
        let root = std::env::temp_dir().join(format!("ygg-xfer-uniq-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&root).unwrap();

        let f = root.join("report.pdf");
        assert_eq!(unique_dest_path(&f, false), f);
        std::fs::write(&f, b"1").unwrap();
        let f1 = root.join("report (1).pdf");
        assert_eq!(unique_dest_path(&f, false), f1);
        std::fs::write(&f1, b"2").unwrap();
        assert_eq!(unique_dest_path(&f, false), root.join("report (2).pdf"));

        let d = root.join("photos");
        std::fs::create_dir(&d).unwrap();
        assert_eq!(unique_dest_path(&d, true), root.join("photos (1)"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn transfer_hub_routes_offer_accept_data_ack_and_cleans_up_on_drop() {
        let hub = Arc::new(TransferHub::new());
        let sender_key = [0x11u8; 32];
        let recv_key = [0x22u8; 32];
        let id = 99u64;

        let (mut s_rx, s_guard) = hub.register_sender(id).unwrap();
        let (mut r_rx, r_guard) = hub.register_receiver().unwrap();
        assert!(hub.register_receiver().is_err());

        let offer = serde_json::to_vec(&TransferSignal::Offer {
            id,
            name: "a.bin".into(),
            is_dir: false,
            file_count: 1,
            total_size: 10,
            codecs: vec!["lz4".into()],
        })
        .unwrap();
        hub.dispatch_signal(sender_key, offer);
        let (k, fk, _) = r_rx.recv().await.unwrap();
        assert_eq!((k, fk), (IPC_FRAME_SIGNAL, sender_key));

        let accept = serde_json::to_vec(&TransferSignal::Accept {
            id,
            codec: Some("lz4".into()),
        })
        .unwrap();
        hub.dispatch_signal(recv_key, accept);
        let (k, fk, _) = s_rx.recv().await.unwrap();
        assert_eq!((k, fk), (IPC_FRAME_SIGNAL, recv_key));

        hub.dispatch_data(sender_key, encode_data_frame(id, 0, b"hi").as_ref().clone());
        assert_eq!(r_rx.recv().await.unwrap().0, IPC_FRAME_DATA);

        hub.dispatch_data(recv_key, encode_ack_frame(id, 1, 0));
        assert_eq!(s_rx.recv().await.unwrap().0, IPC_FRAME_DATA);

        drop(s_guard);
        drop(r_guard);
        assert!(hub.register_receiver().is_ok());
        assert!(hub.register_sender(id).is_ok());
    }

    #[tokio::test]
    async fn send_and_receive_files_and_folders_roundtrip_with_collision_suffix() {
        let tmp = std::env::temp_dir().join(format!("ygg-xfer-e2e-{}", rand::random::<u64>()));
        let src_dir = tmp.join("src");
        let dst_dir = tmp.join("dst");
        let folder = src_dir.join("bundle");
        std::fs::create_dir_all(folder.join("nested")).unwrap();
        std::fs::create_dir_all(folder.join("empty_sub")).unwrap();
        let big_payload: Vec<u8> = (0..(TRANSFER_CHUNK_SIZE * 5 + 321))
            .map(|i| ((i / 32) % 13) as u8) // compressible pattern exercises LZ4
            .collect();
        std::fs::write(folder.join("nested/data.bin"), &big_payload).unwrap();
        std::fs::write(folder.join("empty.txt"), b"").unwrap();
        // Pre-create `dst/bundle` so collision suffix `bundle (1)` is exercised.
        std::fs::create_dir_all(dst_dir.join("bundle")).unwrap();

        let manifest = collect_manifest(&folder).unwrap();
        assert!(manifest.is_dir);
        assert_eq!(manifest.file_count, 2);
        assert_eq!(manifest.total_size, big_payload.len() as u64);

        let transfer_id = 777u64;
        let (data_tx, mut data_rx) = mpsc::channel::<DataFrame>(64);
        let (ack_tx, mut ack_rx) = mpsc::channel::<AckFrame>(64);
        let (sig_tx, mut sig_rx) = mpsc::channel::<TransferSignal>(8);
        let (ordered_tx, ordered_rx) = mpsc::channel::<Vec<u8>>(TRANSFER_WINDOW);
        let use_lz4 = cfg!(feature = "ctl");

        // Simulate deterministic loss (drop first transmission of seq 1 and 3)
        // plus one duplicate of seq 0 to test selective ACK, fast retransmit, and LZ4.
        let dropped = Arc::new(Mutex::new(std::collections::HashSet::<u32>::new()));
        let dropped_c = dropped.clone();
        let data_tx_c = data_tx.clone();
        let report = Arc::new(Mutex::new(ManifestReport::default()));
        let mut streamer = ManifestStreamer::new(manifest.items, manifest.is_dir, report);

        let s_diag = SenderDiag::default();
        let sender = tokio::spawn(async move {
            send_stream_reliable(
                transfer_id,
                use_lz4,
                &mut streamer,
                move |raw| {
                    let df = decode_data_frame_with(&raw, use_lz4).unwrap();
                    let dropped_c = dropped_c.clone();
                    let data_tx_c = data_tx_c.clone();
                    async move {
                        if matches!(df.seq, 1 | 3) {
                            let mut set = dropped_c.lock().unwrap();
                            if set.insert(df.seq) {
                                return Ok(()); // drop first attempt
                            }
                        }
                        if df.seq == 0 {
                            let _ = data_tx_c.send(df.clone()).await; // duplicate
                        }
                        let _ = data_tx_c.send(df).await;
                        Ok(())
                    }
                },
                || async { Ok(()) },
                &mut ack_rx,
                &mut sig_rx,
                &s_diag,
                |_| {},
            )
            .await
        });

        let r_diag = ReceiverDiag::default();
        let recv_net = tokio::spawn(async move {
            recv_stream_reliable(transfer_id, &mut data_rx, ordered_tx, &r_diag, move |raw| {
                let ack = decode_ack_frame(&raw).unwrap();
                let ack_tx = ack_tx.clone();
                async move {
                    let _ = ack_tx.send(ack).await;
                    Ok(())
                }
            })
            .await
        });

        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saved_root = receive_manifest_stream(
            transfer_id,
            &dst_dir,
            &manifest.name,
            manifest.is_dir,
            ordered_rx,
            cancel,
            |_| {},
        )
        .await
        .unwrap();

        sig_tx
            .send(TransferSignal::Done {
                id: transfer_id,
                ok: true,
                error: None,
            })
            .await
            .unwrap();

        let stats = sender.await.unwrap().unwrap();
        let _ = recv_net.await.unwrap();

        if use_lz4 {
            assert!(stats.compressed_chunks > 0, "expected LZ4 to compress payload");
            assert!(stats.wire_bytes < manifest.total_size);
        }
        assert_eq!(saved_root, dst_dir.join("bundle (1)"));
        assert!(saved_root.join("empty_sub").is_dir());
        assert_eq!(std::fs::read(saved_root.join("empty.txt")).unwrap(), b"");
        assert_eq!(
            std::fs::read(saved_root.join("nested/data.bin")).unwrap(),
            big_payload
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn manifest_streamer_handles_grown_and_skipped_files() {
        let tmp = std::env::temp_dir().join(format!("ygg-xfer-live-{}", rand::random::<u64>()));
        let src_dir = tmp.join("src");
        let dst_dir = tmp.join("dst");
        let folder = src_dir.join("logs");
        std::fs::create_dir_all(&folder).unwrap();

        let grown_path = folder.join("app.log");
        let shrunk_path = folder.join("rot.log");
        let gone_path = folder.join("gone.log");
        let ok_path = folder.join("ok.log");
        std::fs::write(&grown_path, b"hello").unwrap();
        std::fs::write(&shrunk_path, b"0123456789").unwrap();
        std::fs::write(&gone_path, b"temp").unwrap();
        std::fs::write(&ok_path, b"good").unwrap();

        let manifest = collect_manifest(&folder).unwrap();
        // Simulate live changes between manifest scan and actual read.
        std::fs::write(&grown_path, b"hello-and-new-lines").unwrap();
        std::fs::write(&shrunk_path, b"01").unwrap();
        std::fs::remove_file(&gone_path).unwrap();

        let report = Arc::new(Mutex::new(ManifestReport::default()));
        let (tx, mut rx) = mpsc::channel::<Result<Vec<u8>, String>>(TRANSFER_WINDOW);
        let report_c = report.clone();
        tokio::task::spawn_blocking(move || {
            let cancel = std::sync::atomic::AtomicBool::new(false);
            stream_manifest_blocking(manifest.items, true, &report_c, &tx, &cancel).unwrap();
        })
        .await
        .unwrap();

        let (ordered_tx, ordered_rx) = mpsc::channel::<Vec<u8>>(TRANSFER_WINDOW);
        while let Some(chunk) = rx.recv().await {
            ordered_tx.send(chunk.unwrap()).await.unwrap();
        }
        drop(ordered_tx);

        let cancel_rx = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saved = receive_manifest_stream(1, &dst_dir, "logs", true, ordered_rx, cancel_rx, |_| {})
            .await
            .unwrap();

        assert_eq!(std::fs::read(saved.join("app.log")).unwrap(), b"hello");
        assert_eq!(std::fs::read(saved.join("ok.log")).unwrap(), b"good");
        assert!(!saved.join("rot.log").exists());
        assert!(!saved.join("gone.log").exists());

        let r = report.lock().unwrap();
        assert_eq!(r.grown, vec!["logs/app.log".to_string()]);
        assert_eq!(r.skipped.len(), 2);
        assert!(r.skipped.iter().any(|(p, _)| p == "logs/rot.log"));
        assert!(r.skipped.iter().any(|(p, _)| p == "logs/gone.log"));
        drop(r);

        // Single-file transfer must still fail if the file shrank before sending.
        let single_manifest = collect_manifest(&shrunk_path).unwrap();
        std::fs::write(&shrunk_path, b"").unwrap();
        let single_report = Arc::new(Mutex::new(ManifestReport::default()));
        let (tx2, _rx2) = mpsc::channel::<Result<Vec<u8>, String>>(4);
        let single_res = tokio::task::spawn_blocking(move || {
            let cancel = std::sync::atomic::AtomicBool::new(false);
            stream_manifest_blocking(single_manifest.items, false, &single_report, &tx2, &cancel)
        })
        .await
        .unwrap();
        assert!(single_res.is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn send_stream_fast_retransmits_once_per_chunk() {
        struct CountSource(u32);
        impl ChunkSource for CountSource {
            async fn next_chunk(&mut self, _max_len: usize) -> Result<Option<Vec<u8>>, String> {
                if self.0 == 0 {
                    Ok(None)
                } else {
                    self.0 -= 1;
                    Ok(Some(vec![0x42u8; 64]))
                }
            }
        }

        let id = 1234u64;
        let mut src = CountSource(10);
        let (ack_tx, mut ack_rx) = mpsc::channel::<AckFrame>(16);
        let (sig_tx, mut sig_rx) = mpsc::channel::<TransferSignal>(4);
        let sent = Arc::new(Mutex::new(Vec::<u32>::new()));
        let sent_c = sent.clone();
        let diag = SenderDiag::default();

        // 7 cumulative SACKs past missing seq 0 must trigger only one fast retransmit.
        for s in 1..=7u32 {
            ack_tx
                .send(AckFrame {
                    id,
                    base: 0,
                    bitmap: 1u32 << s,
                })
                .await
                .unwrap();
        }
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let _ = sig_tx
                .send(TransferSignal::Done {
                    id,
                    ok: true,
                    error: None,
                })
                .await;
        });

        send_stream_reliable(
            id,
            false,
            &mut src,
            move |raw| {
                let df = decode_data_frame_with(&raw, false).unwrap();
                let sent_c = sent_c.clone();
                async move {
                    sent_c.lock().unwrap().push(df.seq);
                    Ok(())
                }
            },
            || async { Ok(()) },
            &mut ack_rx,
            &mut sig_rx,
            &diag,
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(diag.fretx.load(std::sync::atomic::Ordering::Relaxed), 1);
        let seq0_count = sent.lock().unwrap().iter().filter(|&&s| s == 0).count();
        assert_eq!(seq0_count, 2, "expected 1 initial send + 1 fast retransmit");
    }

    #[test]
    fn order_send_args_accepts_both_orders() {
        let addr = "201:433d:ccbc:7601:8187:40d7:ca64:94ef";
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let missing = "__definitely_missing_ygg_send_test__";

        assert_eq!(order_send_args(missing, addr), (missing, addr));
        assert_eq!(order_send_args(addr, missing), (missing, addr));
        assert_eq!(order_send_args(key, missing), (missing, key));
        assert_eq!(order_send_args(missing, key), (missing, key));

        // Existing path always wins regardless of position.
        assert_eq!(order_send_args(addr, "."), (".", addr));
        assert_eq!(order_send_args(".", addr), (".", addr));
        assert_eq!(order_send_args("my_host", "."), (".", "my_host"));
    }
}
