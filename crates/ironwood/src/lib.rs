pub mod types;
pub mod config;
pub mod core;

pub(crate) mod crypto;
pub(crate) mod wire;
pub(crate) mod traffic;
pub(crate) mod bloom;
pub(crate) mod pathfinder;
pub(crate) mod router;
pub(crate) mod peers;
pub mod encrypted;
pub mod signed;

// Re-export primary public API
pub use crate::core::{
    new_packet_conn, AtomicU64, DebugSnapshot, IronwoodCounterSnapshot, PacketConnImpl, PathEntry,
    PeerInfo, TreeEntry,
};
pub use crate::encrypted::{
    new_encrypted_packet_conn, EncryptedDiagSnapshot, EncryptedPacketConn, SessionEntry,
};
pub use crate::peers::PeerDiagInfo;
pub use crate::signed::{new_signed_packet_conn, SignedPacketConn};
pub use crate::types::{is_public_key_valid, Addr, DatagramChannel, Error, PacketConn, Result};
pub use crate::config::{BandwidthConfig, Config};
