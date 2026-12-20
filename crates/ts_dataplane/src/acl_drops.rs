use std::sync::{Mutex, PoisonError};
use ts_transport::PeerId;

/// Fixed capacity of [`AclDropLog`] (Retains the most recent 64 inbound ACL drops).
pub const ACL_DROP_RING_CAP: usize = 64;

/// A single inbound packet blocked by the node's packet filter / shields-up policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclDropRecord {
    /// Monotonic 1-based sequence number assigned at drop time.
    pub seq: u64,
    /// Unix epoch timestamp in milliseconds when the drop was recorded.
    pub timestamp_ms: u64,
    /// WireGuard peer session that decrypted the packet.
    pub peer_id: PeerId,
    /// Decrypted source socket address (port `0` for portless protocols).
    pub src: std::net::SocketAddr,
    /// Decrypted destination socket address (port `0` for portless protocols).
    pub dst: std::net::SocketAddr,
    /// IPv4 protocol / IPv6 next-header byte (`255` if outside `0..=255`).
    pub ip_proto: u8,
    /// Whether `shields-up` was active when the packet was dropped.
    pub shields_up: bool,
}

#[derive(Debug)]
struct AclDropRing {
    next_seq: u64,
    write_idx: usize,
    len: usize,
    entries: [Option<AclDropRecord>; ACL_DROP_RING_CAP],
}

impl Default for AclDropRing {
    fn default() -> Self {
        Self {
            next_seq: 0,
            write_idx: 0,
            len: 0,
            entries: [None; ACL_DROP_RING_CAP],
        }
    }
}

/// Zero-`unsafe`, bounded fixed-slot ring buffer retaining the most recent ACL drops.
#[derive(Debug, Default)]
pub struct AclDropLog {
    inner: Mutex<AclDropRing>,
}

impl AclDropLog {
    /// Create an empty [`AclDropLog`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a dropped packet without allocating on the dataplane hot path.
    pub fn record(
        &self,
        timestamp_ms: u64,
        peer_id: PeerId,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        ip_proto: u8,
        shields_up: bool,
    ) -> u64 {
        let mut ring = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        ring.next_seq = ring.next_seq.saturating_add(1);
        let seq = ring.next_seq;
        let idx = ring.write_idx;
        ring.entries[idx] = Some(AclDropRecord {
            seq,
            timestamp_ms,
            peer_id,
            src,
            dst,
            ip_proto,
            shields_up,
        });
        ring.write_idx = (idx + 1) % ACL_DROP_RING_CAP;
        if ring.len < ACL_DROP_RING_CAP {
            ring.len += 1;
        }
        seq
    }

    /// Return retained drop records ordered oldest-to-newest, optionally clearing the ring.
    pub fn snapshot(&self, clear: bool) -> Vec<AclDropRecord> {
        let mut ring = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::with_capacity(ring.len);
        let start = if ring.len == ACL_DROP_RING_CAP {
            ring.write_idx
        } else {
            0
        };
        for offset in 0..ring.len {
            let idx = (start + offset) % ACL_DROP_RING_CAP;
            if let Some(rec) = ring.entries[idx] {
                out.push(rec);
            }
            if clear {
                ring.entries[idx] = None;
            }
        }
        if clear {
            ring.write_idx = 0;
            ring.len = 0;
        }
        out
    }
}
