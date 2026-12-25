//! The message envelope used in every Latticeway queue and on the wire.
//!
//! Fixed binary layout, little-endian, no allocation to read:
//!
//! | Offset | Field | Meaning |
//! |---|---|---|
//! | 0 | u8 version | 1 |
//! | 1 | u8 peer_len | length of `peer` |
//! | 2 | u16 msg_type | application-defined |
//! | 4 | u16 flags | application-defined |
//! | 6 | u16 reserved | 0 |
//! | 8 | u64 correlation_id | request/response association |
//! | 16 | u64 send_ts_ns | when the original sender created it (Unix ns) |
//! | 24 | u64 recv_ts_ns | when the receiving bridge stored it (Unix ns) |
//! | 32 | u64 origin_journal | id of the journal it came from (set by bridges) |
//! | 40 | u64 origin_index | its index in that journal (sequence number) |
//! | 48 | peer | gateway queues: the device (sender in c2s, recipient in s2c); empty on devices |
//! | 48 + peer_len | payload | the application message |
//!
//! `(origin_journal, origin_index)` is the idempotency key: a bridge never
//! stores the same pair twice.

pub const VERSION: u8 = 1;
pub const HEADER: usize = 48;
pub const MAX_PEER: usize = 255;

/// Wall-clock nanoseconds since the Unix epoch.
#[inline]
pub fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Meta {
    pub msg_type: u16,
    pub flags: u16,
    pub correlation_id: u64,
    pub send_ts_ns: u64,
    pub recv_ts_ns: u64,
    pub origin_journal: u64,
    pub origin_index: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub meta: Meta,
    pub peer: &'a str,
    pub payload: &'a [u8],
}

impl<'a> Envelope<'a> {
    #[inline]
    pub fn encoded_len(&self) -> usize {
        HEADER + self.peer.len() + self.payload.len()
    }

    /// Writes the envelope into `out`, which must be exactly
    /// [`encoded_len`](Self::encoded_len) bytes.
    #[inline]
    pub fn encode_into(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.encoded_len());
        let m = &self.meta;
        let plen = self.peer.len().min(MAX_PEER);
        out[0] = VERSION;
        out[1] = plen as u8;
        out[2..4].copy_from_slice(&m.msg_type.to_le_bytes());
        out[4..6].copy_from_slice(&m.flags.to_le_bytes());
        out[6..8].copy_from_slice(&[0, 0]);
        out[8..16].copy_from_slice(&m.correlation_id.to_le_bytes());
        out[16..24].copy_from_slice(&m.send_ts_ns.to_le_bytes());
        out[24..32].copy_from_slice(&m.recv_ts_ns.to_le_bytes());
        out[32..40].copy_from_slice(&m.origin_journal.to_le_bytes());
        out[40..48].copy_from_slice(&m.origin_index.to_le_bytes());
        out[HEADER..HEADER + plen].copy_from_slice(&self.peer.as_bytes()[..plen]);
        out[HEADER + plen..].copy_from_slice(self.payload);
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = vec![0u8; self.encoded_len()];
        self.encode_into(&mut v);
        v
    }

    /// Parses an envelope; `None` if it is not one.
    #[inline]
    pub fn decode(b: &'a [u8]) -> Option<Self> {
        if b.len() < HEADER || b[0] != VERSION {
            return None;
        }
        let plen = b[1] as usize;
        if b.len() < HEADER + plen {
            return None;
        }
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u64_at = |i: usize| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[i..i + 8]);
            u64::from_le_bytes(a)
        };
        let peer = std::str::from_utf8(&b[HEADER..HEADER + plen]).ok()?;
        Some(Self {
            meta: Meta {
                msg_type: u16_at(2),
                flags: u16_at(4),
                correlation_id: u64_at(8),
                send_ts_ns: u64_at(16),
                recv_ts_ns: u64_at(24),
                origin_journal: u64_at(32),
                origin_index: u64_at(40),
            },
            peer,
            payload: &b[HEADER + plen..],
        })
    }
}

/// Reads only the peer field (for routing without a full decode).
#[inline]
pub fn peer_of(b: &[u8]) -> Option<&str> {
    if b.len() < HEADER || b[0] != VERSION {
        return None;
    }
    let plen = b[1] as usize;
    std::str::from_utf8(b.get(HEADER..HEADER + plen)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let e = Envelope {
            meta: Meta {
                msg_type: 7,
                flags: 1,
                correlation_id: 99,
                send_ts_ns: 1,
                recv_ts_ns: 2,
                origin_journal: 3,
                origin_index: 4,
            },
            peer: "zt1abc",
            payload: b"pay",
        };
        let v = e.to_vec();
        assert_eq!(Envelope::decode(&v), Some(e));
        assert_eq!(peer_of(&v), Some("zt1abc"));
        assert!(Envelope::decode(&v[..10]).is_none());
        let mut bad = v.clone();
        bad[0] = 9;
        assert!(Envelope::decode(&bad).is_none());
        let mut short = v.clone();
        short[1] = 200;
        assert!(Envelope::decode(&short).is_none());
    }
}
