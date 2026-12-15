//! ZTSL wire frame.
//!
//! ```text
//!  0      2    3     4        6        8        12               20       24
//!  +------+----+-----+--------+--------+--------+----------------+--------+
//!  | 'ZT' | v  |flags| opcode | rsvd=0 | epoch  |      seq       |  len   |
//!  +------+----+-----+--------+--------+--------+----------------+--------+
//!  | AES-256-GCM ciphertext || 16-byte tag  (len bytes)                    |
//! ```
//!
//! The whole header, plus the session ID and QUIC stream ID, is the AEAD
//! associated data, so the opcode, epoch and sequence are authenticated
//! ("opcode binding" from ZTSL, done with AEAD rather than three signatures
//! per message, which keeps per-frame cost to one AES-GCM operation).

use crate::crypto::AEAD_TAG_LEN;
use crate::error::{Result, ZtError};
use crate::opcode::Opcode;

pub const MAGIC: [u8; 2] = *b"ZT";
pub const HEADER_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub opcode: Opcode,
    pub epoch: u32,
    pub seq: u64,
    pub len: u32,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..2].copy_from_slice(&MAGIC);
        h[2] = self.version;
        h[3] = 0; // flags: none defined in version 1; must be zero
        h[4..6].copy_from_slice(&self.opcode.as_u16().to_be_bytes());
        // h[6..8] reserved, zero
        h[8..12].copy_from_slice(&self.epoch.to_be_bytes());
        h[12..20].copy_from_slice(&self.seq.to_be_bytes());
        h[20..24].copy_from_slice(&self.len.to_be_bytes());
        h
    }

    /// Parses and validates a header. `max_payload` bounds the allocation a
    /// peer can cause; it is checked before any buffer is allocated.
    pub fn decode(h: &[u8; HEADER_LEN], max_payload: usize) -> Result<Self> {
        if h[0..2] != MAGIC {
            return Err(ZtError::Malformed("bad magic"));
        }
        if h[2] != crate::PROTOCOL_VERSION {
            return Err(ZtError::Malformed("unsupported version"));
        }
        if h[3] != 0 || h[6] != 0 || h[7] != 0 {
            return Err(ZtError::Malformed("reserved bits set"));
        }
        let opcode = Opcode::try_from(u16::from_be_bytes([h[4], h[5]]))?;
        let epoch = u32::from_be_bytes(h[8..12].try_into().expect("4"));
        let seq = u64::from_be_bytes(h[12..20].try_into().expect("8"));
        let len = u32::from_be_bytes(h[20..24].try_into().expect("4"));
        if (len as usize) < AEAD_TAG_LEN {
            return Err(ZtError::Malformed("frame shorter than tag"));
        }
        if (len as usize) > max_payload + AEAD_TAG_LEN {
            return Err(ZtError::Limit("frame too large"));
        }
        Ok(Self {
            version: h[2],
            opcode,
            epoch,
            seq,
            len,
        })
    }
}

/// Associated data: header || session id || stream id.
pub fn aad(header: &[u8; HEADER_LEN], session_id: &[u8], stream_id: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(HEADER_LEN + session_id.len() + 8);
    a.extend_from_slice(header);
    a.extend_from_slice(session_id);
    a.extend_from_slice(&stream_id.to_be_bytes());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_validation() {
        let h = FrameHeader {
            version: 1,
            opcode: Opcode::Data,
            epoch: 3,
            seq: 99,
            len: 40,
        };
        let b = h.encode();
        assert_eq!(FrameHeader::decode(&b, 1024).unwrap(), h);
        let mut bad = b;
        bad[0] = b'X';
        assert!(FrameHeader::decode(&bad, 1024).is_err());
        let mut bad = b;
        bad[3] = 1;
        assert!(FrameHeader::decode(&bad, 1024).is_err());
        let big = FrameHeader { len: 5000, ..h }.encode();
        assert!(FrameHeader::decode(&big, 1024).is_err());
        let tiny = FrameHeader { len: 3, ..h }.encode();
        assert!(FrameHeader::decode(&tiny, 1024).is_err());
    }
}

#[cfg(test)]
mod robustness {
    use super::*;

    #[test]
    fn random_headers_never_panic() {
        for _ in 0..20_000 {
            let h: [u8; HEADER_LEN] = crate::crypto::random().unwrap();
            let _ = FrameHeader::decode(&h, 65536);
        }
    }
}
