//! Wire protocol of the queue service (service 8, opcodes 0x09xx).
//!
//! Each device has four journals: `c2s` and `s2c` on the device, `c2s`
//! and `s2c` on the gateway. One ZTSL stream carries both directions:
//!
//! 1. device → `QueueHello`: its c2s journal id, and the gateway s2c journal
//!    id and next index it wants (from the last s2c record it holds);
//! 2. gateway → `QueueWelcome`: the next device c2s index it needs (what it
//!    already has is skipped), its s2c journal id and where it starts;
//! 3. both → `QueueData`: envelopes, packed into frames, large ones split;
//! 4. both → `QueueAck`: cumulative, "every index below N is stored" (with
//!    disk durability: flushed). Unacknowledged messages are re-sent after a
//!    reconnect; receivers drop what they already have.

use zt_core::codec::{Reader, Writer};
use zt_core::{Result, ZtError};

pub const PROTOCOL_VERSION: u16 = 1;
/// A QueueData item continues in the next item (a fragment).
const MORE: u32 = 1 << 31;
const ITEM_HEADER: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub version: u16,
    /// The device's c2s journal.
    pub c2s_journal: u64,
    /// The gateway s2c journal the device's last s2c record came from (0 = none).
    pub s2c_journal: u64,
    /// The next gateway s2c index the device wants.
    pub s2c_next: u64,
    /// Messages the device accepts in flight without an acknowledgement.
    pub window: u32,
    /// Largest frame payload the device accepts.
    pub max_frame: u32,
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.version)
            .u64(self.c2s_journal)
            .u64(self.s2c_journal)
            .u64(self.s2c_next)
            .u32(self.window)
            .u32(self.max_frame);
        w.finish()
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let h = Self {
            version: r.u16()?,
            c2s_journal: r.u64()?,
            s2c_journal: r.u64()?,
            s2c_next: r.u64()?,
            window: r.u32()?,
            max_frame: r.u32()?,
        };
        r.finish()?;
        Ok(h)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Welcome {
    pub version: u16,
    /// The next device c2s index the gateway needs.
    pub c2s_next: u64,
    pub s2c_journal: u64,
    /// The gateway s2c index it sends from.
    pub s2c_start: u64,
    pub window: u32,
    pub max_message: u32,
}

impl Welcome {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.version)
            .u64(self.c2s_next)
            .u64(self.s2c_journal)
            .u64(self.s2c_start)
            .u32(self.window)
            .u32(self.max_message);
        w.finish()
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let h = Self {
            version: r.u16()?,
            c2s_next: r.u64()?,
            s2c_journal: r.u64()?,
            s2c_start: r.u64()?,
            window: r.u32()?,
            max_message: r.u32()?,
        };
        r.finish()?;
        Ok(h)
    }
}

/// "Every index below `up_to` is stored."
pub fn encode_ack(up_to: u64) -> [u8; 8] {
    up_to.to_be_bytes()
}

pub fn decode_ack(b: &[u8]) -> Result<u64> {
    let a: [u8; 8] = b.try_into().map_err(|_| ZtError::Malformed("queue ack"))?;
    Ok(u64::from_be_bytes(a))
}

/// Packs messages into QueueData frame payloads of at most `max` bytes,
/// splitting messages that do not fit.
#[derive(Debug)]
pub struct FrameBuilder {
    max: usize,
    buf: Vec<u8>,
    messages: usize,
}

impl FrameBuilder {
    pub fn new(max_frame: usize) -> Self {
        let max = max_frame.max(ITEM_HEADER + 64);
        Self {
            max,
            buf: Vec::with_capacity(max),
            messages: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Messages (complete or started) in the current frame.
    pub fn messages(&self) -> usize {
        self.messages
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Adds a message; full frames are moved to `out`.
    pub fn add(&mut self, msg: &[u8], out: &mut Vec<Vec<u8>>) {
        let mut rest = msg;
        loop {
            let room = self.max.saturating_sub(self.buf.len());
            if room <= ITEM_HEADER {
                self.flush(out);
                continue;
            }
            let take = rest.len().min(room - ITEM_HEADER);
            let more = take < rest.len();
            // keep small messages whole: start them in a fresh frame
            if more && !self.buf.is_empty() && rest.len() + ITEM_HEADER <= self.max {
                self.flush(out);
                continue;
            }
            let h = take as u32 | if more { MORE } else { 0 };
            self.buf.extend_from_slice(&h.to_le_bytes());
            self.buf.extend_from_slice(&rest[..take]);
            if rest.len() == msg.len() {
                self.messages += 1;
            }
            rest = &rest[take..];
            if !more {
                return;
            }
            self.flush(out);
        }
    }

    /// Moves the current frame (if any) to `out`.
    pub fn flush(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.buf.is_empty() {
            out.push(std::mem::replace(&mut self.buf, Vec::with_capacity(self.max)));
            self.messages = 0;
        }
    }
}

/// Splits QueueData frames back into messages.
#[derive(Debug)]
pub struct Reassembler {
    partial: Vec<u8>,
    in_partial: bool,
    max_message: usize,
}

impl Reassembler {
    pub fn new(max_message: usize) -> Self {
        Self {
            partial: Vec::new(),
            in_partial: false,
            max_message,
        }
    }

    /// Calls `f` with each complete message in `frame`, in order.
    pub fn feed(&mut self, frame: &[u8], mut f: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let mut b = frame;
        while !b.is_empty() {
            if b.len() < ITEM_HEADER {
                return Err(ZtError::Malformed("queue item header"));
            }
            let h = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let len = (h & !MORE) as usize;
            let more = h & MORE != 0;
            let item = b
                .get(ITEM_HEADER..ITEM_HEADER + len)
                .ok_or(ZtError::Malformed("queue item length"))?;
            b = &b[ITEM_HEADER + len..];
            if !self.in_partial && !more {
                if len > self.max_message {
                    return Err(ZtError::Limit("queue message larger than queue.max_message_bytes"));
                }
                f(item)?;
                continue;
            }
            if self.partial.len() + len > self.max_message {
                return Err(ZtError::Limit("queue message larger than queue.max_message_bytes"));
            }
            self.partial.extend_from_slice(item);
            self.in_partial = more;
            if !more {
                let msg = std::mem::take(&mut self.partial);
                f(&msg)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_welcome_ack_round_trip() {
        let h = Hello {
            version: 1,
            c2s_journal: 5,
            s2c_journal: 6,
            s2c_next: 7,
            window: 8,
            max_frame: 9,
        };
        assert_eq!(Hello::decode(&h.encode()).unwrap(), h);
        let w = Welcome {
            version: 1,
            c2s_next: 1,
            s2c_journal: 2,
            s2c_start: 3,
            window: 4,
            max_message: 5,
        };
        assert_eq!(Welcome::decode(&w.encode()).unwrap(), w);
        assert_eq!(decode_ack(&encode_ack(42)).unwrap(), 42);
        assert!(decode_ack(&[1, 2]).is_err());
    }

    #[test]
    fn frames_pack_split_and_reassemble() {
        let msgs: Vec<Vec<u8>> = (0..200u32)
            .map(|i| vec![(i % 256) as u8; [3usize, 100, 999, 4000, 70_000][i as usize % 5]])
            .collect();
        let mut fb = FrameBuilder::new(4096);
        let mut frames = Vec::new();
        for m in &msgs {
            fb.add(m, &mut frames);
        }
        fb.flush(&mut frames);
        assert!(frames.iter().all(|f| f.len() <= 4096));
        let mut r = Reassembler::new(1 << 20);
        let mut got = Vec::new();
        for f in &frames {
            r.feed(f, |m| {
                got.push(m.to_vec());
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(got, msgs);
        let mut small = Reassembler::new(10);
        assert!(small.feed(&frames[0], |_| Ok(())).is_err());
        assert!(Reassembler::new(100).feed(&[1, 0], |_| Ok(())).is_err());
    }
}
