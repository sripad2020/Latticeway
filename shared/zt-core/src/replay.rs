//! Replay protection.
//!
//! QUIC streams are reliable and ordered, so stream frames use
//! [`StrictSequence`]: exactly the next number is accepted. [`ReplayWindow`]
//! is provided for unordered carriers (QUIC datagrams), with a sliding bitmap.

use crate::error::{Result, ZtError};

#[derive(Debug, Default)]
pub struct StrictSequence {
    next: u64,
}

impl StrictSequence {
    pub fn new() -> Self {
        Self { next: 0 }
    }
    pub fn check(&mut self, seq: u64) -> Result<()> {
        if seq != self.next {
            return Err(ZtError::Replay);
        }
        self.next = self.next.checked_add(1).ok_or(ZtError::Limit("sequence exhausted"))?;
        Ok(())
    }
    /// Resets at an epoch change; keys change too, so old frames cannot verify.
    pub fn reset(&mut self) {
        self.next = 0;
    }
    pub fn next(&self) -> u64 {
        self.next
    }
}

#[derive(Debug)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bits: Vec<u64>,
    size: u64,
}

impl ReplayWindow {
    /// `size` is rounded up to a multiple of 64 (minimum 64).
    pub fn new(size: u64) -> Self {
        let words = size.max(64).div_ceil(64);
        Self {
            highest: None,
            bits: vec![0; words as usize],
            size: words * 64,
        }
    }

    fn bit(&self, seq: u64) -> (usize, u64) {
        let idx = seq % self.size;
        ((idx / 64) as usize, 1u64 << (idx % 64))
    }

    /// Accepts each sequence number at most once, and rejects anything older
    /// than the window. Call only after the frame has been authenticated.
    pub fn check_and_update(&mut self, seq: u64) -> Result<()> {
        match self.highest {
            None => {
                self.highest = Some(seq);
                let (w, m) = self.bit(seq);
                self.bits[w] |= m;
                Ok(())
            }
            Some(h) if seq > h => {
                let shift = seq - h;
                if shift >= self.size {
                    self.bits.iter_mut().for_each(|b| *b = 0);
                } else {
                    for s in (h + 1)..=seq {
                        let (w, m) = self.bit(s);
                        self.bits[w] &= !m;
                    }
                }
                self.highest = Some(seq);
                let (w, m) = self.bit(seq);
                self.bits[w] |= m;
                Ok(())
            }
            Some(h) => {
                if h - seq >= self.size {
                    return Err(ZtError::Replay);
                }
                let (w, m) = self.bit(seq);
                if self.bits[w] & m != 0 {
                    return Err(ZtError::Replay);
                }
                self.bits[w] |= m;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_sequence() {
        let mut s = StrictSequence::new();
        s.check(0).unwrap();
        s.check(1).unwrap();
        assert!(s.check(1).is_err());
        assert!(s.check(5).is_err());
        s.check(2).unwrap();
    }

    #[test]
    fn window_accepts_reorder_rejects_replay() {
        let mut w = ReplayWindow::new(64);
        w.check_and_update(10).unwrap();
        w.check_and_update(12).unwrap();
        w.check_and_update(11).unwrap();
        assert!(w.check_and_update(11).is_err());
        assert!(w.check_and_update(10).is_err());
        w.check_and_update(200).unwrap();
        assert!(w.check_and_update(12).is_err()); // too old
        w.check_and_update(199).unwrap();
        assert!(w.check_and_update(199).is_err());
    }

    #[test]
    fn window_large_jump_clears() {
        let mut w = ReplayWindow::new(128);
        for i in 0..100 {
            w.check_and_update(i).unwrap();
        }
        w.check_and_update(10_000).unwrap();
        w.check_and_update(9_999).unwrap();
        assert!(w.check_and_update(9_999).is_err());
    }
}
