//! Bounds-checked binary encoding used by every handshake and control message.
//!
//! All integers are big-endian. Variable-length fields carry a u32 length
//! prefix and every read is checked against an explicit maximum, so a peer can
//! never make us allocate more than the caller allows.

use crate::error::{Result, ZtError};

#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }
    pub fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    /// Fixed-length field: the reader must know the length.
    pub fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }
    /// Length-prefixed field.
    pub fn var(&mut self, v: &[u8]) -> &mut Self {
        let len = u32::try_from(v.len()).expect("field larger than 4 GiB");
        self.u32(len);
        self.buf.extend_from_slice(v);
        self
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.var(v.as_bytes())
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(ZtError::Malformed("length overflow"))?;
        if end > self.buf.len() {
            return Err(ZtError::Malformed("truncated message"));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("len 2")))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("len 4")))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("len 8")))
    }
    pub fn fixed(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("exact length"))
    }
    /// Length-prefixed field, rejected if longer than `max`.
    pub fn var(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(ZtError::Malformed("field exceeds maximum length"));
        }
        self.take(len)
    }
    pub fn str(&mut self, max: usize) -> Result<&'a str> {
        std::str::from_utf8(self.var(max)?).map_err(|_| ZtError::Malformed("invalid utf-8"))
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    /// Fails if unread bytes remain; trailing data is never silently accepted.
    pub fn finish(self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(ZtError::Malformed("trailing bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut w = Writer::new();
        w.u8(7).u16(513).u32(70000).u64(u64::MAX).fixed(&[1, 2]).var(b"abc").str("hi");
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u16().unwrap(), 513);
        assert_eq!(r.u32().unwrap(), 70000);
        assert_eq!(r.u64().unwrap(), u64::MAX);
        assert_eq!(r.fixed(2).unwrap(), &[1, 2]);
        assert_eq!(r.var(16).unwrap(), b"abc");
        assert_eq!(r.str(16).unwrap(), "hi");
        r.finish().unwrap();
    }

    #[test]
    fn rejects_truncation_oversize_and_trailing() {
        let mut w = Writer::new();
        w.var(&[0u8; 10]);
        let bytes = w.finish();
        assert!(Reader::new(&bytes).var(9).is_err());
        assert!(Reader::new(&bytes[..8]).var(10).is_err());
        let mut r = Reader::new(&bytes);
        r.u8().unwrap();
        assert!(r.finish().is_err());
        // Length prefix claiming 4 GiB must not panic or allocate.
        let evil = [0xFF, 0xFF, 0xFF, 0xFF];
        assert!(Reader::new(&evil).var(usize::MAX).is_err());
    }
}

#[cfg(test)]
mod robustness {
    use super::*;
    use crate::identity::{HybridSignature, PublicIdentity};

    #[test]
    fn random_input_never_panics_decoders() {
        for len in [0usize, 1, 3, 4, 7, 31, 32, 64, 100, 2700, 5000] {
            for _ in 0..200 {
                let mut buf = vec![0u8; len];
                aws_lc_rs::rand::fill(&mut buf).unwrap();
                let _ = HybridSignature::from_bytes(&buf);
                let _ = PublicIdentity::decode(&mut Reader::new(&buf));
                let mut r = Reader::new(&buf);
                let _ = r.var(1 << 20);
                let _ = r.str(64);
            }
        }
    }
}
