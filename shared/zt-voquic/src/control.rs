//! Control messages: JSON documents carried in ZTSL frames.
//!
//! A message larger than the negotiated frame payload (chat history sync
//! batches with post-quantum signatures easily exceed 64 KiB) is split into
//! `VoqControlPart` frames followed by one final `VoqControl` frame. The
//! receiver reassembles up to a configured limit and rejects anything larger
//! before buffering it, so a peer cannot exhaust memory.

use tokio::io::AsyncWrite;
use zt_core::opcode::Opcode;
use zt_core::{Result, ZtError};
use zt_ztsl::SecureSender;

/// Sends one control message, fragmenting it if needed.
pub async fn send<W: AsyncWrite + Unpin>(tx: &mut SecureSender<W>, msg: &[u8]) -> Result<()> {
    let max = tx.max_payload().max(1);
    let mut chunks = msg.chunks(max).peekable();
    if chunks.peek().is_none() {
        return tx.send(Opcode::VoqControl, &[]).await;
    }
    while let Some(c) = chunks.next() {
        let op = if chunks.peek().is_some() {
            Opcode::VoqControlPart
        } else {
            Opcode::VoqControl
        };
        tx.send(op, c).await?;
    }
    Ok(())
}

/// Reassembles fragmented control messages.
#[derive(Debug)]
pub struct Reassembler {
    buf: Vec<u8>,
    max: usize,
}

impl Reassembler {
    pub fn new(max: usize) -> Self {
        Self { buf: Vec::new(), max }
    }

    /// Feeds one frame. Returns a complete message when the final fragment arrives.
    pub fn push(&mut self, op: Opcode, body: Vec<u8>) -> Result<Option<Vec<u8>>> {
        if self.buf.len() + body.len() > self.max {
            self.buf.clear();
            return Err(ZtError::Limit("control message exceeds voquic.max_control_bytes"));
        }
        match op {
            Opcode::VoqControlPart => {
                self.buf.extend_from_slice(&body);
                Ok(None)
            }
            Opcode::VoqControl if self.buf.is_empty() => Ok(Some(body)),
            Opcode::VoqControl => {
                self.buf.extend_from_slice(&body);
                Ok(Some(std::mem::take(&mut self.buf)))
            }
            other => Err(ZtError::Protocol(format!("unexpected {other:?} on a VoQUIC control stream"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zt_ztsl::{open_channel, testing, ChannelParams, Received};

    #[tokio::test]
    async fn large_messages_are_fragmented_and_reassembled() {
        let (c, s) = testing::session_pair().await;
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let p = ChannelParams {
            max_payload: 1000,
            ..testing::params()
        };
        let (mut tx, _arx) = open_channel(&c, 0, ar, aw, p.clone()).unwrap();
        let (_btx, mut rx) = open_channel(&s, 0, br, bw, p).unwrap();
        let big: Vec<u8> = (0..5500u32).map(|i| (i % 251) as u8).collect();
        let writer = tokio::spawn(async move {
            send(&mut tx, &big).await.unwrap();
            send(&mut tx, b"small").await.unwrap();
            send(&mut tx, b"").await.unwrap();
            tx.flush().await.unwrap();
            big
        });
        let mut r = Reassembler::new(1 << 20);
        let mut got = Vec::new();
        while got.len() < 3 {
            match rx.recv().await.unwrap() {
                Received::Frame(op, body) => {
                    if let Some(m) = r.push(op, body).unwrap() {
                        got.push(m);
                    }
                }
                Received::Closed => break,
            }
        }
        let big = writer.await.unwrap();
        assert_eq!(got[0], big);
        assert_eq!(got[1], b"small");
        assert!(got[2].is_empty());
    }

    #[test]
    fn oversize_is_rejected() {
        let mut r = Reassembler::new(10);
        r.push(Opcode::VoqControlPart, vec![0; 8]).unwrap();
        assert!(r.push(Opcode::VoqControl, vec![0; 8]).is_err());
        assert_eq!(r.push(Opcode::VoqControl, vec![1; 3]).unwrap(), Some(vec![1; 3]));
        assert!(r.push(Opcode::Data, vec![]).is_err());
    }
}
