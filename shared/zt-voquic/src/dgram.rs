//! ZTSL-D: the inner encryption layer for QUIC datagrams.
//!
//! Streams are protected by ZTSL frames. Datagrams cannot use ZTSL's strict
//! sequence (they arrive unordered or not at all), so they get their own
//! layer, keyed from the same post-quantum session master:
//!
//! ```text
//!  0      1           3                 11
//! +------+-----------+-----------------+---------------------------+
//! | 0x5A | epoch u16 | packet no. u64  | AES-256-GCM(payload) +tag |
//! +------+-----------+-----------------+---------------------------+
//!   AAD = header || session id
//! ```
//!
//! * The key is derived for a reserved key id that can never be a QUIC
//!   stream id, so datagram keys are independent of every stream key.
//! * The nonce is IV XOR packet number, so it never repeats under a key.
//! * A sliding replay window accepts reordering and rejects duplicates.
//! * The sender ratchets to a new epoch after a packet or time budget; the
//!   receiver accepts the previous, current and next epoch, so a ratchet is
//!   seamless even while packets are reordered across it.

use std::time::{Duration, Instant};

use zt_core::crypto::AEAD_TAG_LEN;
use zt_core::keyschedule::TrafficKeys;
use zt_core::replay::ReplayWindow;
use zt_core::{Result, ZtError};
use zt_sgcp::Session;

pub const MAGIC: u8 = 0x5A;
pub const HEADER_LEN: usize = 11;
/// Bytes this layer adds to every datagram.
pub const OVERHEAD: usize = HEADER_LEN + AEAD_TAG_LEN;
/// QUIC stream ids are below 2^62, so this id is never used by a stream.
const DATAGRAM_KEY_ID: u64 = u64::MAX;
const REPLAY_WINDOW: u64 = 4096;

fn keys_for(session: &Session, sending: bool, epoch: u32) -> Result<TrafficKeys> {
    let (send, recv) = session.stream_keys(DATAGRAM_KEY_ID)?;
    let mut k = if sending { send } else { recv };
    for _ in 0..epoch {
        k.ratchet()?;
    }
    Ok(k)
}

fn aad(header: &[u8; HEADER_LEN], session_id: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(HEADER_LEN + session_id.len());
    a.extend_from_slice(header);
    a.extend_from_slice(session_id);
    a
}

/// Seals outgoing datagrams for one connection.
pub struct Sealer {
    keys: TrafficKeys,
    seq: u64,
    sent_in_epoch: u64,
    epoch_started: Instant,
    rekey_after: u64,
    rekey_after_time: Duration,
    session_id: Vec<u8>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealer").field("epoch", &self.keys.epoch()).finish()
    }
}

impl Sealer {
    pub fn new(session: &Session, rekey_after: u64, rekey_after_time: Duration) -> Result<Self> {
        Ok(Self {
            keys: keys_for(session, true, 0)?,
            seq: 0,
            sent_in_epoch: 0,
            epoch_started: Instant::now(),
            rekey_after: rekey_after.max(1),
            rekey_after_time,
            session_id: session.session_id().to_vec(),
        })
    }

    pub fn epoch(&self) -> u32 {
        self.keys.epoch()
    }

    pub fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.sent_in_epoch >= self.rekey_after || self.epoch_started.elapsed() >= self.rekey_after_time {
            if self.keys.epoch() >= u16::MAX as u32 {
                return Err(ZtError::Limit("datagram epoch exhausted"));
            }
            self.keys.ratchet()?;
            self.seq = 0;
            self.sent_in_epoch = 0;
            self.epoch_started = Instant::now();
        }
        let mut header = [0u8; HEADER_LEN];
        header[0] = MAGIC;
        header[1..3].copy_from_slice(&(self.keys.epoch() as u16).to_be_bytes());
        header[3..11].copy_from_slice(&self.seq.to_be_bytes());
        let mut body = Vec::with_capacity(HEADER_LEN + payload.len() + AEAD_TAG_LEN);
        body.extend_from_slice(payload);
        self.keys.aead().seal(self.seq, &aad(&header, &self.session_id), &mut body)?;
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        self.seq += 1;
        self.sent_in_epoch += 1;
        Ok(out)
    }
}

struct EpochState {
    keys: TrafficKeys,
    window: ReplayWindow,
}

/// Opens incoming datagrams for one connection.
pub struct Opener {
    prev: Option<EpochState>,
    cur: EpochState,
    next: TrafficKeys,
    session_id: Vec<u8>,
    /// Kept so the epoch after `next` can be derived when the peer ratchets.
    derive: Box<dyn Fn(u32) -> Result<TrafficKeys> + Send + Sync>,
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opener").field("epoch", &self.cur.keys.epoch()).finish()
    }
}

impl Opener {
    pub fn new(session: std::sync::Arc<Session>) -> Result<Self> {
        let s = session.clone();
        let derive = Box::new(move |epoch: u32| keys_for(&s, false, epoch));
        Ok(Self {
            prev: None,
            cur: EpochState {
                keys: derive(0)?,
                window: ReplayWindow::new(REPLAY_WINDOW),
            },
            next: derive(1)?,
            session_id: session.session_id().to_vec(),
            derive,
        })
    }

    pub fn epoch(&self) -> u32 {
        self.cur.keys.epoch()
    }

    /// Authenticates, decrypts and replay-checks one datagram.
    pub fn open(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() < OVERHEAD || packet[0] != MAGIC {
            return Err(ZtError::Malformed("not a ZTSL-D datagram"));
        }
        let header: [u8; HEADER_LEN] = packet[..HEADER_LEN].try_into().expect("length checked");
        let epoch = u16::from_be_bytes([header[1], header[2]]) as u32;
        let seq = u64::from_be_bytes(header[3..11].try_into().expect("8 bytes"));
        let aad = aad(&header, &self.session_id);
        let mut body = packet[HEADER_LEN..].to_vec();
        let cur = self.cur.keys.epoch();
        if epoch == cur {
            self.cur.keys.aead().open(seq, &aad, &mut body)?;
            self.cur.window.check_and_update(seq)?;
            return Ok(body);
        }
        if epoch + 1 == cur {
            let prev = self.prev.as_mut().ok_or(ZtError::Auth("datagram from an erased epoch"))?;
            prev.keys.aead().open(seq, &aad, &mut body)?;
            prev.window.check_and_update(seq)?;
            return Ok(body);
        }
        if epoch == cur + 1 {
            self.next.aead().open(seq, &aad, &mut body)?;
            // Authentic packet from the next epoch: the peer ratcheted. Shift
            // forward; the epoch before the previous one is erased.
            let after = (self.derive)(epoch + 1)?;
            let new_cur = std::mem::replace(&mut self.next, after);
            let old = std::mem::replace(
                &mut self.cur,
                EpochState {
                    keys: new_cur,
                    window: ReplayWindow::new(REPLAY_WINDOW),
                },
            );
            self.prev = Some(old);
            self.cur.window.check_and_update(seq)?;
            return Ok(body);
        }
        Err(ZtError::Auth("datagram epoch out of range"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    async fn pair() -> (Arc<Session>, Arc<Session>) {
        let (c, s) = zt_ztsl::testing::session_pair().await;
        (Arc::new(c), Arc::new(s))
    }

    #[tokio::test]
    async fn roundtrip_both_directions_reorder_and_replay() {
        let (c, s) = pair().await;
        let mut cs = Sealer::new(&c, 1000, Duration::from_secs(600)).unwrap();
        let mut so = Opener::new(s.clone()).unwrap();
        let p: Vec<Vec<u8>> = (0..5).map(|i| cs.seal(format!("voice {i}").as_bytes()).unwrap()).collect();
        assert_eq!(so.open(&p[2]).unwrap(), b"voice 2");
        assert_eq!(so.open(&p[0]).unwrap(), b"voice 0");
        assert!(so.open(&p[2]).is_err(), "replay rejected");
        let mut tampered = p[1].clone();
        let n = tampered.len();
        tampered[n - 1] ^= 1;
        assert!(so.open(&tampered).is_err());
        assert_eq!(so.open(&p[1]).unwrap(), b"voice 1");

        let mut ss = Sealer::new(&s, 1000, Duration::from_secs(600)).unwrap();
        let mut co = Opener::new(c.clone()).unwrap();
        let back = ss.seal(b"hello client").unwrap();
        assert_eq!(co.open(&back).unwrap(), b"hello client");
        // a client datagram must not open as a server datagram (direction keys differ)
        let mut co2 = Opener::new(c).unwrap();
        assert!(co2.open(&p[3]).is_err());
    }

    #[tokio::test]
    async fn ratchet_is_seamless_across_reordering() {
        let (c, s) = pair().await;
        let mut cs = Sealer::new(&c, 3, Duration::from_secs(600)).unwrap();
        let mut so = Opener::new(s).unwrap();
        let pk: Vec<Vec<u8>> = (0..10).map(|i| cs.seal(&[i as u8]).unwrap()).collect();
        assert_eq!(cs.epoch(), 3);
        // epoch 0: 0..3, epoch 1: 3..6, epoch 2: 6..9, epoch 3: 9
        assert_eq!(so.open(&pk[0]).unwrap(), [0]);
        assert_eq!(so.open(&pk[4]).unwrap(), [4]); // moves to epoch 1
        assert_eq!(so.open(&pk[1]).unwrap(), [1]); // straggler from the previous epoch
        assert_eq!(so.open(&pk[7]).unwrap(), [7]); // epoch 2; epoch 0 is now erased
        assert!(so.open(&pk[2]).is_err(), "epoch 0 keys are gone");
        assert_eq!(so.open(&pk[5]).unwrap(), [5]);
        assert!(so.open(&pk[5]).is_err());
        assert_eq!(so.open(&pk[9]).unwrap(), [9]);
        assert_eq!(so.epoch(), 3);
    }

    #[tokio::test]
    async fn garbage_is_rejected() {
        let (_c, s) = pair().await;
        let mut so = Opener::new(s).unwrap();
        assert!(so.open(&[]).is_err());
        assert!(so.open(&[MAGIC; 40]).is_err());
        let mut far = vec![0u8; 60];
        far[0] = MAGIC;
        far[1] = 0x10; // epoch 4096
        assert!(so.open(&far).is_err());
    }
}
