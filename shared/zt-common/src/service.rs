//! Service selection and heartbeat messages shared by client and server.

use zt_core::codec::{Reader, Writer};
use zt_core::{Result, ZtError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceId {
    Control = 1,
    Ztop = 2,
    // 3 is reserved (formerly the tunnel service) and never reused.
    /// VoQUIC control session or file pipe (the first frame says which).
    Voquic = 4,
    /// ZTOP Direct: device-to-device file transfer through the gateway.
    ZtopDirect = 5,
    /// Hardware device-key proof; the first stream of every connection.
    Device = 6,
    /// Device-addressed messaging (notices and user-to-user messages).
    Messages = 7,
    /// Persistent application queues (c2s / s2c journals).
    Queue = 8,
}

impl ServiceId {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Control),
            2 => Ok(Self::Ztop),
            4 => Ok(Self::Voquic),
            5 => Ok(Self::ZtopDirect),
            6 => Ok(Self::Device),
            7 => Ok(Self::Messages),
            8 => Ok(Self::Queue),
            _ => Err(ZtError::Malformed("unknown service")),
        }
    }
}

/// Client device posture. Self-reported: plug a real attestation source
/// (TPM quote, MDM or EDR verdict) into `posture_ok` for production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub seq: u64,
    pub time_ms: u64,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub posture_ok: bool,
}

impl Heartbeat {
    pub fn current(seq: u64) -> Self {
        Self {
            seq,
            time_ms: zt_core::now_millis(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            posture_ok: true,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.seq)
            .u64(self.time_ms)
            .str(&self.os)
            .str(&self.arch)
            .str(&self.version)
            .u8(self.posture_ok as u8);
        w.finish()
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let h = Self {
            seq: r.u64()?,
            time_ms: r.u64()?,
            os: r.str(64)?.to_owned(),
            arch: r.str(64)?.to_owned(),
            version: r.str(64)?.to_owned(),
            posture_ok: r.u8()? == 1,
        };
        r.finish()?;
        Ok(h)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HeartbeatAck {
    pub seq: u64,
    pub echo_time_ms: u64,
    pub trust_score: f64,
    pub decision: u8,
}

impl HeartbeatAck {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.seq)
            .u64(self.echo_time_ms)
            .u64(self.trust_score.to_bits())
            .u8(self.decision);
        w.finish()
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let a = Self {
            seq: r.u64()?,
            echo_time_ms: r.u64()?,
            trust_score: f64::from_bits(r.u64()?),
            decision: r.u8()?,
        };
        r.finish()?;
        Ok(a)
    }
}

/// QUIC application close codes.
pub mod close {
    pub const NORMAL: u32 = 0;
    pub const HANDSHAKE_FAILED: u32 = 1;
    pub const TRUST_REVOKED: u32 = 2;
    pub const CLIENT_REVOKED: u32 = 3;
    pub const SERVER_SHUTDOWN: u32 = 4;
    pub const HEARTBEAT_TIMEOUT: u32 = 5;
    /// The device did not prove its hardware key in time, or the proof failed.
    pub const DEVICE_UNVERIFIED: u32 = 6;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_roundtrip() {
        let h = Heartbeat::current(7);
        assert_eq!(Heartbeat::decode(&h.encode()).unwrap(), h);
        let a = HeartbeatAck {
            seq: 7,
            echo_time_ms: 1,
            trust_score: 81.5,
            decision: 0,
        };
        assert_eq!(HeartbeatAck::decode(&a.encode()).unwrap(), a);
    }
}
