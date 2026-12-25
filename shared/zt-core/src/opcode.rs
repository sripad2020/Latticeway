//! Unified opcode registry for the whole suite (16-bit, one range per protocol).
//! The drafts used 8-, 16- and 24-bit opcodes with overlapping ranges.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Opcode {
    // 0x00xx: control (ZTSL session layer)
    Heartbeat = 0x0001,
    HeartbeatAck = 0x0002,
    KeyUpdate = 0x0003,
    Checkpoint = 0x0004,
    Close = 0x0005,
    Error = 0x0006,
    ServiceOpen = 0x0007,
    ServiceAccept = 0x0008,
    // 0x01xx: SGCP handshake
    ClientHello = 0x0101,
    ServerHello = 0x0102,
    ClientFinish = 0x0103,
    // 0x02xx: ZTSL application data
    Data = 0x0201,
    // 0x03xx: ZTOP file transfer
    TransferOffer = 0x0301,
    TransferAccept = 0x0302,
    TransferReject = 0x0303,
    TransferChunk = 0x0304,
    TransferComplete = 0x0305,
    TransferReceipt = 0x0306,
    // 0x04xx: reserved (formerly the tunnel service; never reused)
    // 0x05xx: VoQUIC (voice, chat and peer file pipes; voice itself uses QUIC datagrams)
    /// A complete control message (JSON), or the last fragment of one.
    VoqControl = 0x0501,
    /// A control-message fragment; more follow, ending with `VoqControl`.
    VoqControlPart = 0x0502,
    /// First frame of a file pipe: JSON header naming sender, receiver and transfer.
    VoqPipeOpen = 0x0503,
    VoqPipeData = 0x0504,
    /// Clean end of a file pipe.
    VoqPipeEnd = 0x0505,
    /// The pipe was aborted; the receiver keeps what it has and resumes later.
    VoqPipeReset = 0x0506,
    // 0x06xx: ZTOP Direct (device-to-device transfers relayed by the gateway;
    // the devices run their own SGCP + ZTSL + ZTOP end to end inside DirectData)
    /// Sender -> gateway: who to send to and the announced file name and size.
    DirectOpen = 0x0601,
    /// Gateway -> recipient: an offer to accept or decline.
    DirectOffer = 0x0602,
    /// Recipient -> gateway -> sender: accepted (carries the recipient's identity to the sender).
    DirectAccept = 0x0603,
    DirectReject = 0x0604,
    /// Opaque end-to-end bytes (the devices' own SGCP/ZTSL frames).
    DirectData = 0x0605,
    DirectEnd = 0x0606,
    /// Sender -> gateway: list devices that can receive files.
    DirectList = 0x0607,
    // 0x07xx: device binding (hardware key proof after the SGCP handshake)
    /// Gateway -> device: fresh random challenge.
    DeviceChallenge = 0x0701,
    /// Device -> gateway: signature by the hardware-held device key.
    DeviceProof = 0x0702,
    /// Gateway -> device: proof accepted; other services may now be opened.
    DeviceVerified = 0x0703,
    // 0x08xx: device-addressed messaging
    /// One messaging message (JSON with a "t" type field), either direction.
    MsgFrame = 0x0801,
    // 0x09xx: persistent queues (journal bridges)
    /// Device -> gateway: journal ids and resume positions.
    QueueHello = 0x0901,
    /// Gateway -> device: what it already holds from this device, limits.
    QueueWelcome = 0x0902,
    /// Either direction: one or more envelopes (u32 length + envelope each).
    QueueData = 0x0903,
    /// Either direction: cumulative acknowledgement (all up to an index are stored).
    QueueAck = 0x0904,
}

impl Opcode {
    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

impl TryFrom<u16> for Opcode {
    type Error = crate::ZtError;
    fn try_from(v: u16) -> Result<Self, crate::ZtError> {
        use Opcode::*;
        Ok(match v {
            0x0001 => Heartbeat,
            0x0002 => HeartbeatAck,
            0x0003 => KeyUpdate,
            0x0004 => Checkpoint,
            0x0005 => Close,
            0x0006 => Error,
            0x0007 => ServiceOpen,
            0x0008 => ServiceAccept,
            0x0101 => ClientHello,
            0x0102 => ServerHello,
            0x0103 => ClientFinish,
            0x0201 => Data,
            0x0301 => TransferOffer,
            0x0302 => TransferAccept,
            0x0303 => TransferReject,
            0x0304 => TransferChunk,
            0x0305 => TransferComplete,
            0x0306 => TransferReceipt,
            0x0501 => VoqControl,
            0x0502 => VoqControlPart,
            0x0503 => VoqPipeOpen,
            0x0504 => VoqPipeData,
            0x0505 => VoqPipeEnd,
            0x0506 => VoqPipeReset,
            0x0601 => DirectOpen,
            0x0602 => DirectOffer,
            0x0603 => DirectAccept,
            0x0604 => DirectReject,
            0x0605 => DirectData,
            0x0606 => DirectEnd,
            0x0607 => DirectList,
            0x0701 => DeviceChallenge,
            0x0702 => DeviceProof,
            0x0703 => DeviceVerified,
            0x0801 => MsgFrame,
            0x0901 => QueueHello,
            0x0902 => QueueWelcome,
            0x0903 => QueueData,
            0x0904 => QueueAck,
            _ => return Err(crate::ZtError::Malformed("unknown opcode")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all() {
        for v in 0u16..=0x0a00 {
            if let Ok(op) = Opcode::try_from(v) {
                assert_eq!(op.as_u16(), v);
            }
        }
        assert!(Opcode::try_from(0xFFFF).is_err());
    }
}
