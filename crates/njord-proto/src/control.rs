//! TCPNJE control record (IPv4): OPEN, ACK, NAK. 33 bytes, sent once at the
//! start of the connection, outside TTB framing. `[Z p.210]`

use crate::ebcdic;
use crate::{Error, Result};
use std::net::Ipv4Addr;

pub const LEN: usize = 33;

/// The control record type, decoded from the 8-byte TYPE field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Open,
    Ack,
    Nak,
    OpenSsl,
    NakSsl,
}

impl Kind {
    fn text(self) -> &'static str {
        match self {
            Kind::Open => "OPEN",
            Kind::Ack => "ACK",
            Kind::Nak => "NAK",
            Kind::OpenSsl => "OPEN SSL",
            Kind::NakSsl => "NAK SSL",
        }
    }
}

/// NAK reason codes. `[Z p.209-210]`
pub mod reason {
    /// No such link, or SSL configuration mismatch.
    pub const NO_SUCH_LINK: u8 = 0x01;
    /// Link found in active (connected) state and is reset.
    pub const LINK_ACTIVE: u8 = 0x02;
    /// Link found attempting an active open (collision).
    pub const ACTIVE_OPEN: u8 = 0x03;
    /// Temporary condition, retry later.
    pub const TEMPORARY: u8 = 0x04;
}

/// A control record. Fields are kept as on the wire so that re-encoding is
/// byte-identical; use the accessor methods for decoded values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRecord {
    pub kind_raw: [u8; 8],
    /// Node name of the sender of this record.
    pub rhost: [u8; 8],
    /// IPv4 address of the sender, as the sender sees it.
    pub rip: [u8; 4],
    /// Node name of the expected receiver.
    pub ohost: [u8; 8],
    /// IPv4 address of the expected receiver, as the sender sees it.
    pub oip: [u8; 4],
    /// NAK reason (0 otherwise).
    pub reason: u8,
}

impl ControlRecord {
    /// Build a record. Names are padded to 8; longer names are rejected.
    pub fn new(
        kind: Kind,
        rhost: &str,
        rip: Ipv4Addr,
        ohost: &str,
        oip: Ipv4Addr,
        reason: u8,
    ) -> Option<Self> {
        Some(ControlRecord {
            kind_raw: ebcdic::encode_padded(kind.text())?,
            rhost: ebcdic::encode_padded(rhost)?,
            rip: rip.octets(),
            ohost: ebcdic::encode_padded(ohost)?,
            oip: oip.octets(),
            reason,
        })
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < LEN {
            return Err(Error::Truncated {
                what: "control record",
                need: LEN,
                have: b.len(),
            });
        }
        let r = ControlRecord {
            kind_raw: b[0..8].try_into().unwrap(),
            rhost: b[8..16].try_into().unwrap(),
            rip: b[16..20].try_into().unwrap(),
            ohost: b[20..28].try_into().unwrap(),
            oip: b[28..32].try_into().unwrap(),
            reason: b[32],
        };
        if r.kind().is_none() {
            return Err(Error::BadValue {
                what: "control record type",
                offset: 0,
                value: b[0],
            });
        }
        Ok(r)
    }

    pub fn encode(&self) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        out[0..8].copy_from_slice(&self.kind_raw);
        out[8..16].copy_from_slice(&self.rhost);
        out[16..20].copy_from_slice(&self.rip);
        out[20..28].copy_from_slice(&self.ohost);
        out[28..32].copy_from_slice(&self.oip);
        out[32] = self.reason;
        out
    }

    pub fn kind(&self) -> Option<Kind> {
        match ebcdic::decode_trimmed(&self.kind_raw).as_str() {
            "OPEN" => Some(Kind::Open),
            "ACK" => Some(Kind::Ack),
            "NAK" => Some(Kind::Nak),
            "OPEN SSL" => Some(Kind::OpenSsl),
            "NAK SSL" => Some(Kind::NakSsl),
            _ => None,
        }
    }

    pub fn sender(&self) -> String {
        ebcdic::decode_trimmed(&self.rhost)
    }

    pub fn receiver(&self) -> String {
        ebcdic::decode_trimmed(&self.ohost)
    }

    pub fn sender_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.rip)
    }

    pub fn receiver_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.oip)
    }
}

/// Does the input start with something that looks like a control record
/// type? Used to tell the control record from TTB framing.
pub fn looks_like_control(b: &[u8]) -> bool {
    b.len() >= 8 && ControlRecord::decode(&[b, &[0u8; LEN]].concat()[..LEN]).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_round_trip() {
        // Documentation addresses (RFC 5737), not real ones.
        let r = ControlRecord::new(
            Kind::Open,
            "DRNMIG9A",
            Ipv4Addr::new(192, 0, 2, 1),
            "DEARN",
            Ipv4Addr::new(198, 51, 100, 2),
            0,
        )
        .unwrap();
        let b = r.encode();
        assert_eq!(&b[0..8], &[0xD6, 0xD7, 0xC5, 0xD5, 0x40, 0x40, 0x40, 0x40]);
        assert_eq!(&b[16..20], &[192, 0, 2, 1]);
        let d = ControlRecord::decode(&b).unwrap();
        assert_eq!(d, r);
        assert_eq!(d.kind(), Some(Kind::Open));
        assert_eq!(d.sender(), "DRNMIG9A");
        assert_eq!(d.receiver(), "DEARN");
        assert_eq!(d.receiver_ip(), Ipv4Addr::new(198, 51, 100, 2));
    }

    #[test]
    fn nak_reason() {
        let r = ControlRecord::new(
            Kind::Nak,
            "DRNMIG9A",
            Ipv4Addr::UNSPECIFIED,
            "DEARN",
            Ipv4Addr::UNSPECIFIED,
            reason::ACTIVE_OPEN,
        )
        .unwrap();
        assert_eq!(r.encode()[32], 3);
        assert_eq!(
            ControlRecord::decode(&r.encode()).unwrap().kind(),
            Some(Kind::Nak)
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(ControlRecord::decode(&[0u8; LEN]).is_err());
        assert!(ControlRecord::decode(&[0x40; 10]).is_err());
        assert!(!looks_like_control(&[0, 0, 0, 0x12, 0, 0, 0, 0]));
    }
}
