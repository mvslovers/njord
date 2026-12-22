//! Networking connection control records: initial signon (I), response
//! signon (J), signoff (B). `[Z p.141-145]`

use crate::buffer::{NjeRecord, nccr_srcb, rcb};
use crate::ebcdic;
use crate::{Error, Result};

/// Length of an I or J record from the RCB, as RSCS and NJE38 send it.
pub const SIGNON_LEN: usize = 41;

/// The older form without NCCIFEAT, ending after NCCIFLG, as RSCS
/// Networking Release 2 (DMTNJI) sends it (DRNMIG1B, 2026-12-07).
pub const SHORT_SIGNON_LEN: usize = 37;

/// Feature bits, first byte of NCCIFEAT. `[Z p.141-142]`
pub mod feature {
    pub const PREPARE: u8 = 0x80;
    pub const SNA_TERMINATION: u8 = 0x40;
    pub const PACK_HEADERS: u8 = 0x10;
    pub const RIF: u8 = 0x08;
    pub const MIXED_RCB: u8 = 0x04;
    pub const NON_OUTPUT: u8 = 0x02;
    pub const SPANNED_SYSIN: u8 = 0x01;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignonKind {
    /// I: sent by the primary.
    Initial,
    /// J: answer of the secondary.
    Response,
}

/// A line or node password field: 8 characters, blanks if none is given.
/// `Debug` does not show it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Password(pub [u8; 8]);

impl Password {
    pub const BLANK: Password = Password([ebcdic::BLANK; 8]);

    /// 1 to 8 printable ASCII characters without blanks, folded to upper
    /// case as RSCS and NJE38 do. None if `s` is not that.
    pub fn new(s: &str) -> Option<Self> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        ebcdic::encode_padded(&s.to_ascii_uppercase()).map(Password)
    }

    pub fn is_blank(&self) -> bool {
        // Some senders may leave the field zero.
        self.0.iter().all(|b| matches!(b, 0 | 0x40))
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.is_blank() { "blank" } else { "set" })
    }
}

/// Initial or response signon. Raw field bytes are kept so that
/// re-encoding is byte-identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signon {
    pub kind: SignonKind,
    pub node: [u8; 8],
    pub qualifier: u8,
    /// NCCIEVNT: 0 in I; RSCS sends `FFFFFFFF` (predefined) in J.
    pub event: u32,
    pub resistance: u16,
    /// Largest buffer the sender can receive.
    pub buffer_size: u16,
    pub line_password: Password,
    pub node_password: Password,
    pub flags: u8,
    /// Zero when the record has no NCCIFEAT (`short`).
    pub features: [u8; 4],
    /// The record ends after NCCIFLG (37 bytes, no NCCIFEAT).
    pub short: bool,
    /// Bytes beyond the 41-byte layout, if the partner sent a longer record.
    pub extension: Vec<u8>,
}

impl Signon {
    pub fn new(kind: SignonKind, node: &str, buffer_size: u16, features: u8) -> Option<Self> {
        Some(Signon {
            kind,
            node: ebcdic::encode_padded(node)?,
            qualifier: 1,
            event: 0,
            resistance: 0,
            buffer_size,
            line_password: Password::BLANK,
            node_password: Password::BLANK,
            flags: 0,
            features: [features, 0, 0, 0],
            short: false,
            extension: Vec::new(),
        })
    }

    pub fn node_name(&self) -> String {
        ebcdic::decode_trimmed(&self.node)
    }

    pub fn from_record(r: &NjeRecord) -> Result<Self> {
        let kind = match (r.rcb, r.srcb) {
            (rcb::NCCR, nccr_srcb::INITIAL) => SignonKind::Initial,
            (rcb::NCCR, nccr_srcb::RESPONSE) => SignonKind::Response,
            _ => {
                return Err(Error::BadValue {
                    what: "signon SRCB",
                    offset: 1,
                    value: r.srcb,
                });
            }
        };
        let b = &r.body;
        let short = b.len() + 2 == SHORT_SIGNON_LEN;
        if b.len() + 2 < SIGNON_LEN && !short {
            return Err(Error::Truncated {
                what: "signon",
                need: SIGNON_LEN,
                have: b.len() + 2,
            });
        }
        if b[0] as usize != b.len() + 2 {
            return Err(Error::BadLength {
                what: "NCCIDL",
                offset: 2,
                value: b[0] as usize,
            });
        }
        // Offsets below are from the RCB minus 2 (body starts at NCCIDL).
        Ok(Signon {
            kind,
            node: b[1..9].try_into().unwrap(),
            qualifier: b[9],
            event: u32::from_be_bytes(b[10..14].try_into().unwrap()),
            resistance: u16::from_be_bytes([b[14], b[15]]),
            buffer_size: u16::from_be_bytes([b[16], b[17]]),
            line_password: Password(b[18..26].try_into().unwrap()),
            node_password: Password(b[26..34].try_into().unwrap()),
            flags: b[34],
            features: if short {
                [0; 4]
            } else {
                b[35..39].try_into().unwrap()
            },
            short,
            extension: if short { Vec::new() } else { b[39..].to_vec() },
        })
    }

    pub fn to_record(&self) -> NjeRecord {
        let srcb = match self.kind {
            SignonKind::Initial => nccr_srcb::INITIAL,
            SignonKind::Response => nccr_srcb::RESPONSE,
        };
        if self.short {
            let mut body = Vec::with_capacity(SHORT_SIGNON_LEN - 2);
            body.push(SHORT_SIGNON_LEN as u8);
            body.extend_from_slice(&self.node);
            body.push(self.qualifier);
            body.extend_from_slice(&self.event.to_be_bytes());
            body.extend_from_slice(&self.resistance.to_be_bytes());
            body.extend_from_slice(&self.buffer_size.to_be_bytes());
            body.extend_from_slice(&self.line_password.0);
            body.extend_from_slice(&self.node_password.0);
            body.push(self.flags);
            return NjeRecord {
                rcb: rcb::NCCR,
                srcb,
                body,
            };
        }
        let mut body = Vec::with_capacity(SIGNON_LEN - 2 + self.extension.len());
        body.push((SIGNON_LEN + self.extension.len()) as u8);
        body.extend_from_slice(&self.node);
        body.push(self.qualifier);
        body.extend_from_slice(&self.event.to_be_bytes());
        body.extend_from_slice(&self.resistance.to_be_bytes());
        body.extend_from_slice(&self.buffer_size.to_be_bytes());
        body.extend_from_slice(&self.line_password.0);
        body.extend_from_slice(&self.node_password.0);
        body.push(self.flags);
        body.extend_from_slice(&self.features);
        body.extend_from_slice(&self.extension);
        NjeRecord {
            rcb: rcb::NCCR,
            srcb,
            body,
        }
    }
}

/// The signoff record `F0 C2`.
pub fn signoff() -> NjeRecord {
    NjeRecord {
        rcb: rcb::NCCR,
        srcb: nccr_srcb::SIGNOFF,
        body: Vec::new(),
    }
}

/// Features in effect: those set by both sides. `[Z p.169]`
pub fn agreed_features(initial: &Signon, response: &Signon) -> [u8; 4] {
    std::array::from_fn(|i| initial.features[i] & response.features[i])
}

/// Buffer size in effect: the smaller of the two offers.
pub fn agreed_buffer_size(initial: &Signon, response: &Signon) -> u16 {
    initial.buffer_size.min(response.buffer_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::{FCS_ALL_ENABLED, NjeBuffer};

    /// Response signon from RSCS (node DEARN), as captured.
    const RSCS_J: [u8; 46] = [
        0x10, 0x02, 0x80, 0x8F, 0xCF, 0xF0, 0xD1, 0x29, 0xC4, 0xC5, 0xC1, 0xD9, 0xD5, 0x40, 0x40,
        0x40, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x03, 0xF4, 0x40, 0x40, 0x40, 0x40, 0x40,
        0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x00, 0x10, 0x00, 0x00,
        0x00,
    ];

    #[test]
    fn decode_rscs_response() {
        let buf = NjeBuffer::decode(&RSCS_J).unwrap();
        assert!(!buf.eob);
        let s = Signon::from_record(&buf.records[0]).unwrap();
        assert_eq!(s.kind, SignonKind::Response);
        assert_eq!(s.node_name(), "DEARN");
        assert_eq!(s.event, 0xFFFF_FFFF);
        assert_eq!(s.buffer_size, 1012);
        assert_eq!(s.features[0], feature::PACK_HEADERS);
        assert_eq!(
            NjeBuffer::new(0x80, FCS_ALL_ENABLED, vec![s.to_record()]).encode(),
            RSCS_J
        );
    }

    #[test]
    fn build_initial() {
        let s = Signon::new(SignonKind::Initial, "DRNMIG9A", 1012, feature::PACK_HEADERS).unwrap();
        let r = s.to_record();
        assert_eq!(r.encoded_len(), SIGNON_LEN);
        assert_eq!(Signon::from_record(&r).unwrap(), s);
        let j = Signon::from_record(&NjeBuffer::decode(&RSCS_J).unwrap().records[0]).unwrap();
        assert_eq!(agreed_features(&s, &j), [0x10, 0, 0, 0]);
        assert_eq!(agreed_buffer_size(&s, &j), 1012);
    }

    /// Passwords go into NCCILPAS (offset 20 from the RCB) and NCCINPAS
    /// (28), upper case, and never show in `Debug`.
    #[test]
    fn passwords() {
        let mut s = Signon::new(SignonKind::Initial, "NODEA", 1012, 0).unwrap();
        s.line_password = Password::new("line1").unwrap();
        s.node_password = Password::new("NODEPASS").unwrap();
        let r = s.to_record();
        assert_eq!(r.body[18..26], ebcdic::encode("LINE1   "));
        assert_eq!(r.body[26..34], ebcdic::encode("NODEPASS"));
        assert_eq!(Signon::from_record(&r).unwrap(), s);
        let d = format!("{s:?}");
        assert!(d.contains("line_password: set, node_password: set"), "{d}");
        assert!(format!("{:?}", Password::BLANK).contains("blank"));
        for bad in ["", "NINECHARS", "A B", "\u{e4}"] {
            assert!(Password::new(bad).is_none(), "{bad:?}");
        }
    }

    /// Initial signon from RSCS Networking Release 2 (DMTNJI), DRNMIG1B
    /// via Ferrite, 2026-12-07: 37 bytes, no NCCIFEAT.
    const R2_I: [u8; 42] = [
        0x10, 0x02, 0x80, 0x8F, 0xCF, 0xF0, 0xC9, 0x25, 0xC4, 0xD9, 0xD5, 0xD4, 0xC9, 0xC7, 0xF1,
        0xC2, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC8, 0x03, 0xF4, 0x40, 0x40, 0x40, 0x40, 0x40,
        0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x00,
    ];

    #[test]
    fn decode_short_signon() {
        let buf = NjeBuffer::decode(&R2_I).unwrap();
        let s = Signon::from_record(&buf.records[0]).unwrap();
        assert_eq!(s.kind, SignonKind::Initial);
        assert_eq!(s.node_name(), "DRNMIG1B");
        assert!(s.short);
        assert_eq!(s.resistance, 200);
        assert_eq!(s.buffer_size, 1012);
        assert_eq!(s.features, [0; 4]);
        assert_eq!(s.to_record().encoded_len(), SHORT_SIGNON_LEN);
        assert_eq!(
            NjeBuffer::new(0x80, FCS_ALL_ENABLED, vec![s.to_record()]).encode(),
            R2_I
        );
    }

    #[test]
    fn signon_of_38_bytes_refused() {
        let mut r = Signon::new(SignonKind::Initial, "X", 1012, 0)
            .unwrap()
            .to_record();
        r.body.truncate(36);
        r.body[0] = 38;
        assert!(Signon::from_record(&r).is_err());
    }

    #[test]
    fn signoff_record() {
        let b = NjeBuffer::new(0x90, FCS_ALL_ENABLED, vec![signoff()]);
        assert_eq!(b.encode(), [0x10, 0x02, 0x90, 0x8F, 0xCF, 0xF0, 0xC2]);
    }
}
