//! Content of one TTR record: a BSC link control sequence or an NJE buffer
//! in CTC/BSC format. `[Z p.147-155, 213-214]`
//!
//! ```text
//! DLE STX | BCB | FCS(2) | RCB SRCB body | RCB SRCB body | … | 00 (EOB)?
//! ```
//!
//! Record bodies: F0 (NCCR) records are not compressed and end by type or
//! length byte; all other records are SCB-coded and end with SCB `00`.

use crate::scb;
use crate::{Error, Result};

pub const DLE: u8 = 0x10;
pub const STX: u8 = 0x02;

/// Two-byte link control sequences exchanged before signon. `[Z p.213]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkControl {
    /// `01 2D`: the sender wants to be primary.
    SohEnq,
    /// `10 70`: positive answer to SOH ENQ.
    DleAck0,
    /// `32 3D`: the sender can be primary or secondary.
    SynNak,
}

impl LinkControl {
    pub fn bytes(self) -> [u8; 2] {
        match self {
            LinkControl::SohEnq => [0x01, 0x2D],
            LinkControl::DleAck0 => [0x10, 0x70],
            LinkControl::SynNak => [0x32, 0x3D],
        }
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            [0x01, 0x2D] => Some(LinkControl::SohEnq),
            [0x10, 0x70] => Some(LinkControl::DleAck0),
            [0x32, 0x3D] => Some(LinkControl::SynNak),
            _ => None,
        }
    }
}

/// RCB values. `[Z p.153]`
pub mod rcb {
    pub const EOB: u8 = 0x00;
    pub const REQUEST_INIT: u8 = 0x90;
    pub const PERMISSION: u8 = 0xA0;
    pub const CANCEL: u8 = 0xB0;
    pub const COMPLETE: u8 = 0xC0;
    pub const READY: u8 = 0xD0;
    pub const BCB_ERROR: u8 = 0xE0;
    pub const NCCR: u8 = 0xF0;
    pub const NMR: u8 = 0x9A;
}

/// FCS with no stream held, as RSCS and NJE38 send it. `[Z p.151]`
pub const FCS_ALL_ENABLED: [u8; 2] = [0x8F, 0xCF];

/// Whether an FCS received from the partner lets us send on the stream
/// with this RCB: wait-a-bit off and the stream's bit on (Table 47,
/// `[Z p.151]`). Other RCBs are not held by stream bits.
pub fn fcs_allows(fcs: [u8; 2], stream_rcb: u8) -> bool {
    if fcs[0] & 0x40 != 0 {
        return false;
    }
    let n = (stream_rcb >> 4) & 7;
    let (byte, bit) = match RecordType::of(stream_rcb, 0x80) {
        Some(RecordType::Sysin(_)) => match n {
            1..=4 => (0, 0x08 >> (n - 1)),
            _ => (1, 0x08 >> (n - 5)),
        },
        Some(RecordType::Sysout(_)) => match n {
            1..=4 => (1, 0x01 << (n - 1)),
            _ => (0, 0x01 << (n - 5)),
        },
        _ => return true,
    };
    fcs[byte] & bit != 0
}

/// What a record is, decoded from RCB/SRCB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    /// Signon/signoff family; the SRCB character (`I`, `J`, `B` …).
    Nccr(u8),
    RequestInit {
        stream_rcb: u8,
    },
    Permission {
        stream_rcb: u8,
    },
    Cancel {
        stream_rcb: u8,
    },
    Complete {
        stream_rcb: u8,
    },
    Ready {
        stream_rcb: u8,
    },
    BcbError {
        expected: u8,
    },
    /// SYSIN stream 1-7.
    Sysin(u8),
    /// SYSOUT stream 1-7.
    Sysout(u8),
    Nmr,
}

impl RecordType {
    pub fn of(rcb: u8, srcb: u8) -> Option<Self> {
        Some(match rcb {
            rcb::REQUEST_INIT => RecordType::RequestInit { stream_rcb: srcb },
            rcb::PERMISSION => RecordType::Permission { stream_rcb: srcb },
            rcb::CANCEL => RecordType::Cancel { stream_rcb: srcb },
            rcb::COMPLETE => RecordType::Complete { stream_rcb: srcb },
            rcb::READY => RecordType::Ready { stream_rcb: srcb },
            rcb::BCB_ERROR => RecordType::BcbError { expected: srcb },
            rcb::NCCR => RecordType::Nccr(srcb),
            rcb::NMR => RecordType::Nmr,
            r if r & 0x8F == 0x88 && r >= 0x98 => RecordType::Sysin((r >> 4) & 7),
            r if r & 0x8F == 0x89 && r >= 0x99 => RecordType::Sysout((r >> 4) & 7),
            _ => return None,
        })
    }
}

/// NCCR SRCB characters (EBCDIC). `[Z p.141, 154]`
pub mod nccr_srcb {
    pub const SIGNOFF: u8 = 0xC2; // B
    pub const INITIAL: u8 = 0xC9; // I
    pub const RESPONSE: u8 = 0xD1; // J
    pub const RESET: u8 = 0xD2; // K
    pub const CONCURRENCE: u8 = 0xD3; // L
    pub const ADD: u8 = 0xD4; // M
    pub const SUBTRACT: u8 = 0xD5; // N
}

/// One record in an NJE buffer.
///
/// B0 (receiver cancel) carries its 2 reason bytes as an ordinary SCB
/// string (`B0 9x C2 rc1 rc2`, `[Z p.157]`); no capture shows one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NjeRecord {
    pub rcb: u8,
    pub srcb: u8,
    /// Bytes after the SRCB, exactly as on the wire: for F0 records the
    /// length byte and fields, for all others the SCB-coded string
    /// including its terminating SCB.
    pub body: Vec<u8>,
}

impl NjeRecord {
    /// A compressed (non-F0) record from plain data.
    pub fn compressed(rcb: u8, srcb: u8, data: &[u8]) -> Self {
        NjeRecord {
            rcb,
            srcb,
            body: scb::compress(data),
        }
    }

    /// A stream control record (90, A0, C0, D0 …) for the given stream RCB.
    pub fn control(rcb: u8, stream_rcb: u8) -> Self {
        NjeRecord {
            rcb,
            srcb: stream_rcb,
            body: vec![scb::EOR],
        }
    }

    pub fn record_type(&self) -> Option<RecordType> {
        RecordType::of(self.rcb, self.srcb)
    }

    /// Plain data of a compressed record. F0 records are returned as is.
    pub fn data(&self) -> Result<Vec<u8>> {
        if self.rcb == rcb::NCCR {
            Ok(self.body.clone())
        } else {
            scb::decompress(&self.body)
        }
    }

    pub fn encoded_len(&self) -> usize {
        2 + self.body.len()
    }

    /// Decode one record at the start of `b`; returns it and its length.
    fn decode(b: &[u8], offset: usize) -> Result<(Self, usize)> {
        if b.len() < 2 {
            return Err(Error::Truncated {
                what: "RCB/SRCB",
                need: 2,
                have: b.len(),
            });
        }
        let (rcb, srcb) = (b[0], b[1]);
        if RecordType::of(rcb, srcb).is_none() {
            return Err(Error::BadValue {
                what: "RCB",
                offset,
                value: rcb,
            });
        }
        let body_len = if rcb == rcb::NCCR {
            match srcb {
                nccr_srcb::SIGNOFF => 0,
                nccr_srcb::INITIAL
                | nccr_srcb::RESPONSE
                | nccr_srcb::RESET..=nccr_srcb::SUBTRACT => {
                    // Length byte counts from the RCB. `[Z p.141]`
                    let Some(&l) = b.get(2) else {
                        return Err(Error::Truncated {
                            what: "NCCR length",
                            need: 3,
                            have: b.len(),
                        });
                    };
                    let l = l as usize;
                    if l < 3 || l > b.len() {
                        return Err(Error::BadLength {
                            what: "NCCR length",
                            offset: offset + 2,
                            value: l,
                        });
                    }
                    l - 2
                }
                _ => {
                    return Err(Error::BadValue {
                        what: "NCCR SRCB",
                        offset: offset + 1,
                        value: srcb,
                    });
                }
            }
        } else {
            scb::extent(&b[2..])
                .map_err(|e| match e {
                    Error::BadValue {
                        what,
                        offset: o,
                        value,
                    } => Error::BadValue {
                        what,
                        offset: offset + 2 + o,
                        value,
                    },
                    other => other,
                })?
                .0
        };
        Ok((
            NjeRecord {
                rcb,
                srcb,
                body: b[2..2 + body_len].to_vec(),
            },
            2 + body_len,
        ))
    }
}

/// An NJE buffer (BSC/CTC format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NjeBuffer {
    pub bcb: u8,
    pub fcs: [u8; 2],
    pub records: Vec<NjeRecord>,
    /// Whether the buffer ends with an EOB RCB (`00`). RSCS and NJE38 put
    /// one after compressed records but not after F0 records.
    pub eob: bool,
}

impl NjeBuffer {
    /// Normal block with sequence number `seq` (mod 16). `[Z p.148]`
    pub fn bcb_normal(seq: u8) -> u8 {
        0x80 | (seq & 0x0F)
    }

    /// Build a buffer the way the observed partners do: EOB after
    /// compressed records, none after F0 records. A null buffer (no
    /// records) is `DLE STX BCB FCS 00`, 6 bytes, as BSC NJE38 and
    /// Hercules' TCPNJE expect it.
    pub fn new(bcb: u8, fcs: [u8; 2], records: Vec<NjeRecord>) -> Self {
        let eob = records.is_empty() || records.iter().any(|r| r.rcb != rcb::NCCR);
        NjeBuffer {
            bcb,
            fcs,
            records,
            eob,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![DLE, STX, self.bcb, self.fcs[0], self.fcs[1]];
        for r in &self.records {
            out.push(r.rcb);
            out.push(r.srcb);
            out.extend_from_slice(&r.body);
        }
        if self.eob {
            out.push(rcb::EOB);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 5 {
            return Err(Error::Truncated {
                what: "NJE buffer",
                need: 5,
                have: b.len(),
            });
        }
        if b[0] != DLE || b[1] != STX {
            return Err(Error::BadValue {
                what: "DLE STX",
                offset: 0,
                value: b[0],
            });
        }
        if b[2] & 0x80 == 0 {
            return Err(Error::BadValue {
                what: "BCB",
                offset: 2,
                value: b[2],
            });
        }
        let mut records = Vec::new();
        let mut i = 5;
        let mut eob = false;
        while i < b.len() {
            if b[i] == rcb::EOB {
                eob = true;
                i += 1;
                // RSCS ends its signoff with two (`10 02 90 00 00 F0 C2 00
                // 00`, DEARN 2026-12-22): zeros carry nothing.
                if b[i..].iter().any(|&x| x != 0) {
                    return Err(Error::Trailing {
                        what: "NJE buffer after EOB",
                        offset: i,
                        len: b.len() - i,
                    });
                }
                break;
            }
            let (r, n) = NjeRecord::decode(&b[i..], i)?;
            records.push(r);
            i += n;
        }
        Ok(NjeBuffer {
            bcb: b[2],
            fcs: [b[3], b[4]],
            records,
            eob,
        })
    }

    /// A null buffer with the "bypass sequence check" BCB `90`, as
    /// Hercules' TCPNJE inserts them. `[Z p.148]`
    pub fn null_ignore_seq() -> Self {
        NjeBuffer::new(0x90, FCS_ALL_ENABLED, Vec::new())
    }

    pub fn is_null(&self) -> bool {
        self.records.is_empty()
    }

    /// Sequence count of a normal block, `None` for ignore/reset BCBs.
    pub fn sequence(&self) -> Option<u8> {
        (self.bcb & 0xF0 == 0x80).then_some(self.bcb & 0x0F)
    }

    /// The count of a reset BCB `1010 cccc`: the next normal block is
    /// expected with sequence `cccc`. `[Z p.148]`
    pub fn reset_count(&self) -> Option<u8> {
        (self.bcb & 0xF0 == 0xA0).then_some(self.bcb & 0x0F)
    }
}

/// The content of one TTR record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Link(LinkControl),
    Buffer(NjeBuffer),
}

impl Payload {
    pub fn decode(b: &[u8]) -> Result<Self> {
        if let Some(l) = LinkControl::from_bytes(b) {
            return Ok(Payload::Link(l));
        }
        Ok(Payload::Buffer(NjeBuffer::decode(b)?))
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Payload::Link(l) => l.bytes().to_vec(),
            Payload::Buffer(b) => b.encode(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_control() {
        for l in [
            LinkControl::SohEnq,
            LinkControl::DleAck0,
            LinkControl::SynNak,
        ] {
            assert_eq!(Payload::decode(&l.bytes()).unwrap(), Payload::Link(l));
        }
    }

    /// The signoff RSCS sends, here after a wrong password: a zero too many
    /// at the end, bypass BCB, FCS 0.
    #[test]
    fn rscs_signoff() {
        let b = [0x10, 0x02, 0x90, 0x00, 0x00, 0xF0, 0xC2, 0x00, 0x00];
        let d = NjeBuffer::decode(&b).unwrap();
        assert_eq!(d.records.len(), 1);
        assert_eq!(
            d.records[0].record_type(),
            Some(RecordType::Nccr(nccr_srcb::SIGNOFF))
        );
        let mut junk = b.to_vec();
        junk[8] = 1;
        assert!(NjeBuffer::decode(&junk).is_err());
    }

    #[test]
    fn stream_control_buffer() {
        // Observed request to initiate SYSOUT stream 1.
        let b = [0x10, 0x02, 0x82, 0x8F, 0xCF, 0x90, 0x99, 0x00, 0x00];
        let d = NjeBuffer::decode(&b).unwrap();
        assert_eq!(d.records.len(), 1);
        assert_eq!(
            d.records[0].record_type(),
            Some(RecordType::RequestInit { stream_rcb: 0x99 })
        );
        assert!(d.eob);
        assert_eq!(d.sequence(), Some(2));
        assert_eq!(d.encode(), b);
        let built = NjeBuffer::new(
            0x82,
            FCS_ALL_ENABLED,
            vec![NjeRecord::control(rcb::REQUEST_INIT, 0x99)],
        );
        assert_eq!(built.encode(), b);
    }

    #[test]
    fn signoff_buffer() {
        let b = [0x10, 0x02, 0x90, 0x8F, 0xCF, 0xF0, 0xC2];
        let d = NjeBuffer::decode(&b).unwrap();
        assert_eq!(
            d.records[0].record_type(),
            Some(RecordType::Nccr(nccr_srcb::SIGNOFF))
        );
        assert!(!d.eob);
        assert_eq!(d.sequence(), None);
        assert_eq!(d.encode(), b);
    }

    #[test]
    fn record_types() {
        assert_eq!(RecordType::of(0x99, 0x80), Some(RecordType::Sysout(1)));
        assert!(fcs_allows(FCS_ALL_ENABLED, 0x99));
        assert!(!fcs_allows([0x8F, 0xCE], 0x99)); // SYSOUT 1 held
        assert!(fcs_allows([0x8F, 0xCE], 0xA9)); // SYSOUT 2 not
        assert!(!fcs_allows([0xCF, 0xCF], 0x99)); // wait-a-bit
        assert!(!fcs_allows([0x87, 0xCF], 0x98)); // SYSIN 1 held
        assert_eq!(RecordType::of(0xF9, 0x80), Some(RecordType::Sysout(7)));
        assert_eq!(RecordType::of(0x98, 0x80), Some(RecordType::Sysin(1)));
        assert_eq!(RecordType::of(0x9A, 0x80), Some(RecordType::Nmr));
        assert_eq!(RecordType::of(0x89, 0x80), None);
        assert_eq!(RecordType::of(0x91, 0x80), None);
    }

    #[test]
    fn rejects() {
        assert!(NjeBuffer::decode(&[0x10, 0x02, 0x80, 0x8F, 0xCF, 0x91, 0x00]).is_err());
        assert!(NjeBuffer::decode(&[0x10, 0x02, 0x80, 0x8F, 0xCF, 0x9A, 0x80, 0xC5, 1]).is_err());
        assert!(NjeBuffer::decode(&[0x10, 0x02, 0x80, 0x8F, 0xCF, 0x00, 0x01]).is_err());
    }
}
