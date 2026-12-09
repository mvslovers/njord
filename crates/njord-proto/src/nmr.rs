//! Nodal message records: commands and messages (RCB `9A`). `[Z p.129-139]`
//!
//! The NMR is the plain (decompressed) data of a `9A 80` record: a 30-byte
//! header followed by NMRMSG.

use crate::buffer::{NjeRecord, rcb};
use crate::ebcdic;
use crate::{Error, Result};

pub const HEADER_LEN: usize = 30;
pub const SRCB: u8 = 0x80;

/// NMRFLAG bits.
pub mod flag {
    /// The NMR carries a command.
    pub const COMMAND: u8 = 0x80;
    /// NMROUT holds a remote workstation id.
    pub const REMOTE: u8 = 0x40;
    /// NMROUT holds a userid (origin for commands, destination for messages).
    pub const USERID: u8 = 0x20;
    /// NMROUT holds a console id.
    pub const CONSOLE: u8 = 0x10;
}

/// NMRTYPE bits.
pub mod typ {
    /// NMRMSG starts with the sending userid (8 bytes).
    pub const USERID_IN_MSG: u8 = 0x08;
    /// NMRMSG carries no timestamp.
    pub const NO_TIMESTAMP: u8 = 0x04;
    /// Formatted command.
    pub const FORMATTED: u8 = 0x02;
}

/// A nodal message record with its fields as on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nmr {
    pub flag: u8,
    /// NMRLEVEL (high 4 bits) and NMRPRIO (low 4 bits).
    pub level_prio: u8,
    pub typ: u8,
    /// NMRML as received; [`Nmr::encode`] recomputes it.
    pub ml: u8,
    pub to_node: [u8; 8],
    pub to_qual: u8,
    pub out: [u8; 8],
    pub from_node: [u8; 8],
    pub from_qual: u8,
    /// NMRMSG: optional timestamp and userid, then the text.
    pub msg: Vec<u8>,
}

/// What an NMR carries. `[Z p.129]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Command,
    FormattedCommand,
    Message,
}

impl Nmr {
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < HEADER_LEN {
            return Err(Error::Truncated {
                what: "NMR",
                need: HEADER_LEN,
                have: data.len(),
            });
        }
        let n = Nmr {
            flag: data[0],
            level_prio: data[1],
            typ: data[2],
            ml: data[3],
            to_node: data[4..12].try_into().unwrap(),
            to_qual: data[12],
            out: data[13..21].try_into().unwrap(),
            from_node: data[21..29].try_into().unwrap(),
            from_qual: data[29],
            msg: data[HEADER_LEN..].to_vec(),
        };
        if !n.ml_matches() {
            return Err(Error::BadLength {
                what: "NMRML",
                offset: 3,
                value: n.ml as usize,
            });
        }
        Ok(n)
    }

    pub fn from_record(r: &NjeRecord) -> Result<Self> {
        if r.rcb != rcb::NMR {
            return Err(Error::BadValue {
                what: "NMR RCB",
                offset: 0,
                value: r.rcb,
            });
        }
        Nmr::decode(&r.data()?)
    }

    /// Plain NMR data with NMRML recomputed from the message.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.msg.len());
        out.push(self.flag);
        out.push(self.level_prio);
        out.push(self.typ);
        out.push(self.ml_for_msg());
        out.extend_from_slice(&self.to_node);
        out.push(self.to_qual);
        out.extend_from_slice(&self.out);
        out.extend_from_slice(&self.from_node);
        out.push(self.from_qual);
        out.extend_from_slice(&self.msg);
        out
    }

    pub fn to_record(&self) -> NjeRecord {
        NjeRecord::compressed(rcb::NMR, SRCB, &self.encode())
    }

    pub fn kind(&self) -> Kind {
        if self.flag & flag::COMMAND == 0 {
            Kind::Message
        } else if self.typ & typ::FORMATTED != 0 {
            Kind::FormattedCommand
        } else {
            Kind::Command
        }
    }

    fn has_timestamp(&self) -> bool {
        self.kind() == Kind::Message && self.typ & typ::NO_TIMESTAMP == 0
    }

    fn has_userid(&self) -> bool {
        self.kind() == Kind::Message && self.typ & typ::USERID_IN_MSG != 0
    }

    /// NMRML excludes the timestamp of a message `[Z p.137]`, but JES2 on
    /// MVS/SP 1.3 counts it in; both are accepted.
    fn ml_matches(&self) -> bool {
        let len = self.msg.len();
        let ml = self.ml as usize;
        ml + if self.has_timestamp() { 8 } else { 0 } == len || (self.has_timestamp() && ml == len)
    }

    /// NMRML for the current message. A received NMR keeps the form it
    /// came in, so a relayed NMR goes out byte-identical.
    fn ml_for_msg(&self) -> u8 {
        let ts = if self.has_timestamp() { 8 } else { 0 };
        if ts > 0 && self.ml as usize == self.msg.len() {
            return self.ml;
        }
        self.msg.len().saturating_sub(ts) as u8
    }

    pub fn to_node(&self) -> String {
        ebcdic::decode_trimmed(&self.to_node)
    }

    pub fn from_node(&self) -> String {
        ebcdic::decode_trimmed(&self.from_node)
    }

    /// NMROUT as a userid, when the flags say it is one: the origin user
    /// of a command, the destination user of a message.
    pub fn out_userid(&self) -> Option<String> {
        (self.flag & flag::USERID != 0).then(|| ebcdic::decode_trimmed(&self.out))
    }

    /// The sending userid carried inside NMRMSG of a message.
    pub fn msg_userid(&self) -> Option<String> {
        if !self.has_userid() {
            return None;
        }
        let at = if self.has_timestamp() { 8 } else { 0 };
        self.msg.get(at..at + 8).map(ebcdic::decode_trimmed)
    }

    /// The raw 8-byte timestamp of a message, if present.
    pub fn timestamp(&self) -> Option<&[u8]> {
        self.has_timestamp().then(|| &self.msg[..8])
    }

    /// The command or message text, without timestamp and userid.
    pub fn text_bytes(&self) -> &[u8] {
        let mut at = 0;
        if self.has_timestamp() {
            at += 8;
        }
        if self.has_userid() {
            at += 8;
        }
        self.msg.get(at..).unwrap_or(&[])
    }

    pub fn text(&self) -> String {
        ebcdic::decode(self.text_bytes())
    }

    /// An unformatted command from `from_user` at `from_node` to `to_node`.
    pub fn command(from_node: &str, from_user: &str, to_node: &str, text: &str) -> Option<Self> {
        let text = ebcdic::encode(text);
        if text.len() > 132 {
            return None;
        }
        Some(Nmr {
            flag: flag::COMMAND | flag::USERID,
            level_prio: 0x77,
            typ: 0,
            ml: text.len() as u8,
            to_node: ebcdic::encode_padded(to_node)?,
            to_qual: 0,
            out: ebcdic::encode_padded(from_user)?,
            from_node: ebcdic::encode_padded(from_node)?,
            from_qual: 0,
            msg: text,
        })
    }

    /// A message to `to_user` at `to_node` (or to the operator console if
    /// `to_user` is `None`), without timestamp, optionally naming the
    /// sending user inside the message as RSCS does for VM users.
    pub fn message(
        from_node: &str,
        from_user: Option<&str>,
        to_node: &str,
        to_user: Option<&str>,
        text: &str,
    ) -> Option<Self> {
        let mut msg = Vec::new();
        let mut typ = typ::NO_TIMESTAMP;
        if let Some(u) = from_user {
            msg.extend_from_slice(&ebcdic::encode_padded::<8>(u)?);
            typ |= typ::USERID_IN_MSG;
        }
        msg.extend_from_slice(&ebcdic::encode(text));
        if msg.len() > 148 {
            return None;
        }
        let (flag, out) = match to_user {
            Some(u) => (flag::USERID, ebcdic::encode_padded(u)?),
            // DESC 0000, ROUT 4100, CONID 0, as RSCS sends it. `[Z p.138]`
            None => (0, [0, 0, 0x41, 0, 0, 0, 0, 0]),
        };
        Some(Nmr {
            flag,
            level_prio: 0x77,
            typ,
            ml: msg.len() as u8,
            to_node: ebcdic::encode_padded(to_node)?,
            to_qual: 0,
            out,
            from_node: ebcdic::encode_padded(from_node)?,
            from_qual: 0,
            msg,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scb;

    /// `Q SYS` from DRNMIG3A user OP to DRNMIG3T, as relayed by RSCS.
    const RELAYED_Q_SYS: [u8; 41] = [
        0xCF, 0xA0, 0x77, 0x00, 0x05, 0xC4, 0xD9, 0xD5, 0xD4, 0xC9, 0xC7, 0xF3, 0xE3, 0x00, 0xD6,
        0xD7, 0x86, 0xCE, 0xC4, 0xD9, 0xD5, 0xD4, 0xC9, 0xC7, 0xF3, 0xC1, 0x40, 0xD8, 0x40, 0xE2,
        0xE8, 0xE2, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    #[test]
    fn relayed_command() {
        let body = &RELAYED_Q_SYS[..33];
        let n = Nmr::decode(&scb::decompress(body).unwrap()).unwrap();
        assert_eq!(n.kind(), Kind::Command);
        assert_eq!(n.to_node(), "DRNMIG3T");
        assert_eq!(n.from_node(), "DRNMIG3A");
        assert_eq!(n.from_qual, 0x40);
        assert_eq!(n.out_userid().as_deref(), Some("OP"));
        assert_eq!(n.text(), "Q SYS");
        assert_eq!(Nmr::decode(&n.encode()).unwrap(), n);
    }

    /// An intermediate node passes NMRs on as decoded: re-encoding must
    /// give the same bytes.
    #[test]
    fn reencode_is_byte_identical() {
        let data = scb::decompress(&RELAYED_Q_SYS[..33]).unwrap();
        assert_eq!(Nmr::decode(&data).unwrap().encode(), data);
        let m = Nmr::message("DRNMIG9A", Some("MIKE"), "DEARN", Some("MAINT"), "hello")
            .unwrap()
            .encode();
        assert_eq!(Nmr::decode(&m).unwrap().encode(), m);
    }

    #[test]
    fn build_command() {
        let n = Nmr::command("DRNMIG9A", "MIKE", "DEARN", "Q SYS").unwrap();
        let r = n.to_record();
        let back = Nmr::from_record(&r).unwrap();
        assert_eq!(back, n);
        assert_eq!(back.out_userid().as_deref(), Some("MIKE"));
    }

    #[test]
    fn build_message() {
        let n = Nmr::message("DRNMIG9A", Some("MIKE"), "DEARN", Some("MAINT"), "hello").unwrap();
        let back = Nmr::decode(&n.encode()).unwrap();
        assert_eq!(back.kind(), Kind::Message);
        assert_eq!(back.msg_userid().as_deref(), Some("MIKE"));
        assert_eq!(back.out_userid().as_deref(), Some("MAINT"));
        assert_eq!(back.text(), "hello");
        assert_eq!(back.ml, 13);
        let console = Nmr::message("DRNMIG9A", None, "DEARN", None, "hi").unwrap();
        assert_eq!(console.out, [0, 0, 0x41, 0, 0, 0, 0, 0]);
        assert_eq!(console.out_userid(), None);
    }

    /// Reply of JES2 (MVS/SP 1.3) at DRNMIG3B to `Q SYS` from MAINT at
    /// DEARN, as received over DRNMIG1A: a timestamped message whose NMRML (0x34)
    /// counts the timestamp.
    const JES2_REPLY: [u8; 74] = [
        0xC9, 0x20, 0x77, 0x00, 0x34, 0xC4, 0xC5, 0xC1, 0xD9, 0xD5, 0x84, 0xDB, 0xD4, 0xC1, 0xC9,
        0xD5, 0xE3, 0x40, 0x40, 0x40, 0xC4, 0xD9, 0xD5, 0xD4, 0xC9, 0xC7, 0xF3, 0xC2, 0x40, 0xF2,
        0xF3, 0x4B, 0xF4, 0xF1, 0x4B, 0xF2, 0xF9, 0x40, 0x40, 0x88, 0xCF, 0x5B, 0xC8, 0xC1, 0xE2,
        0xD7, 0xF2, 0xF4, 0xF4, 0x40, 0xD8, 0x40, 0xE2, 0xE8, 0xE2, 0x40, 0x84, 0xCF, 0xC9, 0xD5,
        0xE5, 0xC1, 0xD3, 0xC9, 0xC4, 0x40, 0xC3, 0xD6, 0xD4, 0xD4, 0xC1, 0xD5, 0xC4, 0x00,
    ];

    #[test]
    fn jes2_ml_with_timestamp() {
        let data = scb::decompress(&JES2_REPLY).unwrap();
        let n = Nmr::decode(&data).unwrap();
        assert_eq!(n.kind(), Kind::Message);
        assert_eq!(n.ml, 52);
        assert_eq!(n.msg.len(), 52);
        assert_eq!(n.from_node(), "DRNMIG3B");
        assert_eq!(n.to_node(), "DEARN");
        assert_eq!(n.out_userid().as_deref(), Some("MAINT"));
        assert_eq!(n.timestamp(), Some(&ebcdic::encode("23.41.29")[..]));
        assert_eq!(n.text().trim(), "$HASP244 Q SYS     INVALID COMMAND");
        assert_eq!(n.encode(), data);
    }

    #[test]
    fn spec_ml_without_timestamp() {
        let mut n = Nmr::message("A", None, "B", None, "hi").unwrap();
        n.typ = 0;
        n.msg = [ebcdic::encode("12.00.00"), ebcdic::encode("hi")].concat();
        n.ml = 2;
        let d = n.encode();
        assert_eq!(d[3], 2);
        assert_eq!(Nmr::decode(&d).unwrap(), n);
        let mut bad = d.clone();
        bad[3] = 5;
        assert!(Nmr::decode(&bad).is_err());
    }

    #[test]
    fn bad_length() {
        let mut d = Nmr::command("A", "B", "C", "Q SYS").unwrap().encode();
        d[3] = 9;
        assert!(Nmr::decode(&d).is_err());
    }
}
