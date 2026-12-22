//! NETDATA (TSO TRANSMIT / VM SENDFILE) unpacking.
//!
//! A NETDATA file is a byte stream carried in fixed card records (80 bytes
//! from RSCS `[cap]`). The stream is a sequence of segments: a length byte
//! (counting itself and the flag byte), a flag byte, and data. Control
//! records (`INMR01` … `INMR06`) are made of text units: key (2), count (2),
//! then `count` times length (2) and value.
//!
//! Only the structure is interpreted here. Text unit keys are kept as
//! numbers; [`key`] names those whose meaning is confirmed by the values
//! seen in captures from RSCS (sender and receiver node/user, file name,
//! record length, time).

use crate::ebcdic;
use crate::error::{Error, Result};

/// Segment flags.
pub mod flag {
    pub const FIRST: u8 = 0x80;
    pub const LAST: u8 = 0x40;
    pub const CONTROL: u8 = 0x20;
}

/// Text unit keys whose meaning the captures confirm.
pub mod key {
    /// Data set name parts; from VM: file mode letter, file name, file type
    /// (`A`, `PROFILE`, `EXEC` `[cap]`).
    pub const DSNAME: u16 = 0x0002;
    pub const LRECL: u16 = 0x0042;
    pub const TO_NODE: u16 = 0x1001;
    pub const TO_USER: u16 = 0x1002;
    pub const FROM_NODE: u16 = 0x1011;
    pub const FROM_USER: u16 = 0x1012;
    /// Time of sending, `yyyymmddhhmmss…` in EBCDIC.
    pub const FROM_TIME: u16 = 0x1024;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextUnit {
    pub key: u16,
    pub values: Vec<Vec<u8>>,
}

impl TextUnit {
    pub fn text(&self) -> Vec<String> {
        self.values.iter().map(|v| ebcdic::decode(v)).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    /// `INMR01` … `INMR06`.
    pub name: String,
    /// The 4-byte file number of INMR02 (and INMR04/05 if present).
    pub file_number: Option<u32>,
    pub units: Vec<TextUnit>,
}

impl Control {
    pub fn unit(&self, key: u16) -> Option<&TextUnit> {
        self.units.iter().find(|u| u.key == key)
    }

    pub fn first_text(&self, key: u16) -> Option<String> {
        self.unit(key)
            .and_then(|u| u.values.first())
            .map(|v| ebcdic::decode(v))
    }

    pub fn number(&self, key: u16) -> Option<u64> {
        self.unit(key)
            .and_then(|u| u.values.first())
            .map(|v| v.iter().fold(0u64, |a, b| (a << 8) | *b as u64))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Control(Control),
    Data(Vec<u8>),
}

/// Records whose INMR name carries a file number before the text units.
fn has_file_number(name: &str) -> bool {
    matches!(name, "INMR02" | "INMR04" | "INMR05")
}

fn parse_units(mut b: &[u8]) -> Result<Vec<TextUnit>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 {
            return Err(Error::Truncated {
                what: "NETDATA text unit",
                need: 4,
                have: b.len(),
            });
        }
        let key = u16::from_be_bytes([b[0], b[1]]);
        let n = u16::from_be_bytes([b[2], b[3]]) as usize;
        b = &b[4..];
        let mut values = Vec::with_capacity(n);
        for _ in 0..n {
            if b.len() < 2 {
                return Err(Error::Truncated {
                    what: "NETDATA text unit value",
                    need: 2,
                    have: b.len(),
                });
            }
            let l = u16::from_be_bytes([b[0], b[1]]) as usize;
            if b.len() < 2 + l {
                return Err(Error::Truncated {
                    what: "NETDATA text unit value",
                    need: 2 + l,
                    have: b.len(),
                });
            }
            values.push(b[2..2 + l].to_vec());
            b = &b[2 + l..];
        }
        out.push(TextUnit { key, values });
    }
    Ok(out)
}

fn control(d: &[u8]) -> Result<Control> {
    if d.len() < 6 {
        return Err(Error::Truncated {
            what: "NETDATA control record",
            need: 6,
            have: d.len(),
        });
    }
    let name = ebcdic::decode(&d[..6]);
    let mut rest = &d[6..];
    let file_number = if has_file_number(&name) && rest.len() >= 4 {
        let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        rest = &rest[4..];
        Some(n)
    } else {
        None
    };
    Ok(Control {
        name,
        file_number,
        units: parse_units(rest)?,
    })
}

/// Split the card records into control and data records. The stream ends
/// at INMR06; anything after it (zero padding of the last card) is ignored.
pub fn parse(cards: &[Vec<u8>]) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    parse_into(cards, &mut out)?;
    Ok(out)
}

/// The data set name parts, also when only the first cards are given.
pub fn dsname_of(cards: &[Vec<u8>]) -> Vec<String> {
    let mut items = Vec::new();
    // Cut off in the middle: what was parsed so far is enough.
    let _ = parse_into(cards, &mut items);
    let controls = items
        .into_iter()
        .filter_map(|i| match i {
            Item::Control(c) => Some(c),
            Item::Data(_) => None,
        })
        .collect();
    let records = Vec::new();
    Unpacked { controls, records }.dsname()
}

fn parse_into(cards: &[Vec<u8>], out: &mut Vec<Item>) -> Result<()> {
    let stream: Vec<u8> = cards.iter().flatten().copied().collect();
    let mut i = 0;
    let mut cur: Option<(bool, Vec<u8>)> = None;
    while i < stream.len() {
        let len = stream[i] as usize;
        if len < 2 || i + len > stream.len() {
            return Err(Error::BadLength {
                what: "NETDATA segment",
                offset: i,
                value: len,
            });
        }
        let f = stream[i + 1];
        let d = &stream[i + 2..i + len];
        i += len;
        let is_ctl = f & flag::CONTROL != 0;
        if f & flag::FIRST != 0 {
            if cur.is_some() {
                return Err(Error::BadValue {
                    what: "NETDATA first segment inside a record",
                    offset: i - len + 1,
                    value: f,
                });
            }
            cur = Some((is_ctl, Vec::new()));
        }
        let Some((ctl, buf)) = cur.as_mut() else {
            return Err(Error::BadValue {
                what: "NETDATA segment without a first segment",
                offset: i - len + 1,
                value: f,
            });
        };
        buf.extend_from_slice(d);
        if f & flag::LAST != 0 {
            let (ctl, buf) = (*ctl, std::mem::take(buf));
            cur = None;
            if ctl {
                let c = control(&buf)?;
                let end = c.name == "INMR06";
                out.push(Item::Control(c));
                if end {
                    return Ok(());
                }
            } else {
                out.push(Item::Data(buf));
            }
        }
    }
    Err(Error::Truncated {
        what: "NETDATA stream without INMR06",
        need: 1,
        have: 0,
    })
}

/// A file unpacked from NETDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    /// INMR01 (header) and INMR02/INMR03 (per file) control records.
    pub controls: Vec<Control>,
    pub records: Vec<Vec<u8>>,
}

impl Unpacked {
    pub fn header(&self) -> Option<&Control> {
        self.controls.iter().find(|c| c.name == "INMR01")
    }

    /// Data set name parts from the first INMR02.
    pub fn dsname(&self) -> Vec<String> {
        self.controls
            .iter()
            .find(|c| c.name == "INMR02")
            .and_then(|c| c.unit(key::DSNAME))
            .map(|u| u.text())
            .unwrap_or_default()
    }
}

/// True if the cards begin with an INMR01 control record.
pub fn looks_like_netdata(cards: &[Vec<u8>]) -> bool {
    cards.first().is_some_and(|c| {
        c.len() >= 8
            && c[1] & flag::CONTROL != 0
            && c[1] & flag::FIRST != 0
            && ebcdic::decode(&c[2..8]) == "INMR01"
    })
}

pub fn unpack(cards: &[Vec<u8>]) -> Result<Unpacked> {
    let mut u = Unpacked {
        controls: Vec::new(),
        records: Vec::new(),
    };
    for it in parse(cards)? {
        match it {
            Item::Control(c) if c.name == "INMR06" => {}
            Item::Control(c) => u.controls.push(c),
            Item::Data(d) => u.records.push(d),
        }
    }
    Ok(u)
}

// ---- Encoding -------------------------------------------------------

/// Largest data part of one segment: the length byte counts itself and
/// the flag byte.
const SEGMENT_DATA: usize = 255 - 2;

impl TextUnit {
    pub fn new(key: u16, values: Vec<Vec<u8>>) -> Self {
        TextUnit { key, values }
    }

    /// A unit with one EBCDIC text value.
    pub fn text_value(key: u16, s: &str) -> Self {
        TextUnit::new(key, vec![ebcdic::encode(s)])
    }

    /// A unit with one binary number of `width` bytes.
    pub fn number_value(key: u16, n: u64, width: usize) -> Self {
        let b = n.to_be_bytes();
        TextUnit::new(key, vec![b[8 - width..].to_vec()])
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend(self.key.to_be_bytes());
        out.extend((self.values.len() as u16).to_be_bytes());
        for v in &self.values {
            out.extend((v.len() as u16).to_be_bytes());
            out.extend_from_slice(v);
        }
    }
}

impl Control {
    pub fn new(name: &str, file_number: Option<u32>, units: Vec<TextUnit>) -> Self {
        Control {
            name: name.to_string(),
            file_number,
            units,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut v = ebcdic::encode(&self.name);
        if let Some(n) = self.file_number {
            v.extend(n.to_be_bytes());
        }
        for u in &self.units {
            u.encode_into(&mut v);
        }
        v
    }
}

/// Append one logical record as segments: a record longer than one
/// segment goes as first, middle … last (`80`, `00` …, `40`)
/// [unverified: no capture has a record over 253 bytes].
fn push_segments(out: &mut Vec<u8>, data: &[u8], control: bool) {
    let ctl = if control { flag::CONTROL } else { 0 };
    let parts: Vec<&[u8]> = if data.is_empty() {
        vec![data]
    } else {
        data.chunks(SEGMENT_DATA).collect()
    };
    let n = parts.len();
    for (i, p) in parts.into_iter().enumerate() {
        let mut f = ctl;
        if i == 0 {
            f |= flag::FIRST;
        }
        if i + 1 == n {
            f |= flag::LAST;
        }
        out.push((p.len() + 2) as u8);
        out.push(f);
        out.extend_from_slice(p);
    }
}

/// Encode items as a NETDATA stream on cards of `card` bytes; the last
/// card is padded with zeros, as RSCS does `[cap]`. The caller ends the
/// items with an INMR06 control record.
pub fn pack(items: &[Item], card: usize) -> Vec<Vec<u8>> {
    let mut stream = Vec::new();
    for it in items {
        match it {
            Item::Control(c) => push_segments(&mut stream, &c.encode(), true),
            Item::Data(d) => push_segments(&mut stream, d, false),
        }
    }
    stream
        .chunks(card)
        .map(|c| {
            let mut c = c.to_vec();
            c.resize(card, 0);
            c
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(key: u16, vals: &[&[u8]]) -> Vec<u8> {
        let mut v = key.to_be_bytes().to_vec();
        v.extend((vals.len() as u16).to_be_bytes());
        for x in vals {
            v.extend((x.len() as u16).to_be_bytes());
            v.extend_from_slice(x);
        }
        v
    }

    fn seg(flags: u8, d: &[u8]) -> Vec<u8> {
        let mut v = vec![(d.len() + 2) as u8, flags];
        v.extend_from_slice(d);
        v
    }

    fn cards(stream: &[u8]) -> Vec<Vec<u8>> {
        stream
            .chunks(80)
            .map(|c| {
                let mut c = c.to_vec();
                c.resize(80, 0);
                c
            })
            .collect()
    }

    #[test]
    fn unpack_synthetic() {
        let e = ebcdic::encode;
        let mut s = Vec::new();
        let mut r1 = e("INMR01");
        r1.extend(unit(key::FROM_NODE, &[&e("NODEA")]));
        r1.extend(unit(key::FROM_USER, &[&e("ALICE")]));
        s.extend(seg(0xE0, &r1));
        let mut r2 = e("INMR02");
        r2.extend(1u32.to_be_bytes());
        r2.extend(unit(key::DSNAME, &[&e("A"), &e("HELLO"), &e("TEXT")]));
        s.extend(seg(0xE0, &r2));
        s.extend(seg(0xE0, &e("INMR03")));
        s.extend(seg(0xC0, &e("line one")));
        // A record in two segments.
        s.extend(seg(0x80, &e("line ")));
        s.extend(seg(0x40, &e("two")));
        s.extend(seg(0xE0, &e("INMR06")));
        let c = cards(&s);
        assert!(looks_like_netdata(&c));
        let u = unpack(&c).unwrap();
        assert_eq!(
            u.header().unwrap().first_text(key::FROM_USER).unwrap(),
            "ALICE"
        );
        assert_eq!(u.dsname(), ["A", "HELLO", "TEXT"]);
        assert_eq!(u.records, [e("line one"), e("line two")]);
        assert_eq!(u.controls[1].file_number, Some(1));
    }

    #[test]
    fn pack_round_trips() {
        let e = ebcdic::encode;
        let long = vec![0xC1u8; 600];
        let items = vec![
            Item::Control(Control::new(
                "INMR01",
                None,
                vec![
                    TextUnit::number_value(key::LRECL, 80, 2),
                    TextUnit::text_value(key::FROM_NODE, "NODEA"),
                ],
            )),
            Item::Control(Control::new(
                "INMR02",
                Some(1),
                vec![TextUnit::new(key::DSNAME, vec![e("A"), e("X"), e("Y")])],
            )),
            Item::Control(Control::new("INMR03", None, vec![])),
            Item::Data(e(" ")),
            Item::Data(long.clone()),
            Item::Control(Control::new("INMR06", None, vec![])),
        ];
        let cards = pack(&items, 80);
        assert!(cards.iter().all(|c| c.len() == 80));
        assert!(looks_like_netdata(&cards));
        assert_eq!(parse(&cards).unwrap(), items);
        let u = unpack(&cards).unwrap();
        assert_eq!(u.records, [e(" "), long]);
    }

    #[test]
    fn rejects_missing_end() {
        let e = ebcdic::encode;
        let mut s = seg(0xE0, &e("INMR01"));
        s.extend(seg(0xC0, &e("x")));
        assert!(unpack(&cards(&s)).is_err());
    }
}
