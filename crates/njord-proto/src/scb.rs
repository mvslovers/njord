//! String control byte (SCB) compression for BSC/CTC NJE records. `[Z p.152]`
//!
//! | SCB          | Meaning                                       |
//! |--------------|-----------------------------------------------|
//! | `00 000000`  | end of record (EOR)                           |
//! | `01 000000`  | terminate the stream (transmitter cancel)     |
//! | `10 0bbbbb`  | insert `b` blanks                             |
//! | `10 1ddddd`  | repeat the next byte `d` times                |
//! | `11 cccccc`  | `c` uncompressed bytes follow                 |

use crate::ebcdic::BLANK;
use crate::{Error, Result};

pub const EOR: u8 = 0x00;
pub const TERMINATE: u8 = 0x40;

/// How an SCB-coded string ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// SCB `00`.
    EndOfRecord,
    /// SCB `40`: transmitter cancels the stream.
    Terminate,
}

/// Length of the SCB-coded string at the start of `b`, including its
/// terminating SCB, and how it ended.
pub fn extent(b: &[u8]) -> Result<(usize, End)> {
    let mut i = 0;
    loop {
        let Some(&s) = b.get(i) else {
            return Err(Error::Truncated {
                what: "SCB string",
                need: i + 1,
                have: b.len(),
            });
        };
        i += 1;
        match s {
            EOR => return Ok((i, End::EndOfRecord)),
            TERMINATE => return Ok((i, End::Terminate)),
            0x80..=0x9F => {}
            0xA0..=0xBF => i += 1,
            0xC0..=0xFF => i += (s & 0x3F) as usize,
            _ => {
                return Err(Error::BadValue {
                    what: "SCB",
                    offset: i - 1,
                    value: s,
                });
            }
        }
        if i > b.len() {
            return Err(Error::Truncated {
                what: "SCB string",
                need: i,
                have: b.len(),
            });
        }
    }
}

/// Expand an SCB-coded string (which must include its terminating SCB and
/// nothing after it).
pub fn decompress(b: &[u8]) -> Result<Vec<u8>> {
    let (len, _) = extent(b)?;
    if len != b.len() {
        return Err(Error::Trailing {
            what: "SCB string",
            offset: len,
            len: b.len() - len,
        });
    }
    let mut out = Vec::with_capacity(b.len() * 2);
    let mut i = 0;
    while i < len - 1 {
        let s = b[i];
        i += 1;
        match s {
            0x80..=0x9F => out.extend(std::iter::repeat_n(BLANK, (s & 0x1F) as usize)),
            0xA0..=0xBF => {
                out.extend(std::iter::repeat_n(b[i], (s & 0x1F) as usize));
                i += 1;
            }
            _ => {
                let n = (s & 0x3F) as usize;
                out.extend_from_slice(&b[i..i + n]);
                i += n;
            }
        }
    }
    Ok(out)
}

/// Compress `data` into an SCB-coded string ending with SCB `00`.
pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 32 + 2);
    let mut lit_start = 0;
    let mut i = 0;
    let flush = |out: &mut Vec<u8>, from: usize, to: usize| {
        for chunk in data[from..to].chunks(63) {
            out.push(0xC0 | chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
    };
    while i < data.len() {
        let c = data[i];
        let run = data[i..].iter().take(31).take_while(|&&x| x == c).count();
        let worth = if c == BLANK { run >= 2 } else { run >= 3 };
        if worth {
            flush(&mut out, lit_start, i);
            if c == BLANK {
                out.push(0x80 | run as u8);
            } else {
                out.push(0xA0 | run as u8);
                out.push(c);
            }
            i += run;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    flush(&mut out, lit_start, data.len());
    out.push(EOR);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompress_observed_nmr_prefix() {
        // SCB CD (13 literal), 88 (8 blanks), C2 (2 literal), 00.
        let mut b = vec![0xCD];
        b.extend_from_slice(&[
            0, 0x77, 4, 0x38, 0xC4, 0xC5, 0xC1, 0xD9, 0xD5, 0x40, 0x40, 0x40, 0,
        ]);
        b.extend_from_slice(&[0x88, 0xC2, 1, 2, 0x00]);
        let d = decompress(&b).unwrap();
        assert_eq!(d.len(), 13 + 8 + 2);
        assert_eq!(&d[13..21], &[0x40; 8]);
        assert_eq!(
            extent(&[b.clone(), vec![0xAA]].concat()).unwrap(),
            (b.len(), End::EndOfRecord)
        );
    }

    #[test]
    fn round_trip() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x40; 100],
            (0..=255).collect(),
            [vec![0xC1; 40], vec![0x40; 3], vec![0xC2], vec![0x00; 70]].concat(),
        ];
        for c in cases {
            let z = compress(&c);
            assert_eq!(*z.last().unwrap(), EOR);
            assert_eq!(decompress(&z).unwrap(), c);
        }
    }

    #[test]
    fn repeat_and_terminate() {
        assert_eq!(decompress(&[0xA5, 0xF1, 0x00]).unwrap(), vec![0xF1; 5]);
        assert_eq!(extent(&[0x40]).unwrap(), (1, End::Terminate));
    }

    #[test]
    fn errors() {
        assert!(extent(&[0xC5, 1, 2]).is_err()); // literal runs past end
        assert!(extent(&[0x05]).is_err()); // invalid SCB
        assert!(extent(&[0x81]).is_err()); // no terminator
    }
}
