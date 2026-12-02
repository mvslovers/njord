//! TTB/TTR transmission blocks. `[Z p.215-216]`
//!
//! ```text
//! TTB: flag(1) unused(1) length(2) reserved(4)   length = whole block
//! TTR: flag(1) unused(1) length(2)               length = following record
//! TTREOB: 4 zero bytes
//! ```

use crate::{Error, Result};

pub const TTB_LEN: usize = 8;
pub const TTR_LEN: usize = 4;

/// One transmission block. Header bytes other than the lengths are kept so
/// that re-encoding is byte-identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// TTB bytes 0-1 (flag, unused).
    pub ttb_flags: [u8; 2],
    /// TTB bytes 4-7 (reserved).
    pub ttb_reserved: [u8; 4],
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// TTR bytes 0-1 (flag, unused).
    pub ttr_flags: [u8; 2],
    pub data: Vec<u8>,
}

impl Block {
    /// A block with default (zero) header bytes.
    pub fn new(records: Vec<Vec<u8>>) -> Self {
        Block {
            ttb_flags: [0; 2],
            ttb_reserved: [0; 4],
            records: records
                .into_iter()
                .map(|data| Record {
                    ttr_flags: [0; 2],
                    data,
                })
                .collect(),
        }
    }

    /// A block with a single record, the way RSCS sends them.
    pub fn single(data: Vec<u8>) -> Self {
        Block::new(vec![data])
    }

    pub fn encoded_len(&self) -> usize {
        TTB_LEN
            + self
                .records
                .iter()
                .map(|r| TTR_LEN + r.data.len())
                .sum::<usize>()
            + TTR_LEN
    }

    pub fn encode(&self) -> Vec<u8> {
        let len = self.encoded_len();
        assert!(len <= u16::MAX as usize, "block too long");
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&self.ttb_flags);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.ttb_reserved);
        for r in &self.records {
            assert!(!r.data.is_empty(), "empty TTR record would read as TTREOB");
            out.extend_from_slice(&r.ttr_flags);
            out.extend_from_slice(&(r.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&r.data);
        }
        out.extend_from_slice(&[0; TTR_LEN]);
        out
    }

    /// Decode exactly one complete block. The input must be the whole block.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < TTB_LEN + TTR_LEN {
            return Err(Error::Truncated {
                what: "TTB",
                need: TTB_LEN + TTR_LEN,
                have: b.len(),
            });
        }
        let len = u16::from_be_bytes([b[2], b[3]]) as usize;
        if len != b.len() {
            return Err(Error::BadLength {
                what: "TTB length",
                offset: 2,
                value: len,
            });
        }
        let mut records = Vec::new();
        let mut i = TTB_LEN;
        loop {
            if i + TTR_LEN > len {
                return Err(Error::Truncated {
                    what: "TTR",
                    need: i + TTR_LEN,
                    have: len,
                });
            }
            let rl = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
            let flags = [b[i], b[i + 1]];
            i += TTR_LEN;
            if rl == 0 {
                if flags != [0, 0] {
                    return Err(Error::BadValue {
                        what: "TTREOB",
                        offset: i - TTR_LEN,
                        value: flags[0],
                    });
                }
                break;
            }
            if i + rl > len {
                return Err(Error::BadLength {
                    what: "TTR length",
                    offset: i - 2,
                    value: rl,
                });
            }
            records.push(Record {
                ttr_flags: flags,
                data: b[i..i + rl].to_vec(),
            });
            i += rl;
        }
        if i != len {
            return Err(Error::Trailing {
                what: "block after TTREOB",
                offset: i,
                len: len - i,
            });
        }
        Ok(Block {
            ttb_flags: [b[0], b[1]],
            ttb_reserved: b[4..8].try_into().unwrap(),
            records,
        })
    }
}

/// Incremental block reader for a TCP byte stream: feed whatever arrived,
/// take out complete blocks.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Bytes received but not yet part of a complete block.
    pub fn pending(&self) -> &[u8] {
        &self.buf
    }

    /// Take the leading `n` bytes out of the buffer (used for the control
    /// record, which precedes the first block).
    pub fn take_raw(&mut self, n: usize) -> Option<Vec<u8>> {
        (self.buf.len() >= n).then(|| self.buf.drain(..n).collect())
    }

    /// The next complete block, `Ok(None)` if more input is needed.
    pub fn next_block(&mut self) -> Result<Option<Block>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
        if len < TTB_LEN + TTR_LEN {
            return Err(Error::BadLength {
                what: "TTB length",
                offset: 2,
                value: len,
            });
        }
        if self.buf.len() < len {
            return Ok(None);
        }
        let block = Block::decode(&self.buf[..len])?;
        self.buf.drain(..len);
        Ok(Some(block))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOH_ENQ_BLOCK: [u8; 18] = [
        0, 0, 0, 0x12, 0, 0, 0, 0, 0, 0, 0, 2, 0x01, 0x2D, 0, 0, 0, 0,
    ];

    #[test]
    fn single_record() {
        let b = Block::single(vec![0x01, 0x2D]);
        assert_eq!(b.encode(), SOH_ENQ_BLOCK);
        assert_eq!(Block::decode(&SOH_ENQ_BLOCK).unwrap(), b);
    }

    #[test]
    fn several_records() {
        let b = Block::new(vec![vec![1, 2, 3], vec![4]]);
        let e = b.encode();
        assert_eq!(e.len(), 8 + 4 + 3 + 4 + 1 + 4);
        assert_eq!(Block::decode(&e).unwrap(), b);
    }

    #[test]
    fn incremental() {
        let mut d = Decoder::new();
        let two = [SOH_ENQ_BLOCK, SOH_ENQ_BLOCK].concat();
        for chunk in two.chunks(5) {
            d.feed(chunk);
        }
        assert!(d.next_block().unwrap().is_some());
        assert!(d.next_block().unwrap().is_some());
        assert!(d.next_block().unwrap().is_none());
        d.feed(&SOH_ENQ_BLOCK[..10]);
        assert!(d.next_block().unwrap().is_none());
        assert_eq!(d.pending().len(), 10);
    }

    #[test]
    fn bad_lengths() {
        let mut b = SOH_ENQ_BLOCK;
        b[11] = 9; // TTR longer than block
        assert!(Block::decode(&b).is_err());
        let mut d = Decoder::new();
        d.feed(&[0, 0, 0, 3]);
        assert!(d.next_block().is_err());
    }
}
