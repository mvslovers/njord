//! SYSOUT/SYSIN objects: job header (NJH), data set headers (DSH), data
//! records and job trailer (NJT), assembled from the records of one stream.
//!
//! Field offsets are from `[Z ch. 3-5]`; they are relative to the start of
//! each section (its 2-byte length). Only fields njord uses are typed; every
//! header keeps its raw sections, unknown sections included.
//!
//! Observed `[cap]`: a header longer than one record is split into
//! segments, each with its own 4-byte prefix whose length is the length of
//! that *segment* (RSCS DSH: `0100 00 80` + 252 bytes, then `0030 00 01` +
//! 44 bytes, 300 bytes in all). The spec calls the prefix length the
//! combined length `[Z p.48]`; njord goes by the segments.

use crate::buffer::{NjeRecord, RecordType};
use crate::ebcdic;
use crate::error::{Error, Result};

/// SRCB values of SYSOUT/SYSIN records. `[Z p.155]`
pub mod srcb {
    pub const JOB_HEADER: u8 = 0xC0;
    pub const DATASET_HEADER: u8 = 0xE0;
    pub const JOB_TRAILER: u8 = 0xD0;
    /// Standard SYSOUT/SYSIN data record without carriage control.
    pub const DATA: u8 = 0x80;
}

/// First SYSIN stream; jobs are kept under this RCB.
pub const SYSIN_STREAM: u8 = 0x98;

/// Whether an RCB is a SYSIN stream (a job), X'98'-X'F8'. `[Z p.155]`
pub fn is_sysin(rcb: u8) -> bool {
    matches!(RecordType::of(rcb, srcb::DATA), Some(RecordType::Sysin(_)))
}

/// Section type of the RSCS section of a data set header. `[Z p.79]`
pub const SECTION_RSCS: u8 = 0x87;

/// One header section: type, modifier and the bytes after its 4-byte
/// prefix (length, type, modifier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: u8,
    pub modifier: u8,
    pub body: Vec<u8>,
}

impl Section {
    fn encode(&self) -> Vec<u8> {
        let mut v = ((self.body.len() + 4) as u16).to_be_bytes().to_vec();
        v.push(self.kind);
        v.push(self.modifier);
        v.extend_from_slice(&self.body);
        v
    }

    /// Text field at `off` (offset from the section start, as in the
    /// spec tables), trailing blanks removed.
    pub fn text(&self, off: usize, len: usize) -> String {
        let s = off.saturating_sub(4);
        let e = (off + len).saturating_sub(4).min(self.body.len());
        if s >= e {
            return String::new();
        }
        let b = &self.body[s..e];
        // Unset fields are sometimes binary zeros (RSCS NJHGACCT).
        if b.iter().all(|&c| c == 0) {
            return String::new();
        }
        ebcdic::decode(b).trim_end().to_string()
    }

    pub fn byte(&self, off: usize) -> u8 {
        self.body.get(off.wrapping_sub(4)).copied().unwrap_or(0)
    }

    pub fn uint(&self, off: usize, len: usize) -> u32 {
        (0..len).fold(0u32, |a, i| (a << 8) | self.byte(off + i) as u32)
    }
}

/// A control record (NJH, DSH or NJT) as a list of sections; the first
/// section is the general section (type 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub sections: Vec<Section>,
}

impl Header {
    /// Join header segments (record data, prefix included) and split the
    /// result into sections.
    pub fn from_segments(segments: &[&[u8]]) -> Result<Self> {
        let mut all = Vec::new();
        for (i, seg) in segments.iter().enumerate() {
            if seg.len() < 4 {
                return Err(Error::Truncated {
                    what: "header segment",
                    need: 4,
                    have: seg.len(),
                });
            }
            let len = u16::from_be_bytes([seg[0], seg[1]]) as usize;
            if len < 4 || len > seg.len() {
                return Err(Error::BadLength {
                    what: "header segment",
                    offset: 0,
                    value: len,
                });
            }
            let seq = seg[3];
            if (seq & 0x7F) as usize != i {
                return Err(Error::BadValue {
                    what: "header segment number",
                    offset: 3,
                    value: seq,
                });
            }
            let more = seq & 0x80 != 0;
            if more != (i + 1 < segments.len()) {
                return Err(Error::BadValue {
                    what: "header segment continuation",
                    offset: 3,
                    value: seq,
                });
            }
            all.extend_from_slice(&seg[4..len]);
        }
        let mut sections = Vec::new();
        let mut rest = &all[..];
        while rest.len() >= 4 {
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            if len < 4 || len > rest.len() {
                return Err(Error::BadLength {
                    what: "header section",
                    offset: all.len() - rest.len(),
                    value: len,
                });
            }
            sections.push(Section {
                kind: rest[2],
                modifier: rest[3],
                body: rest[4..len].to_vec(),
            });
            rest = &rest[len..];
        }
        if !rest.iter().all(|&b| b == 0) {
            return Err(Error::Trailing {
                what: "header",
                offset: all.len() - rest.len(),
                len: rest.len(),
            });
        }
        if sections.first().is_none_or(|s| s.kind != 0) {
            return Err(Error::BadValue {
                what: "header general section",
                offset: 2,
                value: sections.first().map_or(0, |s| s.kind),
            });
        }
        Ok(Header { sections })
    }

    pub fn general(&self) -> &Section {
        &self.sections[0]
    }

    pub fn section(&self, kind: u8) -> Option<&Section> {
        self.sections.iter().find(|s| s.kind == kind)
    }

    /// Encode as segments of at most `max` bytes each (prefix included).
    pub fn to_segments(&self, max: usize) -> Vec<Vec<u8>> {
        let body: Vec<u8> = self.sections.iter().flat_map(|s| s.encode()).collect();
        let chunk = max.saturating_sub(4).max(1);
        let parts: Vec<&[u8]> = if body.is_empty() {
            vec![&[][..]]
        } else {
            body.chunks(chunk).collect()
        };
        let n = parts.len();
        parts
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                let mut v = ((p.len() + 4) as u16).to_be_bytes().to_vec();
                v.push(0);
                v.push(i as u8 | if i + 1 < n { 0x80 } else { 0 });
                v.extend_from_slice(p);
                v
            })
            .collect()
    }
}

/// Job header general section fields. `[Z p.17-24]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobInfo {
    pub job_id: u32,
    pub job_class: String,
    pub job_name: String,
    /// NJHGUSID; for VM SYSOUT the sending user (observed `[cap]`).
    pub user: String,
    pub origin_node: String,
    pub origin_user: String,
    pub print_node: String,
    pub print_user: String,
    pub punch_node: String,
    pub punch_user: String,
    /// NJHGXEQN and NJHGXEQU: where a job (SYSIN) is to run.
    pub exec_node: String,
    pub exec_user: String,
    pub records: u32,
    /// NJHGETS: time the job entered the system, S/370 TOD clock (STCK).
    pub entered_stck: u64,
}

/// Microseconds since 1970-01-01 from a TOD clock value (bit 51 = 1 µs,
/// epoch 1900-01-01). None for zero.
pub fn stck_to_unix_micros(stck: u64) -> Option<i64> {
    const EPOCH_DIFF_SECS: i64 = 2_208_988_800; // 1900 → 1970
    (stck != 0).then(|| (stck >> 12) as i64 - EPOCH_DIFF_SECS * 1_000_000)
}

impl JobInfo {
    pub fn of(h: &Header) -> Self {
        let g = h.general();
        // Offsets in the tables are relative to the general section; the
        // section prefix is 4 bytes, so `Section::text` takes them as is.
        JobInfo {
            job_id: g.uint(0x04, 2),
            job_class: g.text(0x06, 1),
            job_name: g.text(0x18, 8),
            user: g.text(0x20, 8),
            origin_node: g.text(0x40, 8),
            origin_user: g.text(0x48, 8),
            print_node: g.text(0x60, 8),
            print_user: g.text(0x68, 8),
            punch_node: g.text(0x70, 8),
            punch_user: g.text(0x78, 8),
            exec_node: g.text(0x50, 8),
            exec_user: g.text(0x58, 8),
            records: g.uint(0xC4, 4),
            entered_stck: ((g.uint(0x38, 4) as u64) << 32) | g.uint(0x3C, 4) as u64,
        }
    }
}

/// Data set header fields: general section `[Z p.48-60]` and RSCS
/// section `[Z p.79]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetInfo {
    pub dest_node: String,
    pub dest_user: String,
    pub class: String,
    pub records: u32,
    pub lrecl: u16,
    pub copies: u8,
    pub form: String,
    /// RSCS section, if present.
    pub rscs: Option<RscsInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RscsInfo {
    pub class: String,
    /// CP device type of the originating spool file (NDHVIDEV).
    pub device: u8,
    pub dist: String,
    pub file_name: String,
    pub file_type: String,
    pub priority: u16,
    pub tag: String,
}

impl DatasetInfo {
    pub fn of(h: &Header) -> Self {
        let g = h.general();
        let rscs = h.section(SECTION_RSCS).map(|s| RscsInfo {
            class: s.text(0x05, 1),
            device: s.byte(0x06),
            dist: s.text(0x08, 8),
            file_name: s.text(0x10, 12),
            file_type: s.text(0x1C, 12),
            priority: s.uint(0x28, 2) as u16,
            tag: s.text(0x2C, 136),
        });
        DatasetInfo {
            dest_node: g.text(0x04, 8),
            dest_user: g.text(0x0C, 8),
            class: g.text(0x2F, 1),
            records: g.uint(0x30, 4),
            lrecl: g.uint(0x36, 2) as u16,
            copies: g.byte(0x38),
            form: g.text(0x3C, 8),
            rscs,
        }
    }
}

/// Carriage control type of a SYSOUT data record (SRCB bits `..cc....`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarriageControl {
    None,
    Machine,
    Asa,
    Cpds,
}

/// One logical data record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRecord {
    /// SRCB of the (first) record; carries the carriage control type.
    pub srcb: u8,
    /// Record data, carriage control byte first if there is one; trailing
    /// blanks restored to the transmitted record length.
    pub data: Vec<u8>,
}

impl DataRecord {
    pub fn carriage_control(&self) -> CarriageControl {
        match (self.srcb >> 4) & 3 {
            0 => CarriageControl::None,
            1 => CarriageControl::Machine,
            2 => CarriageControl::Asa,
            _ => CarriageControl::Cpds,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    pub header: Header,
    pub records: Vec<DataRecord>,
}

/// A complete SYSOUT or SYSIN object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub header: Header,
    /// Records before any data set header: the cards of a job. Only SYSIN
    /// has them (RSCS sends a job as job header, cards, job trailer).
    pub cards: Vec<DataRecord>,
    pub datasets: Vec<Dataset>,
    pub trailer: Option<Header>,
}

/// Decode one data record body: `[LRECL] data…`, blanks truncated at the
/// end (`[Z p.161]`, "Trailing Blank Truncation"). Observed `[cap]`: RSCS
/// sends 80-byte punch records as `50` + 80 bytes.
fn unspanned(d: &[u8]) -> Result<Vec<u8>> {
    let Some((&len, data)) = d.split_first() else {
        return Err(Error::Truncated {
            what: "data record",
            need: 1,
            have: 0,
        });
    };
    let len = len as usize;
    if data.len() > len {
        return Err(Error::BadLength {
            what: "data record",
            offset: 0,
            value: len,
        });
    }
    let mut v = data.to_vec();
    v.resize(len, ebcdic::BLANK);
    Ok(v)
}

impl Job {
    /// Assemble from the records of one stream, in order, without the
    /// final empty EOF record.
    pub fn from_records(records: &[NjeRecord]) -> Result<Self> {
        let mut data: Vec<(u8, Vec<u8>)> = Vec::with_capacity(records.len());
        for r in records {
            data.push((r.srcb, r.data()?));
        }
        let mut i = 0;
        let header_run = |i: &mut usize, srcb_want: u8| -> Result<Option<Header>> {
            let start = *i;
            while *i < data.len() && data[*i].0 == srcb_want {
                let seq = data[*i].1.get(3).copied().unwrap_or(0);
                *i += 1;
                if seq & 0x80 == 0 {
                    break;
                }
            }
            if *i == start {
                return Ok(None);
            }
            let segs: Vec<&[u8]> = data[start..*i].iter().map(|(_, d)| &d[..]).collect();
            Header::from_segments(&segs).map(Some)
        };
        let header = header_run(&mut i, srcb::JOB_HEADER)?.ok_or(Error::BadValue {
            what: "stream does not start with a job header",
            offset: 0,
            value: data.first().map_or(0, |d| d.0),
        })?;
        let sysin = records.first().is_some_and(|r| is_sysin(r.rcb));
        let mut cards = Vec::new();
        let mut datasets: Vec<Dataset> = Vec::new();
        let mut trailer = None;
        while i < data.len() {
            if let Some(h) = header_run(&mut i, srcb::DATASET_HEADER)? {
                datasets.push(Dataset {
                    header: h,
                    records: Vec::new(),
                });
                continue;
            }
            if let Some(t) = header_run(&mut i, srcb::JOB_TRAILER)? {
                trailer = Some(t);
                if i < data.len() {
                    return Err(Error::Trailing {
                        what: "records after job trailer",
                        offset: i,
                        len: data.len() - i,
                    });
                }
                break;
            }
            let (s, d) = &data[i];
            if s & 0xC0 != 0x80 {
                return Err(Error::BadValue {
                    what: "data record SRCB",
                    offset: i,
                    value: *s,
                });
            }
            let out = match datasets.last_mut() {
                Some(ds) => &mut ds.records,
                None if sysin => &mut cards,
                None => {
                    return Err(Error::BadValue {
                        what: "data record before data set header",
                        offset: i,
                        value: *s,
                    });
                }
            };
            match s & 0x0C {
                0x00 => {
                    out.push(DataRecord {
                        srcb: *s,
                        data: unspanned(d)?,
                    });
                    i += 1;
                }
                0x08 => {
                    // Spanned `[Z p.161-162]` [unverified]: first segment
                    // SEGL LRECL(2) data, then SEGL data until the last.
                    let first_srcb = *s;
                    if d.len() < 3 {
                        return Err(Error::Truncated {
                            what: "spanned record",
                            need: 3,
                            have: d.len(),
                        });
                    }
                    let lrecl = u16::from_be_bytes([d[1], d[2]]) as usize;
                    let mut rec = d[3..].to_vec();
                    i += 1;
                    loop {
                        let Some((s2, d2)) = data.get(i) else {
                            return Err(Error::Truncated {
                                what: "spanned record",
                                need: 1,
                                have: 0,
                            });
                        };
                        if s2 & 0xC0 != 0x80 || s2 & 0x0C == 0 || s2 & 0x0C == 0x08 {
                            return Err(Error::BadValue {
                                what: "spanned record segment",
                                offset: i,
                                value: *s2,
                            });
                        }
                        rec.extend_from_slice(d2.get(1..).unwrap_or(&[]));
                        i += 1;
                        if s2 & 0x0C == 0x0C {
                            break;
                        }
                    }
                    if rec.len() > lrecl {
                        return Err(Error::BadLength {
                            what: "spanned record",
                            offset: i,
                            value: lrecl,
                        });
                    }
                    rec.resize(lrecl, ebcdic::BLANK);
                    out.push(DataRecord {
                        srcb: first_srcb & !0x0C,
                        data: rec,
                    });
                }
                _ => {
                    return Err(Error::BadValue {
                        what: "spanned segment without a first segment",
                        offset: i,
                        value: *s,
                    });
                }
            }
        }
        Ok(Job {
            header,
            cards,
            datasets,
            trailer,
        })
    }

    pub fn info(&self) -> JobInfo {
        JobInfo::of(&self.header)
    }
}

/// Whether a record is the first segment (number 0) of a job header, data
/// set header or job trailer.
pub fn starts_header(r: &NjeRecord) -> bool {
    matches!(
        r.srcb,
        srcb::JOB_HEADER | srcb::DATASET_HEADER | srcb::JOB_TRAILER
    ) && r
        .data()
        .is_ok_and(|d| d.get(3).is_some_and(|n| n & 0x7F == 0))
}

/// Where NJHGHOPS sits in the data of the first job header record: the
/// 4-byte segment prefix, then the general section, field offset X'0E'
/// `[Z p.18]`. Seen on DEARN's files (RSCS): segment `00CC 00 00`, section
/// `00C8 00 00`, hops `0000`.
const HOPS_AT: usize = 4 + 0x0E;

/// Count one more store-and-forward in NJHGHOPS ("incremented at
/// intermediate nodes" `[Z p.18]`) and return the new count. Only those two
/// bytes change; every other byte of every record stays as it was. Err if
/// the first job header record is missing or too short.
pub fn bump_hops(records: &mut [NjeRecord]) -> Result<u16> {
    let r = records
        .iter_mut()
        .find(|r| r.srcb == srcb::JOB_HEADER)
        .ok_or(Error::BadValue {
            what: "job header",
            offset: 0,
            value: 0,
        })?;
    let mut d = r.data()?;
    // d[6] is the section type: the general section is type 0.
    if d.len() < HOPS_AT + 2 || d[6] != 0 {
        return Err(Error::Truncated {
            what: "job header general section",
            need: HOPS_AT + 2,
            have: d.len(),
        });
    }
    let hops = u16::from_be_bytes([d[HOPS_AT], d[HOPS_AT + 1]]).saturating_add(1);
    d[HOPS_AT..HOPS_AT + 2].copy_from_slice(&hops.to_be_bytes());
    *r = NjeRecord::compressed(r.rcb, r.srcb, &d);
    Ok(hops)
}

/// NDHGNODE and NDHGRMT in the first segment of a data set header
/// (segment prefix + offset) `[Z p.48]`.
const DEST_AT: usize = 4 + 0x04;

/// NDHGNODE and NDHGRMT of a data set header's first segment, 16 bytes of
/// EBCDIC with binary zeros as blanks. None for any other record.
pub fn destination(r: &NjeRecord) -> Option<Vec<u8>> {
    if r.srcb != srcb::DATASET_HEADER || !starts_header(r) {
        return None;
    }
    let d = r.data().ok()?;
    let blank = |b: &u8| if *b == 0 { ebcdic::BLANK } else { *b };
    Some(d.get(DEST_AT..DEST_AT + 16)?.iter().map(blank).collect())
}

/// Send the file somewhere else, as RSCS TRANSFER does: set the
/// destination node and user of every data set header (NDHGNODE,
/// NDHGRMT). The job header and NETDATA keep the old destination, as in
/// the file DEARN transferred (2026-12-02). Only those 16 bytes per data
/// set change. Err if there is no data set header or one is too short.
pub fn set_destination(records: &mut [NjeRecord], node: &str, user: &str) -> Result<usize> {
    let mut field = ebcdic::encode(node);
    field.resize(8, ebcdic::BLANK);
    let mut u = ebcdic::encode(user);
    u.resize(8, ebcdic::BLANK);
    field.extend_from_slice(&u);
    let mut n = 0;
    for r in records
        .iter_mut()
        .filter(|r| r.srcb == srcb::DATASET_HEADER)
    {
        let mut d = r.data()?;
        // Only the first segment (number 0) holds the general section.
        if d.len() < 4 || d[3] & 0x7F != 0 {
            continue;
        }
        if d.len() < DEST_AT + 16 || d[6] != 0 {
            return Err(Error::Truncated {
                what: "data set header general section",
                need: DEST_AT + 16,
                have: d.len(),
            });
        }
        d[DEST_AT..DEST_AT + 16].copy_from_slice(&field);
        *r = NjeRecord::compressed(r.rcb, r.srcb, &d);
        n += 1;
    }
    if n == 0 {
        return Err(Error::BadValue {
            what: "data set header",
            offset: 0,
            value: 0,
        });
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str, n: usize) -> Vec<u8> {
        let mut v = ebcdic::encode(s);
        v.resize(n, ebcdic::BLANK);
        v
    }

    fn njh() -> Header {
        let mut g = vec![0u8; 0xC8 - 4];
        let mut put = |off: usize, b: &[u8]| g[off - 4..off - 4 + b.len()].copy_from_slice(b);
        put(0x04, &[0x01, 0x02]);
        put(0x06, &text("A", 1));
        put(0x18, &text("JOB1", 8));
        put(0x20, &text("ALICE", 8));
        put(0x40, &text("NODEA", 8));
        put(0x48, &text("ALICE", 8));
        put(0x70, &text("NODEB", 8));
        put(0x78, &text("BOB", 8));
        put(0xC4, &[0, 0, 0, 2]);
        Header {
            sections: vec![Section {
                kind: 0,
                modifier: 0,
                body: g,
            }],
        }
    }

    fn dsh() -> Header {
        let mut g = vec![0u8; 0x70 - 4];
        let mut put = |off: usize, b: &[u8]| g[off - 4..off - 4 + b.len()].copy_from_slice(b);
        put(0x04, &text("NODEB", 8));
        put(0x0C, &text("BOB", 8));
        put(0x2F, &text("A", 1));
        put(0x30, &[0, 0, 0, 2]);
        put(0x36, &[0, 80]);
        put(0x38, &[1]);
        let mut r = vec![0u8; 0xB8 - 4];
        let mut putr = |off: usize, b: &[u8]| r[off - 4..off - 4 + b.len()].copy_from_slice(b);
        putr(0x05, &text("A", 1));
        putr(0x06, &[0x82]);
        putr(0x10, &text("HELLO", 12));
        putr(0x1C, &text("TEXT", 12));
        putr(0x28, &[0, 50]);
        Header {
            sections: vec![
                Section {
                    kind: 0,
                    modifier: 0,
                    body: g,
                },
                Section {
                    kind: SECTION_RSCS,
                    modifier: 0,
                    body: r,
                },
            ],
        }
    }

    fn rec(srcb: u8, d: &[u8]) -> NjeRecord {
        NjeRecord::compressed(0x99, srcb, d)
    }

    #[test]
    fn hops_counted_in_place() {
        let mut recs: Vec<NjeRecord> = njh()
            .to_segments(256)
            .iter()
            .map(|s| rec(srcb::JOB_HEADER, s))
            .collect();
        let mut line = vec![80u8];
        line.extend(ebcdic::encode("HELLO"));
        recs.push(rec(srcb::DATA, &line));
        let before: Vec<Vec<u8>> = recs.iter().map(|r| r.data().unwrap()).collect();
        assert_eq!(bump_hops(&mut recs).unwrap(), 1);
        assert_eq!(bump_hops(&mut recs).unwrap(), 2);
        let after: Vec<Vec<u8>> = recs.iter().map(|r| r.data().unwrap()).collect();
        assert_eq!(&after[0][HOPS_AT..HOPS_AT + 2], &[0, 2]);
        // Nothing else changed.
        let mut want = before.clone();
        want[0][HOPS_AT + 1] = 2;
        assert_eq!(after, want);
        assert_eq!(recs[0].rcb, 0x99);
        assert!(bump_hops(&mut recs[1..]).is_err());
    }

    #[test]
    fn destination_set_in_place() {
        let mut recs: Vec<NjeRecord> = njh()
            .to_segments(256)
            .iter()
            .map(|s| rec(srcb::JOB_HEADER, s))
            .collect();
        // Two data sets; the first header in two segments, as RSCS sends it.
        for _ in 0..2 {
            recs.extend(
                dsh()
                    .to_segments(256)
                    .iter()
                    .map(|s| rec(srcb::DATASET_HEADER, s)),
            );
            let mut line = vec![80u8];
            line.extend(ebcdic::encode("HELLO"));
            recs.push(rec(srcb::DATA, &line));
        }
        let before: Vec<Vec<u8>> = recs.iter().map(|r| r.data().unwrap()).collect();
        assert_eq!(set_destination(&mut recs, "DRNMIG9A", "MIKE").unwrap(), 2);
        let after: Vec<Vec<u8>> = recs.iter().map(|r| r.data().unwrap()).collect();
        let mut want = before.clone();
        let mut field = text("DRNMIG9A", 8);
        field.extend(text("MIKE", 8));
        for (i, r) in recs.iter().enumerate() {
            if r.srcb == srcb::DATASET_HEADER && before[i][3] & 0x7F == 0 {
                want[i][DEST_AT..DEST_AT + 16].copy_from_slice(&field);
            }
        }
        assert_eq!(after, want);
        assert_ne!(after, before);
        let segs: Vec<&[u8]> = after
            .iter()
            .zip(&recs)
            .filter(|(_, r)| r.srcb == srcb::DATASET_HEADER)
            .take(2)
            .map(|(d, _)| &d[..])
            .collect();
        let di = DatasetInfo::of(&Header::from_segments(&segs).unwrap());
        assert_eq!(
            (di.dest_node.as_str(), di.dest_user.as_str()),
            ("DRNMIG9A", "MIKE")
        );
        // The job header keeps the old destination.
        assert_eq!(after[0], before[0]);
        assert!(set_destination(&mut recs[..1], "X", "Y").is_err());
    }

    #[test]
    fn stck() {
        // NJHGETS of an RSCS file sent 2026-11-20 08:19:00 UTC [cap].
        let us = stck_to_unix_micros(0xE39C_12E2_B250_0000).unwrap();
        assert_eq!(us / 1_000_000, 1_795_162_740);
        assert_eq!(stck_to_unix_micros(0), None);
    }

    #[test]
    fn segments_round_trip_like_rscs() {
        let h = dsh();
        let segs = h.to_segments(256);
        // RSCS: 300 bytes as 256 + 48, each segment with its own length.
        assert_eq!(segs.len(), 2);
        assert_eq!(&segs[0][..4], &[0x01, 0x00, 0x00, 0x80]);
        assert_eq!(&segs[1][..4], &[0x00, 0x30, 0x00, 0x01]);
        let refs: Vec<&[u8]> = segs.iter().map(|s| &s[..]).collect();
        assert_eq!(Header::from_segments(&refs).unwrap(), h);
    }

    #[test]
    fn job_from_records() {
        let mut recs = Vec::new();
        for s in njh().to_segments(256) {
            recs.push(rec(srcb::JOB_HEADER, &s));
        }
        for s in dsh().to_segments(256) {
            recs.push(rec(srcb::DATASET_HEADER, &s));
        }
        let mut line = vec![80u8];
        line.extend(ebcdic::encode("HELLO WORLD"));
        recs.push(rec(srcb::DATA, &line));
        let mut full = vec![80u8];
        full.extend(text("SECOND", 80));
        recs.push(rec(srcb::DATA, &full));
        let mut t = vec![0u8; 0x2C];
        t[0] = 0;
        recs.push(rec(
            srcb::JOB_TRAILER,
            &Header {
                sections: vec![Section {
                    kind: 0,
                    modifier: 0,
                    body: t,
                }],
            }
            .to_segments(256)[0],
        ));
        let job = Job::from_records(&recs).unwrap();
        let ji = job.info();
        assert_eq!(ji.job_id, 0x0102);
        assert_eq!(ji.user, "ALICE");
        assert_eq!(ji.punch_node, "NODEB");
        assert_eq!(job.datasets.len(), 1);
        let di = DatasetInfo::of(&job.datasets[0].header);
        assert_eq!(
            (di.dest_node.as_str(), di.dest_user.as_str()),
            ("NODEB", "BOB")
        );
        assert_eq!(di.lrecl, 80);
        let r = di.rscs.unwrap();
        assert_eq!(
            (r.file_name.as_str(), r.file_type.as_str()),
            ("HELLO", "TEXT")
        );
        assert_eq!(r.device, 0x82);
        let d = &job.datasets[0].records;
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].data, text("HELLO WORLD", 80));
        assert_eq!(d[1].data, text("SECOND", 80));
        assert_eq!(d[0].carriage_control(), CarriageControl::None);
        assert!(job.trailer.is_some());
    }

    #[test]
    fn spanned_record() {
        let mut recs: Vec<NjeRecord> = njh()
            .to_segments(256)
            .iter()
            .map(|s| rec(0xC0, s))
            .collect();
        recs.extend(dsh().to_segments(256).iter().map(|s| rec(0xE0, s)));
        // SEGL, LRECL 300 (X'012C'), data.
        let mut first = vec![6u8, 0x01, 0x2C];
        first.extend(ebcdic::encode("ABCD"));
        recs.push(rec(0x88, &first));
        recs.push(rec(0x84, &[2, 0xC5, 0xC6]));
        recs.push(rec(0x8C, &[1, 0xC7]));
        let job = Job::from_records(&recs).unwrap();
        let r = &job.datasets[0].records[0];
        assert_eq!(r.data.len(), 300);
        assert_eq!(&r.data[..7], &ebcdic::encode("ABCDEFG")[..]);
        assert_eq!(r.srcb, 0x80);
    }

    /// A job as RSCS sends it (DEARN, 2026-12-24): job header, cards, job
    /// trailer, no data set header; the target is in the job header.
    #[test]
    fn sysin_job() {
        let mut h = njh();
        let g = &mut h.sections[0].body;
        g[0x50 - 4..0x58 - 4].copy_from_slice(&text("NODEC", 8));
        let on = |rcb: u8| {
            let mut v: Vec<NjeRecord> = h
                .to_segments(256)
                .iter()
                .map(|s| NjeRecord::compressed(rcb, 0xC0, s))
                .collect();
            let mut card = vec![80u8];
            card.extend(ebcdic::encode("//JOB1 JOB (1),CLASS=A"));
            v.push(NjeRecord::compressed(rcb, 0x80, &card));
            v
        };
        let job = Job::from_records(&on(0x98)).unwrap();
        assert!(job.datasets.is_empty());
        assert_eq!(job.cards.len(), 1);
        assert_eq!(job.cards[0].data, text("//JOB1 JOB (1),CLASS=A", 80));
        let ji = job.info();
        assert_eq!(
            (ji.exec_node.as_str(), ji.exec_user.as_str()),
            ("NODEC", "")
        );
        assert!(Job::from_records(&on(0xF8)).is_ok());
        assert!(Job::from_records(&on(0x99)).is_err(), "SYSOUT needs one");
        assert!(!is_sysin(0x88) && !is_sysin(0x99));
    }

    #[test]
    fn rejects_data_before_dsh() {
        let mut recs: Vec<NjeRecord> = njh()
            .to_segments(256)
            .iter()
            .map(|s| rec(0xC0, s))
            .collect();
        recs.push(rec(0x80, &[1, 0xC1]));
        assert!(Job::from_records(&recs).is_err());
    }
}
