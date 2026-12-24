//! Build an outbound file the way VM SENDFILE sends one: a punch SYSOUT
//! job whose single data set holds a NETDATA stream on 80-byte cards.
//!
//! The model is RSCS on DEARN `[cap 2026-11-19/20]`, checked byte by byte
//! against the captures (`tests/sendfile_golden.rs`). The NETDATA stream is
//! built exactly as RSCS builds it. In the headers njord fills the same
//! fields from its own file; fields that only describe the sending
//! installation are left at the spec default instead (see
//! `internal/10-wire-format.md` 7.5 for the list).

use crate::buffer::NjeRecord;
use crate::ebcdic::{self, BLANK};
use crate::job::{Header, SECTION_RSCS, Section, srcb};
use crate::netdata::{self, Control, Item, TextUnit, key};

/// Card length of the NETDATA data set (CP punch).
pub const CARD: usize = 80;
/// Stream RCB: SYSOUT stream 1, the only one njord uses.
pub const STREAM: u8 = 0x99;
/// Largest header segment, as RSCS splits its 300-byte DSH `[cap]`.
pub(crate) const HEADER_SEGMENT: usize = 256;

/// NETDATA text unit keys used only when sending, named as in the values
/// RSCS sends `[cap]`.
mod k {
    /// INMR02/03: 8-byte file size, see [`super::SendFile::cms_size`].
    pub const SIZE: u16 = 0x102C;
    /// Data set organisation, `4000` (sequential).
    pub const DSORG: u16 = 0x003C;
    /// INMR02: utility, `INMCOPY`.
    pub const UTILITY: u16 = 0x1028;
    /// Record format: in INMR02 `0002` for CMS variable records, `8000` for
    /// fixed ones (F 80 file from CMS SENDFILE on DEARN, 2026-12-22 `[cap]`);
    /// `0001` in INMR03.
    pub const RECFM: u16 = 0x0049;
    /// INMR02: CMS file mode number (`1` for A1, `2` for A2).
    pub const MODE_NUMBER: u16 = 0x102D;
    /// INMR02: date of last change, 20 digits.
    pub const CHANGED: u16 = 0x1021;
    /// INMR01: number of files, 4 bytes.
    pub const FILES: u16 = 0x102F;
}

/// One file to send.
#[derive(Debug, Clone)]
pub struct SendFile {
    /// Our spool id of the file; also the job id (NJHGJID).
    pub job_id: u16,
    pub from_node: String,
    pub from_user: String,
    pub to_node: String,
    pub to_user: String,
    /// CMS file name, type, mode letter and mode number (`A`, `1`).
    pub file_name: String,
    pub file_type: String,
    pub file_mode: String,
    pub mode_number: String,
    /// Time sent, UTC, `yyyymmddhhmmss`; RSCS sends UTC `[cap]`.
    pub sent: String,
    /// The same time as a TOD clock value (NJHGETS).
    pub sent_stck: u64,
    /// File's last change, `yyyymmddhhmmss`.
    pub changed: String,
    /// Records of the file, EBCDIC, as CMS holds them: a record is never
    /// empty (an empty line is one blank).
    pub records: Vec<Vec<u8>>,
    /// Fixed records (RECFM F) of this length; shorter ones are padded with
    /// blanks. None: variable records (RECFM V).
    pub fixed: Option<u32>,
    /// Class, job name and priority; `Style::default()` for a SENDFILE.
    pub style: Style,
}

/// What differs between a user's SENDFILE and a system file such as the
/// notice RSCS sends for a held file (class N, job name `RSCS0000`,
/// priority 0 `[cap 2026-11-29]`).
#[derive(Debug, Clone, PartialEq)]
pub struct Style {
    /// Job, SYSOUT and RSCS class.
    pub class: String,
    /// NJHGJNAM; None: the sending user, as NJE38.
    pub job_name: Option<String>,
    /// NDHVPRIO.
    pub priority: u16,
}

impl Default for Style {
    fn default() -> Self {
        Style {
            class: "A".into(),
            job_name: None,
            priority: 50,
        }
    }
}

/// TOD clock value for microseconds since 1970 (inverse of
/// [`crate::job::stck_to_unix_micros`]).
pub fn unix_micros_to_stck(us: i64) -> u64 {
    const EPOCH_DIFF_SECS: i64 = 2_208_988_800;
    ((us + EPOCH_DIFF_SECS * 1_000_000) as u64) << 12
}

fn text(s: &str, n: usize) -> Vec<u8> {
    let mut v = ebcdic::encode(s);
    v.truncate(n);
    v.resize(n, BLANK);
    v
}

/// Section body (without its 4-byte prefix) of `len` bytes in all, zeros,
/// with fields written at their spec offsets (which count the prefix).
pub(crate) struct Body(Vec<u8>);

impl Body {
    pub(crate) fn new(len: usize) -> Self {
        Body(vec![0; len - 4])
    }
    pub(crate) fn put(&mut self, off: usize, b: &[u8]) -> &mut Self {
        self.0[off - 4..off - 4 + b.len()].copy_from_slice(b);
        self
    }
    pub(crate) fn text(&mut self, off: usize, s: &str, n: usize) -> &mut Self {
        self.put(off, &text(s, n))
    }
    pub(crate) fn section(&self, kind: u8) -> Section {
        Section {
            kind,
            modifier: 0,
            body: self.0.clone(),
        }
    }
}

/// Job trailer: general section `[Z p.119]`.
pub(crate) fn trailer(class: &str, cards: u32) -> Header {
    let mut b = Body::new(0x2C);
    b.text(0x05, class, 1)
        .put(0x20, &cards.to_be_bytes()) // NJTGACRD
        .put(0x28, &[7, 7, 7, 7]);
    Header {
        sections: vec![b.section(0)],
    }
}

impl SendFile {
    /// File size as CMS gives it: a variable record takes its length plus
    /// 2 bytes, in whole 4 KB blocks. CMS SENDFILE on DEARN sent X'E9000'
    /// for 10,000 records of 931,404 bytes `[cap]`. MVS RECEIVE allocates
    /// the data set from it. A fixed file is records times length, not
    /// rounded: 73 records F 80 gave X'16D0' `[cap]`.
    fn cms_size(&self) -> u64 {
        if let Some(l) = self.fixed {
            return self.records.len() as u64 * u64::from(l);
        }
        let bytes: u64 = self.records.iter().map(|r| r.len() as u64 + 2).sum();
        bytes.div_ceil(4096).max(1) * 4096
    }

    /// The NETDATA items, as RSCS orders them `[cap]`.
    pub fn netdata(&self) -> Vec<Item> {
        let e = ebcdic::encode;
        let longest = self.records.iter().map(|r| r.len()).max().unwrap_or(1) as u64;
        let (recfm, lrecl) = match self.fixed {
            Some(l) => (0x8000, u64::from(l)),
            None => (0x0002, longest),
        };
        let size = self.cms_size();
        let stamp = |t: &str| format!("{t}000000");
        let mut items = vec![
            Item::Control(Control::new(
                "INMR01",
                None,
                vec![
                    TextUnit::number_value(key::LRECL, CARD as u64, 2),
                    TextUnit::text_value(key::FROM_NODE, &self.from_node),
                    TextUnit::text_value(key::FROM_USER, &self.from_user),
                    TextUnit::text_value(key::TO_NODE, &self.to_node),
                    TextUnit::text_value(key::TO_USER, &self.to_user),
                    TextUnit::text_value(key::FROM_TIME, &stamp(&self.sent)),
                    TextUnit::number_value(k::FILES, 1, 4),
                ],
            )),
            Item::Control(Control::new(
                "INMR02",
                Some(1),
                vec![
                    TextUnit::number_value(k::SIZE, size, 8),
                    TextUnit::number_value(k::DSORG, 0x4000, 2),
                    TextUnit::number_value(key::LRECL, lrecl, 4),
                    TextUnit::text_value(k::UTILITY, "INMCOPY"),
                    TextUnit::number_value(k::RECFM, recfm, 2),
                    TextUnit::new(
                        key::DSNAME,
                        vec![e(&self.file_mode), e(&self.file_name), e(&self.file_type)],
                    ),
                    TextUnit::text_value(k::MODE_NUMBER, &self.mode_number),
                    TextUnit::text_value(k::CHANGED, &stamp(&self.changed)),
                ],
            )),
            Item::Control(Control::new(
                "INMR03",
                None,
                vec![
                    TextUnit::number_value(k::SIZE, size, 8),
                    TextUnit::number_value(k::DSORG, 0x4000, 2),
                    TextUnit::number_value(key::LRECL, CARD as u64, 4),
                    TextUnit::number_value(k::RECFM, 0x0001, 2),
                ],
            )),
        ];
        items.extend(self.records.iter().map(|r| {
            let mut r = r.clone();
            if let Some(l) = self.fixed {
                r.resize(r.len().max(l as usize), BLANK);
            }
            Item::Data(r)
        }));
        items.push(Item::Control(Control::new("INMR06", None, vec![])));
        items
    }

    pub fn cards(&self) -> Vec<Vec<u8>> {
        netdata::pack(&self.netdata(), CARD)
    }

    /// Job header: general section `[Z p.17-24]`.
    pub fn job_header(&self, cards: u32) -> Header {
        let mut b = Body::new(0xC8);
        b.put(0x04, &self.job_id.to_be_bytes())
            .text(0x06, &self.style.class, 1) // NJHGJCLS
            .text(0x07, &self.style.class, 1) // NJHGMCLS
            .put(0x09, &[7]) // NJHGPRIO, as RSCS and NJE38
            .put(0x0B, &[1]) // NJHGJCPY
            .text(
                0x18,
                self.style.job_name.as_deref().unwrap_or(&self.from_user),
                8,
            ) // NJHGJNAM, as NJE38
            .text(0x20, &self.from_user, 8) // NJHGUSID: the sender `[cap]`
            .put(0x38, &self.sent_stck.to_be_bytes())
            .text(0x40, &self.from_node, 8)
            .text(0x48, &self.from_user, 8)
            .text(0x50, &self.from_node, 8)
            .text(0x58, &self.from_user, 8)
            .text(0x60, &self.to_node, 8)
            .text(0x68, &self.to_user, 8)
            .text(0x70, &self.to_node, 8)
            .text(0x78, &self.to_user, 8)
            .text(0x98, &self.from_user, 20) // NJHGPRGN
            .text(0xAC, "", 8) // NJHGROOM
            .put(0xC4, &cards.to_be_bytes());
        Header {
            sections: vec![b.section(0)],
        }
    }

    /// Data set header: general section `[Z p.48-60]` and a short RSCS
    /// section (up to the release number, as NJE38 sends it `[cap]`).
    pub fn dataset_header(&self, cards: u32) -> Header {
        let mut g = Body::new(0x70);
        g.text(0x04, &self.to_node, 8)
            .text(0x0C, &self.to_user, 8)
            .text(0x14, &self.file_name, 8) // NDHGPROC, as RSCS
            .text(0x1C, &self.file_type, 8) // NDHGSTEP, as RSCS
            .text(0x24, "", 8)
            .text(0x2F, &self.style.class, 1)
            .put(0x30, &cards.to_be_bytes())
            .put(0x35, &[0x80]) // NDHGRCFM: punch, no carriage control
            .put(0x36, &(CARD as u16).to_be_bytes())
            .put(0x38, &[1]) // NDHGDSCT
            .text(0x3C, "", 8) // NDHGFORM
            .text(0x44, "", 8) // NDHGFCB
            .text(0x4C, "", 8) // NDHGUCS
            .text(0x54, "", 8) // NDHGXWTR
            .text(0x5C, "", 8) // NDHGNAME
            .put(0x64, &[0x40]) // NDHGFLG2: NDHGF2PU, punch
            .text(0x68, "", 8); // NDHGPMDE
        let mut v = Body::new(0x2C);
        v.text(0x05, &self.style.class, 1) // NDHVCLAS
            .put(0x06, &[0x82]) // NDHVIDEV: punch, as RSCS
            .text(0x08, "", 8) // NDHVDIST
            .text(0x10, &self.file_name, 12)
            .text(0x1C, &self.file_type, 12)
            .put(0x28, &self.style.priority.to_be_bytes()); // NDHVPRIO
        Header {
            sections: vec![g.section(0), v.section(SECTION_RSCS)],
        }
    }

    pub fn job_trailer(&self, cards: u32) -> Header {
        trailer(&self.style.class, cards)
    }

    /// All records of the stream, job header to job trailer, without the
    /// EOF record.
    pub fn records(&self) -> Vec<NjeRecord> {
        let cards = self.cards();
        let n = cards.len() as u32;
        let mut out = Vec::new();
        let header = |out: &mut Vec<NjeRecord>, srcb: u8, h: Header| {
            for seg in h.to_segments(HEADER_SEGMENT) {
                out.push(NjeRecord::compressed(STREAM, srcb, &seg));
            }
        };
        header(&mut out, srcb::JOB_HEADER, self.job_header(n));
        header(&mut out, srcb::DATASET_HEADER, self.dataset_header(n));
        for c in &cards {
            let mut d = vec![CARD as u8];
            d.extend_from_slice(c);
            out.push(NjeRecord::compressed(STREAM, srcb::DATA, &d));
        }
        header(&mut out, srcb::JOB_TRAILER, self.job_trailer(n));
        out
    }
}

/// The EOF record that ends a stream: `99 80 00` `[cap]`.
pub fn eof() -> NjeRecord {
    eof_for(STREAM)
}

/// EOF for any stream RCB: SRCB `80`, only the SCB `00`.
pub fn eof_for(stream_rcb: u8) -> NjeRecord {
    NjeRecord {
        rcb: stream_rcb,
        srcb: srcb::DATA,
        body: vec![0],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{DatasetInfo, Job, JobInfo};

    fn sample() -> SendFile {
        SendFile {
            job_id: 42,
            from_node: "NODEA".into(),
            from_user: "ALICE".into(),
            to_node: "NODEB".into(),
            to_user: "BOB".into(),
            file_name: "HELLO".into(),
            file_type: "TEXT".into(),
            file_mode: "A".into(),
            mode_number: "1".into(),
            sent: "20261121120000".into(),
            sent_stck: unix_micros_to_stck(1_795_000_000_000_000),
            changed: "20261120100000".into(),
            records: vec![ebcdic::encode("hello"), ebcdic::encode(" ")],
            fixed: None,
            style: Default::default(),
        }
    }

    /// RECFM F: padded records, LRECL and RECFM in INMR02, exact size.
    #[test]
    fn fixed_records() {
        let mut f = sample();
        f.fixed = Some(80);
        let items = f.netdata();
        let Item::Control(c) = &items[1] else {
            panic!()
        };
        let unit = |k: u16| c.units.iter().find(|u| u.key == k).unwrap().values[0].clone();
        assert_eq!(unit(k::RECFM), [0x80, 0x00]);
        assert_eq!(unit(key::LRECL), [0, 0, 0, 80]);
        assert_eq!(unit(k::SIZE), 160u64.to_be_bytes());
        let u = netdata::unpack(&f.cards()).unwrap();
        assert!(u.records.iter().all(|r| r.len() == 80));
        assert_eq!(u.records[0][..5], ebcdic::encode("hello"));
        assert_eq!(u.records[0][5..], [BLANK; 75]);
    }

    #[test]
    fn size_in_cms_blocks() {
        let mut f = sample();
        assert_eq!(f.cms_size(), 0x1000);
        // The file DEARN sent back on 2026-12-22: 931,404 bytes in 10,000
        // records, X'E9000'.
        f.records = vec![vec![0x40; 93]; 9_999];
        f.records.push(vec![0x40; 931_404 - 93 * 9_999]);
        assert_eq!(f.cms_size(), 0xE9000);
        let di = f.netdata();
        let Item::Control(c) = &di[1] else { panic!() };
        assert_eq!(c.units[0].values[0], 0xE9000u64.to_be_bytes());
    }

    #[test]
    fn assembles_and_unpacks() {
        let f = sample();
        let job = Job::from_records(&f.records()).unwrap();
        let ji = JobInfo::of(&job.header);
        assert_eq!(ji.job_id, 42);
        assert_eq!(
            (ji.origin_node.as_str(), ji.origin_user.as_str()),
            ("NODEA", "ALICE")
        );
        assert_eq!(ji.punch_user, "BOB");
        assert_eq!(
            crate::job::stck_to_unix_micros(ji.entered_stck),
            Some(1_795_000_000_000_000)
        );
        let di = DatasetInfo::of(&job.datasets[0].header);
        assert_eq!(
            (di.dest_node.as_str(), di.dest_user.as_str()),
            ("NODEB", "BOB")
        );
        assert_eq!(di.records as usize, job.datasets[0].records.len());
        assert_eq!(di.rscs.unwrap().file_type, "TEXT");
        let cards: Vec<Vec<u8>> = job.datasets[0]
            .records
            .iter()
            .map(|r| r.data.clone())
            .collect();
        let u = netdata::unpack(&cards).unwrap();
        assert_eq!(u.dsname(), ["A", "HELLO", "TEXT"]);
        assert_eq!(u.records, f.records);
        assert!(job.trailer.is_some());
    }
}
