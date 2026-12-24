//! Build an outbound job (SYSIN) as RSCS sends one: job header, cards, job
//! trailer, no data set header.
//!
//! The model is RSCS on DEARN `[cap 2026-12-24]`, compared byte by byte with
//! the captured jobs (`tests/submit_golden.rs`). As in [`crate::sendfile`],
//! fields that only describe the sending installation keep the spec default
//! (`internal/10-wire-format.md` 7.6).

use crate::buffer::NjeRecord;
use crate::ebcdic;
use crate::job::{Header, SYSIN_STREAM, srcb};
use crate::sendfile::{Body, CARD, HEADER_SEGMENT, trailer};

/// One job to send.
#[derive(Debug, Clone)]
pub struct SubmitJob {
    /// Our spool id; also the job id (NJHGJID).
    pub job_id: u16,
    pub from_node: String,
    pub from_user: String,
    /// The node the job is to run on.
    pub to_node: String,
    /// NJHGJNAM. RSCS puts `RSCSnnnn` there; the target takes the name from
    /// the JOB card.
    pub job_name: String,
    /// Time sent as a TOD clock value (NJHGETS).
    pub sent_stck: u64,
    /// The cards, EBCDIC, at most 80 bytes each.
    pub cards: Vec<Vec<u8>>,
}

/// The job name on an MVS JOB card (`//NAME JOB …`), if the first card is
/// one.
pub fn job_name(line: &str) -> Option<String> {
    let mut w = line
        .strip_prefix("//")?
        .split(' ')
        .filter(|w| !w.is_empty());
    let name = w.next().filter(|_| !line[2..].starts_with(' '))?;
    let ok = name.len() <= 8
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@#$".contains(c));
    (ok && w.next() == Some("JOB")).then(|| name.to_string())
}

/// The job name of a deck. JES2 statements such as `/*PRIORITY` may stand
/// before the JOB card.
pub fn deck_name(lines: &[String]) -> Option<String> {
    lines
        .iter()
        .find(|l| !l.starts_with("/*"))
        .and_then(|l| job_name(l))
}

impl SubmitJob {
    fn job_header(&self) -> Header {
        let mut b = Body::new(0xC8);
        b.put(0x04, &self.job_id.to_be_bytes())
            .text(0x06, "A", 1) // NJHGJCLS
            .text(0x07, "A", 1) // NJHGMCLS
            .put(0x09, &[7]) // NJHGPRIO
            .put(0x0B, &[1]) // NJHGJCPY
            .text(0x18, &self.job_name, 8)
            .text(0x20, &self.from_user, 8) // NJHGUSID
            .put(0x38, &self.sent_stck.to_be_bytes())
            .text(0x40, &self.from_node, 8)
            .text(0x48, &self.from_user, 8)
            .text(0x50, &self.to_node, 8) // NJHGXEQN; NJHGXEQU stays zero
            .text(0x60, &self.from_node, 8) // output comes back to the sender
            .text(0x68, &self.from_user, 8)
            .text(0x70, &self.from_node, 8)
            .text(0x78, &self.from_user, 8)
            .put(0x88, &(self.cards.len() as u32).to_be_bytes()) // NJHGICRD
            .text(0xAC, "", 8); // NJHGROOM
        Header {
            sections: vec![b.section(0)],
        }
    }

    /// All records of the stream, without the EOF record.
    pub fn records(&self) -> Vec<NjeRecord> {
        let mut out = Vec::new();
        let header = |out: &mut Vec<NjeRecord>, srcb: u8, h: Header| {
            for seg in h.to_segments(HEADER_SEGMENT) {
                out.push(NjeRecord::compressed(SYSIN_STREAM, srcb, &seg));
            }
        };
        header(&mut out, srcb::JOB_HEADER, self.job_header());
        for c in &self.cards {
            let mut d = vec![CARD as u8];
            d.extend_from_slice(c);
            d.resize(1 + CARD, ebcdic::BLANK);
            out.push(NjeRecord::compressed(SYSIN_STREAM, srcb::DATA, &d));
        }
        let n = self.cards.len() as u32;
        header(&mut out, srcb::JOB_TRAILER, trailer("A", n));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_on_job_cards() {
        let n = |s| job_name(s);
        assert_eq!(n("//FIX0MIGA JOB (1),CLASS=A").as_deref(), Some("FIX0MIGA"));
        assert_eq!(n("//A  JOB").as_deref(), Some("A"));
        // The mistake of 2026-12-22: no blank after JOB.
        assert_eq!(n("//FIX0MIGA JOB,CLASS=A"), None);
        for bad in [
            "// JOB (1)",
            "//TOOLONGNAME JOB",
            "//",
            "* $$ JOB",
            "",
            "//X EXEC",
        ] {
            assert_eq!(n(bad), None, "{bad:?}");
        }
        let deck = |l: &[&str]| deck_name(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(deck(&["/*PRIORITY 5", "//A JOB"]).as_deref(), Some("A"));
        assert_eq!(deck(&["//S EXEC PGM=X", "//A JOB"]), None);
    }
}
