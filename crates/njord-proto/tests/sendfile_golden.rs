//! The sender is modelled on RSCS: rebuild every file RSCS sent in the
//! local captures from its decoded values and compare with what RSCS put
//! on the wire. The NETDATA cards must match byte for byte; the headers
//! may differ only in the installation fields listed below (documented in
//! `internal/10-wire-format.md` 7.5). Failures name offsets only, never
//! file contents. Without captures the test passes with a notice.

use njord_proto::buffer::{NjeRecord, Payload, RecordType};
use njord_proto::framing::Decoder;
use njord_proto::job::{Header, Job, JobInfo, SECTION_RSCS};
use njord_proto::netdata::{self, key};
use njord_proto::sendfile::SendFile;
use std::collections::HashMap;
use std::ops::Range;

mod support;
use support::pcap::{capture_files, read_pcap};

fn objects(stream: &[u8]) -> Vec<Vec<NjeRecord>> {
    let mut dec = Decoder::new();
    dec.feed(stream);
    if njord_proto::control::looks_like_control(stream) {
        dec.take_raw(njord_proto::control::LEN);
    }
    let mut open: HashMap<u8, Vec<NjeRecord>> = HashMap::new();
    let mut done = Vec::new();
    while let Ok(Some(block)) = dec.next_block() {
        for rec in &block.records {
            let Ok(Payload::Buffer(buf)) = Payload::decode(&rec.data) else {
                continue;
            };
            for r in buf.records {
                if let Some(RecordType::Sysout(_)) = r.record_type() {
                    if r.body == [0] {
                        if let Some(o) = open.remove(&r.rcb) {
                            done.push(o);
                        }
                    } else {
                        open.entry(r.rcb).or_default().push(r);
                    }
                }
            }
        }
    }
    done
}

/// Offsets (from the section start) where njord deliberately differs.
const NJH_ALLOWED: &[Range<usize>] = &[
    0x08..0x09, // NJHGFLG1: RSCS sets a reserved bit (08)
    0x0A..0x0B, // NJHGORGQ: RSCS 01, spec default 0
    0x18..0x20, // NJHGJNAM: RSCS "RSCSnnnn", njord the user (as NJE38)
    0xAC..0xB4, // NJHGROOM: RSCS the CP distribution code
];
const DSH_ALLOWED: &[Range<usize>] = &[
    0x3C..0x44, // NDHGFORM: RSCS "STANDARD", spec default blanks
    0x4C..0x54, // NDHGUCS: RSCS zeros, spec default blanks
    0x54..0x5C, // NDHGXWTR: RSCS the recipient
    0x5C..0x64, // NDHGNAME: RSCS zeros, spec default blanks
];
const RSCS_ALLOWED: &[Range<usize>] = &[
    0x04..0x05, // NDHVFLG1: reserved, RSCS 08
    0x08..0x10, // NDHVDIST: the CP distribution code
    0x2A..0x2C, // NDHVVRSN/NDHVRELN: njord is no RSCS release
];

fn first_diff(a: &[u8], b: &[u8], allowed: &[Range<usize>]) -> Option<usize> {
    (4..4 + a.len().max(b.len()))
        .find(|&off| a.get(off - 4) != b.get(off - 4) && !allowed.iter().any(|r| r.contains(&off)))
}

fn compare(what: &str, ours: &Header, theirs: &Header, allowed: &[(u8, &[Range<usize>])]) {
    for s in &ours.sections {
        let t = theirs
            .section(s.kind)
            .unwrap_or_else(|| panic!("{what}: RSCS has no section {:02X}", s.kind));
        let allow = allowed
            .iter()
            .find(|(k, _)| *k == s.kind)
            .map_or(&[][..], |(_, a)| a);
        // A shorter section of ours is compared over its own length.
        let n = s.body.len().min(t.body.len());
        if s.kind != SECTION_RSCS {
            assert_eq!(
                s.body.len(),
                t.body.len(),
                "{what}: section {:02X} length",
                s.kind
            );
        }
        if let Some(off) = first_diff(&s.body[..n], &t.body[..n], allow) {
            panic!("{what}: section {:02X} differs at offset {off:#X}", s.kind);
        }
    }
}

#[test]
fn rebuilds_rscs_files() {
    let files = capture_files();
    if files.is_empty() {
        eprintln!("no captures in testdata/captures, nothing checked");
        return;
    }
    let mut checked = 0;
    for path in files {
        for (_, flow) in read_pcap(&path) {
            let Some(stream) = flow.stream() else {
                continue;
            };
            for recs in objects(&stream) {
                let job = Job::from_records(&recs).unwrap();
                let ji = JobInfo::of(&job.header);
                if !ji.job_name.starts_with("RSCS") {
                    continue; // NJE38 (TSO TRANSMIT): another model
                }
                let ds = &job.datasets[0];
                let cards: Vec<Vec<u8>> = ds.records.iter().map(|r| r.data.clone()).collect();
                let u = netdata::unpack(&cards).unwrap();
                let r1 = u.header().unwrap();
                let r2 = u.controls.iter().find(|c| c.name == "INMR02").unwrap();
                let dsn = u.dsname();
                let f = SendFile {
                    job_id: ji.job_id as u16,
                    from_node: r1.first_text(key::FROM_NODE).unwrap(),
                    from_user: r1.first_text(key::FROM_USER).unwrap(),
                    to_node: r1.first_text(key::TO_NODE).unwrap(),
                    to_user: r1.first_text(key::TO_USER).unwrap(),
                    file_mode: dsn[0].clone(),
                    file_name: dsn[1].clone(),
                    file_type: dsn[2].clone(),
                    mode_number: r2.first_text(0x102D).unwrap(),
                    sent: r1.first_text(key::FROM_TIME).unwrap()[..14].to_string(),
                    sent_stck: ji.entered_stck,
                    changed: r2.first_text(0x1021).unwrap()[..14].to_string(),
                    records: u.records.clone(),
                    fixed: None,
                    style: Default::default(),
                };
                let ours = f.cards();
                assert_eq!(ours.len(), cards.len(), "card count");
                let a: Vec<u8> = ours.concat();
                let b: Vec<u8> = cards.concat();
                if let Some(i) = (0..a.len()).find(|&i| a[i] != b[i]) {
                    panic!("NETDATA differs at stream byte {i}");
                }
                let n = cards.len() as u32;
                compare("NJH", &f.job_header(n), &job.header, &[(0, NJH_ALLOWED)]);
                compare(
                    "DSH",
                    &f.dataset_header(n),
                    &ds.header,
                    &[(0, DSH_ALLOWED), (SECTION_RSCS, RSCS_ALLOWED)],
                );
                compare("NJT", &f.job_trailer(n), job.trailer.as_ref().unwrap(), &[]);
                // RSCS's segmenting of its own 300-byte DSH is reproduced.
                let segs: Vec<Vec<u8>> = recs
                    .iter()
                    .filter(|r| r.srcb == 0xE0)
                    .map(|r| r.data().unwrap())
                    .collect();
                assert_eq!(ds.header.to_segments(256), segs, "DSH segments");
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "captures hold no RSCS file");
    eprintln!("{checked} RSCS files rebuilt");
}

/// The same for an F 80 file from CMS SENDFILE, kept as a njordd spool file
/// (per record RCB, SRCB, u16 length, data).
#[test]
fn rebuild_fixed_file() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/captures/spool-samples/dearn-f80/0040.rec"
    );
    let Ok(b) = std::fs::read(path) else {
        eprintln!("no {path}, skipped");
        return;
    };
    let mut cards = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let l = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        if b[i + 1] == 0x80 {
            // Length byte, then the card.
            cards.push(b[i + 5..i + 4 + l].to_vec());
        }
        i += 4 + l;
    }
    let u = netdata::unpack(&cards).unwrap();
    let r1 = u.header().unwrap();
    let r2 = u.controls.iter().find(|c| c.name == "INMR02").unwrap();
    let dsn = u.dsname();
    let f = SendFile {
        job_id: 0,
        from_node: r1.first_text(key::FROM_NODE).unwrap(),
        from_user: r1.first_text(key::FROM_USER).unwrap(),
        to_node: r1.first_text(key::TO_NODE).unwrap(),
        to_user: r1.first_text(key::TO_USER).unwrap(),
        file_mode: dsn[0].clone(),
        file_name: dsn[1].clone(),
        file_type: dsn[2].clone(),
        mode_number: r2.first_text(0x102D).unwrap(),
        sent: r1.first_text(key::FROM_TIME).unwrap()[..14].to_string(),
        sent_stck: 0,
        changed: r2.first_text(0x1021).unwrap()[..14].to_string(),
        // Without the padding, to see it put back.
        records: u
            .records
            .iter()
            .map(|r| {
                let n = r.iter().rposition(|&c| c != 0x40).map_or(1, |p| p + 1);
                r[..n].to_vec()
            })
            .collect(),
        fixed: Some(80),
        style: Default::default(),
    };
    let (a, b) = (f.cards().concat(), cards.concat());
    assert_eq!(a.len(), b.len(), "length");
    if let Some(i) = (0..a.len()).find(|&i| a[i] != b[i]) {
        panic!("NETDATA differs at stream byte {i}");
    }
}
