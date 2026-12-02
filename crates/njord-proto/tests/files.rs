//! M4 gate: every SYSOUT object in the local captures assembles into a job
//! (headers, data sets, trailer), and NETDATA files unpack. Contents are
//! not printed or compared (the captures hold real files); the checks are
//! structural. Without captures the test passes with a notice.

use njord_proto::buffer::{NjeRecord, Payload, RecordType};
use njord_proto::framing::Decoder;
use njord_proto::job::{DatasetInfo, Job};
use njord_proto::netdata;
use std::collections::HashMap;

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
                if let Some(RecordType::Sysout(_) | RecordType::Sysin(_)) = r.record_type() {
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

#[test]
fn captured_files_decode() {
    let files = capture_files();
    if files.is_empty() {
        eprintln!("no captures in testdata/captures, nothing checked");
        return;
    }
    let (mut jobs, mut nd) = (0, 0);
    for path in files {
        for (_, flow) in read_pcap(&path) {
            let Some(stream) = flow.stream() else {
                continue;
            };
            for recs in objects(&stream) {
                let job =
                    Job::from_records(&recs).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                jobs += 1;
                assert!(job.trailer.is_some(), "no job trailer");
                assert!(!job.datasets.is_empty());
                for ds in &job.datasets {
                    let di = DatasetInfo::of(&ds.header);
                    // Not asserted: the MVS side (NJE38) sent NDHGNREC 4 with
                    // 5 records `[cap-a]`.
                    if ds.records.len() as u32 != di.records {
                        eprintln!(
                            "note: {} records, NDHGNREC {}",
                            ds.records.len(),
                            di.records
                        );
                    }
                    assert!(!di.dest_node.is_empty() && !di.dest_user.is_empty());
                    for r in &ds.records {
                        assert_eq!(r.data.len(), di.lrecl as usize, "record length");
                    }
                    let cards: Vec<Vec<u8>> = ds.records.iter().map(|r| r.data.clone()).collect();
                    if netdata::looks_like_netdata(&cards) {
                        let u = netdata::unpack(&cards)
                            .unwrap_or_else(|e| panic!("{}: NETDATA: {e}", path.display()));
                        let h = u.header().expect("INMR01");
                        assert_eq!(
                            h.first_text(netdata::key::TO_NODE).as_deref(),
                            Some(di.dest_node.as_str())
                        );
                        assert_eq!(
                            h.first_text(netdata::key::TO_USER).as_deref(),
                            Some(di.dest_user.as_str())
                        );
                        assert!(!u.dsname().is_empty(), "data set name");
                        let lrecl = u
                            .controls
                            .iter()
                            .find(|c| c.name == "INMR02")
                            .and_then(|c| c.number(netdata::key::LRECL))
                            .unwrap() as usize;
                        assert!(!u.records.is_empty());
                        assert!(u.records.iter().all(|r| r.len() <= lrecl));
                        nd += 1;
                    }
                }
            }
        }
    }
    eprintln!("{jobs} SYSOUT objects, {nd} NETDATA files");
    assert!(jobs > 0);
}
