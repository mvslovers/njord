//! Development aid, not a check: print every SYSIN/SYSOUT and stream
//! control record in the local captures (decompressed, hex).
//! `cargo test -p njord-proto --test dump_streams -- --ignored --nocapture`

use njord_proto::buffer::{Payload, RecordType};
use njord_proto::framing::Decoder;

mod support;
use support::pcap::{capture_files, read_pcap};

#[test]
#[ignore]
fn dump_streams() {
    for path in capture_files() {
        println!("== {}", path.display());
        for (key, flow) in read_pcap(&path) {
            let Some(stream) = flow.stream() else {
                continue;
            };
            let mut dec = Decoder::new();
            dec.feed(&stream);
            if njord_proto::control::looks_like_control(&stream) {
                dec.take_raw(njord_proto::control::LEN);
            }
            while let Ok(Some(block)) = dec.next_block() {
                for rec in &block.records {
                    let Ok(Payload::Buffer(buf)) = Payload::decode(&rec.data) else {
                        continue;
                    };
                    for r in &buf.records {
                        let t = r.record_type();
                        if matches!(t, Some(RecordType::Nmr)) {
                            if let Ok(n) = njord_proto::nmr::Nmr::from_record(r) {
                                println!(
                                    ":{}->:{} NMR {:?} {}@{} -> {:?}@{}: {}",
                                    key.1,
                                    key.3,
                                    n.kind(),
                                    n.out_userid().unwrap_or_default(),
                                    n.from_node(),
                                    n.msg_userid(),
                                    n.to_node(),
                                    n.text()
                                );
                            }
                            continue;
                        }
                        if matches!(t, Some(RecordType::Nccr(_)) | None) {
                            continue;
                        }
                        let d = r.data().unwrap_or_default();
                        let hex: String = d.iter().map(|b| format!("{b:02X}")).collect();
                        println!(
                            ":{}->:{} {:02X} {:02X} len={} {}",
                            key.1,
                            key.3,
                            r.rcb,
                            r.srcb,
                            d.len(),
                            hex
                        );
                    }
                }
            }
        }
    }
}
