//! Development aid, not a check: print the headers (NJH, DSH, NJT) and the
//! NETDATA control records of every file in the local captures, as the
//! model for what njord sends.
//! `cargo test -p njord-proto --test dump_files -- --ignored --nocapture`

use njord_proto::buffer::{NjeRecord, Payload, RecordType};
use njord_proto::ebcdic;
use njord_proto::framing::Decoder;
use njord_proto::job::{Header, Job};
use njord_proto::netdata;
use std::collections::HashMap;

mod support;
use support::pcap::{capture_files, read_pcap};

fn objects(stream: &[u8]) -> Vec<(u8, Vec<NjeRecord>)> {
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
                            done.push((r.rcb, o));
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn printable(b: &[u8]) -> String {
    ebcdic::decode(b)
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '.'
            }
        })
        .collect()
}

fn dump_header(what: &str, h: &Header) {
    println!("  {what}");
    for s in &h.sections {
        println!(
            "    section type {:02X} mod {:02X} len {}",
            s.kind,
            s.modifier,
            s.body.len() + 4
        );
        for (i, c) in s.body.chunks(16).enumerate() {
            println!("      +{:03X} {:<32} {}", 4 + i * 16, hex(c), printable(c));
        }
    }
}

#[test]
#[ignore]
fn dump_files() {
    for path in capture_files() {
        for (key, flow) in read_pcap(&path) {
            let Some(stream) = flow.stream() else {
                continue;
            };
            for (rcb, recs) in objects(&stream) {
                println!(
                    "== {} :{}->:{} stream {rcb:02X}",
                    path.file_name().unwrap().to_string_lossy(),
                    key.1,
                    key.3
                );
                // Segment prefixes and record SRCBs as sent.
                for r in &recs {
                    let d = r.data().unwrap();
                    if matches!(r.srcb, 0xC0 | 0xE0 | 0xD0) {
                        println!(
                            "  rec {:02X} {:02X} len {} prefix {}",
                            r.rcb,
                            r.srcb,
                            d.len(),
                            hex(&d[..4])
                        );
                    } else {
                        println!(
                            "  rec {:02X} {:02X} len {} body {}",
                            r.rcb,
                            r.srcb,
                            d.len(),
                            hex(&r.body[..r.body.len().min(12)])
                        );
                    }
                }
                let job = Job::from_records(&recs).unwrap();
                dump_header("NJH", &job.header);
                for ds in &job.datasets {
                    dump_header("DSH", &ds.header);
                    let cards: Vec<Vec<u8>> = ds.records.iter().map(|r| r.data.clone()).collect();
                    if netdata::looks_like_netdata(&cards) {
                        for it in netdata::parse(&cards).unwrap() {
                            match it {
                                netdata::Item::Control(c) => {
                                    println!("    {} file {:?}", c.name, c.file_number);
                                    for u in &c.units {
                                        let vals: Vec<String> = u
                                            .values
                                            .iter()
                                            .map(|v| format!("{}[{}]", hex(v), printable(v)))
                                            .collect();
                                        println!("      {:04X} {}", u.key, vals.join(" "));
                                    }
                                }
                                netdata::Item::Data(d) => println!("    data len {}", d.len()),
                            }
                        }
                        // Segment layout on the cards.
                        let stream: Vec<u8> = cards.iter().flatten().copied().collect();
                        let mut i = 0;
                        let mut segs = Vec::new();
                        while i < stream.len() && stream[i] >= 2 {
                            segs.push(format!("{}/{:02X}", stream[i], stream[i + 1]));
                            i += stream[i] as usize;
                        }
                        println!("    segments {}", segs.join(" "));
                        println!(
                            "    stream {} bytes on {} cards, used {}",
                            stream.len(),
                            cards.len(),
                            i
                        );
                    }
                }
                if let Some(t) = &job.trailer {
                    dump_header("NJT", t);
                }
            }
        }
    }
}
