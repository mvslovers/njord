//! M1 gate: decode every byte of the local TCPNJE captures and re-encode it.
//!
//! The captures live in `testdata/captures/` and are not in git (they hold
//! public addresses and real file contents). Without them this test prints
//! a notice and passes; the M1 claim rests on a run that prints the counts.

use njord_proto::buffer::{NjeBuffer, Payload, RecordType, nccr_srcb};
use njord_proto::control::{self, ControlRecord};
use njord_proto::framing::Decoder;
use njord_proto::nccr::Signon;
use njord_proto::nmr::Nmr;
use njord_proto::scb;
use std::collections::BTreeMap;
use std::path::PathBuf;

mod support;
use support::pcap::{Flow, FlowKey, captures_dir, read_pcap};

// ---- the check -------------------------------------------------------------

#[derive(Default, Debug)]
struct Counts {
    flows: usize,
    control: usize,
    blocks: usize,
    ttrs: usize,
    link: usize,
    buffers: usize,
    records: BTreeMap<String, usize>,
    signons: usize,
    nmrs: usize,
    notes: Vec<String>,
}

fn check_flow(key: &FlowKey, flow: &Flow, c: &mut Counts) -> Result<(), String> {
    let name = format!("flow :{} -> :{} at {:.3}", key.1, key.3, flow.first_seen);
    if flow.isn.is_none() {
        if !flow.bytes.is_empty() {
            c.notes.push(format!("{name}: no SYN in capture, skipped"));
        }
        return Ok(());
    }
    if flow.bytes.is_empty() {
        return Ok(());
    }
    let n = *flow.bytes.keys().last().unwrap() as usize + 1;
    if flow.bytes.len() != n {
        return Err(format!(
            "{name}: {} bytes missing in reassembly",
            n - flow.bytes.len()
        ));
    }
    let stream: Vec<u8> = flow.bytes.values().copied().collect();
    c.flows += 1;

    let mut dec = Decoder::new();
    dec.feed(&stream);
    if control::looks_like_control(&stream) {
        let raw = dec
            .take_raw(control::LEN)
            .ok_or(format!("{name}: short control record"))?;
        let cr = ControlRecord::decode(&raw).map_err(|e| format!("{name}: {e}"))?;
        if cr.encode()[..] != raw[..] {
            return Err(format!("{name}: control record re-encode differs"));
        }
        c.control += 1;
    }

    let mut last_seq: Option<u8> = None;
    let framed_start = stream.len() - dec.pending().len();
    let mut reencoded = Vec::new();
    loop {
        let block = match dec.next_block() {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(e) => return Err(format!("{name}: block {}: {e}", c.blocks)),
        };
        c.blocks += 1;
        c.ttrs += block.records.len();
        for rec in &block.records {
            let p = Payload::decode(&rec.data).map_err(|e| {
                format!(
                    "{name}: record {:02x?}…: {e}",
                    &rec.data[..rec.data.len().min(12)]
                )
            })?;
            if p.encode() != rec.data {
                return Err(format!("{name}: payload re-encode differs"));
            }
            match p {
                Payload::Link(_) => c.link += 1,
                Payload::Buffer(buf) => {
                    c.buffers += 1;
                    check_buffer(&name, &buf, c)?;
                    if let Some(s) = buf.sequence() {
                        if let Some(l) = last_seq {
                            if s != (l + 1) & 0x0F {
                                c.notes.push(format!("{name}: BCB {s} after {l}"));
                            }
                        }
                        last_seq = Some(s);
                    }
                }
            }
        }
        reencoded.extend_from_slice(&block.encode());
    }
    // Byte identity of the framing against the wire.
    let framed_end = framed_start + reencoded.len();
    if stream[framed_start..framed_end] != reencoded[..] {
        return Err(format!("{name}: re-encoded blocks differ from the wire"));
    }
    if !dec.pending().is_empty() {
        let msg = format!(
            "{name}: {} bytes after the last complete block",
            dec.pending().len()
        );
        // A partial block at the end is never a decoder error: either the
        // capture stopped while the flow was open, or the peer cut the
        // connection inside a block (DEARN did, 2026-11-20 09:19:31). The
        // partial bytes must still be a plausible block start.
        let p = dec.pending();
        if p.len() >= 4 && (u16::from_be_bytes([p[2], p[3]]) as usize) <= p.len() {
            return Err(format!("{msg}, but they hold a complete block"));
        }
        let why = if flow.fin_or_rst {
            "connection ended inside a block"
        } else {
            "flow still open at end of capture"
        };
        c.notes.push(format!("{msg} ({why})"));
    }
    Ok(())
}

fn check_buffer(name: &str, buf: &NjeBuffer, c: &mut Counts) -> Result<(), String> {
    for r in &buf.records {
        let t = r.record_type().ok_or(format!("{name}: untyped record"))?;
        let label = match t {
            RecordType::Nccr(s) => format!("NCCR {}", njord_proto::ebcdic::decode(&[s])),
            RecordType::Sysout(n) => format!("SYSOUT {n} SRCB {:02X}", r.srcb),
            other => format!("{other:?}"),
        };
        *c.records.entry(label).or_default() += 1;
        match t {
            RecordType::Nccr(nccr_srcb::INITIAL | nccr_srcb::RESPONSE) => {
                let s = Signon::from_record(r).map_err(|e| format!("{name}: signon: {e}"))?;
                if s.to_record() != *r {
                    return Err(format!("{name}: signon re-encode differs"));
                }
                c.signons += 1;
            }
            RecordType::Nccr(_) => {}
            _ => {
                // SCB round trip on content: the partners choose runs
                // differently, so compare after decompression.
                let data = r.data().map_err(|e| format!("{name}: SCB: {e}"))?;
                if scb::decompress(&scb::compress(&data)).unwrap() != data {
                    return Err(format!("{name}: SCB recompress differs"));
                }
                if t == RecordType::Nmr {
                    let n = Nmr::decode(&data).map_err(|e| format!("{name}: NMR: {e}"))?;
                    if n.encode() != data {
                        return Err(format!("{name}: NMR re-encode differs"));
                    }
                    c.nmrs += 1;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn decode_all_captures() {
    let dir = captures_dir();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    files.retain(|p| p.extension().is_some_and(|e| e == "pcap"));
    files.sort();
    if files.is_empty() {
        eprintln!(
            "SKIPPED: no captures in {} (they are local only)",
            dir.display()
        );
        return;
    }
    let mut failures = Vec::new();
    for f in &files {
        let mut c = Counts::default();
        for (key, flow) in read_pcap(f) {
            if let Err(e) = check_flow(&key, &flow, &mut c) {
                failures.push(format!("{}: {e}", f.file_name().unwrap().to_string_lossy()));
            }
        }
        eprintln!(
            "{}: flows={} control={} blocks={} ttrs={} link={} buffers={} signons={} nmrs={}",
            f.file_name().unwrap().to_string_lossy(),
            c.flows,
            c.control,
            c.blocks,
            c.ttrs,
            c.link,
            c.buffers,
            c.signons,
            c.nmrs
        );
        for (k, v) in &c.records {
            eprintln!("    {v:5} {k}");
        }
        for n in &c.notes {
            eprintln!("    note: {n}");
        }
        if c.blocks == 0 {
            failures.push(format!("{}: no blocks decoded", f.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "decode failures:\n{}",
        failures.join("\n")
    );
}

/// Diagnostic tallies used for the wire-format notes; run with
/// `cargo test --test captures tally -- --nocapture --ignored`.
#[test]
#[ignore]
fn tally() {
    let mut t: BTreeMap<String, usize> = BTreeMap::new();
    for f in std::fs::read_dir(captures_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        if f.path().extension().is_none_or(|e| e != "pcap") {
            continue;
        }
        for (key, flow) in read_pcap(&f.path()) {
            if flow.isn.is_none() || flow.bytes.is_empty() {
                continue;
            }
            let dir = if key.1 == 43175 || key.3 == 43175 {
                format!("{}.{}", key.0[0], key.0[3])
            } else {
                continue;
            };
            let s: Vec<u8> = flow.bytes.values().copied().collect();
            let mut d = Decoder::new();
            d.feed(&s);
            if control::looks_like_control(&s) {
                d.take_raw(control::LEN);
            }
            while let Ok(Some(b)) = d.next_block() {
                for r in b.records {
                    let Ok(Payload::Buffer(buf)) = Payload::decode(&r.data) else {
                        continue;
                    };
                    for rec in &buf.records {
                        if rec.rcb == 0x9A {
                            let n = Nmr::decode(&rec.data().unwrap()).unwrap();
                            *t.entry(format!("NMR from {dir} flag={:02X} lp={:02X} type={:02X} toq={:02X} fmq={:02X} out={}", n.flag, n.level_prio, n.typ, n.to_qual, n.from_qual, if n.flag & 0x20 != 0 { "user" } else { "raw" })).or_default() += 1;
                        }
                        if rec
                            .record_type()
                            .is_some_and(|t| matches!(t, RecordType::Sysout(_)))
                        {
                            let empty = if rec.body == [0] { " EMPTY" } else { "" };
                            eprintln!("seq {dir} {:02X}{empty}", rec.srcb);
                        }
                        if rec
                            .record_type()
                            .is_some_and(|t| matches!(t, RecordType::Sysout(_)))
                            && rec.body == [0]
                        {
                            *t.entry(format!(
                                "SYSOUT empty record SRCB {:02X} from {dir}",
                                rec.srcb
                            ))
                            .or_default() += 1;
                        }
                    }
                }
            }
        }
    }
    for (k, v) in t {
        eprintln!("{v:4} {k}");
    }
}
