//! Minimal pcap reader and TCP reassembly for the capture tests.
//! Shared with njordd tests via `#[path]`.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub type FlowKey = ([u8; 4], u16, [u8; 4], u16);

#[derive(Default)]
pub struct Flow {
    pub isn: Option<u32>,
    pub bytes: BTreeMap<u32, u8>,
    pub fin_or_rst: bool,
    pub first_seen: f64,
}

pub fn read_pcap(path: &Path) -> Vec<(FlowKey, Flow)> {
    let d = std::fs::read(path).unwrap();
    let magic = u32::from_le_bytes(d[0..4].try_into().unwrap());
    let (le, nanos) = match magic {
        0xa1b2c3d4 => (true, false),
        0xa1b23c4d => (true, true),
        0xd4c3b2a1 => (false, false),
        0x4d3cb2a1 => (false, true),
        _ => panic!("not a pcap file: {}", path.display()),
    };
    let u32at = |b: &[u8], o: usize| {
        let a: [u8; 4] = b[o..o + 4].try_into().unwrap();
        if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    let linktype = u32at(&d, 20);
    let mut flows: HashMap<FlowKey, Flow> = HashMap::new();
    let mut order: Vec<FlowKey> = Vec::new();
    let mut off = 24;
    while off + 16 <= d.len() {
        let ts = u32at(&d, off) as f64 + u32at(&d, off + 4) as f64 / if nanos { 1e9 } else { 1e6 };
        let caplen = u32at(&d, off + 8) as usize;
        let frame = &d[off + 16..off + 16 + caplen];
        off += 16 + caplen;
        let ip = match linktype {
            1 if frame.len() > 14 && frame[12..14] == [8, 0] => &frame[14..],
            0 => &frame[4..],
            1 => continue,
            other => panic!("unsupported link type {other}"),
        };
        if ip[9] != 6 {
            continue;
        }
        let ihl = (ip[0] & 15) as usize * 4;
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let tcp = &ip[ihl..];
        let key: FlowKey = (
            ip[12..16].try_into().unwrap(),
            u16::from_be_bytes([tcp[0], tcp[1]]),
            ip[16..20].try_into().unwrap(),
            u16::from_be_bytes([tcp[2], tcp[3]]),
        );
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        let flags = tcp[13];
        let doff = (tcp[12] >> 4) as usize * 4;
        let payload = &ip[ihl + doff..total.min(ip.len())];
        let f = flows.entry(key).or_insert_with(|| {
            order.push(key);
            Flow {
                first_seen: ts,
                ..Default::default()
            }
        });
        if flags & 0x02 != 0 {
            f.isn = Some(seq.wrapping_add(1));
        }
        if flags & 0x05 != 0 {
            f.fin_or_rst = true;
        }
        if let Some(isn) = f.isn {
            for (i, b) in payload.iter().enumerate() {
                f.bytes
                    .entry(seq.wrapping_sub(isn).wrapping_add(i as u32))
                    .or_insert(*b);
            }
        } else if !payload.is_empty() {
            // Payload before any SYN: flow started before the capture.
            f.bytes.entry(u32::MAX).or_insert(0);
        }
    }
    order
        .into_iter()
        .map(|k| {
            let f = flows.remove(&k).unwrap();
            (k, f)
        })
        .collect()
}

impl Flow {
    /// The reassembled byte stream, if complete and started in the capture.
    pub fn stream(&self) -> Option<Vec<u8>> {
        self.isn?;
        let n = (*self.bytes.keys().last()? as usize) + 1;
        (self.bytes.len() == n).then(|| self.bytes.values().copied().collect())
    }
}

/// Local capture directory (not in git).
pub fn captures_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/captures")
}

/// All pcap files in the capture directory, sorted.
pub fn capture_files() -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(captures_dir())
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    files.retain(|p: &std::path::PathBuf| p.extension().is_some_and(|e| e == "pcap"));
    files.sort();
    files
}
