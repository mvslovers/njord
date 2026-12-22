//! Gate before the first live connect: njordd's session, configured as
//! DRNMIG3T, fed with the bytes RSCS (DEARN) sent, must produce exactly
//! what our side sent in the captures, up to and including the initial
//! signon. Both directions of connection setup are covered: we connect
//! (SOH ENQ) and RSCS connects (SYN NAK).
//!
//! Local only: the captures are not in git. Without them the test prints
//! a notice and passes.

#[path = "../../njord-proto/tests/support/pcap.rs"]
mod pcap;

use njord_proto::control::{self, ControlRecord, Kind};
use njordd::session::{Action, Event, Hello, Session, SessionConfig};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

fn cfg() -> SessionConfig {
    SessionConfig {
        local_node: "DRNMIG3T".into(),
        remote_node: "DEARN".into(),
        buffer_size: 1012,
        features: 0x10,
        handshake_timeout: Duration::from_secs(60),
        idle_null: None,
        hello: Hello::SohEnq,
        accept_files: true,
        passwords: Default::default(),
    }
}

/// Length of OPEN/ACK + SOH ENQ block + initial signon block.
const SETUP_LEN: usize = 33 + 18 + 62;

fn collect(actions: &[Action], out: &mut Vec<u8>, up: &mut bool) {
    for a in actions {
        match a {
            Action::Send(b) => out.extend_from_slice(b),
            Action::Event(Event::Up { .. }) => *up = true,
            Action::Close(r) => panic!("session closed: {r}"),
            _ => {}
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn replay_connection_setup_against_rscs() {
    let files = pcap::capture_files();
    if files.is_empty() {
        eprintln!("SKIPPED: no captures in {}", pcap::captures_dir().display());
        return;
    }
    let (mut client_cases, mut server_cases) = (0, 0);
    for f in files {
        let flows = pcap::read_pcap(&f);
        let by_key: std::collections::HashMap<_, _> =
            flows.iter().map(|(k, fl)| (*k, fl)).collect();
        for (key, flow) in &flows {
            let Some(ours) = flow.stream() else { continue };
            if ours.len() < SETUP_LEN || !control::looks_like_control(&ours) {
                continue;
            }
            let first = ControlRecord::decode(&ours[..33]).unwrap();
            if first.sender() != "DRNMIG3T" {
                continue;
            }
            // Only sessions in which our side got as far as the signon.
            if ours[33 + 18 + 12..33 + 18 + 14] != [0x10, 0x02] {
                continue;
            }
            // The other direction of the same TCP connection.
            let back = (key.2, key.3, key.0, key.1);
            let Some(theirs) = by_key.get(&back).and_then(|f| f.stream()) else {
                continue;
            };
            let now = Instant::now();
            let mut out = Vec::new();
            let mut up = false;
            match first.kind() {
                Some(Kind::Open) => {
                    let (mut s, a) =
                        Session::client(cfg(), Ipv4Addr::from(key.0), Ipv4Addr::from(key.2), now);
                    collect(&a, &mut out, &mut up);
                    collect(&s.on_data(&theirs, now), &mut out, &mut up);
                    client_cases += 1;
                }
                Some(Kind::Ack) => {
                    let open = ControlRecord::decode(&theirs[..33]).unwrap();
                    let (mut s, a) = Session::server(cfg(), &open, now);
                    collect(&a, &mut out, &mut up);
                    collect(&s.on_data(&theirs[33..], now), &mut out, &mut up);
                    server_cases += 1;
                }
                _ => continue,
            }
            assert_eq!(
                hex(&out[..SETUP_LEN.min(out.len())]),
                hex(&ours[..SETUP_LEN]),
                "{}: flow :{} differs from what our side sent",
                f.display(),
                key.1
            );
            assert!(up, "{}: flow :{}: no signon completion", f.display(), key.1);
        }
    }
    eprintln!("replayed {client_cases} sessions we opened, {server_cases} sessions RSCS opened");
    assert!(
        client_cases > 0 && server_cases > 0,
        "both directions must be covered"
    );
}
