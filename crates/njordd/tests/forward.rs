//! Store and forward of files for other nodes, over TCP: scripted partner
//! nodes send files to a real njordd, which queues them for the link the
//! route names.

mod common;
use common::{Peer, free_port, punch_file};
use njord_proto::buffer::NjeRecord;
use njordd::config::Config;
use njordd::session::Event;
use njordd::status::Registry;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

fn start(port: u16, spool: &Path) -> watch::Sender<bool> {
    let cfg = Config::parse(&format!(
        r#"
        [node]
        name = "NJTEST"
        listen = "127.0.0.1:{port}"
        spool_dir = "{}"
        max_hops = 3

        [users]
        terminals = false

        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1"]

        [[link]]
        name = "OTHER"
        allow_from = ["127.0.0.1"]

        [routes]
        default = "PEER"
        BEHIND = "OTHER"
        "#,
        spool.display()
    ))
    .unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(njordd::run(cfg, Registry::default(), rx));
    stop
}

/// Spool numbers of the files in `spool/<sub>`.
fn ids(spool: &Path, sub: &str) -> Vec<u32> {
    let mut v: Vec<u32> = std::fs::read_dir(spool.join(sub))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .into_string()
                .ok()?
                .strip_suffix(".json")?
                .parse()
                .ok()
        })
        .collect();
    v.sort();
    v
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(std::time::Instant::now() < end, "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait at `p` for an offered file, take it and acknowledge it.
async fn receive(p: &mut Peer) -> Vec<NjeRecord> {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        assert!(std::time::Instant::now() < end, "no file offered");
        p.pump(Duration::from_millis(100)).await;
        if let Some(i) = p
            .events
            .iter()
            .position(|e| matches!(e, Event::FileReceived { .. }))
        {
            let Event::FileReceived {
                stream_rcb,
                records,
            } = p.events.remove(i)
            else {
                unreachable!()
            };
            let a = p.s.file_stored(stream_rcb, true, std::time::Instant::now());
            p.apply(a).await;
            return records;
        }
    }
}

fn data(r: &[NjeRecord]) -> Vec<(u8, Vec<u8>)> {
    r.iter().map(|r| (r.srcb, r.data().unwrap())).collect()
}

/// NJHGHOPS of the first job header record (segment prefix + X'0E').
fn hops(r: &[NjeRecord]) -> u16 {
    let d = r[0].data().unwrap();
    u16::from_be_bytes([d[0x12], d[0x13]])
}

fn with_hops(mut r: Vec<NjeRecord>, h: u16) -> Vec<NjeRecord> {
    let mut d = r[0].data().unwrap();
    d[0x12..0x14].copy_from_slice(&h.to_be_bytes());
    r[0] = NjeRecord::compressed(r[0].rcb, r[0].srcb, &d);
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn files_for_other_nodes_are_stored_and_forwarded() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-fwd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let stop = start(port, &spool);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;

    // OTHER is not connected: the file for BEHIND waits in the outbox.
    let file = punch_file("PEER", "RX", "BEHIND", "BOB", &["one", "two"]);
    assert!(matches!(
        a.send_file(file.clone()).await,
        Event::StreamComplete(0x99)
    ));
    wait_for("file queued for OTHER", || ids(&spool, "out").len() == 1).await;
    assert!(ids(&spool, "files").is_empty());

    // OTHER comes up and gets it: every byte as sent, but one more hop.
    let mut b = Peer::connect(port, "OTHER", "NJTEST").await;
    let got = receive(&mut b).await;
    assert_eq!(hops(&got), 1);
    assert_eq!(data(&got), data(&with_hops(file.clone(), 1)));
    wait_for("outbox empty after C0", || ids(&spool, "out").is_empty()).await;

    // A route that points back where the file came from (BEHIND via OTHER,
    // sent by OTHER) is a loop: held in the spool.
    let back = punch_file("OTHER", "RX", "BEHIND", "BOB", &["back"]);
    assert!(matches!(
        b.send_file(back).await,
        Event::StreamComplete(0x99)
    ));
    wait_for("looping file held", || ids(&spool, "files").len() == 1).await;

    // No route but the default one back to the sender: held too.
    let nowhere = punch_file("PEER", "RX", "NOWHERE", "BOB", &["x"]);
    assert!(matches!(
        a.send_file(nowhere).await,
        Event::StreamComplete(0x99)
    ));
    wait_for("unroutable file held", || ids(&spool, "files").len() == 2).await;
    // ... and its origin is told, as RSCS does for a node it does not know.
    let held = *ids(&spool, "files").last().unwrap();
    for _ in 0..20 {
        if !a.replies.is_empty() {
            break;
        }
        a.pump(Duration::from_millis(100)).await;
    }
    let r = a.replies.pop().expect("unknown node notice");
    assert_eq!(r.out_userid().as_deref(), Some("RX"));
    assert_eq!(
        r.text(),
        format!("Sent file {held:04} (0291) on link *UNKNOWN to NOWHERE(BOB)")
    );
    // Then a notice file from SYSTEM, shaped like RSCS's.
    let notice = njordd::spool::describe(&receive(&mut a).await);
    assert_eq!(
        (
            notice.from_node.as_str(),
            notice.from_user.as_str(),
            notice.to_node.as_str(),
            notice.to_user.as_str(),
        ),
        ("NJTEST", "SYSTEM", "PEER", "RX")
    );
    assert_eq!(notice.name.as_deref(), Some("*UNKNOWN"));
    assert_eq!(notice.ftype.as_deref(), Some("NOTICE"));
    assert_eq!(
        (
            notice.class.as_str(),
            notice.job_name.as_str(),
            notice.job_id
        ),
        ("N", "SYSTEM", 0)
    );
    assert!(notice.netdata);
    // A loop is not reported (no RSCS sample for it).
    b.pump(Duration::from_millis(300)).await;
    assert!(b.replies.is_empty());

    // Over max_hops (3): held, not sent on.
    let tired = with_hops(punch_file("PEER", "RX", "OTHER", "BOB", &["x"]), 3);
    assert!(matches!(
        a.send_file(tired).await,
        Event::StreamComplete(0x99)
    ));
    wait_for("file over max_hops held", || {
        ids(&spool, "files").len() == 3
    })
    .await;

    // Within the limit it goes on, also from OTHER to PEER's side (default).
    let ok = with_hops(punch_file("OTHER", "RX", "FARAWAY", "BOB", &["far"]), 2);
    assert!(matches!(
        b.send_file(ok.clone()).await,
        Event::StreamComplete(0x99)
    ));
    let got = receive(&mut a).await;
    assert_eq!(data(&got), data(&with_hops(ok, 3)));
    assert!(
        b.events
            .iter()
            .all(|e| !matches!(e, Event::FileReceived { .. }))
    );
    wait_for("nothing left queued", || ids(&spool, "out").is_empty()).await;
    assert_eq!(ids(&spool, "files").len(), 3);

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
