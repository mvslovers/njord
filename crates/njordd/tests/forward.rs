//! Store and forward of files for other nodes, over TCP: scripted partner
//! nodes send files to a real njordd, which queues them for the link the
//! route names.

mod common;
use common::{Peer, free_port, job_deck, punch_file};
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

        [[link]]
        name = "NOJOBS"
        allow_from = ["127.0.0.1"]
        jobs = false
        split_datasets = true

        [routes]
        default = "PEER"
        BEHIND = "OTHER"
        MVS = "NOJOBS"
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
    receive_on(p).await.1
}

/// The same, with the stream it came on.
async fn receive_on(p: &mut Peer) -> (u8, Vec<NjeRecord>) {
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
            return (stream_rcb, records);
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

/// Jobs (SYSIN, as RSCS sends them: no data set header, the target in the
/// job header) go on like files, but on a SYSIN stream.
#[tokio::test(flavor = "multi_thread")]
async fn jobs_for_other_nodes_are_forwarded_as_sysin() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-fwdjob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let stop = start(port, &spool);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;
    let cards = ["//RXA JOB (1),CLASS=A", "//S EXEC PGM=IEFBR14"];

    let job = job_deck(0x98, "PEER", "RX", "BEHIND", &cards);
    assert!(matches!(
        a.send_file(job.clone()).await,
        Event::StreamComplete(0x98)
    ));
    wait_for("job queued for OTHER", || ids(&spool, "out").len() == 1).await;
    let q = njordd::spool::Spool::outbox(&spool).list().remove(0);
    assert!(q.is_job() && q.error.is_none());
    assert_eq!((q.to_node.as_str(), q.link.as_str()), ("BEHIND", "OTHER"));
    assert_eq!((q.from_node.as_str(), q.from_user.as_str()), ("PEER", "RX"));
    assert_eq!((q.records, q.class.as_str()), (2, "A"));

    // Every byte as sent, but one more hop, and still SYSIN.
    let mut b = Peer::connect(port, "OTHER", "NJTEST").await;
    let (rcb, got) = receive_on(&mut b).await;
    assert_eq!(rcb, 0x98);
    assert!(got.iter().all(|r| r.rcb == 0x98));
    assert_eq!(data(&got), data(&with_hops(job, 1)));
    wait_for("outbox empty after C0", || ids(&spool, "out").is_empty()).await;
    assert!(ids(&spool, "files").is_empty());

    // It came in on another SYSIN stream: sent on stream 1 all the same.
    let job = job_deck(0xA8, "PEER", "RX", "BEHIND", &cards);
    assert!(matches!(
        a.send_file(job).await,
        Event::StreamComplete(0xA8)
    ));
    assert_eq!(receive_on(&mut b).await.0, 0x98);

    // For a node without a route, for this node (njord runs no jobs), over
    // max_hops, and for a link that takes no jobs: held, nobody is told.
    for (n, (to, h)) in [("NOWHERE", 0), ("NJTEST", 0), ("BEHIND", 3), ("MVS", 0)]
        .into_iter()
        .enumerate()
    {
        let job = with_hops(job_deck(0x98, "PEER", "RX", to, &cards), h);
        assert!(matches!(
            a.send_file(job).await,
            Event::StreamComplete(0x98)
        ));
        wait_for("job held", || ids(&spool, "files").len() == n + 1).await;
    }
    a.pump(Duration::from_millis(300)).await;
    assert!(a.replies.is_empty());
    assert!(
        a.events
            .iter()
            .all(|e| !matches!(e, Event::FileReceived { .. }))
    );
    assert!(ids(&spool, "out").is_empty());
    assert_eq!(ids(&spool, "files").len(), 4);

    // The same link takes files.
    let file = punch_file("PEER", "RX", "MVS", "BOB", &["one"]);
    a.send_file(file).await;
    wait_for("file queued", || ids(&spool, "out").len() == 1).await;

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Jobs and files have streams of their own: the offer of a job the partner
/// never answers (NJE38) does not keep a file waiting, with one stream.
#[tokio::test(flavor = "multi_thread")]
async fn unanswered_job_does_not_block_files() {
    use tokio::io::AsyncReadExt;
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-silent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let stop = start(port, &spool);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;
    let mut b = Peer::connect(port, "OTHER", "NJTEST").await;
    b.pump(Duration::from_millis(200)).await;

    let job = job_deck(0x98, "PEER", "RX", "BEHIND", &["//J JOB (1)"]);
    a.send_file(job).await;
    a.send_file(punch_file("PEER", "RX", "BEHIND", "BOB", &["one"]))
        .await;
    // From here on OTHER only listens: both offers come, unanswered.
    let mut got = Vec::new();
    let offered = |got: &[u8], rcb| got.windows(2).any(|w| w == [0x90, rcb]);
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !(offered(&got, 0x98) && offered(&got, 0x99)) {
        assert!(
            std::time::Instant::now() < end,
            "offers missing: {got:02X?}"
        );
        let mut buf = [0u8; 4096];
        if let Ok(r) =
            tokio::time::timeout(Duration::from_millis(200), b.stream.read(&mut buf)).await
        {
            got.extend_from_slice(&buf[..r.unwrap()]);
        }
    }

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// `split_datasets`: job output with several data sets goes out as one file
/// per data set, each with the job header and trailer; empty ones do not.
#[tokio::test(flavor = "multi_thread")]
async fn data_sets_are_split_for_a_link() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let stop = start(port, &spool);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;

    // The second one is longer than the pieces the spool is read in.
    let long: Vec<String> = (0..2000).map(|i| format!("{i:076}")).collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    let sets: [&[&str]; 4] = [&["one", "two"], &long, &[], &["last"]];
    let output = |to: &str| -> (Vec<NjeRecord>, Vec<Vec<NjeRecord>>) {
        let single: Vec<_> = sets
            .iter()
            .map(|l| punch_file("PEER", "RX", to, "BOB", l))
            .collect();
        let body = |f: &Vec<NjeRecord>| f[1..f.len() - 1].to_vec();
        let mut all = vec![single[0][0].clone()];
        all.extend(single.iter().flat_map(body));
        all.push(single[0].last().unwrap().clone());
        (all, single)
    };

    let (all, single) = output("MVS");
    assert!(matches!(
        a.send_file(all).await,
        Event::StreamComplete(0x99)
    ));
    wait_for("original gone, parts queued", || {
        ids(&spool, "files").is_empty() && ids(&spool, "out").len() == 3
    })
    .await;
    let mut b = Peer::connect(port, "NOJOBS", "NJTEST").await;
    for i in [0, 1, 3] {
        let got = receive(&mut b).await;
        assert!(
            data(&got) == data(&with_hops(single[i].clone(), 1)),
            "part {i} differs"
        );
    }
    wait_for("outbox empty", || ids(&spool, "out").is_empty()).await;

    // Nothing in any data set: held, not lost.
    let empty = punch_file("PEER", "RX", "MVS", "BOB", &[]);
    a.send_file(empty).await;
    wait_for("empty file held", || ids(&spool, "files").len() == 1).await;
    assert!(ids(&spool, "out").is_empty());

    // Other links get the file as it came.
    let (all, _) = output("BEHIND");
    a.send_file(all.clone()).await;
    let mut c = Peer::connect(port, "OTHER", "NJTEST").await;
    let got = receive(&mut c).await;
    assert!(data(&got) == data(&with_hops(all, 1)), "changed");

    // No half-written files left.
    let left = std::fs::read_dir(spool.join("out")).unwrap().flatten();
    assert_eq!(
        left.filter(|e| e.file_name().to_string_lossy().starts_with(".new"))
            .count(),
        0
    );
    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file with data sets for several destinations (JES2: print to one node,
/// punch to another) is divided when it comes in; each part goes its way.
#[tokio::test(flavor = "multi_thread")]
async fn several_destinations_go_their_own_ways() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-multi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let stop = start(port, &spool);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;

    // Two for BOB at BEHIND with one for ANN at MVS between them, and one
    // for this node, for a user it does not have.
    let sets = [
        punch_file("PEER", "RX", "BEHIND", "BOB", &["log"]),
        punch_file("PEER", "RX", "MVS", "ANN", &["cards", "more"]),
        punch_file("PEER", "RX", "BEHIND", "BOB", &["print"]),
        punch_file("PEER", "RX", "NJTEST", "NOSUCHU9", &["here"]),
    ];
    let head = sets[0][0].clone();
    let tail = sets[0].last().unwrap().clone();
    let with = |which: &[usize]| {
        let mut v = vec![head.clone()];
        for i in which {
            v.extend_from_slice(&sets[*i][1..sets[*i].len() - 1]);
        }
        v.push(tail.clone());
        v
    };
    assert!(matches!(
        a.send_file(with(&[0, 1, 2, 3])).await,
        Event::StreamComplete(0x99)
    ));
    let mut c = Peer::connect(port, "OTHER", "NJTEST").await;
    let got = receive(&mut c).await;
    assert_eq!(data(&got), data(&with_hops(with(&[0, 2]), 1)));
    let mut b = Peer::connect(port, "NOJOBS", "NJTEST").await;
    let got = receive(&mut b).await;
    assert_eq!(data(&got), data(&with_hops(with(&[1]), 1)));
    // The sender gets the notice about the unknown user.
    let notice = njordd::spool::describe(&receive(&mut a).await);
    assert_eq!(notice.name.as_deref(), Some("*NOTHERE"));
    wait_for("nothing left queued", || ids(&spool, "out").is_empty()).await;
    wait_for("one held here", || ids(&spool, "files").len() == 1).await;
    let held = njordd::spool::Spool::new(&spool).list().remove(0);
    assert_eq!((held.to_user.as_str(), held.records), ("NOSUCHU9", 1));

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Real jobs from DEARN (held by njord 2026-12-24), if there are any here.
#[test]
fn captured_jobs_decode() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/captures/spool-samples/sysin"
    );
    let mut n = 0;
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().extension().is_none_or(|x| x != "rec") {
            continue;
        }
        let raw = std::fs::read(e.path()).unwrap();
        let mut recs = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let l = u16::from_be_bytes([raw[i + 2], raw[i + 3]]) as usize;
            recs.push(NjeRecord::compressed(
                raw[i],
                raw[i + 1],
                &raw[i + 4..i + 4 + l],
            ));
            i += 4 + l;
        }
        let m = njordd::spool::describe(&recs);
        assert_eq!(m.error, None);
        assert!(m.is_job());
        assert!(["DRNMIG3A", "DRNMIG3B"].contains(&m.to_node.as_str()));
        assert_eq!(
            (m.from_node.as_str(), m.from_user.as_str()),
            ("DEARN", "FIX0MIG")
        );
        assert_eq!(m.records, 6);
        n += 1;
    }
    eprintln!("{n} captured jobs checked");
}
