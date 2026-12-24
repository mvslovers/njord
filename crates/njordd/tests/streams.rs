//! Sending files piece by piece: the partner holds a stream in the middle
//! of a file (FCS), messages get through, several files go at once.

mod common;
use common::{Peer, free_port, job_deck, punch_file};
use njord_proto::buffer::{FCS_ALL_ENABLED, NjeBuffer, NjeRecord};
use njord_proto::framing::Block;
use njord_proto::nmr::Nmr;
use njordd::config::Config;
use njordd::session::Event;
use njordd::spool::Spool;
use njordd::status::Registry;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

struct Node {
    dir: PathBuf,
    port: u16,
    stop: watch::Sender<bool>,
}

impl Node {
    async fn start(name: &str, streams: u8) -> Self {
        let dir = std::env::temp_dir().join(format!("njord-streams-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let port = free_port();
        let cfg = Config::parse(&format!(
            r#"
            [node]
            name = "NJTEST"
            listen = "127.0.0.1:{port}"
            spool_dir = "{}"

            [users]
            terminals = false

            [[link]]
            name = "PEER"
            allow_from = ["127.0.0.1"]
            streams = {streams}

            [[link]]
            name = "OTHER"
            allow_from = ["127.0.0.1"]
            "#,
            dir.display()
        ))
        .unwrap();
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(njordd::run(cfg, Registry::default(), stop_rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        Node { dir, port, stop }
    }

    fn queue(&self, records: &[NjeRecord]) {
        queue(&self.dir, records);
    }

    fn queued(&self) -> usize {
        Spool::outbox(&self.dir).list().len()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn queue(dir: &Path, records: &[NjeRecord]) {
    Spool::outbox(dir)
        .submit("PEER", |_| records.to_vec())
        .unwrap();
}

/// Lines that do not compress.
fn file(lines: usize) -> Vec<NjeRecord> {
    let lines: Vec<String> = (0..lines)
        .map(|i| {
            (0..76)
                .map(|c| char::from(b'A' + ((i * 7 + c * 11 + i / 26) % 26) as u8))
                .collect()
        })
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    punch_file("NJTEST", "OP", "PEER", "BOB", &refs)
}

/// Send an empty buffer with this FCS, outside the BCB sequence.
async fn fcs(p: &mut Peer, fcs: [u8; 2]) {
    let b = NjeBuffer::new(0x90, fcs, Vec::new());
    p.stream
        .write_all(&Block::single(b.encode()).encode())
        .await
        .unwrap();
}

/// Read until nothing came for `quiet`.
async fn until_quiet(p: &mut Peer, quiet: Duration) {
    let mut buf = vec![0u8; 65536];
    use tokio::io::AsyncReadExt;
    while let Ok(r) = tokio::time::timeout(quiet, p.stream.read(&mut buf)).await {
        let n = r.unwrap();
        assert!(n > 0, "njordd closed the connection");
        let a = p.s.on_data(&buf[..n], Instant::now());
        p.apply(a).await;
    }
}

fn data(records: &[NjeRecord]) -> Vec<(u8, Vec<u8>)> {
    records
        .iter()
        .map(|r| (r.srcb, r.data().unwrap()))
        .collect()
}

async fn received(p: &mut Peer) -> (u8, Vec<NjeRecord>) {
    let Event::FileReceived {
        stream_rcb,
        records,
    } = p
        .wait_event(|e| matches!(e, Event::FileReceived { .. }))
        .await
    else {
        unreachable!()
    };
    let c0 = p.s.file_stored(stream_rcb, true, Instant::now());
    p.apply(c0).await;
    (stream_rcb, records)
}

#[tokio::test(flavor = "multi_thread")]
async fn hold_in_the_middle_of_a_file() {
    let n = Node::start("hold", 1).await;
    let f = file(40_000);
    n.queue(&f);
    let mut p = Peer::connect(n.port, "PEER", "NJTEST").await;
    let mut other = Peer::connect(n.port, "OTHER", "NJTEST").await;
    // Granted by the peer's session; hold it at once.
    p.wait_event(|e| matches!(e, Event::Note(t) if t.contains("granting")))
        .await;
    fcs(&mut p, [0x8F, 0xCE]).await;
    until_quiet(&mut p, Duration::from_millis(700)).await;
    assert!(
        !p.events
            .iter()
            .any(|e| matches!(e, Event::FileReceived { .. })),
        "the whole file came in spite of the hold"
    );
    // A message gets through while the file waits.
    p.replies.clear();
    let m = Nmr::message("OTHER", Some("ANN"), "PEER", Some("BOB"), "in between").unwrap();
    other.send(&m).await;
    until_quiet(&mut p, Duration::from_millis(500)).await;
    assert_eq!(p.replies.len(), 1);
    assert_eq!(p.replies[0].text().trim(), "in between");
    // Released: the rest comes, nothing lost, nothing twice.
    fcs(&mut p, FCS_ALL_ENABLED).await;
    let (_, got) = received(&mut p).await;
    assert!(data(&got) == data(&f), "file differs");
    until_quiet(&mut p, Duration::from_millis(300)).await;
    assert_eq!(n.queued(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn files_go_at_the_same_time() {
    let n = Node::start("multi", 2).await;
    let (big, small, third) = (file(20_000), file(50), file(3));
    for f in [&big, &small, &third] {
        n.queue(f);
    }
    let mut p = Peer::connect(n.port, "PEER", "NJTEST").await;
    // The small file does not wait for the big one before it; the third
    // takes the stream it leaves.
    let (rcb, got) = received(&mut p).await;
    assert_eq!(rcb, 0xA9);
    assert!(data(&got) == data(&small), "small file differs");
    let (mut a, mut b) = (received(&mut p).await, received(&mut p).await);
    if a.1.len() > b.1.len() {
        std::mem::swap(&mut a, &mut b);
    }
    assert!(data(&a.1) == data(&third), "third file differs");
    assert_eq!(b.0, 0x99);
    assert!(data(&b.1) == data(&big), "big file differs");
    until_quiet(&mut p, Duration::from_millis(300)).await;
    assert_eq!(n.queued(), 0);
}

/// Two big files from the partner at the same time, records mixed buffer by
/// buffer: each is stored as sent. A file cut off by a lost connection
/// leaves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn files_come_at_the_same_time() {
    use njord_proto::buffer::rcb;
    let n = Node::start("in", 1).await;
    let mut p = Peer::connect(n.port, "PEER", "NJTEST").await;
    let on = |f: Vec<NjeRecord>, rcb: u8| -> Vec<NjeRecord> {
        let eof = NjeRecord {
            rcb,
            srcb: 0x80,
            body: vec![0],
        };
        f.into_iter()
            .map(|mut r| {
                r.rcb = rcb;
                r
            })
            .chain([eof])
            .collect()
    };
    let a = on(punch(4000, 'A'), 0x99);
    let b = on(punch(5000, 'B'), 0xA9);
    for s in [0x99, 0xA9] {
        let r = vec![NjeRecord::control(rcb::REQUEST_INIT, s)];
        let act = p.s.send_records(r, Instant::now()).unwrap();
        p.apply(act).await;
        p.wait_event(|e| *e == Event::StreamGranted(s)).await;
    }
    let (mut ca, mut cb) = (a.chunks(10), b.chunks(10));
    loop {
        let (x, y) = (ca.next(), cb.next());
        if x.is_none() && y.is_none() {
            break;
        }
        for c in [x, y].into_iter().flatten() {
            let act = p.s.send_records(c.to_vec(), Instant::now()).unwrap();
            p.apply(act).await;
        }
    }
    p.wait_event(|e| *e == Event::StreamComplete(0x99)).await;
    p.wait_event(|e| *e == Event::StreamComplete(0xA9)).await;
    let sp = Spool::new(&n.dir);
    let mut got = sp.list();
    got.sort_by_key(|m| m.records);
    assert_eq!(
        got.iter().map(|m| m.records).collect::<Vec<_>>(),
        [4000, 5000]
    );
    for (m, sent) in got.iter().zip([&a, &b]) {
        let stored = sp.records(m.id).unwrap();
        assert!(data(&stored) == data(&sent[..sent.len() - 1]), "differs");
        assert_eq!(m.to_user, "BOB");
    }

    // Cut off in the middle.
    let r = vec![NjeRecord::control(rcb::REQUEST_INIT, 0x99)];
    let act = p.s.send_records(r, Instant::now()).unwrap();
    p.apply(act).await;
    p.wait_event(|e| *e == Event::StreamGranted(0x99)).await;
    for c in a[..3000].chunks(10) {
        let act = p.s.send_records(c.to_vec(), Instant::now()).unwrap();
        p.apply(act).await;
    }
    let half = || {
        std::fs::read_dir(n.dir.join("files"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".new-"))
            .count()
    };
    let until = async |want: usize| {
        let end = Instant::now() + Duration::from_secs(5);
        while half() != want {
            assert!(Instant::now() < end, "{} half files, not {want}", half());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    until(1).await; // written as it comes, not kept in memory
    // Read what is there first: macOS does not tell njordd of a close with
    // unread data.
    until_quiet(&mut p, Duration::from_millis(300)).await;
    drop(p);
    until(0).await;
    assert_eq!(sp.list().len(), 2);
}

fn punch(lines: usize, c: char) -> Vec<NjeRecord> {
    let l: Vec<String> = (0..lines)
        .map(|i| format!("{c} {i:06} {}", "xyz".repeat(i % 20)))
        .collect();
    let refs: Vec<&str> = l.iter().map(String::as_str).collect();
    punch_file("PEER", "OP", "NJTEST", "BOB", &refs)
}

/// Jobs and files have streams of their own: a job the partner does not
/// take (NJE38 never answers its offer; here the stream is held) does not
/// keep a file waiting, also with `streams = 1`.
#[tokio::test(flavor = "multi_thread")]
async fn job_does_not_block_files() {
    let n = Node::start("jobblock", 1).await;
    let job = job_deck(0x98, "NODEA", "OP", "PEER", &["//J JOB (1)"]);
    n.queue(&job);
    n.queue(&job);
    n.queue(&file(3));
    let mut p = Peer::connect(n.port, "PEER", "NJTEST").await;
    fcs(&mut p, [0x87, 0xCF]).await; // SYSIN 1 held
    let (rcb, got) = received(&mut p).await;
    assert_eq!((rcb, data(&got)), (0x99, data(&file(3))));
    until_quiet(&mut p, Duration::from_millis(300)).await;
    // Deleted some time after our C0; both jobs stay.
    for _ in 0..50 {
        if n.queued() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(n.queued(), 2);
    fcs(&mut p, [0x8F, 0xCF]).await;
    for _ in 0..2 {
        let (rcb, got) = received(&mut p).await;
        assert_eq!((rcb, data(&got)), (0x98, data(&job)));
    }
}
