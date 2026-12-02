//! Undeliverable files held as RSCS does (`*NOTHERE`, `*UNKNOWN`): the
//! origin user is told and gets a notice file, and can PURGE or TRANSFER
//! the file. Replies as observed on DEARN (internal/10-wire-format.md 7.4).

mod common;
use common::{Peer, free_port, punch_file};
use njord_proto::buffer::NjeRecord;
use njord_proto::job::{Job, JobInfo};
use njord_proto::nmr::Nmr;
use njordd::config::Config;
use njordd::session::Event;
use njordd::spool::FileMeta;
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

fn held(spool: &Path) -> Vec<FileMeta> {
    let mut v: Vec<FileMeta> = std::fs::read_dir(spool.join("files"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
        .collect();
    v.sort_by_key(|m| m.id);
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

/// Wait until `p` has at least `n` replies.
async fn replies(p: &mut Peer, n: usize) -> Vec<String> {
    for _ in 0..30 {
        if p.replies.len() >= n {
            break;
        }
        p.pump(Duration::from_millis(100)).await;
    }
    p.replies.iter().map(|r| r.text()).collect()
}

/// The text records of a NETDATA file.
fn body(records: &[NjeRecord]) -> Vec<Vec<u8>> {
    let job = Job::from_records(records).unwrap();
    let cards: Vec<Vec<u8>> = job.datasets[0]
        .records
        .iter()
        .map(|r| r.data.clone())
        .collect();
    njord_proto::netdata::unpack(&cards).unwrap().records
}

async fn send(p: &mut Peer, file: Vec<NjeRecord>) {
    assert!(matches!(
        p.send_file(file).await,
        Event::StreamComplete(0x99)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn held_files_notice_purge_transfer() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let stop = start(port, &spool);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;
    let mut b = Peer::connect(port, "OTHER", "NJTEST").await;

    // From SYSTEM: held without a word, no notice (no notices about
    // notices between two nodes).
    send(
        &mut a,
        punch_file("PEER", "SYSTEM", "NOWHERE", "BOB", &["x"]),
    )
    .await;
    wait_for("quiet file held", || {
        held(&spool).first().is_some_and(|m| m.held.is_some())
    })
    .await;
    let quiet = held(&spool)[0].clone();
    assert_eq!(quiet.held.as_deref(), Some("*UNKNOWN"));
    a.pump(Duration::from_millis(500)).await;
    assert!(a.replies.is_empty());
    assert!(
        !a.events
            .iter()
            .any(|e| matches!(e, Event::FileReceived { .. }))
    );

    // Unknown node: one line and a notice file.
    send(&mut a, punch_file("PEER", "OP", "NOWHERE", "BOB", &["far"])).await;
    wait_for("file held", || {
        held(&spool).get(1).is_some_and(|m| m.held.is_some())
    })
    .await;
    let far = held(&spool)[1].clone();
    assert_eq!(
        replies(&mut a, 1).await,
        [format!(
            "Sent file {:04} (0291) on link *UNKNOWN to NOWHERE(BOB)",
            far.id
        )]
    );
    let got = receive(&mut a).await;
    let notice = njordd::spool::describe(&got);
    assert_eq!(
        (notice.from_user.as_str(), notice.to_user.as_str()),
        ("SYSTEM", "OP")
    );
    assert_eq!(notice.name.as_deref(), Some("*UNKNOWN"));
    // As RSCS's notice: no empty record (a blank line is one blank), no
    // line over 72, and the commands to use.
    let lines = body(&got);
    assert!(
        lines.iter().all(|l| !l.is_empty() && l.len() <= 72),
        "{lines:?}"
    );
    let text: Vec<String> = lines
        .iter()
        .map(|l| njord_proto::ebcdic::decode(l))
        .collect();
    assert!(text.contains(&" ".to_string()));
    // The date it will be deleted (hold_days, default 7) is in the text.
    let held_far = held(&spool).into_iter().find(|m| m.id == far.id).unwrap();
    let until: jiff::Timestamp = held_far.held_until.unwrap().parse().unwrap();
    let days = (until.as_second() - jiff::Timestamp::now().as_second()) as f64 / 86_400.0;
    assert!((6.9..=7.0).contains(&days), "{days}");
    assert!(text.join(" ").contains("at the latest until"), "{text:?}");
    assert!(text.contains(&format!("Purge:      CMD NJTEST PURGE {:04}", far.id)));
    assert!(
        text.join(" ")
            .contains("there is no route to node NOWHERE."),
        "{text:?}"
    );
    a.replies.clear();

    // Unknown user: two lines and a *NOTHERE notice.
    send(
        &mut a,
        punch_file("PEER", "OP", "NJTEST", "NOSUCHU9", &["x"]),
    )
    .await;
    wait_for("file held", || {
        held(&spool).get(2).is_some_and(|m| m.held.is_some())
    })
    .await;
    let nothere = held(&spool)[2].clone();
    assert_eq!(nothere.held.as_deref(), Some("*NOTHERE"));
    assert_eq!(
        replies(&mut a, 2).await,
        [
            "User NOSUCHU9 not in CP directory -- file (0291) enqueued on link *NOTHERE"
                .to_string(),
            format!(
                "Sent file {:04} (0291) on link *NOTHERE to NJTEST(NOSUCHU9)",
                nothere.id
            ),
        ]
    );
    let notice = njordd::spool::describe(&receive(&mut a).await);
    assert_eq!(notice.name.as_deref(), Some("*NOTHERE"));

    // Commands (PEER's OP is the origin user of `far` and `nothere`).
    assert_eq!(a.command("PURGE").await, ["Invalid keyword ..."]);
    assert_eq!(
        a.command(&format!("PURGE {}", quiet.id)).await,
        [format!("File {:04} not found", quiet.id)]
    );
    // Another node's user may not touch it.
    b.replies.clear();
    b.send(&Nmr::command("OTHER", "OP", "NJTEST", &format!("PURGE {}", far.id)).unwrap())
        .await;
    assert_eq!(
        replies(&mut b, 1).await,
        [format!("File {:04} not found", far.id)]
    );

    // As RSCS: TRANSFER without TO is invalid before any lookup.
    b.replies.clear();
    b.send(&Nmr::command("OTHER", "OP", "NJTEST", &format!("TRANSFER {}", far.id)).unwrap())
        .await;
    assert_eq!(replies(&mut b, 1).await, ["Invalid keyword ..."]);

    // TRANSFER: sent on to BEHIND via OTHER, origin told where it went.
    let r = a
        .command(&format!("TRANSFER {} TO BEHIND BOB", far.id))
        .await;
    assert_eq!(r[0], "1 file(s) transferred on link *UNKNOWN");
    let r = replies(&mut a, 2).await;
    assert_eq!(
        r[1],
        format!(
            "Sent file {:04} (0291) on link OTHER to BEHIND(BOB)",
            far.id
        )
    );
    let got = receive(&mut b).await;
    let m = njordd::spool::describe(&got);
    assert_eq!((m.to_node.as_str(), m.to_user.as_str()), ("BEHIND", "BOB"));
    assert_eq!((m.from_node.as_str(), m.from_user.as_str()), ("PEER", "OP"));
    // As RSCS: the job header keeps the old destination; one more hop.
    let job = Job::from_records(&got).unwrap();
    let ji = JobInfo::of(&job.header);
    assert_eq!(ji.punch_node, "NOWHERE");
    let hops = job.header.general().uint(0x0E, 2);
    assert_eq!(hops, 1);
    wait_for("transferred file left the spool", || {
        held(&spool).len() == 2
    })
    .await;
    assert_eq!(
        a.command(&format!("TRANSFER {} TO BEHIND BOB", far.id))
            .await,
        [format!("File {:04} not found", far.id)]
    );

    // PURGE.
    assert_eq!(
        a.command(&format!("PURGE {}", nothere.id)).await,
        ["1 file(s) purged on link *NOTHERE"]
    );
    let left: Vec<u32> = held(&spool).iter().map(|m| m.id).collect();
    assert_eq!(left, [quiet.id]);

    // The receipt for a file from SYSTEM goes to the node, as RSCS sends
    // it for our notices (DEARN, 2026-12-02).
    let me = std::env::var("USER").unwrap_or_default().to_uppercase();
    if !me.is_empty() && me.len() <= 8 {
        a.replies.clear();
        send(&mut a, punch_file("PEER", "SYSTEM", "NJTEST", &me, &["n"])).await;
        let r = replies(&mut a, 1).await;
        assert!(
            r[0].starts_with(&format!(
                "File (0291) spooled to {me} -- origin PEER(SYSTEM) "
            )),
            "{r:?}"
        );
        assert_eq!(a.replies[0].out_userid(), None);
    }

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn held_files_expire() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-expire-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let sp = njordd::spool::Spool::new(&spool);
    let put = |held: Option<&str>, until: Option<&str>| {
        let mut m = sp
            .store("PEER", &punch_file("PEER", "OP", "NOWHERE", "BOB", &["x"]))
            .unwrap();
        m.held = held.map(String::from);
        m.held_until = until.map(String::from);
        sp.save_meta(&m).unwrap();
        m.id
    };
    let past = put(Some("*UNKNOWN"), Some("2026-01-01T00:00:00Z"));
    let future = put(Some("*UNKNOWN"), Some("2099-01-01T00:00:00Z"));
    let no_date = put(Some("*NOTHERE"), None);
    let not_held = put(None, Some("2026-01-01T00:00:00Z"));
    let port = free_port();
    let stop = start(port, &spool);
    // Checked at start.
    wait_for("expired file deleted", || {
        !held(&spool).iter().any(|m| m.id == past)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let left: Vec<u32> = held(&spool).iter().map(|m| m.id).collect();
    assert_eq!(left, [future, no_date, not_held]);
    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
