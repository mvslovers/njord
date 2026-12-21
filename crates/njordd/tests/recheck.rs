//! Held files for other nodes are looked at again at start and after a
//! reload: forwarded once a route exists, held quietly otherwise.

mod common;
use common::{Peer, free_port, punch_file};
use njordd::config::Config;
use njordd::session::Event;
use njordd::spool::{FileMeta, Spool};
use njordd::status::Registry;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

fn config(port: u16, spool: &Path, routes: &str) -> Config {
    Config::parse(&format!(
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
        {routes}
        "#,
        spool.display()
    ))
    .unwrap()
}

fn files(spool: &Path) -> Vec<FileMeta> {
    Spool::new(spool).list()
}

/// Files queued for sending, all links.
fn queued(spool: &Path) -> Vec<FileMeta> {
    Spool::outbox(spool).list()
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(std::time::Instant::now() < end, "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn held_files_go_out_when_a_route_appears() {
    let dir: PathBuf = std::env::temp_dir().join(format!("njord-recheck-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let port = free_port();
    let (stop, stop_rx) = watch::channel(false);
    let (reload, reload_rx) = mpsc::channel(1);
    tokio::spawn(njordd::run_reloadable(
        config(port, &spool, ""),
        Registry::default(),
        stop_rx,
        reload_rx,
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;

    // No route to BEHIND: held on *UNKNOWN, the origin gets one notice.
    let file = punch_file("PEER", "OP", "BEHIND", "BOB", &["one"]);
    assert!(matches!(
        a.send_file(file).await,
        Event::StreamComplete(0x99)
    ));
    wait_for("file held", || {
        files(&spool).first().is_some_and(|m| m.held.is_some())
    })
    .await;
    assert_eq!(files(&spool)[0].held.as_deref(), Some("*UNKNOWN"));
    wait_for("notice queued", || queued(&spool).len() == 1).await;

    // A reload without a route for it: still held, no second notice.
    reload
        .send(config(port, &spool, r#"ELSEWHRE = "OTHER""#))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(files(&spool).len(), 1);
    assert_eq!(queued(&spool).len(), 1);

    // The route appears: the file goes out on OTHER, no second notice.
    reload
        .send(config(port, &spool, r#"BEHIND = "OTHER""#))
        .await
        .unwrap();
    wait_for("held file forwarded", || files(&spool).is_empty()).await;
    let q = queued(&spool);
    assert_eq!(q.len(), 2, "{q:?}");
    let fwd = q.iter().find(|m| m.to_node == "BEHIND").unwrap();
    assert_eq!(fwd.link, "OTHER");
    assert_eq!(q.iter().filter(|m| m.from_user == "SYSTEM").count(), 1);

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn held_files_are_rechecked_at_start() {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("njord-recheck-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
    let sp = Spool::new(&spool);
    let put = |to: &str, held: Option<&str>| {
        let mut m = sp
            .store("PEER", &punch_file("PEER", "OP", to, "BOB", &["x"]))
            .unwrap();
        m.held = held.map(String::from);
        sp.save_meta(&m).unwrap();
        m.id
    };
    let unknown = put("BEHIND", Some("*UNKNOWN"));
    let unmarked = put("BEHIND", None);
    let nothere = put("NJTEST", Some("*NOTHERE"));
    let loops = put("NOWHERE", None);
    let port = free_port();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(njordd::run(
        config(port, &spool, "BEHIND = \"OTHER\"\ndefault = \"PEER\""),
        Registry::default(),
        stop_rx,
    ));
    wait_for("held files for BEHIND forwarded", || {
        !files(&spool)
            .iter()
            .any(|m| m.id == unknown || m.id == unmarked)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // *NOTHERE stays; the file whose route leads back where it came from
    // stays too.
    let left: Vec<u32> = files(&spool).iter().map(|m| m.id).collect();
    assert_eq!(left, [nothere, loops]);
    let q = queued(&spool);
    assert_eq!(q.len(), 2, "{q:?}");
    assert!(q.iter().all(|m| m.link == "OTHER" && m.to_node == "BEHIND"));
    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
