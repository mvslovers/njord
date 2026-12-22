//! Link control at runtime: stop, start and drain a link through the API;
//! a stopped link refuses incoming connections and stays stopped over a
//! reload.

mod common;
use common::{Peer, free_port};
use njord_proto::control::{self, ControlRecord, Kind};
use njordd::config::Config;
use njordd::session::{Action, CloseReason};
use njordd::status::{Mode, Registry};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

fn config(port: u16, socket: &Path, buffer: u32) -> Config {
    Config::parse(&format!(
        r#"
        [node]
        name = "NJTEST"
        listen = "127.0.0.1:{port}"

        [users]
        terminals = false

        [api]
        socket = "{}"
        mode = "0600"

        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1"]
        buffer = {buffer}
        stopped_nak_secs = 1
        "#,
        socket.display()
    ))
    .unwrap()
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < end, "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Read until njordd signs the peer off.
async fn signed_off(p: &mut Peer) {
    let end = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 4096];
    loop {
        assert!(Instant::now() < end, "no signoff");
        let n =
            match tokio::time::timeout(Duration::from_millis(200), p.stream.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => continue,
            };
        assert!(n > 0, "closed without signoff");
        for a in p.s.on_data(&buf[..n], std::time::Instant::now()) {
            match a {
                Action::Close(CloseReason::PeerSignoff) => return,
                Action::Close(r) => panic!("closed: {r}"),
                Action::Send(b) => p.stream.write_all(&b).await.unwrap(),
                Action::Event(e) => p.events.push(e),
            }
        }
    }
}

/// Send an OPEN for PEER and return the reply's kind and reason.
async fn open(port: u16) -> (Kind, u8) {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let rec = ControlRecord::new(
        Kind::Open,
        "PEER",
        Ipv4Addr::LOCALHOST,
        "NJTEST",
        Ipv4Addr::LOCALHOST,
        0,
    )
    .unwrap();
    s.write_all(&rec.encode()).await.unwrap();
    let mut buf = [0u8; control::LEN];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("no answer to OPEN")
        .unwrap();
    let r = ControlRecord::decode(&buf).unwrap();
    (r.kind().unwrap(), r.reason)
}

async fn control(client: &njord_client::Client, action: &'static str) -> serde_json::Value {
    let c = client.clone();
    tokio::task::spawn_blocking(move || c.link_control("peer", action))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_start_drain() {
    let dir = std::env::temp_dir().join(format!("njord-linkctl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let socket = dir.join("njord.sock");
    let port = free_port();
    let status = Registry::default();
    let (stop, stop_rx) = watch::channel(false);
    let (reload, reload_rx) = mpsc::channel(1);
    tokio::spawn(njordd::run_reloadable(
        config(port, &socket, 1012),
        status.clone(),
        stop_rx,
        reload_rx,
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let client = njord_client::Client::new(&socket);
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    wait_for("PEER up", || status.get("PEER").is_some_and(|s| s.up)).await;
    assert_eq!(status.mode("PEER"), Some(Mode::Active));

    // Stop: signoff, and a new OPEN gets NAK 04 (retry later).
    assert_eq!(control(&client, "stop").await["mode"], "stopped");
    signed_off(&mut p).await;
    wait_for("PEER down", || status.get("PEER").is_some_and(|s| !s.up)).await;
    // The NAK is held back (stopped_nak_secs) so a partner cannot loop.
    let t = Instant::now();
    assert_eq!(open(port).await, (Kind::Nak, control::reason::TEMPORARY));
    assert!(t.elapsed() >= Duration::from_millis(900), "NAK not delayed");
    // Held NAKs do not block the link: a second OPEN at the same time.
    let (a, b) = tokio::join!(open(port), open(port));
    assert_eq!(a, (Kind::Nak, control::reason::TEMPORARY));
    assert_eq!(b, (Kind::Nak, control::reason::TEMPORARY));
    let c = client.clone();
    let links = tokio::task::spawn_blocking(move || c.links())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(links[0]["mode"], "stopped");

    // A reload that restarts the link keeps it stopped.
    reload.send(config(port, &socket, 1000)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(status.mode("PEER"), Some(Mode::Stopped));
    assert_eq!(open(port).await, (Kind::Nak, control::reason::TEMPORARY));

    // Start: connections are taken again.
    assert_eq!(control(&client, "start").await["mode"], "active");
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    wait_for("PEER up again", || status.get("PEER").is_some_and(|s| s.up)).await;

    // Drain with nothing in flight: signoff at once, then stopped.
    assert_eq!(control(&client, "drain").await["mode"], "drain");
    signed_off(&mut p).await;
    wait_for("drained link stopped", || {
        status.mode("PEER") == Some(Mode::Stopped)
    })
    .await;

    // Unknown link and unknown action.
    let c = client.clone();
    let e = tokio::task::spawn_blocking(move || c.link_control("NOSUCH", "stop"))
        .await
        .unwrap();
    assert!(matches!(
        e,
        Err(njord_client::Error::Api { status: 404, .. })
    ));
    let c = client.clone();
    let e = tokio::task::spawn_blocking(move || c.link_control("PEER", "reset"))
        .await
        .unwrap();
    assert!(matches!(
        e,
        Err(njord_client::Error::Api { status: 404, .. })
    ));

    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn stopped_link_does_not_dial() {
    let partner = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = partner.local_addr().unwrap();
    let cfg = Config::parse(&format!(
        r#"
        [node]
        name = "NJTEST"

        [users]
        terminals = false

        [[link]]
        name = "OUT"
        connect = "{at}"
        retry_min_secs = 1
        retry_max_secs = 1
        "#
    ))
    .unwrap();
    let status = Registry::default();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(njordd::run(cfg, status.clone(), stop_rx));
    // Dials at start; the partner never answers the OPEN.
    let (first, _) = tokio::time::timeout(Duration::from_secs(5), partner.accept())
        .await
        .expect("no dial")
        .unwrap();
    assert!(status.set_mode("OUT", Mode::Stopped));
    // The attempt is dropped and no new one comes.
    let mut b = [0u8; 64];
    let mut first = first;
    loop {
        match tokio::time::timeout(Duration::from_secs(5), first.read(&mut b)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(_)) => continue,
            Err(_) => panic!("attempt not dropped"),
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(3), partner.accept())
            .await
            .is_err(),
        "stopped link dialled"
    );
    // Started again: it dials at once.
    assert!(status.set_mode("OUT", Mode::Active));
    tokio::time::timeout(Duration::from_secs(2), partner.accept())
        .await
        .expect("no dial after start")
        .unwrap();
    stop.send(true).unwrap();
}

/// Drain with a file coming in: it is finished and acknowledged, a second
/// offer gets B0, a queued file is not offered, then the link signs off.
#[tokio::test(flavor = "multi_thread")]
async fn drain_finishes_the_stream_in_flight() {
    use njord_proto::buffer::{NjeRecord, rcb};
    use njordd::session::Event;
    let dir = std::env::temp_dir().join(format!("njord-drain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spool = dir.join("spool");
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
        "#,
        spool.display()
    ))
    .unwrap();
    let status = Registry::default();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(njordd::run(cfg, status.clone(), stop_rx));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    wait_for("PEER up", || status.get("PEER").is_some_and(|s| s.up)).await;

    // The peer offers a file and gets A0.
    let a =
        p.s.send_records(
            vec![NjeRecord::control(rcb::REQUEST_INIT, 0x99)],
            std::time::Instant::now(),
        )
        .unwrap();
    p.apply(a).await;
    p.wait_event(|e| matches!(e, Event::StreamGranted(0x99)))
        .await;

    // Drain now; a file queued for PEER is not offered.
    assert!(status.set_mode("PEER", Mode::Drain));
    njordd::spool::Spool::outbox(&spool)
        .submit("PEER", |_| {
            common::punch_file("NJTEST", "OP", "PEER", "BOB", &["queued"])
        })
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A second offer is refused.
    let a =
        p.s.send_records(
            vec![NjeRecord::control(rcb::REQUEST_INIT, 0xA9)],
            std::time::Instant::now(),
        )
        .unwrap();
    p.apply(a).await;
    assert!(matches!(
        p.wait_event(|e| matches!(e, Event::StreamRefused { .. }))
            .await,
        Event::StreamRefused {
            stream_rcb: 0xA9,
            ..
        }
    ));

    // The file in flight is finished and acknowledged (C0).
    for r in common::punch_file("PEER", "OP", "NJTEST", "BOB", &["in", "flight"]) {
        let a =
            p.s.send_records(vec![r], std::time::Instant::now())
                .unwrap();
        p.apply(a).await;
    }
    let eof = NjeRecord {
        rcb: 0x99,
        srcb: 0x80,
        body: vec![0],
    };
    let a =
        p.s.send_records(vec![eof], std::time::Instant::now())
            .unwrap();
    p.apply(a).await;

    // C0, then signoff (often in one read); the link is stopped, the
    // queued file still queued.
    signed_off(&mut p).await;
    assert!(p.events.contains(&Event::StreamComplete(0x99)));
    wait_for("drained link stopped", || {
        status.mode("PEER") == Some(Mode::Stopped)
    })
    .await;
    assert!(
        !p.events
            .iter()
            .any(|e| matches!(e, Event::FileReceived { .. }))
    );
    assert_eq!(njordd::spool::Spool::outbox(&spool).list().len(), 1);
    assert_eq!(njordd::spool::Spool::new(&spool).list().len(), 1);
    stop.send(true).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A partner without the password is refused, and calls right after that
/// are held back, so a partner that redials at once does not loop.
#[tokio::test(flavor = "multi_thread")]
async fn refused_signon_holds_back_the_next_call() {
    let port = free_port();
    let cfg = Config::parse(&format!(
        r#"
        [node]
        name = "NJTEST"
        listen = "127.0.0.1:{port}"

        [users]
        terminals = false

        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1"]
        stopped_nak_secs = 1
        require_line_password = "SECRET"
        "#
    ))
    .unwrap();
    let status = Registry::default();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(njordd::run(cfg, status.clone(), stop_rx));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Peer::connect waits for the signon, which does not come.
    let p = tokio::spawn(Peer::connect(port, "PEER", "NJTEST"));
    wait_for("signon refused", || {
        status
            .get("PEER")
            .and_then(|s| s.last_down)
            .is_some_and(|d| d.contains("partner sent no line password"))
    })
    .await;
    p.abort();
    let t = Instant::now();
    assert_eq!(open(port).await, (Kind::Nak, control::reason::TEMPORARY));
    assert!(t.elapsed() >= Duration::from_millis(900), "NAK not delayed");
    // After that time a call is taken again.
    assert_eq!(open(port).await.0, Kind::Ack);
    stop.send(true).unwrap();
}
