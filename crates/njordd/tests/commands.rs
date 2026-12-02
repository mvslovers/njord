//! End to end over TCP: a scripted partner node signs on to a real njordd
//! and sends commands; the replies must come back as message NMRs.

mod common;
use common::{Peer, free_port};
use njord_proto::nmr::Nmr;
use njordd::config::Config;
use njordd::status::Registry;
use std::time::{Duration, Instant};
use tokio::sync::watch;

fn start(port: u16, extra: &str) -> watch::Sender<bool> {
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

        [[link]]
        name = "OTHER"

        [routes]
        default = "PEER"
        {extra}
        "#
    ))
    .unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(njordd::run(cfg, Registry::default(), rx));
    stop
}

#[tokio::test(flavor = "multi_thread")]
async fn default_commands_over_tcp() {
    let port = free_port();
    let stop = start(port, "");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;

    let r = p.command("Q SYS").await;
    assert!(
        r[0].starts_with("NJORD ")
            && r[0].contains("node NJTEST")
            && r[0].ends_with("1 of 2 links active"),
        "{r:?}"
    );
    assert_eq!(
        r[3],
        "PEER     connect    TCPNJE   0000 ...      ...      priority"
    );
    assert_eq!(
        r[4],
        "OTHER    active     TCPNJE   0000 ...      ...      priority"
    );
    assert_eq!(r.last().unwrap(), "2 links found");
    // Replies go to the user who sent the command.
    assert_eq!(p.replies[0].out_userid().as_deref(), Some("OP"));
    assert_eq!(p.replies[0].to_node(), "PEER");

    assert_eq!(
        p.command("Q OTHER").await[2],
        "OTHER    active     TCPNJE   0000 no   none  no"
    );
    assert_eq!(
        p.command("q elsewher").await,
        ["Location ELSEWHER is not defined"]
    );
    assert_eq!(p.command("CPQ XYZ").await, ["Invalid command CPQ"]);
    assert_eq!(
        p.command("D ROUTES").await[0],
        "NJE020I  Routes status for node NJTEST"
    );
    stop.send(true).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_and_own_text_command() {
    let port = free_port();
    let stop = start(
        port,
        r#"
        [[command]]
        pattern = "Q WEATHER *"
        text = ["Sunny"]
        "#,
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    assert_eq!(p.command("Q WEATHER BERLIN").await, ["Sunny"]);
    // Burst of 5 per origin: the first used one; 4 more pass, then drops.
    p.replies.clear();
    for _ in 0..10 {
        let n = Nmr::command("PEER", "OP", "NJTEST", "Q WEATHER").unwrap();
        let a = p.s.send_nmr(&n, Instant::now()).unwrap();
        p.apply(a).await;
    }
    for _ in 0..4 {
        p.pump(Duration::from_millis(300)).await;
    }
    assert!(
        (4..=5).contains(&p.replies.len()),
        "got {} replies",
        p.replies.len()
    );
    stop.send(true).unwrap();
}

/// Collect NMRs at `p` until `ms` of silence.
async fn settle(p: &mut Peer, ms: u64) {
    let mut last = p.replies.len();
    loop {
        p.pump(Duration::from_millis(ms)).await;
        if p.replies.len() == last {
            return;
        }
        last = p.replies.len();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nmrs_for_other_nodes_are_forwarded() {
    let port = free_port();
    let stop = start(port, "BEHIND = \"OTHER\"");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut a = Peer::connect(port, "PEER", "NJTEST").await;

    // OTHER is not connected yet: dropped, and nobody is told.
    a.send(&Nmr::command("PEER", "RX", "OTHER", "Q SYS").unwrap())
        .await;
    settle(&mut a, 300).await;
    assert!(a.replies.is_empty(), "{:?}", a.replies);

    let mut b = Peer::connect(port, "OTHER", "NJTEST").await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A command for OTHER and one for a node routed via OTHER arrive
    // unchanged; the reply finds its way back.
    for to in ["OTHER", "BEHIND"] {
        let cmd = Nmr::command("PEER", "RX", to, "Q SYS").unwrap();
        a.send(&cmd).await;
        settle(&mut b, 300).await;
        let got = b.replies.pop().expect("forwarded command");
        assert_eq!(got.encode(), cmd.encode(), "to {to}");
        let reply = Nmr::message(to, None, "PEER", Some("RX"), "reply line").unwrap();
        b.send(&reply).await;
        settle(&mut a, 300).await;
        let back = a.replies.pop().expect("forwarded reply");
        assert_eq!(back.encode(), reply.encode());
    }

    // Unknown node: the default route points back at PEER, so it is not
    // sent back; the command's user is told, a message gets no answer.
    a.replies.clear();
    a.send(&Nmr::command("PEER", "RX", "NOWHERE", "Q SYS").unwrap())
        .await;
    settle(&mut a, 300).await;
    let t: Vec<_> = a
        .replies
        .iter()
        .map(|n| (n.out_userid(), n.text()))
        .collect();
    assert_eq!(
        t,
        [(
            Some("RX".to_string()),
            "Location NOWHERE is not defined".to_string()
        )]
    );
    a.replies.clear();
    a.send(&Nmr::message("PEER", Some("RX"), "NOWHERE", Some("BOB"), "hi").unwrap())
        .await;
    settle(&mut a, 300).await;
    assert!(a.replies.is_empty(), "{:?}", a.replies);

    // A route back where it came from (BEHIND via OTHER, sent by OTHER)
    // is a loop: dropped, and no false "not defined".
    b.replies.clear();
    b.send(&Nmr::command("OTHER", "RX", "BEHIND", "Q SYS").unwrap())
        .await;
    settle(&mut b, 300).await;
    assert!(b.replies.is_empty(), "{:?}", b.replies);

    // The same command again within 5 s is a loop: dropped.
    b.replies.clear();
    a.send(&Nmr::command("PEER", "RX", "OTHER", "Q SYS").unwrap())
        .await;
    settle(&mut b, 300).await;
    assert!(b.replies.is_empty(), "{:?}", b.replies);

    // A long reply in one burst arrives whole and in order, identical
    // lines included (up to 200 of them).
    a.replies.clear();
    for i in 0..300 {
        let t = if i < 150 {
            "same line".to_string()
        } else {
            format!("line {i}")
        };
        let m = Nmr::message("OTHER", None, "PEER", Some("RX"), &t).unwrap();
        let act = b.s.send_nmr(&m, Instant::now()).unwrap();
        b.apply(act).await;
    }
    let end = Instant::now() + Duration::from_secs(10);
    while a.replies.len() < 300 && Instant::now() < end {
        a.pump(Duration::from_millis(200)).await;
        b.pump(Duration::from_millis(1)).await;
    }
    let got: Vec<String> = a.replies.iter().map(|n| n.text()).collect();
    let want: Vec<String> = (0..300)
        .map(|i| {
            if i < 150 {
                "same line".to_string()
            } else {
                format!("line {i}")
            }
        })
        .collect();
    assert_eq!(got, want);

    // More than 200 identical messages within 2 s are a loop.
    a.replies.clear();
    for _ in 0..250 {
        let m = Nmr::message("OTHER", None, "PEER", Some("RX"), "round and round").unwrap();
        let act = b.s.send_nmr(&m, Instant::now()).unwrap();
        b.apply(act).await;
    }
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        a.pump(Duration::from_millis(200)).await;
        b.pump(Duration::from_millis(1)).await;
    }
    assert_eq!(a.replies.len(), 200);

    // Our own NMR coming back in is dropped.
    b.replies.clear();
    a.send(&Nmr::message("NJTEST", None, "OTHER", Some("BOB"), "loop").unwrap())
        .await;
    settle(&mut b, 300).await;
    assert!(b.replies.is_empty(), "{:?}", b.replies);

    // Commands for us are still answered by us.
    let r = a.command("Q SYS").await;
    assert!(r[0].ends_with("2 of 2 links active"), "{r:?}");

    stop.send(true).unwrap();
}
