//! End to end: API client → njordd (Unix socket) → TCPNJE → scripted
//! partner, and the partner's replies back as events.

mod common;
use common::{Peer, free_port};
use njord_proto::nmr::{Kind, Nmr};
use njordd::config::Config;
use njordd::status::Registry;
use std::time::Duration;
use tokio::sync::watch;

fn start(port: u16, socket: &std::path::Path) -> watch::Sender<bool> {
    let spool = socket.parent().unwrap().join("spool");
    let cfg = Config::parse(&format!(
        r#"
        [node]
        name = "NJTEST"
        listen = "127.0.0.1:{port}"
        spool_dir = "{}"

        [users]
        terminals = false

        [api]
        socket = "{}"
        mode = "0600"

        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1"]

        [[link]]
        name = "NOJOBS"
        allow_from = ["127.0.0.1"]
        jobs = false
        "#,
        spool.display(),
        socket.display()
    ))
    .unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(njordd::run(cfg, Registry::default(), rx));
    stop
}

/// The Unix login of the test process, as njordd will name the sender.
fn me() -> String {
    std::env::var("USER").unwrap_or_default().to_uppercase()
}

#[tokio::test(flavor = "multi_thread")]
async fn command_and_reply_through_the_api() {
    if me().is_empty() || me().len() > 8 {
        eprintln!("SKIPPED: login not usable as NJE user");
        return;
    }
    let dir = std::env::temp_dir().join(format!("njord-api-{}", std::process::id()));
    let socket = dir.join("njord.sock");
    let port = free_port();
    let stop = start(port, &socket);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client = njord_client::Client::new(&socket);
    let c = client.clone();
    let status = tokio::task::spawn_blocking(move || c.status())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status["node"], "NJTEST");
    assert_eq!(status["links_up"], 1);

    // Subscribe, then send a command through the API.
    let c = client.clone();
    let (events, id) = tokio::task::spawn_blocking(move || {
        let ev = c.events(Some(Duration::from_millis(200))).unwrap();
        let id = c.command("peer", "Q SYS").unwrap();
        (ev, id)
    })
    .await
    .unwrap();

    // The partner receives it as a command from our user ...
    for _ in 0..10 {
        if !p.replies.is_empty() {
            break;
        }
        p.pump(Duration::from_millis(200)).await;
    }
    let cmd = p.replies.pop().expect("command arrives at the partner");
    assert_eq!(cmd.kind(), Kind::Command);
    assert_eq!(cmd.text(), "Q SYS");
    assert_eq!(cmd.out_userid(), Some(me()));
    assert_eq!(cmd.from_node(), "NJTEST");

    // ... and answers with two lines to that user, plus an unrelated message.
    for line in ["PEER is fine", "1 link found"] {
        p.send(&Nmr::message("PEER", None, "NJTEST", Some(&me()), line).unwrap())
            .await;
    }
    p.send(&Nmr::message("PEER", Some("MAINT"), "NJTEST", Some("NOBODY"), "hello").unwrap())
        .await;

    let got = tokio::task::spawn_blocking(move || {
        let mut ev = events;
        let mut out = Vec::new();
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while out.len() < 3 && std::time::Instant::now() < end {
            match ev.next_event() {
                Ok(Some(v)) if v["type"] != "link.up" => out.push(v),
                _ => {}
            }
        }
        out
    })
    .await
    .unwrap();
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(got[0]["type"], "command.reply");
    assert_eq!(got[0]["request_id"], id);
    assert_eq!(got[0]["text"], "PEER is fine");
    assert_eq!(got[1]["text"], "1 link found");
    assert_eq!(got[2]["type"], "message.received");
    assert_eq!(got[2]["from_user"], "MAINT");
    assert_eq!(got[2]["to_user"], "NOBODY");

    // Collected replies are also available by id.
    let c = client.clone();
    let st = tokio::task::spawn_blocking(move || c.command_status(id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(st["replies"].as_array().unwrap().len(), 2);

    // A message to a user on the partner node.
    let c = client.clone();
    tokio::task::spawn_blocking(move || c.message("maint@peer", "hi there"))
        .await
        .unwrap()
        .unwrap();
    p.replies.clear();
    for _ in 0..10 {
        if !p.replies.is_empty() {
            break;
        }
        p.pump(Duration::from_millis(200)).await;
    }
    let m = p.replies.pop().expect("message arrives");
    assert_eq!(m.kind(), Kind::Message);
    assert_eq!(m.out_userid().as_deref(), Some("MAINT"));
    assert_eq!(m.msg_userid(), Some(me()));
    assert_eq!(m.text(), "hi there");

    // Messages to our user land in the inbox; to NOBODY (no such login) not.
    p.send(&Nmr::message("PEER", Some("MAINT"), "NJTEST", Some(&me()), "for you").unwrap())
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c = client.clone();
    let inbox = tokio::task::spawn_blocking(move || c.inbox(None))
        .await
        .unwrap()
        .unwrap();
    let texts: Vec<&str> = inbox
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["text"].as_str().unwrap())
        .collect();
    assert!(texts.contains(&"for you"), "{texts:?}");
    assert!(
        !texts.contains(&"hello"),
        "message to NOBODY must not be stored"
    );
    let c = client.clone();
    tokio::task::spawn_blocking(move || c.clear_inbox(None))
        .await
        .unwrap()
        .unwrap();
    let c = client.clone();
    let inbox = tokio::task::spawn_blocking(move || c.inbox(None))
        .await
        .unwrap()
        .unwrap();
    assert!(inbox.as_array().unwrap().is_empty());

    // Unknown destination: refused with 422.
    let c = client.clone();
    let e = tokio::task::spawn_blocking(move || c.message("x@nowhere", "x"))
        .await
        .unwrap();
    assert!(
        matches!(e, Err(njord_client::Error::Api { status: 422, .. })),
        "{e:?}"
    );

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn file_lands_in_spool() {
    if me().is_empty() || me().len() > 8 {
        eprintln!("SKIPPED: login not usable as NJE user");
        return;
    }
    let dir = std::env::temp_dir().join(format!("njord-apif-{}", std::process::id()));
    let socket = dir.join("njord.sock");
    let port = free_port();
    let stop = start(port, &socket);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    let client = njord_client::Client::new(&socket);
    let c = client.clone();
    let events =
        tokio::task::spawn_blocking(move || c.events(Some(Duration::from_millis(200))).unwrap())
            .await
            .unwrap();

    // A file for us: granted, stored, then C0.
    let me_ = me();
    let done = p
        .send_file(common::punch_file(
            "PEER",
            "MAINT",
            "NJTEST",
            &me_,
            &["hello", "world"],
        ))
        .await;
    assert!(
        matches!(done, njordd::session::Event::StreamComplete(0x99)),
        "{done:?}"
    );
    // The sender gets the RSCS-style receipt.
    for _ in 0..10 {
        if !p.replies.is_empty() {
            break;
        }
        p.pump(Duration::from_millis(200)).await;
    }
    let r = p.replies.pop().expect("file receipt");
    assert_eq!(r.out_userid().as_deref(), Some("MAINT"));
    assert!(
        r.text().starts_with(&format!(
            "File (0291) spooled to {} -- origin PEER(MAINT) ",
            me()
        )),
        "{}",
        r.text()
    );
    // One for another node: also acknowledged and held, not visible to us;
    // there is no route to it, so the sender is told as by RSCS.
    p.replies.clear();
    let done = p
        .send_file(common::punch_file(
            "PEER",
            "MAINT",
            "ELSEWHRE",
            "BOB",
            &["x"],
        ))
        .await;
    assert!(
        matches!(done, njordd::session::Event::StreamComplete(0x99)),
        "{done:?}"
    );

    for _ in 0..10 {
        if !p.replies.is_empty() {
            break;
        }
        p.pump(Duration::from_millis(200)).await;
    }
    let r = p.replies.pop().expect("unknown node notice");
    assert_eq!(r.out_userid().as_deref(), Some("MAINT"));
    let t = r.text();
    assert!(
        t.starts_with("Sent file ") && t.ends_with(" (0291) on link *UNKNOWN to ELSEWHRE(BOB)"),
        "{t}"
    );

    // One for a user this system does not have: held, and the sender is
    // told as by RSCS.
    p.replies.clear();
    let done = p
        .send_file(common::punch_file(
            "PEER",
            "MAINT",
            "NJTEST",
            "NOSUCHU9",
            &["x"],
        ))
        .await;
    assert!(
        matches!(done, njordd::session::Event::StreamComplete(0x99)),
        "{done:?}"
    );
    for _ in 0..10 {
        if p.replies.len() >= 2 {
            break;
        }
        p.pump(Duration::from_millis(200)).await;
    }
    // RSCS's two lines for *NOTHERE (DEARN, 2026-11-29).
    let t: Vec<String> = p.replies.iter().map(|r| r.text()).collect();
    assert!(
        p.replies
            .iter()
            .all(|r| r.out_userid().as_deref() == Some("MAINT"))
    );
    assert_eq!(
        t[0],
        "User NOSUCHU9 not in CP directory -- file (0291) enqueued on link *NOTHERE"
    );
    assert!(
        t[1].starts_with("Sent file ")
            && t[1].ends_with(" (0291) on link *NOTHERE to NJTEST(NOSUCHU9)"),
        "{t:?}"
    );

    let ev = tokio::task::spawn_blocking(move || {
        let mut ev = events;
        let end = std::time::Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        while std::time::Instant::now() < end {
            if let Ok(Some(v)) = ev.next_event() {
                if v["type"] == "file.received" {
                    got.push(v);
                }
            }
            if got.len() == 3 {
                break;
            }
        }
        got
    })
    .await
    .unwrap();
    // The test process is the daemon's own user, hence an operator: it
    // sees all events; the second has no local user.
    assert_eq!(ev.len(), 3, "{ev:?}");
    assert_eq!(ev[0]["to_user"], me());
    assert_eq!(ev[0]["name"], "HELLO");
    assert!(ev[1]["to_user"].is_null());

    let c = client.clone();
    let (mine, all, text) = tokio::task::spawn_blocking(move || {
        (
            c.spool(None).unwrap(),
            c.spool(Some("*")).unwrap(),
            c.spool_file(1, "text").unwrap(),
        )
    })
    .await
    .unwrap();
    let mine = mine["files"].as_array().unwrap().clone();
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(mine[0]["from_user"], "MAINT");
    assert_eq!(mine[0]["records"], 2);
    assert_eq!(all["files"].as_array().unwrap().len(), 3);
    assert_eq!(text["content"], "records");
    assert_eq!(text["lines"], serde_json::json!(["hello", "world"]));

    let c = client.clone();
    let left = tokio::task::spawn_blocking(move || {
        c.purge(1).unwrap();
        c.spool(None).unwrap()
    })
    .await
    .unwrap();
    assert!(left["files"].as_array().unwrap().is_empty());

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn file_goes_out() {
    if me().is_empty() || me().len() > 8 {
        eprintln!("SKIPPED: login not usable as NJE user");
        return;
    }
    let dir = std::env::temp_dir().join(format!("njord-apio-{}", std::process::id()));
    let socket = dir.join("njord.sock");
    let port = free_port();
    let stop = start(port, &socket);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let client = njord_client::Client::new(&socket);
    let c = client.clone();
    let events =
        tokio::task::spawn_blocking(move || c.events(Some(Duration::from_millis(200))).unwrap())
            .await
            .unwrap();

    // Unknown node and bad names are refused before anything is queued.
    let c = client.clone();
    let (bad_node, bad_name) = tokio::task::spawn_blocking(move || {
        (
            c.send_file("BOB@NOWHERE", "A", "B", &["x".to_string()], None)
                .unwrap_err()
                .to_string(),
            c.send_file("BOB@PEER", "TOO.LONG.NAME", "B", &["x".to_string()], None)
                .unwrap_err()
                .to_string(),
        )
    })
    .await
    .unwrap();
    assert!(
        bad_node.contains("Location NOWHERE is not defined"),
        "{bad_node}"
    );
    assert!(bad_name.contains("not a CMS file name"), "{bad_name}");

    // Over the limit for one request: a clear answer, not a broken pipe.
    let c = client.clone();
    let too_big = tokio::task::spawn_blocking(move || {
        let l = vec!["x".repeat(1000); 68_000];
        c.send_file("BOB@PEER", "A", "B", &l, None)
            .unwrap_err()
            .to_string()
    })
    .await
    .unwrap();
    assert!(too_big.contains("too big"), "{too_big}");

    // RECFM F: a line longer than LRECL refuses the file.
    let c = client.clone();
    let too_long = tokio::task::spawn_blocking(move || {
        let l = ["ok".to_string(), "x".repeat(81)];
        c.send_file_as("BOB@PEER", "A", "B", &l, None, Some(80))
            .unwrap_err()
            .to_string()
    })
    .await
    .unwrap();
    assert!(too_long.contains("line 2 has 81 characters"), "{too_long}");

    let lines: Vec<String> = (0..60)
        .map(|i| format!("line {i}"))
        .chain(["".to_string()])
        .collect();
    let c = client.clone();
    let l2 = lines.clone();
    let queued = tokio::task::spawn_blocking(move || {
        c.send_file(
            "bob@peer",
            "hello",
            "text",
            &l2,
            Some("2026-11-20T10:00:00Z"),
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(queued["link"], "PEER");
    let id = queued["id"].as_u64().unwrap() as u32;

    // The partner gets the request, grants, receives, stores and completes.
    let end = std::time::Instant::now() + Duration::from_secs(5);
    let records = loop {
        assert!(std::time::Instant::now() < end, "no file offered");
        p.pump(Duration::from_millis(200)).await;
        if let Some(i) = p
            .events
            .iter()
            .position(|e| matches!(e, njordd::session::Event::FileReceived { .. }))
        {
            let njordd::session::Event::FileReceived { records, .. } = p.events.remove(i) else {
                unreachable!()
            };
            break records;
        }
    };
    let job = njord_proto::job::Job::from_records(&records).unwrap();
    let ji = job.info();
    assert_eq!(ji.job_id, id);
    assert_eq!(
        (ji.origin_node.as_str(), ji.origin_user.as_str()),
        ("NJTEST", me().as_str())
    );
    let cards: Vec<Vec<u8>> = job.datasets[0]
        .records
        .iter()
        .map(|r| r.data.clone())
        .collect();
    let u = njord_proto::netdata::unpack(&cards).unwrap();
    assert_eq!(u.dsname(), ["A", "HELLO", "TEXT"]);
    let got: Vec<String> = u
        .records
        .iter()
        .map(|r| njord_proto::ebcdic::decode(r).trim_end().to_string())
        .collect();
    assert_eq!(got, lines);
    let r1 = u.header().unwrap();
    assert_eq!(
        r1.first_text(njord_proto::netdata::key::TO_USER).unwrap(),
        "BOB"
    );

    // Not yet completed: still queued.
    let c = client.clone();
    let ob = tokio::task::spawn_blocking(move || c.outbox().unwrap())
        .await
        .unwrap();
    assert_eq!(ob["files"].as_array().unwrap().len(), 1, "{ob}");

    let a = p.s.file_stored(0x99, true, std::time::Instant::now());
    p.apply(a).await;
    let ev = tokio::task::spawn_blocking(move || {
        let mut ev = events;
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end {
            if let Ok(Some(v)) = ev.next_event() {
                if v["type"] == "file.sent" {
                    return Some(v);
                }
            }
        }
        None
    })
    .await
    .unwrap()
    .expect("file.sent event");
    assert_eq!(ev["id"], id);
    assert_eq!(ev["to_user"], "BOB");
    let c = client.clone();
    let ob = tokio::task::spawn_blocking(move || c.outbox().unwrap())
        .await
        .unwrap();
    assert!(ob["files"].as_array().unwrap().is_empty(), "{ob}");

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn file_to_a_local_user() {
    if me().is_empty() || me().len() > 8 {
        eprintln!("SKIPPED: login not usable as NJE user");
        return;
    }
    let dir = std::env::temp_dir().join(format!("njord-apil-{}", std::process::id()));
    let socket = dir.join("njord.sock");
    let port = free_port();
    let stop = start(port, &socket);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let client = njord_client::Client::new(&socket);
    let c = client.clone();
    let events =
        tokio::task::spawn_blocking(move || c.events(Some(Duration::from_millis(200))).unwrap())
            .await
            .unwrap();

    // No link is needed. A user this system does not have is refused
    // right away; nothing is spooled.
    let c = client.clone();
    let to = format!("{}@njtest", me());
    let (unknown, sent) = tokio::task::spawn_blocking(move || {
        (
            c.send_file("NOSUCHU9@NJTEST", "A", "B", &["x".to_string()], None)
                .unwrap_err()
                .to_string(),
            c.send_file(&to, "hello", "text", &["one".into(), "two".into()], None)
                .unwrap(),
        )
    })
    .await
    .unwrap();
    assert!(unknown.contains("no local user NOSUCHU9"), "{unknown}");
    assert_eq!(sent["local"], true, "{sent}");
    let id = sent["id"].as_u64().unwrap() as u32;

    let ev = tokio::task::spawn_blocking(move || {
        let mut ev = events;
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end {
            if let Ok(Some(v)) = ev.next_event() {
                if v["type"] == "file.received" {
                    return Some(v);
                }
            }
        }
        None
    })
    .await
    .unwrap()
    .expect("file.received");
    assert_eq!(ev["id"], id);
    assert_eq!(ev["to_user"], me());
    assert_eq!(ev["from_node"], "NJTEST");
    assert_eq!(ev["link"], "NJTEST");

    let c = client.clone();
    let (mine, text, outbox, inbox) = tokio::task::spawn_blocking(move || {
        (
            c.spool(None).unwrap(),
            c.spool_file(id, "text").unwrap(),
            c.outbox().unwrap(),
            c.inbox(None).unwrap(),
        )
    })
    .await
    .unwrap();
    let mine = mine["files"].as_array().unwrap().clone();
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(mine[0]["from_user"], me());
    assert_eq!(mine[0]["name"], "HELLO");
    assert_eq!(text["content"], "netdata");
    assert_eq!(text["lines"], serde_json::json!(["one", "two"]));
    assert!(outbox["files"].as_array().unwrap().is_empty(), "{outbox}");
    // The sender is told, as by a remote node, from the node itself.
    let notice = inbox.as_array().unwrap().last().expect("notice").clone();
    assert!(notice["from_user"].is_null(), "{notice}");
    assert!(
        notice["text"].as_str().unwrap().starts_with(&format!(
            "File ({id:04}) spooled to {} -- origin NJTEST({}) ",
            me(),
            me()
        )),
        "{notice}"
    );

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A command to our own node is answered here: replies come as
/// `command.reply` events, nothing goes out on a link.
#[tokio::test(flavor = "multi_thread")]
async fn command_to_own_node_answered_here() {
    if me().is_empty() || me().len() > 8 {
        eprintln!("SKIPPED: login not usable as NJE user");
        return;
    }
    let dir = std::env::temp_dir().join(format!("njord-api-own-{}", std::process::id()));
    let socket = dir.join("njord.sock");
    let port = free_port();
    let stop = start(port, &socket);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client = njord_client::Client::new(&socket);
    let c = client.clone();
    let (events, id) = tokio::task::spawn_blocking(move || {
        let ev = c.events(Some(Duration::from_millis(200))).unwrap();
        let id = c.command("njtest", "q sys").unwrap();
        (ev, id)
    })
    .await
    .unwrap();

    let got = tokio::task::spawn_blocking(move || {
        let mut ev = events;
        let mut out = Vec::new();
        let end = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < end {
            match ev.next_event() {
                Ok(Some(v)) if v["type"] == "command.reply" => out.push(v),
                _ => {}
            }
        }
        out
    })
    .await
    .unwrap();
    assert!(!got.is_empty(), "no replies");
    for v in &got {
        assert_eq!(v["request_id"], id);
        assert_eq!(v["from_node"], "NJTEST");
        assert_eq!(v["user"], me());
        assert_eq!(v["ambiguous"], false);
    }
    assert!(
        got.iter()
            .any(|v| v["text"].as_str().unwrap().contains("PEER")),
        "Q SYS should list the link: {got:?}"
    );

    let c = client.clone();
    let st = tokio::task::spawn_blocking(move || c.command_status(id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(st["replies"].as_array().unwrap().len(), got.len());

    // Nothing went out to the partner.
    p.pump(Duration::from_millis(300)).await;
    assert!(p.replies.is_empty(), "{:?}", p.replies.len());

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// `njord submit`: a job goes out on a SYSIN stream, naming the local user;
/// what cannot be a job, or cannot go there, is refused at once.
#[tokio::test(flavor = "multi_thread")]
async fn job_goes_out() {
    if me().is_empty() || me().len() > 8 {
        eprintln!("SKIPPED: login not usable as NJE user");
        return;
    }
    let dir = std::env::temp_dir().join(format!("njord-apij-{}", std::process::id()));
    let socket = dir.join("njord.sock");
    let port = free_port();
    let stop = start(port, &socket);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let client = njord_client::Client::new(&socket);
    let submit = |node: &'static str, lines: &[&str]| {
        let c = client.clone();
        let lines: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        tokio::task::spawn_blocking(move || c.submit(node, &lines))
    };
    let deck = ["//TESTA JOB (1),CLASS=A   ", "//S EXEC PGM=IEFBR14", ""];
    let long = "x".repeat(81);
    for (node, lines, status) in [
        ("PEER", &[][..], 400),
        ("PEER", &["", "  "][..], 400),
        ("PEER", &["//A JOB", long.as_str()][..], 400),
        ("PEER", &["//A JOB", "\tEXEC"][..], 400),
        ("PEER", &["//A JOB", "// €"][..], 400),
        ("TOOLONGNAME", &deck[..], 400),
        ("NOWHERE", &deck[..], 422),
        ("NJTEST", &deck[..], 422),
        ("NOJOBS", &deck[..], 422),
    ] {
        let r = submit(node, lines).await.unwrap();
        assert!(
            matches!(&r, Err(njord_client::Error::Api { status: s, .. }) if *s == status),
            "{node} {lines:?}: {r:?}"
        );
    }

    let v = submit("peer", &deck).await.unwrap().unwrap();
    assert_eq!(
        (&v["link"], &v["job_name"]),
        (&"PEER".into(), &"TESTA".into())
    );
    let id = v["id"].as_u64().unwrap() as u32;
    let c = client.clone();
    let q = tokio::task::spawn_blocking(move || c.outbox().unwrap())
        .await
        .unwrap();
    assert_eq!(q["files"][0]["device"], "job");
    assert_eq!(q["files"][0]["to_node"], "PEER");

    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    let e = p
        .wait_event(|e| matches!(e, njordd::session::Event::FileReceived { .. }))
        .await;
    let njordd::session::Event::FileReceived {
        stream_rcb,
        records,
    } = e
    else {
        unreachable!()
    };
    assert_eq!(stream_rcb, 0x98);
    let job = njord_proto::job::Job::from_records(&records).unwrap();
    let ji = job.info();
    let us = ("NJTEST".to_string(), me());
    assert_eq!((ji.job_id, ji.job_name.as_str()), (id, "TESTA"));
    assert_eq!((ji.exec_node.as_str(), ji.exec_user.as_str()), ("PEER", ""));
    assert_eq!((ji.origin_node, ji.origin_user), us);
    assert_eq!((ji.print_node, ji.print_user), us);
    assert_eq!((ji.punch_node, ji.punch_user), us);
    let cards: Vec<String> = job
        .cards
        .iter()
        .map(|c| {
            assert_eq!(c.data.len(), 80);
            njord_proto::ebcdic::decode(&c.data).trim_end().to_string()
        })
        .collect();
    assert_eq!(cards, deck.map(str::trim_end));

    stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}
