//! Gate before the first live connect: two njordd instances over real TCP
//! on localhost. One side dials, then the other, then both (collision,
//! NAK 03 path); orderly signoff; a killed peer and its return.

use njordd::config::Config;
use njordd::status::Registry;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(me: &str, peer: &str, listen: u16, dial: Option<u16>) -> Config {
    let connect = dial
        .map(|p| format!("connect = \"127.0.0.1:{p}\"\n"))
        .unwrap_or_default();
    Config::parse(&format!(
        r#"
        [node]
        name = "{me}"
        listen = "127.0.0.1:{listen}"

        [users]
        terminals = false

        [[link]]
        name = "{peer}"
        {connect}
        allow_from = ["127.0.0.1"]
        retry_min_secs = 1
        retry_max_secs = 2
        handshake_timeout_secs = 5
        "#
    ))
    .unwrap()
}

struct Node {
    status: Registry,
    stop: watch::Sender<bool>,
    task: JoinHandle<std::io::Result<()>>,
}

fn start(cfg: Config) -> Node {
    let status = Registry::default();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(njordd::run(cfg, status.clone(), rx));
    Node { status, stop, task }
}

/// A daemon on its own runtime and thread, so that it can be killed the
/// hard way: dropping the runtime drops every task and socket at once,
/// like a crashed process.
struct Killable {
    kill: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Killable {
    fn start(cfg: Config) -> Self {
        let (kill, rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let (_stop, stop_rx) = watch::channel(false);
            rt.spawn(njordd::run(cfg, Registry::default(), stop_rx));
            let _ = rx.recv();
            rt.shutdown_background();
        });
        Killable { kill, thread }
    }

    fn kill(self) {
        let _ = self.kill.send(());
        self.thread.join().unwrap();
    }
}

async fn wait_for(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < end,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn up(n: &Node, link: &str) -> bool {
    n.status.get(link).is_some_and(|s| s.up)
}

fn ups(n: &Node, link: &str) -> u64 {
    n.status.get(link).map_or(0, |s| s.ups)
}

async fn stop(n: Node) {
    n.stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), n.task)
        .await
        .expect("daemon did not stop")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dials_b_then_signoff() {
    let (pa, pb) = (free_port(), free_port());
    let a = start(config("DRNMIG9A", "DRNMIG9B", pa, Some(pb)));
    let b = start(config("DRNMIG9B", "DRNMIG9A", pb, None));
    wait_for("link up", 10, || up(&a, "DRNMIG9B") && up(&b, "DRNMIG9A")).await;
    stop(a).await;
    wait_for("peer signoff seen", 5, || !up(&b, "DRNMIG9A")).await;
    let reason = b.status.get("DRNMIG9A").unwrap().last_down.unwrap();
    assert_eq!(reason, "peer signed off");
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn b_dials_a() {
    let (pa, pb) = (free_port(), free_port());
    let a = start(config("DRNMIG9A", "DRNMIG9B", pa, None));
    let b = start(config("DRNMIG9B", "DRNMIG9A", pb, Some(pa)));
    wait_for("link up", 10, || up(&a, "DRNMIG9B") && up(&b, "DRNMIG9A")).await;
    stop(b).await;
    stop(a).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn both_dial() {
    let (pa, pb) = (free_port(), free_port());
    let a = start(config("DRNMIG9A", "DRNMIG9B", pa, Some(pb)));
    let b = start(config("DRNMIG9B", "DRNMIG9A", pb, Some(pa)));
    wait_for("link up", 20, || up(&a, "DRNMIG9B") && up(&b, "DRNMIG9A")).await;
    // Stays up: no further connection replaces it for a few seconds.
    let (ua, ub) = (ups(&a, "DRNMIG9B"), ups(&b, "DRNMIG9A"));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(up(&a, "DRNMIG9B") && up(&b, "DRNMIG9A"));
    assert_eq!(
        (ups(&a, "DRNMIG9B"), ups(&b, "DRNMIG9A")),
        (ua, ub),
        "link flapped"
    );
    stop(a).await;
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn killed_peer_and_return() {
    let (pa, pb) = (free_port(), free_port());
    let a = start(config("DRNMIG9A", "DRNMIG9B", pa, Some(pb)));
    let b = Killable::start(config("DRNMIG9B", "DRNMIG9A", pb, None));
    wait_for("link up", 10, || up(&a, "DRNMIG9B")).await;
    // Kill B without signoff: its sockets close abruptly.
    b.kill();
    wait_for("down after kill", 10, || !up(&a, "DRNMIG9B")).await;
    let reason = a.status.get("DRNMIG9B").unwrap().last_down.unwrap();
    assert!(
        reason.contains("closed") || reason.contains("I/O"),
        "unexpected reason: {reason}"
    );
    // B comes back; A redials.
    let b = start(config("DRNMIG9B", "DRNMIG9A", pb, None));
    wait_for("link up again", 15, || {
        up(&a, "DRNMIG9B") && up(&b, "DRNMIG9A")
    })
    .await;
    assert_eq!(ups(&a, "DRNMIG9B"), 2);
    stop(a).await;
    stop(b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_node_is_refused() {
    let (pa, pb) = (free_port(), free_port());
    let a = start(config("DRNMIG9A", "DRNMIG9B", pa, None));
    // C claims to be DRNMIG9C, which A does not know.
    let c = start(config("DRNMIG9C", "DRNMIG9A", pb, Some(pa)));
    wait_for("refusal", 10, || {
        c.status
            .get("DRNMIG9A")
            .and_then(|s| s.last_down)
            .is_some_and(|r| r.contains("NAK reason X'01'"))
    })
    .await;
    assert!(!up(&a, "DRNMIG9B"));
    stop(a).await;
    stop(c).await;
}
