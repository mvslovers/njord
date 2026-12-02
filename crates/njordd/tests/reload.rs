//! Config reload (SIGHUP): links come and go, unchanged links stay up,
//! routes and own commands change at once, [node] stays.

mod common;
use common::{Peer, free_port};
use njordd::config::Config;
use njordd::status::Registry;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

fn config(port: u16, rest: &str) -> Config {
    Config::parse(&format!(
        r#"
        [node]
        name = "NJTEST"
        listen = "127.0.0.1:{port}"

        [users]
        terminals = false
        {rest}
        "#
    ))
    .unwrap()
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(std::time::Instant::now() < end, "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_changes_links_routes_and_commands() {
    let port = free_port();
    let status = Registry::default();
    let (stop, stop_rx) = watch::channel(false);
    let (reload, reload_rx) = mpsc::channel(1);
    let first = config(
        port,
        r#"
        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1"]

        [[link]]
        name = "OTHER"
        allow_from = ["127.0.0.1"]

        [routes]
        default = "PEER"
        "#,
    );
    tokio::spawn(njordd::run_reloadable(
        first,
        status.clone(),
        stop_rx,
        reload_rx,
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut p = Peer::connect(port, "PEER", "NJTEST").await;
    assert_eq!(p.command("Q LINKS").await.last().unwrap(), "2 links found");
    let _o = Peer::connect(port, "OTHER", "NJTEST").await;
    wait_for("OTHER up", || status.get("OTHER").is_some_and(|s| s.up)).await;

    // OTHER goes, THIRD comes, PEER only gets another allow_from (it stays
    // up), a route and an own command are added. A new listen address
    // needs a restart: the old one stays.
    let other_port = free_port();
    let second = config(
        other_port,
        r#"
        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1", "192.0.2.1"]

        [[link]]
        name = "THIRD"
        allow_from = ["127.0.0.1"]

        [routes]
        default = "PEER"
        BEYOND = "THIRD"

        [[command]]
        pattern = "Q WEATHER *"
        text = ["Sunny"]
        "#,
    );
    reload.send(second).await.unwrap();
    // OTHER is signed off and forgotten.
    wait_for("OTHER forgotten", || status.get("OTHER").is_none()).await;

    // Unchanged link: still the first signon, the session still works.
    let r = p.command("Q LINKS").await;
    assert_eq!(r.last().unwrap(), "2 links found", "{r:?}");
    assert!(r.iter().any(|l| l.starts_with("THIRD ")), "{r:?}");
    assert!(!r.iter().any(|l| l.starts_with("OTHER ")), "{r:?}");
    assert_eq!(status.get("PEER").unwrap().ups, 1);
    assert_eq!(p.command("Q WEATHER BERLIN").await, ["Sunny"]);

    // The listener knows THIRD now, on the old port.
    let _t = Peer::connect(port, "THIRD", "NJTEST").await;
    wait_for("THIRD up", || status.get("THIRD").is_some_and(|s| s.up)).await;
    assert!(std::net::TcpStream::connect(("127.0.0.1", other_port)).is_err());

    // A changed link (buffer) signs off and starts again; PEER stays.
    let third = config(
        port,
        r#"
        [[link]]
        name = "PEER"
        allow_from = ["127.0.0.1", "192.0.2.1"]

        [[link]]
        name = "THIRD"
        allow_from = ["127.0.0.1"]
        buffer = 800
        "#,
    );
    reload.send(third).await.unwrap();
    wait_for("THIRD restarted", || {
        status.get("THIRD").is_some_and(|s| !s.up)
    })
    .await;
    let _t = Peer::connect(port, "THIRD", "NJTEST").await;
    wait_for("THIRD up again", || {
        status.get("THIRD").is_some_and(|s| s.up && s.ups == 2)
    })
    .await;
    assert_eq!(status.get("PEER").unwrap().ups, 1);
    // The route to BEYOND is gone with the reload.
    assert_eq!(
        p.command("Q BEYOND").await,
        ["Location BEYOND is not defined"]
    );

    stop.send(true).unwrap();
}
