//! njordd: the njord NJE daemon. Holds TCPNJE links (connect, signon,
//! stay up, reconnect, sign off), answers commands addressed to the node
//! (`internal/12-commands.md`), delivers messages to local users' inboxes, stores inbound files in the
//! spool (acknowledged only once on disk).
//! Forwards NMRs and files for other nodes. SIGHUP reloads the config
//! (`reload` below).

pub mod api;
pub mod commands;
pub mod config;
pub mod events;
pub mod inbox;
pub mod link;
pub mod listener;
pub mod router;
pub mod session;
pub mod spool;
pub mod status;
pub mod trace;
pub mod tty;

use config::{Config, Link, Users};
use njord_proto::nmr::Nmr;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Run the daemon until `stop` turns true. Order on stop: the listener
/// closes first, then every link signs off and closes.
pub async fn run(
    cfg: Config,
    status: status::Registry,
    stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let (_reload_tx, reload) = mpsc::channel(1);
    run_reloadable(cfg, status, stop, reload).await
}

/// A running link task and what leads to it.
struct LinkTask {
    cfg: Link,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    route: listener::Route,
    out_tx: mpsc::Sender<Nmr>,
    kick_tx: mpsc::Sender<()>,
}

fn spawn_link(
    node: &Arc<config::Node>,
    l: Link,
    status: &status::Registry,
    to_router: &mpsc::Sender<(String, router::FromLink)>,
) -> LinkTask {
    let (tx, rx) = mpsc::channel(4);
    // NMRs waiting for the link: room for a 200-line command reply plus
    // forwarded traffic, so neither is cut short.
    let (out_tx, out_rx) = mpsc::channel(1024);
    let (kick_tx, k_rx) = mpsc::channel(1);
    let (stop, stop_rx) = watch::channel(false);
    let wiring = link::Wiring {
        inbound: rx,
        outbound: out_rx,
        files: k_rx,
        to_router: to_router.clone(),
    };
    let route = listener::Route {
        allow_from: l.allow_from.clone(),
        tx,
    };
    let mode = status.control_for(&l.name);
    let task = tokio::spawn(link::run(
        node.clone(),
        l.clone(),
        wiring,
        status.clone(),
        stop_rx,
        mode,
    ));
    // Files may be waiting in the outbox for this link.
    let _ = kick_tx.try_send(());
    LinkTask {
        cfg: l,
        stop,
        task,
        route,
        out_tx,
        kick_tx,
    }
}

/// Sign a link off and wait (at most 30 s) until its task has ended.
async fn stop_link(t: LinkTask) {
    let _ = t.stop.send(true);
    if tokio::time::timeout(Duration::from_secs(30), t.task)
        .await
        .is_err()
    {
        warn!(link = %t.cfg.name, "link did not stop within 30 s");
    }
}

/// Same link apart from `allow_from`, which only the listener uses.
fn same_link(a: &Link, b: &Link) -> bool {
    let mut b = b.clone();
    b.allow_from = a.allow_from.clone();
    *a == b
}

/// Like `run`; every config sent on `reload` (already parsed and checked)
/// replaces the running one:
/// - routes, users, own commands, `max_hops` and `hold_days` at once;
/// - links: new ones start, removed ones sign off, changed ones sign off
///   and start again; unchanged links stay up, a changed `allow_from` only
///   changes what the listener accepts;
/// - `[node]` apart from those two, and `[api]`, need a restart: a change
///   there is logged and ignored.
pub async fn run_reloadable(
    cfg: Config,
    status: status::Registry,
    stop: watch::Receiver<bool>,
    mut reload: mpsc::Receiver<Config>,
) -> std::io::Result<()> {
    if let Some(dir) = &cfg.node.spool_dir {
        // Before any link or request writes there.
        spool::Spool::new(dir).clean();
        spool::Spool::outbox(dir).clean();
    }
    let node = Arc::new(cfg.node.clone());
    let (to_router, router_rx) = mpsc::channel(256);
    let mut links: Vec<LinkTask> = cfg
        .links
        .iter()
        .map(|l| spawn_link(&node, l.clone(), &status, &to_router))
        .collect();
    let routes: listener::Routes = Arc::new(RwLock::new(table(&links)));
    let (link_tx, kick_tx) = senders(&links);
    let mut router = router::Router::new(&cfg, status.clone(), link_tx, kick_tx, status.events());
    let (api_tx, api_rx) = mpsc::channel(64);
    router.set_self_tx(api_tx.clone());
    let mut tasks = vec![tokio::spawn(router::run(
        router,
        router_rx,
        api_rx,
        stop.clone(),
    ))];
    let users = Arc::new(RwLock::new(cfg.users.clone()));
    if let Some(api_cfg) = cfg.api.clone() {
        // Bind now, so that a bad socket path stops the daemon at start.
        let listener = api::bind(&api_cfg)?;
        let (st, sp, users, node, api_tx) = (
            status.clone(),
            stop.clone(),
            users.clone(),
            cfg.node.clone(),
            api_tx.clone(),
        );
        tasks.push(tokio::spawn(async move {
            api::serve(listener, api_cfg, api_tx, st, users, node, sp).await;
        }));
    }
    if let Some(addr) = cfg.node.listen {
        let l = TcpListener::bind(addr).await?;
        tasks.push(tokio::spawn(listener::run(l, routes.clone(), stop.clone())));
    }

    let mut running = cfg;
    let mut stop_rx = stop.clone();
    let mut reloads_open = true;
    loop {
        tokio::select! {
            r = reload.recv(), if reloads_open => match r {
                Some(new) => {
                    running = apply(running, new, &node, &status, &to_router, &mut links, &routes, &users, &api_tx).await;
                }
                None => reloads_open = false,
            },
            _ = stop_rx.changed() => break,
        }
    }
    drop(to_router);
    // The listener closes on the same stop; sign every link off at once,
    // without waiting for the API (a client may hold an event stream).
    futures_join(links.into_iter().map(stop_link)).await;
    // An API event stream (`njord listen`) never ends by itself: give the
    // tasks 5 s, then cut them off.
    for mut t in tasks {
        if tokio::time::timeout(Duration::from_secs(5), &mut t)
            .await
            .is_err()
        {
            warn!("API clients still connected after stop, closed");
            t.abort();
        }
    }
    Ok(())
}

async fn futures_join(f: impl Iterator<Item = impl Future<Output = ()> + Send + 'static>) {
    let handles: Vec<_> = f.map(tokio::spawn).collect();
    for h in handles {
        let _ = h.await;
    }
}

fn table(links: &[LinkTask]) -> HashMap<String, listener::Route> {
    links
        .iter()
        .map(|t| (t.cfg.name.clone(), t.route.clone()))
        .collect()
}

type Senders = (
    HashMap<String, mpsc::Sender<Nmr>>,
    HashMap<String, mpsc::Sender<()>>,
);

fn senders(links: &[LinkTask]) -> Senders {
    (
        links
            .iter()
            .map(|t| (t.cfg.name.clone(), t.out_tx.clone()))
            .collect(),
        links
            .iter()
            .map(|t| (t.cfg.name.clone(), t.kick_tx.clone()))
            .collect(),
    )
}

/// Apply a reloaded config; returns the config now in force.
#[allow(clippy::too_many_arguments)]
async fn apply(
    old: Config,
    mut new: Config,
    node: &Arc<config::Node>,
    status: &status::Registry,
    to_router: &mpsc::Sender<(String, router::FromLink)>,
    links: &mut Vec<LinkTask>,
    routes: &listener::Routes,
    users: &Arc<RwLock<Users>>,
    api_tx: &mpsc::Sender<router::Request>,
) -> Config {
    let mut kept_node = old.node.clone();
    kept_node.max_hops = new.node.max_hops;
    kept_node.hold_days = new.node.hold_days;
    if new.node != kept_node {
        warn!(
            "reload: [node] changed (apart from max_hops, hold_days); restart njordd to apply that part"
        );
        new.node = kept_node;
    }
    if new.api != old.api {
        warn!("reload: [api] changed; restart njordd to apply that part");
        new.api = old.api.clone();
    }
    let (mut added, mut removed, mut restarted, mut allow) = (vec![], vec![], vec![], vec![]);
    let mut keep = Vec::new();
    for t in links.drain(..) {
        match new.links.iter().find(|l| l.name == t.cfg.name) {
            Some(l) if same_link(&t.cfg, l) => {
                let mut t = t;
                if t.cfg.allow_from != l.allow_from {
                    allow.push(l.name.clone());
                    t.cfg.allow_from = l.allow_from.clone();
                    t.route.allow_from = l.allow_from.clone();
                }
                keep.push(t);
            }
            Some(_) => {
                restarted.push(t.cfg.name.clone());
                stop_link(t).await;
            }
            None => {
                removed.push(t.cfg.name.clone());
                let name = t.cfg.name.clone();
                stop_link(t).await;
                status.remove(&name);
            }
        }
    }
    for l in &new.links {
        if !keep.iter().any(|t| t.cfg.name == l.name) {
            if !restarted.contains(&l.name) {
                added.push(l.name.clone());
            }
            keep.push(spawn_link(node, l.clone(), status, to_router));
        }
    }
    // Keep the order of the config file (D LINKS lists them that way).
    keep.sort_by_key(|t| new.links.iter().position(|l| l.name == t.cfg.name));
    *links = keep;
    *routes.write().unwrap() = table(links);
    *users.write().unwrap() = new.users.clone();
    let (link_tx, kick_tx) = senders(links);
    let _ = api_tx
        .send(router::Request::Reload(Box::new(router::Reload {
            cfg: new.clone(),
            link_tx,
            kick_tx,
        })))
        .await;
    info!(
        ?added,
        ?removed,
        ?restarted,
        allow_from_changed = ?allow,
        routes = new.routes.len(),
        "config reloaded"
    );
    new
}
