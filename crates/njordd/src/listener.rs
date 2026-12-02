//! TCP listener: accepts, reads the OPEN control record, hands the
//! connection to the link it names, or NAKs it.

use crate::link::Inbound;
use crate::session;
use njord_proto::control::{self, ControlRecord, Kind};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tracing::{info, warn};

#[derive(Clone)]
pub struct Route {
    pub allow_from: Vec<IpAddr>,
    pub tx: mpsc::Sender<Inbound>,
}

/// Link name → where its inbound connections go; replaced on reload.
pub type Routes = std::sync::Arc<std::sync::RwLock<HashMap<String, Route>>>;

pub async fn run(listener: TcpListener, routes: Routes, mut stop: watch::Receiver<bool>) {
    info!(addr = ?listener.local_addr().ok(), "listening");
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((stream, peer)) => {
                    let routes = routes.read().unwrap().clone();
                    tokio::spawn(async move { handle(stream, peer, &routes).await });
                }
                Err(e) => warn!("accept failed: {e}"),
            },
            _ = stop.changed() => break,
        }
    }
    // Dropping the listener closes the port before links sign off, so a
    // partner's immediate redial is refused rather than left hanging.
    drop(listener);
    info!("listener closed");
}

fn allowed(list: &[IpAddr], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    list.is_empty() || list.contains(&ip)
}

async fn handle(mut stream: TcpStream, peer: SocketAddr, routes: &HashMap<String, Route>) {
    if !routes.values().any(|r| allowed(&r.allow_from, peer.ip())) {
        warn!(%peer, "connection from an address no link allows, closed");
        return;
    }
    let mut raw = [0u8; control::LEN];
    match timeout(Duration::from_secs(30), stream.read_exact(&mut raw)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return info!(%peer, "connection closed before OPEN: {e}"),
        Err(_) => return warn!(%peer, "no OPEN within 30 s, closed"),
    }
    let open = match ControlRecord::decode(&raw) {
        Ok(o) if o.kind() == Some(Kind::Open) => o,
        _ => return warn!(%peer, "invalid control record, closed"),
    };
    let name = open.sender();
    let route = routes
        .get(&name)
        .filter(|r| allowed(&r.allow_from, peer.ip()));
    let Some(route) = route else {
        warn!(%peer, node = %name, "OPEN for unknown or disallowed link, NAK 01");
        let _ = stream
            .write_all(&session::reply(
                &open,
                Kind::Nak,
                control::reason::NO_SUCH_LINK,
            ))
            .await;
        return;
    };
    if let Err(e) = route.tx.try_send(Inbound { stream, open, peer }) {
        let inb = match e {
            mpsc::error::TrySendError::Full(i) | mpsc::error::TrySendError::Closed(i) => i,
        };
        let mut s = inb.stream;
        warn!(%peer, node = %name, "link busy, NAK 04");
        let _ = s
            .write_all(&session::reply(
                &inb.open,
                Kind::Nak,
                control::reason::TEMPORARY,
            ))
            .await;
    }
}
