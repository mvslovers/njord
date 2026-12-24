//! Link supervisor: dials, accepts handed-over connections, drives one
//! [`Session`] at a time, reconnects with back-off. All I/O lives here.

use crate::config::{Link, Node};
use crate::session::{self, Action, CloseReason, Event, Session, SessionConfig};
use crate::status::{Mode, Registry};
use crate::trace::Trace;
use njord_proto::buffer::NjeRecord;
use njord_proto::control::{self, ControlRecord};
use njord_proto::nmr::Nmr;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{debug, info, warn};

/// A connection the listener accepted and whose OPEN names this link.
pub struct Inbound {
    pub stream: TcpStream,
    pub open: ControlRecord,
    pub peer: SocketAddr,
}

/// Why a connection ended, for the log and the back-off.
#[derive(Debug)]
enum Down {
    Session(CloseReason),
    PeerClosed,
    Io(String),
    ConnectFailed(String),
}

impl std::fmt::Display for Down {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Down::Session(r) => write!(f, "{r}"),
            Down::PeerClosed => write!(f, "peer closed the connection"),
            Down::Io(e) => write!(f, "I/O error: {e}"),
            Down::ConnectFailed(e) => write!(f, "connect failed: {e}"),
        }
    }
}

struct Ctx {
    node: Arc<Node>,
    link: Link,
    trace: Option<Trace>,
    status: Registry,
    /// NMRs to send on this link (from the router).
    outbound: mpsc::Receiver<Nmr>,
    /// A file for this link was queued in the outbox.
    files: mpsc::Receiver<()>,
    /// Received NMRs go to the router.
    to_router: mpsc::Sender<(String, crate::router::FromLink)>,
    /// What the operator wants the link to do.
    mode: watch::Receiver<Mode>,
    /// False once the mode sender is gone (the link is being removed).
    mode_open: bool,
}

impl Ctx {
    fn mode(&self) -> Mode {
        *self.mode.borrow()
    }
}

/// The channels a link task is wired with.
pub struct Wiring {
    pub inbound: mpsc::Receiver<Inbound>,
    pub outbound: mpsc::Receiver<Nmr>,
    pub files: mpsc::Receiver<()>,
    pub to_router: mpsc::Sender<(String, crate::router::FromLink)>,
}

/// How often a connected link looks into the outbox without being told.
const OUTBOX_POLL: Duration = Duration::from_secs(60);
/// How long a file the partner refused (B0) waits before the next offer.
const REFUSED_WAIT: Duration = Duration::from_secs(300);

type Receiving = std::collections::BTreeMap<u8, crate::spool::NewFile>;

/// Write the records of a file still coming in.
async fn append(
    ctx: &Ctx,
    receiving: &mut Receiving,
    rcb: u8,
    records: Vec<NjeRecord>,
) -> std::io::Result<()> {
    let part = receiving.remove(&rcb);
    let dir = ctx
        .node
        .spool_dir
        .clone()
        .ok_or_else(|| std::io::Error::other("no spool_dir"))?;
    let f = tokio::task::spawn_blocking(move || {
        let mut f = match part {
            Some(f) => f,
            None => crate::spool::Spool::new(&dir).create()?,
        };
        f.append(&records)?;
        Ok::<_, std::io::Error>(f)
    })
    .await
    .map_err(std::io::Error::other)??;
    receiving.insert(rcb, f);
    Ok(())
}

/// File data is read from the spool in pieces of about this size.
const READ_CHUNK: usize = 32 * 1024;
/// Socket send buffer: what lies there can no longer be held by the partner
/// and delays messages, so not the megabytes the kernel would take.
const SEND_BUFFER: usize = 64 * 1024;
/// With this much unsent, no more messages are taken for the link.
const UNSENT_MAX: usize = 256 * 1024;
/// How long the last bytes (signoff) may take before we hang up.
const FLUSH_TIME: Duration = Duration::from_secs(5);

/// A file being sent.
struct Outgoing {
    meta: crate::spool::FileMeta,
    /// None only while a piece is read.
    reader: Option<crate::spool::RecordReader>,
    /// When we asked for the stream; None once the partner granted it.
    offered: Option<Instant>,
    /// Since when the partner has all of it and we wait for C0.
    sent: Option<Instant>,
    warned: bool,
}

/// An offer without an answer (A0 or B0), or a file without its completion
/// (C0), is logged once after this long.
const UNANSWERED: Duration = Duration::from_secs(60);

/// The files a session is sending, by stream RCB, and those refused lately.
#[derive(Default)]
struct Sending {
    current: std::collections::BTreeMap<u8, Outgoing>,
    refused: std::collections::HashMap<u32, Instant>,
}

impl Sending {
    /// How many files of one kind are on the way.
    fn count(&self, jobs: bool) -> usize {
        let jobs = |r: &&u8| njord_proto::job::is_sysin(**r) == jobs;
        self.current.keys().filter(jobs).count()
    }

    /// The protocol has no time limit for the answer to an offer, nor for
    /// the completion of a file, so it keeps waiting; the operator should
    /// know. Called once per [`OUTBOX_POLL`].
    fn warn_unanswered(&mut self, link: &str, s: &Session) {
        for (rcb, o) in &mut self.current {
            if s.awaits_completion(*rcb) {
                o.sent.get_or_insert_with(Instant::now);
            }
            let late = |t: Option<Instant>| t.is_some_and(|t| t.elapsed() >= UNANSWERED);
            let what = if o.warned {
                continue;
            } else if late(o.offered) && o.meta.is_job() {
                "does not answer the offer of a job (a partner that takes none needs jobs = false)"
            } else if late(o.offered) {
                "does not answer the offer of a file"
            } else if late(o.sent) {
                "has the whole file but does not complete it (NJE38 needs split_datasets = true)"
            } else {
                continue;
            };
            o.warned = true;
            warn!(
                link,
                id = o.meta.id,
                to = format!("{}({})", o.meta.to_node, o.meta.to_user),
                stream = format!("{rcb:02X}"),
                "partner {what}; it waits"
            );
        }
    }
}

fn random_below(max: Duration) -> Duration {
    let ms = max.as_millis().max(1) as u64;
    let r = std::collections::hash_map::RandomState::new().hash_one(std::time::Instant::now());
    Duration::from_millis(r % ms)
}

pub async fn run(
    node: Arc<Node>,
    link: Link,
    wiring: Wiring,
    status: Registry,
    mut stop: watch::Receiver<bool>,
    mode: watch::Receiver<Mode>,
) {
    let Wiring {
        mut inbound,
        outbound,
        files,
        to_router,
    } = wiring;
    let trace = if link.trace {
        let dir = node.trace_dir.as_ref().expect("checked in config");
        match Trace::open(dir, &link.name) {
            Ok(t) => Some(t),
            Err(e) => {
                warn!(link = %link.name, "cannot open trace: {e}");
                None
            }
        }
    } else {
        None
    };
    let mut ctx = Ctx {
        node,
        link,
        trace,
        status,
        outbound,
        files,
        to_router,
        mode,
        mode_open: true,
    };
    let mut sending = Sending::default();
    let min = Duration::from_secs(ctx.link.retry_min_secs);
    let max = Duration::from_secs(ctx.link.retry_max_secs);
    let mut backoff = min;
    let mut next_dial = Instant::now();
    // After a refused signon no connection is taken for a while.
    let mut hold_until: Option<Instant> = None;
    info!(link = %ctx.link.name, connect = ?ctx.link.connect, mode = ?ctx.mode(), "link started");
    loop {
        if *stop.borrow() {
            break;
        }
        // Draining without a session: nothing left to finish.
        if ctx.mode() == Mode::Drain {
            ctx.status.set_mode(&ctx.link.name, Mode::Stopped);
        }
        let active = ctx.mode() == Mode::Active;
        let can_dial = ctx.link.connect.is_some() && active;
        let outcome = tokio::select! {
            _ = sleep_until(next_dial), if can_dial => dial(&mut ctx, &mut sending, &mut inbound, &mut stop).await,
            Some(inb) = inbound.recv() => {
                let refused = hold_until.is_some_and(|t| Instant::now() < t);
                if active && !refused {
                    Some(serve(&mut ctx, &mut sending, inb, &mut inbound, &mut stop).await)
                } else {
                    // Spec: NAK 04, temporary, retry later `[Z p.210]`.
                    // Some partners (RSCS on DEARN) redial at once; the
                    // NAK is held back so they do not loop. Held in its
                    // own task, the link still answers start and stop.
                    let why = if active { "signon refused lately" } else { "link stopped" };
                    info!(link = %ctx.link.name, peer = %inb.peer, "{why}, inbound OPEN refused");
                    let delay = Duration::from_secs(ctx.link.stopped_nak_secs);
                    let name = ctx.link.name.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        refuse(inb, control::reason::TEMPORARY, &name).await;
                    });
                    None
                }
            }
            r = ctx.mode.changed(), if ctx.mode_open => {
                match r {
                    Err(_) => ctx.mode_open = false,
                    Ok(()) => {
                        let m = *ctx.mode.borrow_and_update();
                        info!(link = %ctx.link.name, mode = ?m, "link mode set");
                        if m == Mode::Active {
                            backoff = min;
                            next_dial = Instant::now();
                            hold_until = None;
                        }
                    }
                }
                None
            }
            // Queued files wait for the next signon.
            Some(()) = ctx.files.recv() => None,
            Some(n) = ctx.outbound.recv() => {
                info!(link = %ctx.link.name, to = %n.to_node(), "link not connected, NMR dropped");
                None
            }
            _ = stop.changed() => None,
        };
        let Some((down, was_up)) = outcome else {
            continue;
        };
        if let Some(t) = &mut ctx.trace {
            t.note(&format!("down: {down}"));
        }
        ctx.status.set_down(&ctx.link.name, down.to_string());
        if was_up {
            warn!(link = %ctx.link.name, reason = %down, "link down");
        } else {
            if matches!(down, Down::Session(CloseReason::SignonRefused(_))) {
                warn!(link = %ctx.link.name, reason = %down, "signon refused");
                hold_until = Some(Instant::now() + Duration::from_secs(ctx.link.stopped_nak_secs));
            } else {
                info!(link = %ctx.link.name, reason = %down, "connection attempt ended");
            }
        }
        let delay = match &down {
            _ if was_up => {
                backoff = min;
                min
            }
            // Spec: NAK 01/03/04 → retry after a random delay. `[Z p.209]`
            Down::Session(CloseReason::PeerNak(_)) => min + random_below(min * 2),
            Down::Session(CloseReason::LocalStop) => continue,
            _ => {
                let d = backoff;
                backoff = (backoff * 2).min(max);
                d + random_below(d / 4)
            }
        };
        next_dial = Instant::now() + delay;
        if can_dial {
            debug!(link = %ctx.link.name, ?delay, "next dial");
        }
    }
    info!(link = %ctx.link.name, "link stopped");
}

fn session_config(ctx: &Ctx) -> SessionConfig {
    SessionConfig {
        local_node: ctx.node.name.clone(),
        remote_node: ctx.link.name.clone(),
        buffer_size: ctx.link.buffer,
        features: ctx.link.features,
        handshake_timeout: ctx.link.handshake_timeout(),
        idle_null: ctx.link.idle_null(),
        hello: ctx.link.hello,
        accept_files: ctx.node.spool_dir.is_some(),
        passwords: ctx.link.passwords(),
    }
}

fn v4(ip: IpAddr) -> Ipv4Addr {
    match ip {
        IpAddr::V4(a) => a,
        IpAddr::V6(a) => a.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
    }
}

fn tune(stream: &TcpStream, link: &Link) {
    let _ = stream.set_nodelay(true);
    if let Err(e) = socket2::SockRef::from(stream).set_send_buffer_size(SEND_BUFFER) {
        warn!(link = %link.name, "cannot set the send buffer size: {e}");
    }
    if let Some(d) = link.keepalive() {
        let ka = socket2::TcpKeepalive::new()
            .with_time(d)
            .with_interval(Duration::from_secs(10));
        if let Err(e) = socket2::SockRef::from(stream).set_tcp_keepalive(&ka) {
            warn!(link = %link.name, "cannot set keepalive: {e}");
        }
    }
}

/// NAK an inbound connection and drop it.
async fn refuse(mut inb: Inbound, reason: u8, link: &str) {
    info!(link, peer = %inb.peer, reason, "refusing inbound connection with NAK");
    let _ = inb
        .stream
        .write_all(&session::reply(&inb.open, control::Kind::Nak, reason))
        .await;
    let _ = inb.stream.shutdown().await;
}

async fn dial(
    ctx: &mut Ctx,
    sending: &mut Sending,
    inbound: &mut mpsc::Receiver<Inbound>,
    stop: &mut watch::Receiver<bool>,
) -> Option<(Down, bool)> {
    let target = ctx.link.connect.clone().expect("dial only with connect");
    // Resolve at every dial so that a changed DNS entry is picked up.
    let addr = match tokio::net::lookup_host(target.as_str()).await {
        Ok(mut addrs) => match addrs.find(|a| a.is_ipv4()) {
            Some(a) => a,
            None => {
                return Some((
                    Down::ConnectFailed(format!("{target}: no IPv4 address")),
                    false,
                ));
            }
        },
        Err(e) => return Some((Down::ConnectFailed(format!("{target}: {e}")), false)),
    };
    debug!(link = %ctx.link.name, %target, %addr, "dialing");
    let connect = timeout(ctx.link.handshake_timeout(), TcpStream::connect(addr));
    tokio::pin!(connect);
    let stream = loop {
        tokio::select! {
            r = &mut connect => match r {
                Ok(Ok(s)) => break s,
                Ok(Err(e)) => return Some((Down::ConnectFailed(e.to_string()), false)),
                Err(_) => return Some((Down::ConnectFailed("timeout".into()), false)),
            },
            Some(inb) = inbound.recv() => refuse(inb, control::reason::ACTIVE_OPEN, &ctx.link.name).await,
            _ = stop.changed() => return None,
            r = ctx.mode.changed(), if ctx.mode_open => {
                if r.is_err() {
                    ctx.mode_open = false;
                } else if ctx.mode() != Mode::Active {
                    // Stopped while connecting: no OPEN goes out.
                    return None;
                }
            }
        }
    };
    tune(&stream, &ctx.link);
    let local = stream
        .local_addr()
        .map(|a| v4(a.ip()))
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let (session, actions) = Session::client(
        session_config(ctx),
        local,
        v4(addr.ip()),
        std::time::Instant::now(),
    );
    info!(link = %ctx.link.name, %addr, "connected, sending OPEN");
    Some(drive(ctx, sending, stream, session, actions, inbound, stop).await)
}

async fn serve(
    ctx: &mut Ctx,
    sending: &mut Sending,
    inb: Inbound,
    inbound: &mut mpsc::Receiver<Inbound>,
    stop: &mut watch::Receiver<bool>,
) -> (Down, bool) {
    info!(link = %ctx.link.name, peer = %inb.peer, "inbound OPEN");
    tune(&inb.stream, &ctx.link);
    let (session, actions) =
        Session::server(session_config(ctx), &inb.open, std::time::Instant::now());
    drive(ctx, sending, inb.stream, session, actions, inbound, stop).await
}

/// Run one session to its end. Returns the reason and whether signon
/// had completed.
async fn drive(
    ctx: &mut Ctx,
    sending: &mut Sending,
    mut stream: TcpStream,
    mut s: Session,
    mut actions: Vec<Action>,
    inbound: &mut mpsc::Receiver<Inbound>,
    stop: &mut watch::Receiver<bool>,
) -> (Down, bool) {
    let mut was_up = false;
    if let Some(t) = &mut ctx.trace {
        t.session_start();
    }
    let mut buf = vec![0u8; 16384];
    let mut stopping = false;
    let mut draining = false;
    // Files offered in an earlier session are offered again from the start.
    sending.current.clear();
    let (mut rd, mut wr) = stream.split();
    // Files coming in, by stream RCB, written to the spool as they come.
    let mut receiving = Receiving::new();
    // Bytes the line has not taken yet.
    let mut unsent: Vec<u8> = Vec::new();
    let mut poll = tokio::time::interval(OUTBOX_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let mut follow = Vec::new();
        let mut look = false;
        for a in actions.drain(..) {
            match a {
                Action::Event(Event::StreamComplete(r))
                    if sending.current.contains_key(&r) && !s.is_sending(r) =>
                {
                    handle_event(ctx, Event::StreamComplete(r)).await;
                    let done = sending.current.remove(&r).expect("checked");
                    file_sent(ctx, done.meta).await;
                    look = true;
                }
                Action::Event(Event::StreamRefused { stream_rcb, reason })
                    if sending.current.contains_key(&stream_rcb) && !s.is_sending(stream_rcb) =>
                {
                    let meta = sending.current.remove(&stream_rcb).expect("checked").meta;
                    warn!(
                        link = %ctx.link.name,
                        id = meta.id,
                        reason = format!("{reason:02X?}"),
                        "file refused by the partner (B0), offered again in {} s",
                        REFUSED_WAIT.as_secs()
                    );
                    sending
                        .refused
                        .insert(meta.id, Instant::now() + REFUSED_WAIT);
                    // The stream is free for another file.
                    look = true;
                }
                Action::Event(Event::FileReceived {
                    stream_rcb,
                    records,
                }) => {
                    let ok = {
                        let part = receiving.remove(&stream_rcb);
                        store_file(ctx, stream_rcb, part, records).await
                    };
                    follow.extend(s.file_stored(stream_rcb, ok, std::time::Instant::now()));
                }
                Action::Send(bytes) => {
                    if let Some(t) = &mut ctx.trace {
                        t.data('>', &bytes);
                    }
                    unsent.extend_from_slice(&bytes);
                }
                Action::Event(e) => {
                    if let Event::StreamGranted(r) = e
                        && let Some(o) = sending.current.get_mut(&r)
                    {
                        o.offered = None;
                        o.warned = false;
                    }
                    if matches!(e, Event::Up { .. }) {
                        was_up = true;
                        if let Some(t) = &mut ctx.trace {
                            t.signed_on();
                        }
                        ctx.status.set_up(&ctx.link.name);
                        look = true;
                    }
                    handle_event(ctx, e).await;
                }
                Action::Close(r) => {
                    let _ = timeout(FLUSH_TIME, wr.write_all(&unsent)).await;
                    let _ = wr.shutdown().await;
                    return (Down::Session(r), was_up);
                }
            }
        }
        if look && !draining {
            follow.extend(offer_next(ctx, sending, &mut s).await);
        }
        if !follow.is_empty() {
            actions = follow;
            continue;
        }
        if draining && !stopping && (!was_up || (sending.current.is_empty() && s.is_idle())) {
            info!(link = %ctx.link.name, "link drained, signing off");
            ctx.status.set_mode(&ctx.link.name, Mode::Stopped);
            stopping = true;
            actions = s.stop(std::time::Instant::now());
            continue;
        }
        for (rcb, records) in s.take_received(READ_CHUNK) {
            if let Err(e) = append(ctx, &mut receiving, rcb, records).await {
                warn!(link = %ctx.link.name, "file not stored, signing off: {e}");
                actions = s.abort_receive();
                break;
            }
        }
        if !actions.is_empty() {
            continue;
        }
        // File data goes out one buffer at a time, once the line took the
        // last one: a hold (FCS) or a message from the partner, and our own
        // messages, get in between.
        if unsent.is_empty() && !stopping {
            if let Some(rcb) = s.wants() {
                if let Err(e) = supply(sending, &mut s, rcb).await {
                    let id = sending.current.get(&rcb).map(|o| o.meta.id);
                    warn!(link = %ctx.link.name, id, "queued file unreadable, signing off: {e}");
                    if let Some(id) = id {
                        sending.refused.insert(id, Instant::now() + REFUSED_WAIT);
                    }
                    actions = s.stop(std::time::Instant::now());
                    continue;
                }
            }
            if let Some(a) = s.next_buffer(std::time::Instant::now()) {
                actions = vec![a];
                continue;
            }
        }
        let deadline = s.deadline().map(Instant::from_std);
        tokio::select! {
            r = wr.write(&unsent), if !unsent.is_empty() => match r {
                Ok(n) => {
                    unsent.drain(..n);
                }
                Err(e) => return (Down::Io(e.to_string()), was_up),
            },
            r = rd.read(&mut buf) => match r {
                Ok(0) => return (Down::PeerClosed, was_up),
                Ok(n) => {
                    if let Some(t) = &mut ctx.trace {
                        t.data('<', &buf[..n]);
                    }
                    actions = s.on_data(&buf[..n], std::time::Instant::now());
                }
                Err(e) => return (Down::Io(e.to_string()), was_up),
            },
            _ = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                actions = s.on_timer(std::time::Instant::now());
            }
            Some(()) = ctx.files.recv() => {
                if !draining {
                    actions = offer_next(ctx, sending, &mut s).await;
                }
            }
            _ = poll.tick() => {
                sending.warn_unanswered(&ctx.link.name, &s);
                if !draining {
                    actions = offer_next(ctx, sending, &mut s).await;
                }
            }
            r = ctx.mode.changed(), if ctx.mode_open && !stopping => {
                match r {
                    Err(_) => ctx.mode_open = false,
                    Ok(()) => {
                        let m = *ctx.mode.borrow_and_update();
                        match m {
                        Mode::Stopped => {
                            info!(link = %ctx.link.name, "link stopped by the operator, signing off");
                            stopping = true;
                            actions = s.stop(std::time::Instant::now());
                        }
                        Mode::Drain => {
                            info!(link = %ctx.link.name, "link draining: no new files either way");
                            draining = true;
                            s.set_draining(true);
                        }
                        Mode::Active => {
                            if draining {
                                info!(link = %ctx.link.name, "drain cancelled");
                                draining = false;
                                s.set_draining(false);
                                actions = offer_next(ctx, sending, &mut s).await;
                            }
                        }
                        }
                    }
                }
            }
            Some(n) = ctx.outbound.recv(), if unsent.len() < UNSENT_MAX => {
                match s.send_nmr(&n, std::time::Instant::now()) {
                    Some(a) => actions = a,
                    None => info!(link = %ctx.link.name, to = %n.to_node(), "link not signed on, NMR dropped"),
                }
            }
            Some(inb) = inbound.recv() => {
                if s.is_connected() {
                    // Spec: link found connected → NAK 02, and our session
                    // is assumed dead and terminated. `[Z p.209]`
                    refuse(inb, control::reason::LINK_ACTIVE, &ctx.link.name).await;
                    let _ = wr.shutdown().await;
                    return (Down::Session(CloseReason::Protocol("peer reconnected while link was up (NAK 02)".into())), was_up);
                }
                refuse(inb, control::reason::ACTIVE_OPEN, &ctx.link.name).await;
            }
            _ = stop.changed(), if !stopping => {
                stopping = true;
                actions = s.stop(std::time::Instant::now());
            }
        }
    }
}

async fn handle_event(ctx: &mut Ctx, e: Event) {
    let link = &ctx.link.name;
    if let Some(t) = &mut ctx.trace {
        t.note(&format!("{e:?}"));
    }
    match e {
        Event::Up {
            primary,
            buffer_size,
            features,
            peer_node,
        } => info!(
            link,
            peer = %peer_node,
            role = if primary { "primary" } else { "secondary" },
            buffer_size,
            features = format!("{:02X}{:02X}{:02X}{:02X}", features[0], features[1], features[2], features[3]),
            "link up"
        ),
        Event::Nmr(n) => {
            if let Err(e) = ctx
                .to_router
                .try_send((link.clone(), crate::router::FromLink::Nmr(n)))
            {
                warn!(link, "router busy, NMR dropped: {e}");
            }
        }
        Event::FileReceived { .. } => unreachable!("handled in drive"),
        Event::StreamGranted(r) => info!(link, "stream X'{r:02X}' granted"),
        Event::StreamComplete(r) => info!(link, "stream X'{r:02X}' complete"),
        Event::StreamRefused { stream_rcb, reason } => {
            warn!(
                link,
                reason = format!("{reason:02X?}"),
                "stream X'{stream_rcb:02X}' refused"
            )
        }
        Event::Note(m) => info!(link, "{m}"),
    }
}

/// Read the next piece of the file on `rcb` into the session.
async fn supply(sending: &mut Sending, s: &mut Session, rcb: u8) -> std::io::Result<()> {
    let reader = sending.current.get_mut(&rcb).and_then(|o| o.reader.take());
    let Some(mut reader) = reader else {
        return Err(std::io::Error::other("no open file for the stream"));
    };
    let (reader, chunk) = tokio::task::spawn_blocking(move || {
        let c = reader.chunk(READ_CHUNK);
        (reader, c)
    })
    .await
    .map_err(std::io::Error::other)?;
    let (records, last) = chunk?;
    if let Some(o) = sending.current.get_mut(&rcb) {
        o.reader = Some(reader);
    }
    s.supply(rcb, records, last);
    Ok(())
}

/// Offer the oldest queued files for this link on its free streams. Files
/// (SYSOUT) and jobs (SYSIN) have streams of their own, so one kind never
/// waits for the other: NJE38 leaves the offer of a job unanswered.
async fn offer_next(ctx: &mut Ctx, sending: &mut Sending, s: &mut Session) -> Vec<Action> {
    let mut actions = Vec::new();
    let Some(dir) = ctx.node.spool_dir.clone() else {
        return actions;
    };
    let streams = usize::from(ctx.link.streams);
    let mut free_files = streams.saturating_sub(sending.count(false));
    let mut free_jobs = match ctx.link.jobs {
        true => streams.saturating_sub(sending.count(true)),
        false => 0,
    };
    if !s.is_connected() || free_files + free_jobs == 0 {
        return actions;
    }
    let now = Instant::now();
    sending.refused.retain(|_, until| *until > now);
    let skip: Vec<u32> = sending
        .refused
        .keys()
        .copied()
        .chain(sending.current.values().map(|o| o.meta.id))
        .collect();
    let link = ctx.link.name.clone();
    let next = tokio::task::spawn_blocking(move || {
        let ob = crate::spool::Spool::outbox(&dir);
        ob.list()
            .into_iter()
            .filter(|m| m.link == link && !skip.contains(&m.id))
            .filter(|m| {
                let free = match m.is_job() {
                    true => &mut free_jobs,
                    false => &mut free_files,
                };
                let take = *free > 0;
                *free -= usize::from(take);
                take
            })
            .map(|m| {
                let r = ob.reader(m.id);
                (m, r)
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    for (meta, reader) in next {
        let reader = match reader {
            Ok(r) if r.rcb().is_some() => r,
            r => {
                let e = r.err().map_or("no records".into(), |e| e.to_string());
                warn!(link = %ctx.link.name, id = meta.id, "queued file unreadable, skipped: {e}");
                sending.refused.insert(meta.id, now + REFUSED_WAIT);
                continue;
            }
        };
        // The first free stream of the file's kind (SYSOUT 99, A9 … F9;
        // SYSIN 98 …).
        let kind = reader.rcb().expect("checked") & 0x0F;
        let Some(rcb) = (1..=ctx.link.streams)
            .map(|n| 0x80 | (n << 4) | kind)
            .find(|r| !s.is_sending(*r) && !sending.current.contains_key(r))
        else {
            continue;
        };
        let Some(a) = s.offer(rcb, std::time::Instant::now()) else {
            break;
        };
        info!(
            link = %ctx.link.name,
            id = meta.id,
            to = format!("{}({})", meta.to_node, meta.to_user),
            stream = format!("{rcb:02X}"),
            "offering file"
        );
        sending.current.insert(
            rcb,
            Outgoing {
                meta,
                reader: Some(reader),
                offered: Some(now),
                sent: None,
                warned: false,
            },
        );
        actions.extend(a);
    }
    actions
}

/// The partner completed a file (C0): it has it, drop our copy.
async fn file_sent(ctx: &mut Ctx, meta: crate::spool::FileMeta) {
    let link = ctx.link.name.clone();
    if let Some(dir) = ctx.node.spool_dir.clone() {
        let id = meta.id;
        let res =
            tokio::task::spawn_blocking(move || crate::spool::Spool::outbox(&dir).delete(id)).await;
        if let Ok(Err(e)) = res {
            warn!(link, id, "sent file not removed from the outbox: {e}");
        }
    }
    info!(
        link,
        id = meta.id,
        to = format!("{}({})", meta.to_node, meta.to_user),
        records = meta.records,
        "file sent"
    );
    if let Err(e) = ctx
        .to_router
        .send((link, crate::router::FromLink::FileSent(Box::new(meta))))
        .await
    {
        warn!("router gone: {e}");
    }
}

/// Store a received object in the spool; true if it is durably stored.
async fn store_file(
    ctx: &mut Ctx,
    stream_rcb: u8,
    part: Option<crate::spool::NewFile>,
    records: Vec<NjeRecord>,
) -> bool {
    let link = ctx.link.name.clone();
    if let Some(t) = &mut ctx.trace {
        t.note(&format!("file on stream X'{stream_rcb:02X}' received"));
    }
    let Some(dir) = ctx.node.spool_dir.clone() else {
        warn!(link, "file received without spool_dir");
        return false;
    };
    let l = link.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut f = match part {
            Some(f) => f,
            None => crate::spool::Spool::new(&dir).create()?,
        };
        f.append(&records)?;
        f.finish_received(&l)
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))
    .and_then(|r| r);
    match res {
        Ok(files) => {
            if files.len() > 1 {
                info!(
                    link,
                    parts = files.len(),
                    "file for several destinations divided"
                );
            }
            for meta in files {
                info!(
                    link,
                    id = meta.id,
                    from = format!("{}({})", meta.from_node, meta.from_user),
                    to = format!("{}({})", meta.to_node, meta.to_user),
                    name = format!(
                        "{} {}",
                        meta.name.as_deref().unwrap_or(""),
                        meta.ftype.as_deref().unwrap_or("")
                    ),
                    records = meta.records,
                    netdata = meta.netdata,
                    "file received"
                );
                if let Some(e) = &meta.error {
                    warn!(
                        link,
                        id = meta.id,
                        "file headers not decoded, kept raw: {e}"
                    );
                }
                if let Err(e) = ctx
                    .to_router
                    .send((link.clone(), crate::router::FromLink::File(Box::new(meta))))
                    .await
                {
                    warn!("router gone: {e}");
                }
            }
            true
        }
        Err(e) => {
            warn!(link, "file not stored, not acknowledged: {e}");
            false
        }
    }
}
