//! Router: takes every NMR received on any link, answers commands
//! addressed to our node, logs messages, and sends replies over the link
//! that leads back to the origin. Forwarding for other nodes comes later.

use crate::commands::{self, Reply, Snapshot};
use crate::config::{Command, Config, Users};
use crate::events::{self, ApiEvent, Events};
use crate::inbox::{Inbox, StoredMessage};
use crate::status::Registry;
use njord_proto::buffer::RecordType;
use njord_proto::nmr::{Kind, Nmr};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{info, warn};

/// Per-origin token bucket: bursts of `BURST`, then one per `REFILL`.
const BURST: f64 = 5.0;
const REFILL: Duration = Duration::from_secs(1);
/// Loop brake for NMRs in transit (agreed with Mike and hnet-probe,
/// 2026-11-28): a command byte-identical to one forwarded within
/// `SAME_COMMAND` is a loop; messages may repeat (multi-line replies have
/// identical lines), so only more than `SAME_MESSAGES` identical ones
/// within `MESSAGE_WINDOW` are.
const SAME_COMMAND: Duration = Duration::from_secs(5);
const MESSAGE_WINDOW: Duration = Duration::from_secs(2);
const SAME_MESSAGES: u32 = 200;

struct Bucket {
    tokens: f64,
    at: Instant,
}

/// RSCS's pseudo links for held files: no such user here, no route to
/// the node.
pub const NOTHERE: &str = "*NOTHERE";
pub const UNKNOWN: &str = "*UNKNOWN";

/// How long replies are matched to a command. `internal/03`.
pub const REPLY_WINDOW: Duration = Duration::from_secs(180);

/// A command we sent, waiting for replies.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingCommand {
    pub request_id: u64,
    pub user: String,
    pub node: String,
    pub text: String,
    pub sent: String,
    #[serde(skip)]
    pub sent_at: Instant,
    pub replies: Vec<String>,
}

/// What a link task hands to the router.
pub enum FromLink {
    Nmr(Nmr),
    /// A file is stored in the spool.
    File(Box<crate::spool::FileMeta>),
    /// A queued file was completed by the partner.
    FileSent(Box<crate::spool::FileMeta>),
}

/// Requests from the local API.
pub enum Request {
    Message {
        from_user: String,
        to_node: String,
        to_user: Option<String>,
        text: String,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Command {
        from_user: String,
        to_node: String,
        text: String,
        reply: oneshot::Sender<Result<u64, String>>,
    },
    CommandStatus {
        request_id: u64,
        reply: oneshot::Sender<Option<PendingCommand>>,
    },
    Snapshot {
        reply: oneshot::Sender<Snapshot>,
    },
    Inbox {
        user: String,
        clear: bool,
        reply: oneshot::Sender<Result<Vec<StoredMessage>, String>>,
    },
    /// The link a file for `node` goes out on, and the way to tell that
    /// link a file is queued. `job`: the file is a job.
    RouteFile {
        node: String,
        job: bool,
        reply: oneshot::Sender<Result<(String, mpsc::Sender<()>), String>>,
    },
    /// A file a local user sent to a local user, already in the spool.
    LocalFile(Box<crate::spool::FileMeta>),
    /// CP SET MSG for a user: `set` changes it; the reply is the setting.
    Msg {
        user: String,
        set: Option<bool>,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    /// A reloaded config and the links that now exist.
    Reload(Box<Reload>),
    /// A held file its origin user sent elsewhere (TRANSFER), rewritten
    /// in the spool: handle it as if it had just arrived.
    Transferred(Box<crate::spool::FileMeta>),
    /// Output of an operator program run for a command to our own node.
    LocalReplies {
        request_id: u64,
        user: String,
        lines: Vec<String>,
    },
    /// Held files for other nodes, listed from the spool: forward those
    /// that have a route now.
    Recheck(Vec<crate::spool::FileMeta>),
}

/// What the router takes over on reload (`lib.rs` has the rest).
pub struct Reload {
    pub cfg: Config,
    pub link_tx: HashMap<String, mpsc::Sender<Nmr>>,
    pub kick_tx: HashMap<String, mpsc::Sender<()>>,
}

pub struct Router {
    node: String,
    links: Vec<String>,
    routes: Vec<(String, String)>,
    default_route: Option<String>,
    /// Links with `jobs = false`.
    no_jobs: HashSet<String>,
    /// Links with `split_datasets = true`.
    split: HashSet<String>,
    own: Vec<Command>,
    status: Registry,
    started: Instant,
    link_tx: HashMap<String, mpsc::Sender<Nmr>>,
    kick_tx: HashMap<String, mpsc::Sender<()>>,
    buckets: HashMap<String, Bucket>,
    /// Forwarded NMRs by their bytes: window start and count.
    seen: HashMap<Vec<u8>, (Instant, u32)>,
    events: Events,
    next_id: u64,
    pending: Vec<PendingCommand>,
    users: Users,
    inbox: Option<Inbox>,
    started_cp: String,
    spool_dir: Option<std::path::PathBuf>,
    max_hops: u16,
    hold_days: u16,
    /// The router's own request queue, for work finished off its task.
    self_tx: Option<mpsc::Sender<Request>>,
    /// Spool ids being forwarded right now, so a recheck does not queue
    /// a file twice.
    forwarding: Arc<Mutex<HashSet<u32>>>,
}

impl Router {
    pub fn new(
        cfg: &Config,
        status: Registry,
        link_tx: HashMap<String, mpsc::Sender<Nmr>>,
        kick_tx: HashMap<String, mpsc::Sender<()>>,
        events: Events,
    ) -> Self {
        Router {
            node: cfg.node.name.clone(),
            links: cfg.links.iter().map(|l| l.name.clone()).collect(),
            routes: cfg
                .routes
                .iter()
                .filter(|(k, _)| k.as_str() != "default")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            default_route: cfg.routes.get("default").cloned(),
            no_jobs: links_with(cfg, |l| !l.jobs),
            split: links_with(cfg, |l| l.split_datasets),
            own: cfg.commands.clone(),
            status,
            started: Instant::now(),
            link_tx,
            kick_tx,
            buckets: HashMap::new(),
            seen: HashMap::new(),
            events,
            next_id: 1,
            pending: Vec::new(),
            started_cp: commands::cp_date(&jiff::ZonedDateTime::now()),
            users: cfg.users.clone(),
            spool_dir: cfg.node.spool_dir.clone(),
            max_hops: cfg.node.max_hops,
            hold_days: cfg.node.hold_days,
            self_tx: None,
            forwarding: Arc::default(),
            inbox: cfg
                .node
                .spool_dir
                .as_ref()
                .map(|d| Inbox::new(d, cfg.users.keep_messages)),
        }
    }

    /// Where blocking work hands its result back (the API request queue).
    pub fn set_self_tx(&mut self, tx: mpsc::Sender<Request>) {
        self.self_tx = Some(tx);
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            node: self.node.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime: self.started.elapsed(),
            links: self
                .links
                .iter()
                .map(|l| (l.clone(), self.status.get(l).is_some_and(|s| s.up)))
                .collect(),
            routes: self.routes.clone(),
            default_route: self.default_route.clone(),
            local_time: commands::cp_local_time(),
            cpu_user: cpu().0,
            cpu_total: cpu().1,
            os: os_level(),
            started: self.started_cp.clone(),
        }
    }

    fn allow_rate(&mut self, origin: &str) -> bool {
        let now = Instant::now();
        let b = self.buckets.entry(origin.to_string()).or_insert(Bucket {
            tokens: BURST,
            at: now,
        });
        let refill = now.duration_since(b.at).as_secs_f64() / REFILL.as_secs_f64();
        b.tokens = (b.tokens + refill).min(BURST);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// The sender for the link that leads to `node`, if any.
    fn route_back(&self, node: &str) -> Option<(String, mpsc::Sender<Nmr>)> {
        let (link, _) = self.snapshot().route(node)?;
        self.link_tx.get(&link).map(|tx| (link, tx.clone()))
    }

    fn handle(&mut self, link: &str, n: Nmr) {
        let from_node = n.from_node();
        // NMROUT holds the origin user of a command but the destination
        // user of a message; a message may carry its sender in NMRMSG.
        let (from_user, to_user) = match n.kind() {
            Kind::Message => (
                n.msg_userid().unwrap_or_default(),
                n.out_userid().unwrap_or_default(),
            ),
            _ => (n.out_userid().unwrap_or_default(), String::new()),
        };
        let text = n.text();
        let text = text.trim_end();
        info!(
            link,
            kind = ?n.kind(),
            from = format!("{from_user}@{from_node}"),
            to = format!("{to_user}@{}", n.to_node()),
            text,
            "NMR received"
        );
        if n.to_node() != self.node {
            self.forward(link, n);
            return;
        }
        match n.kind() {
            Kind::Message => self.message(&n),
            Kind::FormattedCommand => {
                info!(link, from = %from_node, "formatted command ignored");
            }
            Kind::Command => self.command(&from_user, &from_node, text),
        }
    }

    /// Pass an NMR for another node on, unchanged, as an intermediate node.
    /// NMRs are not spooled there: one that cannot be sent on is dropped,
    /// and only a command's origin user is told `[Z p.126]`. NMRs carry no
    /// hop count, so loops are cut by never sending one back out of the
    /// link it came in on, and by dropping our own NMRs coming back.
    fn forward(&mut self, in_link: &str, n: Nmr) {
        let (to, from) = (n.to_node(), n.from_node());
        if from == self.node {
            warn!(link = in_link, to = %to, "our own NMR came back, dropped (routing loop)");
            return;
        }
        let out = match self.snapshot().route(&to) {
            Some((out, _)) if out != in_link => out,
            // A configured route back where it came from: a loop between
            // two route tables; the node does exist, so no answer.
            Some((_, false)) => {
                warn!(link = in_link, from = %from, to = %to, "route for this node points back at the link the NMR came in on, dropped (routing loop)");
                return;
            }
            // No route, or only the default pointing back where it came
            // from: for us the node does not exist.
            r => {
                info!(link = in_link, from = %from, to = %to, back = r.is_some(), "NMR for an unknown node dropped");
                self.undeliverable(&n, &format!("Location {to} is not defined"));
                return;
            }
        };
        if !self.status.get(&out).is_some_and(|s| s.up) {
            info!(link = in_link, out, from = %from, to = %to, "NMR not forwarded, link not connected");
            return;
        }
        // Only what would really go out counts.
        if self.looping(&n) {
            warn!(link = in_link, out, kind = ?n.kind(), from = %from, to = %to, text = %n.text().trim_end(), "NMR seen too often, dropped (routing loop brake)");
            return;
        }
        let Some(tx) = self.link_tx.get(&out) else {
            return;
        };
        let kind = n.kind();
        match tx.try_send(n) {
            Ok(()) => {
                info!(link = in_link, out, kind = ?kind, from = %from, to = %to, "NMR forwarded")
            }
            Err(_) => {
                warn!(link = in_link, out, from = %from, to = %to, "NMR not forwarded, link busy")
            }
        }
    }

    /// Count a transit NMR; true if it looks like it is going round.
    fn looping(&mut self, n: &Nmr) -> bool {
        let now = Instant::now();
        if self.seen.len() > 4096 {
            self.seen
                .retain(|_, (t, _)| now.duration_since(*t) < SAME_COMMAND.max(MESSAGE_WINDOW));
        }
        let command = n.kind() != Kind::Message;
        let window = if command {
            SAME_COMMAND
        } else {
            MESSAGE_WINDOW
        };
        let e = self.seen.entry(n.encode()).or_insert((now, 0));
        if now.duration_since(e.0) >= window {
            *e = (now, 0);
        }
        e.1 += 1;
        if command {
            e.1 > 1
        } else {
            e.1 > SAME_MESSAGES
        }
    }

    /// Tell the origin user of a command that could not be passed on.
    /// Messages get no answer: two nodes could bounce error texts forever.
    fn undeliverable(&self, n: &Nmr, text: &str) {
        if n.kind() != Kind::Command {
            return;
        }
        let (node, user) = (n.from_node(), n.out_userid());
        match Nmr::message(&self.node, None, &node, user.as_deref(), text)
            .ok_or_else(|| "message too long".to_string())
            .and_then(|m| self.send_to(m))
        {
            Ok(link) => info!(
                link,
                to = format!("{}@{node}", user.unwrap_or_default()),
                text,
                "command not forwarded, origin told"
            ),
            Err(e) => info!(to = %node, "command not forwarded, origin not told: {e}"),
        }
    }

    /// A message for our node: a reply to a command we sent, or a message
    /// for a local user or the console.
    fn message(&mut self, n: &Nmr) {
        self.pending.retain(|p| p.sent_at.elapsed() < REPLY_WINDOW);
        let from_node = n.from_node();
        let to_user = n.out_userid();
        let text = n.text().trim_end().to_string();
        // Command replies carry no sending user (RSCS, NJE38); a message
        // with one is a TELL from a person, even if it comes from the node
        // we just sent a command to.
        let is_tell = n.msg_userid().is_some();
        let candidates: Vec<usize> = self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, p)| !is_tell && p.node == from_node && Some(&p.user) == to_user.as_ref())
            .map(|(i, _)| i)
            .collect();
        if let Some(&i) = candidates.last() {
            let p = &mut self.pending[i];
            p.replies.push(text.clone());
            self.events.send(ApiEvent::CommandReply {
                time: events::now(),
                request_id: p.request_id,
                user: p.user.clone(),
                ambiguous: candidates.len() > 1,
                from_node,
                text,
            });
            return;
        }
        let mine: Vec<u64> = self
            .pending
            .iter()
            .filter(|p| !is_tell && Some(&p.user) == to_user.as_ref())
            .map(|p| p.request_id)
            .collect();
        let time = events::now();
        if let Some(u) = &to_user {
            self.deliver(u, &time, &from_node, n.msg_userid(), &text);
        }
        self.events.send(ApiEvent::MessageReceived {
            time,
            from_node,
            from_user: n.msg_userid(),
            to_user,
            text,
            maybe_request_id: (mine.len() == 1).then(|| mine[0]),
        });
    }

    /// A file is in the spool: tell API clients. Files for other nodes are
    /// forwarded; files for unknown users stay in the spool, held on
    /// `*NOTHERE`.
    fn file_received(&mut self, f: crate::spool::FileMeta) {
        self.arrived(f, false)
    }

    /// `transferred`: the origin user sent a held file on with TRANSFER.
    fn arrived(&mut self, f: crate::spool::FileMeta, transferred: bool) {
        let local = f.to_node == self.node;
        if !local {
            self.forward_file(&f, transferred);
        } else if f.is_job() {
            // njord runs no jobs, and no user is named in one.
            warn!(
                id = f.id,
                link = %f.link,
                from = format!("{}({})", f.from_node, f.from_user),
                job = %f.job_name,
                "job for this node held in spool: njord runs no jobs"
            );
        } else {
            let login = self.users.login_for(&f.to_user);
            if nix::unistd::User::from_name(&login)
                .ok()
                .flatten()
                .is_none()
            {
                info!(id = f.id, user = %f.to_user, login, "file for an unknown local user held in spool");
                self.hold_undeliverable(&f, NOTHERE);
            } else {
                self.notify_sender(&f);
            }
        }
        self.events.send(ApiEvent::FileReceived {
            time: f.time,
            id: f.id,
            link: f.link,
            from_node: f.from_node,
            from_user: f.from_user,
            to_node: f.to_node,
            to_user: local.then_some(f.to_user),
            name: f.name,
            ftype: f.ftype,
            records: f.records,
            netdata: f.netdata,
        });
    }

    /// Store and forward a received file for another node: count the hop
    /// in NJHGHOPS and move it into the outbox of the link its route
    /// names. The file is in the spool (and acknowledged to the partner)
    /// already, so whatever goes wrong it stays there, held, with a WARN
    /// naming the target. Never sent back out of the link it came in on.
    /// Jobs (SYSIN) go the same way, on a SYSIN stream. Nobody is told: an intermediate
    /// node does not report, the destination node does; only a file the
    /// origin user transferred is `announce`d to them, as RSCS does.
    /// No route at all: held on `*UNKNOWN`, origin told. A job is held
    /// without a word: what RSCS says about one has not been seen.
    fn forward_file(&mut self, f: &crate::spool::FileMeta, announce: bool) {
        let hold = |why: &str| {
            warn!(
                id = f.id,
                link = %f.link,
                from = format!("{}({})", f.from_node, f.from_user),
                to = format!("{}({})", f.to_node, f.to_user),
                "file for another node held in spool: {why}"
            )
        };
        if f.error.is_some() || f.to_node.is_empty() {
            return hold("headers not decoded");
        }
        let out = match self.snapshot().route(&f.to_node) {
            Some((out, _)) if out != f.link => out,
            Some((_, false)) => {
                return hold("route points back at the link it came in on (routing loop)");
            }
            _ => {
                hold("no route to this node");
                if f.is_job() {
                    return;
                }
                return self.hold_undeliverable(f, UNKNOWN);
            }
        };
        let Some(kick) = self.kick_tx.get(&out).cloned() else {
            return hold(&format!("route names no link ({out})"));
        };
        if f.is_job() && self.no_jobs.contains(&out) {
            return hold(&format!("link {out} takes no jobs (jobs = false)"));
        }
        let Some(dir) = self.spool_dir.clone() else {
            return hold("no spool_dir");
        };
        if announce {
            // RSCS after TRANSFER: `Sent file 1672 (0006) on link DRNMIG9A
            // to DRNMIG9A(MIKE)` (DEARN, 2026-12-02).
            self.message_sender(
                f,
                &format!(
                    "Sent file {:04} ({:04}) on link {out} to {}({})",
                    f.id, f.job_id, f.to_node, f.to_user
                ),
            );
        }
        let (id, max, meta) = (f.id, self.max_hops, f.clone());
        let split = self.split.contains(&out);
        self.forwarding.lock().unwrap().insert(id);
        let busy = InFlight(self.forwarding.clone(), id);
        tokio::task::spawn_blocking(move || {
            let _busy = busy;
            let spool = crate::spool::Spool::new(&dir);
            let hold = |why: String| {
                warn!(
                    id,
                    link = %meta.link,
                    from = format!("{}({})", meta.from_node, meta.from_user),
                    to = format!("{}({})", meta.to_node, meta.to_user),
                    "file for another node held in spool: {why}"
                );
                // A transferred file stays the origin user's to purge or
                // transfer again (`link` is its pseudo link then).
                if announce {
                    let mut m = meta.clone();
                    m.held = Some(m.link.clone());
                    let _ = spool.save_meta(&m);
                }
            };
            let (queued, hops) = match copy_to_outbox(&dir, id, &out, max, split) {
                Ok(r) => r,
                Err(why) => return hold(why),
            };
            // Queued durably first, then out of the spool: a crash in
            // between leaves two copies, never none.
            if let Err(e) = spool.delete(id) {
                warn!(id, "forwarded file not removed from the spool: {e}");
            }
            let _ = kick.try_send(()); // full: the link is told already
            info!(
                id,
                link = %meta.link,
                out,
                queued = queued
                    .iter()
                    .map(|q| q.id.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                hops,
                from = format!("{}({})", meta.from_node, meta.from_user),
                to = format!("{}({})", meta.to_node, meta.to_user),
                records = meta.records,
                "file forwarded"
            );
        });
    }

    fn file_sent(&self, f: crate::spool::FileMeta) {
        // A forwarded file is not a local user's: no event (FileSent is
        // shown to the user named in from_user), the link logged it.
        if f.from_node != self.node {
            return;
        }
        self.events.send(ApiEvent::FileSent {
            time: events::now(),
            id: f.id,
            link: f.link,
            from_user: f.from_user,
            to_node: f.to_node,
            to_user: f.to_user,
            name: f.name,
            ftype: f.ftype,
            records: f.records,
        });
    }

    /// Tell the sender where the file went, as RSCS does `[cap-a 11:17]`:
    /// `File (0003) spooled to FIX0MIG -- origin DRNMIG3T(IBMUSER) 11/19/26
    /// 05:17:43 EST`, to the origin user. The number is the origin's job id
    /// (NJHGJID 3 in that file; njord's job 1 came back as `File (0001)`
    /// from DEARN, 2026-11-21), not our spool number. The time is the job's
    /// entry time (NJHGETS) in our local time zone.
    fn notify_sender(&self, f: &crate::spool::FileMeta) {
        let when = f
            .origin_time
            .as_deref()
            .and_then(|t| t.parse::<jiff::Timestamp>().ok())
            .map(|t| t.to_zoned_datetime(jiff::tz::TimeZone::system()))
            .unwrap_or_else(jiff::ZonedDateTime::now);
        let text = format!(
            "File ({:04}) spooled to {} -- origin {}({}) {}",
            f.job_id,
            f.to_user,
            f.from_node,
            f.from_user,
            commands::cp_date(&when)
        );
        // RSCS shows the same line on the recipient's terminal (DEARN).
        self.to_terminals(&f.to_user, &format!(" {text}"));
        self.message_sender(f, &text);
    }

    /// Hold an undeliverable file on a pseudo link, as RSCS does (DEARN,
    /// 2026-11-20 and 2026-11-29, `internal/10-wire-format.md` 7.4): mark it,
    /// tell the origin user, and send them a notice file saying how to
    /// PURGE or TRANSFER it. A file from SYSTEM or a notice itself is held
    /// without a word: two nodes must never bounce notices about notices.
    fn hold_undeliverable(&self, f: &crate::spool::FileMeta, on: &str) {
        let mut m = f.clone();
        m.held = Some(on.to_string());
        m.held_until = (self.hold_days > 0)
            .then(|| {
                jiff::Timestamp::from_second(
                    jiff::Timestamp::now().as_second() + 86_400 * i64::from(self.hold_days),
                )
                .ok()
            })
            .flatten()
            .map(|t| t.to_string());
        // The mark first: a fast PURGE must find the file held.
        if let Some(dir) = &self.spool_dir
            && let Err(e) = crate::spool::Spool::new(dir).save_meta(&m)
        {
            warn!(id = f.id, "held file not marked, origin not told: {e}");
            return;
        }
        info!(
            id = f.id,
            on,
            to = format!("{}({})", f.to_node, f.to_user),
            "file held"
        );
        let quiet =
            f.from_user == "SYSTEM" || (f.class == "N" && f.ftype.as_deref() == Some("NOTICE"));
        if quiet || f.from_node.is_empty() || f.from_user.is_empty() {
            return;
        }
        if on == NOTHERE {
            self.message_sender(
                f,
                &format!(
                    "User {} not in CP directory -- file ({:04}) enqueued on link {on}",
                    f.to_user, f.job_id
                ),
            );
        }
        self.message_sender(
            f,
            &format!(
                "Sent file {:04} ({:04}) on link {on} to {}({})",
                f.id, f.job_id, f.to_node, f.to_user
            ),
        );
        if f.from_node != self.node {
            self.send_notice(&m, on);
        }
    }

    /// The notice file for a held file: from SYSTEM, class N, named
    /// `*NOTHERE NOTICE` or `*UNKNOWN NOTICE`, job id 0, as RSCS sends it;
    /// job name SYSTEM and the text are njord's own.
    fn send_notice(&self, f: &crate::spool::FileMeta, on: &str) {
        let Some((link, _)) = self.snapshot().route(&f.from_node) else {
            return info!(id = f.id, to = %f.from_node, "no route back, notice not sent");
        };
        let (Some(kick), Some(dir)) = (self.kick_tx.get(&link).cloned(), self.spool_dir.clone())
        else {
            return;
        };
        let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second())
            .expect("current time is valid");
        let stamp = now.strftime("%Y%m%d%H%M%S").to_string();
        let lines = notice_text(&self.node, f, on);
        let file = njord_proto::sendfile::SendFile {
            job_id: 0,
            from_node: self.node.clone(),
            from_user: "SYSTEM".into(),
            to_node: f.from_node.clone(),
            to_user: f.from_user.clone(),
            file_name: on.to_string(),
            file_type: "NOTICE".into(),
            file_mode: "A".into(),
            mode_number: "1".into(),
            sent: stamp.clone(),
            sent_stck: njord_proto::sendfile::unix_micros_to_stck(now.as_microsecond()),
            changed: stamp,
            // A blank line is one blank, as in RSCS's notice (and CMS).
            records: lines
                .iter()
                .map(|l| njord_proto::ebcdic::encode(if l.is_empty() { " " } else { l }))
                .collect(),
            fixed: None,
            // Job name: the sender, as for njord's own files (RSCS
            // would say RSCS0000; Mike, 2026-12-02).
            style: njord_proto::sendfile::Style {
                class: "N".into(),
                job_name: None,
                priority: 0,
            },
        };
        let (id, to) = (f.id, format!("{}({})", f.from_node, f.from_user));
        tokio::task::spawn_blocking(move || {
            match crate::spool::Spool::outbox(&dir).submit(&link, |_| file.records()) {
                Ok(q) => {
                    let _ = kick.try_send(());
                    info!(id, link, queued = q.id, to, "notice for held file queued");
                }
                Err(e) => warn!(id, to, "notice for held file not queued: {e}"),
            }
        });
    }

    /// Look at the held files for other nodes again, at start and after a
    /// reload: those without a mark (a routing loop, a route naming no
    /// link) and those held on `*UNKNOWN`. Files on `*NOTHERE` are for
    /// local users and stay as they are.
    fn recheck_held(&self) {
        let (Some(dir), Some(tx)) = (self.spool_dir.clone(), self.self_tx.clone()) else {
            return;
        };
        let node = self.node.clone();
        tokio::task::spawn_blocking(move || {
            let held: Vec<_> = crate::spool::Spool::new(&dir)
                .list()
                .into_iter()
                .filter(|m| {
                    m.to_node != node
                        && !m.to_node.is_empty()
                        && m.error.is_none()
                        && m.held.as_deref().is_none_or(|h| h == UNKNOWN)
                })
                .collect();
            if !held.is_empty() {
                let _ = tx.blocking_send(Request::Recheck(held));
            }
        });
    }

    /// Forward the rechecked files that have a route now, out of another
    /// link than the one they came in on. The others stay held without a
    /// word: the origin was told when the file was held first.
    fn recheck(&mut self, files: Vec<crate::spool::FileMeta>) {
        let snap = self.snapshot();
        let mut stay = 0;
        for f in files {
            if self.forwarding.lock().unwrap().contains(&f.id) {
                continue;
            }
            match snap.route(&f.to_node) {
                Some((out, _))
                    if out != f.link
                        && self.kick_tx.contains_key(&out)
                        && !(f.is_job() && self.no_jobs.contains(&out)) =>
                {
                    info!(
                        id = f.id,
                        out,
                        to = format!("{}({})", f.to_node, f.to_user),
                        "held file has a route now"
                    );
                    self.forward_file(&f, false);
                }
                _ => stay += 1,
            }
        }
        if stay > 0 {
            info!(
                files = stay,
                "held files for other nodes still without a route"
            );
        }
    }

    /// Delete held files whose `held_until` has passed, with a log line
    /// each. Nobody is told: there is no RSCS sample for that. Files held
    /// without a date (hold_days 0 then, or held before 2026-12-02) stay.
    fn expire_held(&self) {
        let Some(dir) = self.spool_dir.clone() else {
            return;
        };
        tokio::task::spawn_blocking(move || {
            let spool = crate::spool::Spool::new(&dir);
            let now = jiff::Timestamp::now();
            for m in spool.list() {
                let Some(until) = m
                    .held_until
                    .as_deref()
                    .and_then(|t| t.parse::<jiff::Timestamp>().ok())
                else {
                    continue;
                };
                if m.held.is_none() || until > now {
                    continue;
                }
                match spool.delete(m.id) {
                    Ok(()) => info!(
                        id = m.id,
                        on = m.held.as_deref().unwrap_or_default(),
                        until = %until,
                        from = format!("{}({})", m.from_node, m.from_user),
                        to = format!("{}({})", m.to_node, m.to_user),
                        "held file expired, deleted"
                    ),
                    Err(e) => warn!(id = m.id, "expired held file not deleted: {e}"),
                }
            }
        });
    }

    /// PURGE n and TRANSFER n TO node user, for a held file, from its
    /// origin user. Replies as RSCS (DEARN, 2026-11-29 and 2026-12-02).
    /// Any other file, also one that exists but is not the user's, is
    /// `File n not found`: njord's choice, it tells nobody what others
    /// have here. None: not one of these commands.
    fn held_command(
        &mut self,
        from_user: &str,
        from_node: &str,
        text: &str,
    ) -> Option<Vec<String>> {
        let w: Vec<String> = text.split_whitespace().map(|w| w.to_uppercase()).collect();
        let transfer = match w.first().map(String::as_str) {
            Some("PURGE") => false,
            Some("TRANSFER") => true,
            _ => return None,
        };
        let invalid = || Some(vec!["Invalid keyword ...".to_string()]);
        let Some(id) = w.get(1).and_then(|n| n.parse::<u32>().ok()) else {
            return invalid();
        };
        // As RSCS: `TRANSFER 9999` is invalid, `TRANSFER 9999 TO X` is
        // looked up first (not found).
        if transfer && w.get(2).map(String::as_str) != Some("TO") {
            return invalid();
        }
        let not_found = Some(vec![format!("File {id:04} not found")]);
        let dir = self.spool_dir.clone()?;
        let spool = crate::spool::Spool::new(&dir);
        let Some(mut m) = spool
            .meta(id)
            .filter(|m| m.held.is_some() && m.from_node == from_node && m.from_user == from_user)
        else {
            return not_found;
        };
        let on = m.held.clone().unwrap_or_default();
        if !transfer {
            if w.len() != 2 {
                return invalid();
            }
            return Some(match spool.delete(id) {
                Ok(()) => {
                    info!(
                        id,
                        by = format!("{from_user}@{from_node}"),
                        "held file purged"
                    );
                    vec![format!("1 file(s) purged on link {on}")]
                }
                Err(e) => {
                    warn!(id, "held file not purged: {e}");
                    vec![format!("File {id:04} not purged")]
                }
            });
        }
        let ok_name = |n: &str| {
            !n.is_empty()
                && n.len() <= 8
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "@#$".contains(c))
        };
        let (node, user) = match &w[2..] {
            [to, node, user] if to == "TO" && ok_name(node) && ok_name(user) => {
                (node.clone(), user.clone())
            }
            _ => return invalid(),
        };
        // Unmarked at once: a second TRANSFER must not send it twice.
        m.held = None;
        m.held_until = None;
        if let Err(e) = spool.save_meta(&m) {
            warn!(id, "held file not transferred: {e}");
            return not_found;
        }
        info!(
            id,
            by = format!("{from_user}@{from_node}"),
            to = format!("{node}({user})"),
            "held file transferred"
        );
        let reply = format!("1 file(s) transferred on link {on}");
        let back = self.self_tx.clone();
        tokio::task::spawn_blocking(move || {
            let res = (|| {
                let mut records = spool.records(id)?;
                njord_proto::job::set_destination(&mut records, &node, &user)
                    .map_err(std::io::Error::other)?;
                spool.save_records(id, &records)?;
                m.to_node = node;
                m.to_user = user;
                // Not the link it came in on any more: it may go back out
                // there (to the origin's side).
                m.link = on;
                spool.save_meta(&m)?;
                Ok::<_, std::io::Error>(m)
            })();
            match (res, back) {
                (Ok(m), Some(tx)) => {
                    let _ = tx.blocking_send(Request::Transferred(Box::new(m)));
                }
                (Ok(_), None) => {}
                (Err(e), _) => warn!(id, "transferred file not rewritten, left in the spool: {e}"),
            }
        });
        Some(vec![reply])
    }

    /// Send a message about a received file to its origin user.
    fn message_sender(&self, f: &crate::spool::FileMeta, text: &str) {
        if f.from_node.is_empty() || f.from_user.is_empty() {
            return;
        }
        if f.from_node == self.node {
            // Sent here: the notice goes to the sender's own inbox, from
            // the node, as RSCS's notice comes from @node.
            self.deliver(&f.from_user, &events::now(), &self.node, None, text);
            info!(
                id = f.id,
                to = format!("{}({})", f.from_node, f.from_user),
                text,
                "file notice delivered"
            );
            return;
        }
        // A file from SYSTEM (a notice): RSCS sends the receipt to the
        // node, not to a user SYSTEM (DEARN, 2026-12-02).
        let user = (f.from_user != "SYSTEM").then_some(f.from_user.as_str());
        match Nmr::message(&self.node, None, &f.from_node, user, text)
            .ok_or_else(|| "message too long".to_string())
            .and_then(|n| self.send_to(n))
        {
            Ok(link) => info!(
                link,
                id = f.id,
                to = format!("{}({})", f.from_node, f.from_user),
                text,
                "file notice sent"
            ),
            Err(e) => warn!(id = f.id, "file notice not sent: {e}"),
        }
    }

    /// Write a line to the local user's terminals if `[users] terminals`
    /// and their SET MSG allow it.
    fn to_terminals(&self, user: &str, line: &str) {
        let Some(inbox) = &self.inbox else { return };
        if !self.users.terminals || !inbox.msg_on(user) {
            return;
        }
        let (login, line, user) = (
            self.users.login_for(user),
            line.to_string(),
            user.to_string(),
        );
        tokio::task::spawn_blocking(move || {
            let n = crate::tty::notify(&login, &line);
            tracing::debug!(user, terminals = n, "written to terminals");
        });
    }

    /// Put a message into a local user's inbox, if that user exists.
    fn deliver(
        &self,
        user: &str,
        time: &str,
        from_node: &str,
        from_user: Option<String>,
        text: &str,
    ) {
        let login = self.users.login_for(user);
        let exists = nix::unistd::User::from_name(&login)
            .ok()
            .flatten()
            .is_some();
        if !exists {
            info!(user, login, from = %from_node, "message for an unknown local user, not stored");
            return;
        }
        let Some(inbox) = &self.inbox else { return };
        let m = StoredMessage {
            time: time.to_string(),
            from_node: from_node.to_string(),
            from_user,
            text: text.to_string(),
        };
        if let Err(e) = inbox.store(user, &m) {
            warn!(user, "cannot store message: {e}");
        }
        let hhmmss = jiff::ZonedDateTime::now().strftime("%H:%M:%S").to_string();
        let who = m
            .from_user
            .as_ref()
            .map(|u| format!("({u})"))
            .unwrap_or_default();
        self.to_terminals(
            user,
            &format!("{hhmmss} From {}{who}: {}", m.from_node, m.text),
        );
    }

    fn send_to(&self, nmr: Nmr) -> Result<String, String> {
        let to = nmr.to_node();
        let Some((link, tx)) = self.route_back(&to) else {
            return Err(format!("Location {to} is not defined"));
        };
        if !self.status.get(&link).is_some_and(|s| s.up) {
            return Err(format!("link {link} to {to} is not connected"));
        }
        tx.try_send(nmr)
            .map_err(|_| format!("link {link} is busy"))?;
        Ok(link)
    }

    /// Take over routes, links, users, own commands, max_hops and hold_days from a
    /// reloaded config. Node name and spool stay (they need a restart).
    fn reload(&mut self, r: Reload) {
        self.reload_config(r);
        self.recheck_held();
    }

    fn reload_config(&mut self, r: Reload) {
        let cfg = r.cfg;
        self.links = cfg.links.iter().map(|l| l.name.clone()).collect();
        self.routes = cfg
            .routes
            .iter()
            .filter(|(k, _)| k.as_str() != "default")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        self.default_route = cfg.routes.get("default").cloned();
        self.no_jobs = links_with(&cfg, |l| !l.jobs);
        self.split = links_with(&cfg, |l| l.split_datasets);
        self.own = cfg.commands;
        self.max_hops = cfg.node.max_hops;
        self.hold_days = cfg.node.hold_days;
        self.inbox = self
            .spool_dir
            .as_ref()
            .map(|d| Inbox::new(d, cfg.users.keep_messages));
        self.users = cfg.users;
        self.link_tx = r.link_tx;
        self.kick_tx = r.kick_tx;
    }

    fn request(&mut self, r: Request) {
        match r {
            Request::Reload(r) => self.reload(*r),
            Request::Transferred(f) => self.arrived(*f, true),
            Request::Recheck(files) => self.recheck(files),
            Request::LocalReplies {
                request_id,
                user,
                lines,
            } => self.local_replies(request_id, &user, lines),
            Request::Message {
                from_user,
                to_node,
                to_user,
                text,
                reply,
            } => {
                let res = Nmr::message(
                    &self.node,
                    Some(&from_user),
                    &to_node,
                    to_user.as_deref(),
                    &text,
                )
                .ok_or_else(|| "message too long or names invalid".to_string())
                .and_then(|n| self.send_to(n));
                if let Ok(link) = &res {
                    info!(link, from = %from_user, to = format!("{}@{to_node}", to_user.as_deref().unwrap_or("")), "message sent");
                }
                let _ = reply.send(res);
            }
            Request::Command {
                from_user,
                to_node,
                text,
                reply,
            } => {
                // Upper case, as CMS does for SMSG RSCS CMD: RSCS rejects
                // "q sys" with "Invalid command q" (DEARN, 2026-11-20).
                let text = text.to_uppercase();
                if to_node == self.node {
                    let id = self.local_command(from_user, text);
                    let _ = reply.send(Ok(id));
                    return;
                }
                let res = Nmr::command(&self.node, &from_user, &to_node, &text)
                    .ok_or_else(|| "command too long or names invalid".to_string())
                    .and_then(|n| self.send_to(n))
                    .map(|link| {
                        let id = self.next_id;
                        self.next_id += 1;
                        info!(link, from = %from_user, to = %to_node, text = %text, request_id = id, "command sent");
                        self.pending.push(PendingCommand {
                            request_id: id,
                            user: from_user,
                            node: to_node,
                            text,
                            sent: events::now(),
                            sent_at: Instant::now(),
                            replies: Vec::new(),
                        });
                        id
                    });
                let _ = reply.send(res);
            }
            Request::CommandStatus { request_id, reply } => {
                let _ = reply.send(
                    self.pending
                        .iter()
                        .find(|p| p.request_id == request_id)
                        .cloned(),
                );
            }
            Request::Snapshot { reply } => {
                let _ = reply.send(self.snapshot());
            }
            Request::RouteFile { node, job, reply } => {
                let res = if node == self.node {
                    Err(format!("{node} is this node, not a route"))
                } else {
                    match self.snapshot().route(&node) {
                        None => Err(format!("Location {node} is not defined")),
                        Some((link, _)) if job && self.no_jobs.contains(&link) => {
                            Err(format!("link {link} takes no jobs (jobs = false)"))
                        }
                        Some((link, _)) => self
                            .kick_tx
                            .get(&link)
                            .map(|tx| (link.clone(), tx.clone()))
                            .ok_or_else(|| format!("route to {node} names no link ({link})")),
                    }
                };
                let _ = reply.send(res);
            }
            Request::LocalFile(f) => self.file_received(*f),
            Request::Msg { user, set, reply } => {
                let res = match &self.inbox {
                    None => Err("no spool_dir configured".to_string()),
                    Some(ib) => match set {
                        Some(on) => ib.set_msg(&user, on).map(|_| on).map_err(|e| e.to_string()),
                        None => Ok(ib.msg_on(&user)),
                    },
                };
                let _ = reply.send(res);
            }
            Request::Inbox { user, clear, reply } => {
                let res = match &self.inbox {
                    None => Err("no spool_dir configured, no inboxes".to_string()),
                    Some(ib) => ib.list(&user).map_err(|e| e.to_string()).and_then(|l| {
                        if clear {
                            ib.clear(&user).map_err(|e| e.to_string())?;
                        }
                        Ok(l)
                    }),
                };
                let _ = reply.send(res);
            }
        }
    }

    fn command(&mut self, from_user: &str, from_node: &str, text: &str) {
        let Some((back, tx)) = self.route_back(from_node) else {
            warn!(from = %from_node, text, "command from a node without a route back, dropped");
            return;
        };
        if !self.allow_rate(from_node) {
            warn!(from = %from_node, text, "command rate limit, dropped");
            return;
        }
        let reply_to = (!from_user.is_empty()).then(|| from_user.to_string());
        let node = self.node.clone();
        if let Some(lines) = self.held_command(from_user, from_node, text) {
            send_lines(&node, from_node, reply_to.as_deref(), lines, &back, &tx);
            return;
        }
        let from_node = from_node.to_string();
        match commands::dispatch(&self.snapshot(), &self.own, from_user, &from_node, text) {
            Reply::Lines(lines) => {
                send_lines(
                    &node,
                    &from_node,
                    reply_to.as_deref(),
                    commands::clip(lines, 200),
                    &back,
                    &tx,
                );
            }
            Reply::Program { index } => {
                let c = self.own[index].clone();
                let (fu, t) = (from_user.to_string(), text.to_string());
                tokio::spawn(async move {
                    let lines = match commands::run_program(&c, &fu, &from_node, &node, &t).await {
                        Ok(l) => l,
                        Err(e) => {
                            warn!(command = %t, "program failed: {e}");
                            vec![format!("Command failed at {node}")]
                        }
                    };
                    send_lines(&node, &from_node, reply_to.as_deref(), lines, &back, &tx);
                });
            }
        }
    }
}

impl Router {
    /// A command an API user sent to our own node: answered here, as RSCS
    /// does for `SMSG RSCS CMD <own node> ...`, with the replies as
    /// `command.reply` events instead of going out and back over a link.
    fn local_command(&mut self, user: String, text: String) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        info!(from = %user, text = %text, request_id = id, "command for this node, answered here");
        self.pending.push(PendingCommand {
            request_id: id,
            user: user.clone(),
            node: self.node.clone(),
            text: text.clone(),
            sent: events::now(),
            sent_at: Instant::now(),
            replies: Vec::new(),
        });
        let node = self.node.clone();
        if let Some(lines) = self.held_command(&user, &node, &text) {
            self.local_replies(id, &user, lines);
            return id;
        }
        match commands::dispatch(&self.snapshot(), &self.own, &user, &node, &text) {
            Reply::Lines(lines) => self.local_replies(id, &user, commands::clip(lines, 200)),
            Reply::Program { index } => {
                let c = self.own[index].clone();
                let Some(back) = self.self_tx.clone() else {
                    warn!(command = %text, "no router queue, program not run");
                    return id;
                };
                tokio::spawn(async move {
                    let lines = match commands::run_program(&c, &user, &node, &node, &text).await {
                        Ok(l) => l,
                        Err(e) => {
                            warn!(command = %text, "program failed: {e}");
                            vec![format!("Command failed at {node}")]
                        }
                    };
                    let _ = back
                        .send(Request::LocalReplies {
                            request_id: id,
                            user,
                            lines,
                        })
                        .await;
                });
            }
        }
        id
    }

    /// Replies to a command for our own node, as events.
    fn local_replies(&mut self, request_id: u64, user: &str, lines: Vec<String>) {
        let node = self.node.clone();
        let pending = self.pending.iter_mut().find(|p| p.request_id == request_id);
        let Some(p) = pending else {
            // Older than the reply window: deliver as plain messages.
            for text in lines {
                let time = events::now();
                self.deliver(user, &time, &node, None, &text);
                self.events.send(ApiEvent::MessageReceived {
                    time,
                    from_node: node.clone(),
                    from_user: None,
                    to_user: Some(user.to_string()),
                    text,
                    maybe_request_id: None,
                });
            }
            return;
        };
        for text in lines {
            p.replies.push(text.clone());
            self.events.send(ApiEvent::CommandReply {
                time: events::now(),
                request_id,
                user: p.user.clone(),
                ambiguous: false,
                from_node: node.clone(),
                text,
            });
        }
    }
}

/// Text of the notice file for a held file. njord's own words; the
/// layout follows RSCS's notice (header lines, then what to do).
fn notice_text(node: &str, f: &crate::spool::FileMeta, on: &str) -> Vec<String> {
    let name = match (&f.name, &f.ftype) {
        (Some(n), Some(t)) => format!("{n} {t}"),
        (Some(n), None) => n.clone(),
        _ => "(no name)".into(),
    };
    let why = if on == NOTHERE {
        format!("there is no user {} at this node", f.to_user)
    } else {
        format!("there is no route to node {}", f.to_node)
    };
    let id = format!("{:04}", f.id);
    let until = match f
        .held_until
        .as_deref()
        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
    {
        Some(t) => format!(
            ", at the latest until {}; then it is deleted",
            commands::cp_date(&t.to_zoned_datetime(jiff::tz::TimeZone::system()))
        ),
        None => String::new(),
    };
    let mut out = vec![
        format!("From:       njord at {node}"),
        format!("Regarding:  File sent to {} at {}", f.to_user, f.to_node),
        format!("            File name: {name}, size: {} records", f.records),
        format!("Purge:      CMD {node} PURGE {id}"),
        format!("Transfer:   CMD {node} TRANSFER {id} TO newnode newuser"),
        String::new(),
    ];
    out.extend(wrap(
        &format!(
            "{node} cannot deliver the file shown above: {why}. The file is held \
             at {node} as file {id} until you purge it or send it elsewhere{until}. \
             From CMS, for example:"
        ),
        72,
    ));
    out.extend([
        String::new(),
        format!("   CP SMSG netid CMD {node} TRANSFER {id} TO newnode newuser"),
        format!("   CP SMSG netid CMD {node} PURGE {id}"),
        String::new(),
    ]);
    out.extend(wrap(
        "\"netid\" is your local RSCS machine; \"newnode\" and \"newuser\" are \
         the correct destination.",
        72,
    ));
    out
}

/// Break `text` into lines of at most `width` characters at blanks.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + w.len() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// `Linux 6.12.113+deb13-amd64 (x86_64)` from uname.
fn os_level() -> String {
    match nix::sys::utsname::uname() {
        Ok(u) => format!(
            "{} {} ({})",
            u.sysname().to_string_lossy(),
            u.release().to_string_lossy(),
            u.machine().to_string_lossy()
        ),
        Err(_) => "unknown system".into(),
    }
}

/// CPU time of this process: (user, user + system).
fn cpu() -> (Duration, Duration) {
    use nix::sys::resource::{UsageWho, getrusage};
    match getrusage(UsageWho::RUSAGE_SELF) {
        Ok(r) => {
            let tv = |t: nix::sys::time::TimeVal| {
                Duration::from_secs(t.tv_sec() as u64) + Duration::from_micros(t.tv_usec() as u64)
            };
            let u = tv(r.user_time());
            (u, u + tv(r.system_time()))
        }
        Err(_) => (Duration::ZERO, Duration::ZERO),
    }
}

fn send_lines(
    node: &str,
    to_node: &str,
    to_user: Option<&str>,
    lines: Vec<String>,
    link: &str,
    tx: &mpsc::Sender<Nmr>,
) {
    let n = lines.len();
    for l in lines {
        let Some(m) = Nmr::message(node, None, to_node, to_user, &l) else {
            warn!(line = %l, "reply line not encodable, skipped");
            continue;
        };
        if tx.try_send(m).is_err() {
            warn!(link, "link queue full, reply truncated");
            return;
        }
    }
    info!(
        link,
        to = format!("{}@{to_node}", to_user.unwrap_or("")),
        lines = n,
        "command reply sent"
    );
}

pub async fn run(
    mut router: Router,
    mut rx: mpsc::Receiver<(String, FromLink)>,
    mut api: mpsc::Receiver<Request>,
    mut stop: watch::Receiver<bool>,
) {
    // Held files past their date: at start, then every 10 minutes.
    let mut expiry = tokio::time::interval(EXPIRY_CHECK);
    expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    router.recheck_held();
    loop {
        tokio::select! {
            Some((link, m)) = rx.recv() => match m {
                FromLink::Nmr(n) => router.handle(&link, n),
                FromLink::File(f) => router.file_received(*f),
                FromLink::FileSent(f) => router.file_sent(*f),
            },
            Some(r) = api.recv() => router.request(r),
            _ = expiry.tick() => router.expire_held(),
            _ = stop.changed() => break,
        }
    }
}

/// Names of the links with some property.
fn links_with(cfg: &Config, f: impl Fn(&crate::config::Link) -> bool) -> HashSet<String> {
    let l = cfg.links.iter().filter(|l| f(l));
    l.map(|l| l.name.clone()).collect()
}

const EXPIRY_CHECK: Duration = Duration::from_secs(600);

/// Copy spool file `id` into the queue for link `out`, piece by piece, with
/// its hop count one up; with `split`, as one file per data set. Returns the
/// queued files and the count, or why it cannot go on. Blocking.
fn copy_to_outbox(
    dir: &std::path::Path,
    id: u32,
    out: &str,
    max: u16,
    split: bool,
) -> Result<(Vec<crate::spool::FileMeta>, u16), String> {
    use crate::spool::{NewFile, Spool};
    use njord_proto::job::{srcb, starts_header};
    let unreadable = |e| format!("not readable: {e}");
    let not_queued = |e| format!("not queued on {out}: {e}");
    let outbox = Spool::outbox(dir);
    let mut from = Spool::new(dir).reader(id).map_err(unreadable)?;
    // Files to queue, and whether each has data records.
    let mut parts: Vec<(NewFile, bool)> = Vec::new();
    let mut job_header = Vec::new();
    let mut hops = None;
    loop {
        let (mut records, last) = from.chunk(64 * 1024).map_err(unreadable)?;
        // The outbox keeps files for stream 1 of their kind (SYSOUT or
        // SYSIN); the link picks the stream.
        for r in &mut records {
            r.rcb = match RecordType::of(r.rcb, r.srcb) {
                Some(RecordType::Sysout(_)) => njord_proto::sendfile::STREAM,
                Some(RecordType::Sysin(_)) => njord_proto::job::SYSIN_STREAM,
                _ => return Err(format!("record of no file stream (RCB X'{:02X}')", r.rcb)),
            };
        }
        // The job header is in the first piece.
        if hops.is_none() {
            let h = njord_proto::job::bump_hops(&mut records)
                .map_err(|e| format!("no job header hop count: {e}"))?;
            if h > max {
                return Err(format!("hop count {h} over max_hops {max} (routing loop?)"));
            }
            hops = Some(h);
        }
        let split = split && records.iter().all(|r| !njord_proto::job::is_sysin(r.rcb));
        if !split {
            if parts.is_empty() {
                parts.push((outbox.create().map_err(not_queued)?, true));
            }
            parts[0].0.append(&records).map_err(not_queued)?;
        } else {
            // Runs of records that go to the same place.
            for run in records.chunk_by(|a, b| a.srcb == b.srcb && !starts_header(b)) {
                match run[0].srcb {
                    srcb::JOB_HEADER => job_header.extend_from_slice(run),
                    srcb::JOB_TRAILER => {
                        for (p, _) in &mut parts {
                            p.append(run).map_err(not_queued)?;
                        }
                    }
                    s => {
                        if s == srcb::DATASET_HEADER && starts_header(&run[0]) {
                            let mut p = outbox.create().map_err(not_queued)?;
                            p.append(&job_header).map_err(not_queued)?;
                            parts.push((p, false));
                        }
                        let Some((p, data)) = parts.last_mut() else {
                            return Err("data before the first data set header".into());
                        };
                        *data |= s != srcb::DATASET_HEADER;
                        p.append(run).map_err(not_queued)?;
                    }
                }
            }
        }
        if last {
            break;
        }
    }
    // NJE38 refuses a data set without records just the same.
    parts.retain(|(_, data)| *data);
    if parts.is_empty() {
        return Err("no data set with records".into());
    }
    let mut queued: Vec<crate::spool::FileMeta> = Vec::new();
    for (p, _) in parts {
        match p.finish(out) {
            Ok(m) => queued.push(m),
            Err(e) => {
                // All or none: the file stays in the spool.
                for m in queued {
                    let _ = outbox.delete(m.id);
                }
                return Err(not_queued(e));
            }
        }
    }
    Ok((queued, hops.unwrap_or(0)))
}

/// Takes a spool id out of the forwarding set when the forward ends,
/// whichever way.
struct InFlight(Arc<Mutex<HashSet<u32>>>, u32);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}
