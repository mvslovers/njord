//! Local API: HTTP/JSON over a Unix socket, events as Server-Sent Events.
//! See `internal/03-application-api.md`.
//!
//! The sender of messages and commands is always the Unix user on the
//! other end of the socket (peer credentials), upper-cased, at most 8
//! characters. It cannot be chosen by the client.

use crate::events::{ApiEvent, Events};
use crate::router::Request;
use axum::extract::connect_info::{self, ConnectInfo};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::path::Path as FsPath;
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tracing::{info, warn};

#[derive(Clone)]
struct AppState {
    router: mpsc::Sender<Request>,
    events: Events,
    status: crate::status::Registry,
    users: std::sync::Arc<std::sync::RwLock<crate::config::Users>>,
    /// Own node name and the spool, if there is one.
    node: String,
    spool: Option<crate::spool::Spool>,
    outbox: Option<crate::spool::Spool>,
}

/// Who is on the other end of the socket.
#[derive(Clone, Debug)]
struct Peer {
    uid: Option<u32>,
}

impl connect_info::Connected<axum::serve::IncomingStream<'_, UnixListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, UnixListener>) -> Self {
        Peer {
            uid: stream.io().peer_cred().ok().map(|c| c.uid()),
        }
    }
}

/// The NJE user name for a Unix uid: login, upper case, at most 8.
/// The caller: NJE user name and operator rights.
struct Who {
    user: String,
    ops: bool,
}

fn who(st: &AppState, uid: Option<u32>) -> Result<Who, ApiError> {
    let uid = uid.ok_or_else(|| ApiError::forbidden("no peer credentials"))?;
    let pw = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .ok_or_else(|| ApiError::forbidden("unknown uid"))?;
    let name = st.users.read().unwrap().nje_for(&pw.name);
    if name.is_empty()
        || name.len() > 8
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@#$".contains(c))
    {
        return Err(ApiError::forbidden(&format!(
            "login {:?} is not a valid NJE user (1-8 of A-Z 0-9 @#$); map it in [users.map]",
            pw.name
        )));
    }
    let ops = uid == 0
        || uid == nix::unistd::getuid().as_raw()
        || st.users.read().unwrap().ops.iter().any(|o| o == &pw.name);
    Ok(Who { user: name, ops })
}

struct ApiError(StatusCode, String);

impl ApiError {
    fn forbidden(m: &str) -> Self {
        ApiError(StatusCode::FORBIDDEN, m.to_string())
    }
    fn bad(m: &str) -> Self {
        ApiError(StatusCode::BAD_REQUEST, m.to_string())
    }
    fn unavailable(m: &str) -> Self {
        ApiError(StatusCode::SERVICE_UNAVAILABLE, m.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

fn node_name(s: &str) -> Result<String, ApiError> {
    let n = s.trim().to_uppercase();
    if n.is_empty()
        || n.len() > 8
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@#$".contains(c))
    {
        return Err(ApiError::bad(&format!("{s:?} is not a node or user name")));
    }
    Ok(n)
}

async fn ask<T>(
    st: &AppState,
    make: impl FnOnce(oneshot::Sender<T>) -> Request,
) -> Result<T, ApiError> {
    let (tx, rx) = oneshot::channel();
    st.router
        .send(make(tx))
        .await
        .map_err(|_| ApiError::unavailable("daemon stopping"))?;
    rx.await
        .map_err(|_| ApiError::unavailable("daemon stopping"))
}

#[derive(Deserialize)]
struct MessageIn {
    /// `USER@NODE`, or `NODE` for the operator console.
    to: String,
    text: String,
}

#[derive(Serialize)]
struct MessageOut {
    link: String,
}

async fn post_message(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(m): Json<MessageIn>,
) -> Result<Json<MessageOut>, ApiError> {
    let from_user = who(&st, peer.uid)?.user;
    let (to_user, to_node) = match m.to.split_once('@') {
        Some((u, n)) => (Some(node_name(u)?), node_name(n)?),
        None => (None, node_name(&m.to)?),
    };
    let res = ask(&st, |reply| Request::Message {
        from_user,
        to_node,
        to_user,
        text: m.text,
        reply,
    })
    .await?;
    res.map(|link| Json(MessageOut { link }))
        .map_err(|e| ApiError(StatusCode::UNPROCESSABLE_ENTITY, e))
}

#[derive(Deserialize)]
struct CommandIn {
    node: String,
    text: String,
}

#[derive(Serialize)]
struct CommandOut {
    request_id: u64,
}

async fn post_command(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(c): Json<CommandIn>,
) -> Result<Json<CommandOut>, ApiError> {
    let from_user = who(&st, peer.uid)?.user;
    let to_node = node_name(&c.node)?;
    let res = ask(&st, |reply| Request::Command {
        from_user,
        to_node,
        text: c.text,
        reply,
    })
    .await?;
    res.map(|request_id| Json(CommandOut { request_id }))
        .map_err(|e| ApiError(StatusCode::UNPROCESSABLE_ENTITY, e))
}

async fn get_command(
    State(st): State<AppState>,
    Path(id): Path<u64>,
) -> Result<Response, ApiError> {
    match ask(&st, |reply| Request::CommandStatus {
        request_id: id,
        reply,
    })
    .await?
    {
        Some(p) => Ok(Json(p).into_response()),
        None => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no command {id} (or older than the reply window)"),
        )),
    }
}

#[derive(Serialize)]
struct LinkOut {
    name: String,
    up: bool,
    /// `active`, `drain` or `stopped`, as set by an operator.
    mode: crate::status::Mode,
    since: Option<String>,
    signons: u64,
    last_down: Option<String>,
}

/// Start, stop or drain a link; operators only. Answers with the mode
/// now set; the link gets there in its own time (`drain` waits for the
/// streams in flight).
async fn post_link_control(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path((name, action)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    use crate::status::Mode;
    let w = who(&st, peer.uid)?;
    if !w.ops {
        return Err(ApiError::forbidden(
            "only operators may start, stop or drain links",
        ));
    }
    let mode = match action.as_str() {
        "start" => Mode::Active,
        "stop" => Mode::Stopped,
        "drain" => Mode::Drain,
        _ => {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                format!("no link action {action:?}"),
            ));
        }
    };
    let name = name.to_uppercase();
    let before = st
        .status
        .mode(&name)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("no link {name}")))?;
    // Drain of a stopped link changes nothing: it stays stopped.
    let mode = if mode == Mode::Drain && before == Mode::Stopped {
        Mode::Stopped
    } else {
        mode
    };
    st.status.set_mode(&name, mode);
    info!(link = %name, user = %w.user, ?before, ?mode, "link {action} by API");
    Ok(Json(serde_json::json!({ "name": name, "mode": mode })).into_response())
}

async fn get_links(State(st): State<AppState>) -> Result<Json<Vec<LinkOut>>, ApiError> {
    let snap = ask(&st, |reply| Request::Snapshot { reply }).await?;
    Ok(Json(
        snap.links
            .iter()
            .map(|(name, up)| {
                let s = st.status.get(name);
                LinkOut {
                    name: name.clone(),
                    up: *up,
                    mode: st.status.mode(name).unwrap_or_default(),
                    since: s
                        .as_ref()
                        .map(|s| humantime::format_rfc3339_seconds(s.since).to_string()),
                    signons: s.as_ref().map_or(0, |s| s.ups),
                    last_down: s.and_then(|s| s.last_down),
                }
            })
            .collect(),
    ))
}

#[derive(Serialize)]
struct RouteOut {
    node: String,
    link: String,
}

async fn get_routes(State(st): State<AppState>) -> Result<Json<Vec<RouteOut>>, ApiError> {
    let snap = ask(&st, |reply| Request::Snapshot { reply }).await?;
    let mut out: Vec<RouteOut> = snap
        .links
        .iter()
        .map(|(l, _)| RouteOut {
            node: l.clone(),
            link: l.clone(),
        })
        .collect();
    out.extend(snap.routes.iter().map(|(n, l)| RouteOut {
        node: n.clone(),
        link: l.clone(),
    }));
    if let Some(d) = snap.default_route {
        out.push(RouteOut {
            node: "*".into(),
            link: d,
        });
    }
    Ok(Json(out))
}

#[derive(Serialize)]
struct StatusOut {
    node: String,
    version: String,
    uptime_secs: u64,
    links_up: usize,
    links: usize,
}

async fn get_status(State(st): State<AppState>) -> Result<Json<StatusOut>, ApiError> {
    let s = ask(&st, |reply| Request::Snapshot { reply }).await?;
    Ok(Json(StatusOut {
        node: s.node,
        version: s.version,
        uptime_secs: s.uptime.as_secs(),
        links_up: s.links.iter().filter(|(_, u)| *u).count(),
        links: s.links.len(),
    }))
}

async fn get_events(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let w = who(&st, peer.uid)?;
    let stream = BroadcastStream::new(st.events.subscribe()).filter_map(move |e| match e {
        Ok(ev) if !ev.visible_to(&w.user, w.ops) => None,
        Ok(ev) => {
            let name = match &ev {
                ApiEvent::MessageReceived { .. } => "message.received",
                ApiEvent::CommandReply { .. } => "command.reply",
                ApiEvent::FileReceived { .. } => "file.received",
                ApiEvent::FileSent { .. } => "file.sent",
                ApiEvent::LinkUp { .. } => "link.up",
                ApiEvent::LinkDown { .. } => "link.down",
            };
            Some(Ok(Event::default()
                .event(name)
                .json_data(&ev)
                .unwrap_or_default()))
        }
        // A slow client missed events; tell it instead of failing.
        Err(_) => Some(Ok(Event::default().event("lagged").data("{}"))),
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize)]
struct SettingsIn {
    msg: Option<bool>,
}

async fn settings(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    body: Option<Json<SettingsIn>>,
) -> Result<Response, ApiError> {
    let user = who(&st, peer.uid)?.user;
    let set = body.and_then(|Json(b)| b.msg);
    let res = ask(&st, |reply| Request::Msg { user, set, reply }).await?;
    res.map(|msg| Json(serde_json::json!({ "msg": msg })).into_response())
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e))
}

#[derive(Deserialize)]
struct InboxQuery {
    /// Operators may read another user's inbox.
    user: Option<String>,
}

async fn inbox(
    st: &AppState,
    peer: &Peer,
    q: InboxQuery,
    clear: bool,
) -> Result<Response, ApiError> {
    let w = who(st, peer.uid)?;
    let user = match q.user {
        Some(u) if !w.ops && u.to_uppercase() != w.user => {
            return Err(ApiError::forbidden("only operators may read other inboxes"));
        }
        Some(u) => node_name(&u)?,
        None => w.user,
    };
    let res = ask(st, |reply| Request::Inbox { user, clear, reply }).await?;
    res.map(|l| Json(l).into_response())
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e))
}

async fn get_inbox(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    axum::extract::Query(q): axum::extract::Query<InboxQuery>,
) -> Result<Response, ApiError> {
    inbox(&st, &peer, q, false).await
}

async fn delete_inbox(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    axum::extract::Query(q): axum::extract::Query<InboxQuery>,
) -> Result<Response, ApiError> {
    inbox(&st, &peer, q, true).await
}

#[derive(Deserialize)]
struct SpoolQuery {
    /// Operators: list another user's files ("*" for all).
    user: Option<String>,
    /// `text` (default): decoded lines; `raw`: the stored records.
    format: Option<String>,
}

fn spool_of(st: &AppState) -> Result<crate::spool::Spool, ApiError> {
    st.spool
        .clone()
        .ok_or_else(|| ApiError::unavailable("no spool_dir configured"))
}

/// Whether `w` may see file `m`: their own (for them at this node), or
/// everything for operators.
fn may_see(st: &AppState, w: &Who, m: &crate::spool::FileMeta) -> bool {
    w.ops || (m.to_node == st.node && m.to_user == w.user)
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn get_spool(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    axum::extract::Query(q): axum::extract::Query<SpoolQuery>,
) -> Result<Response, ApiError> {
    let w = who(&st, peer.uid)?;
    let sp = spool_of(&st)?;
    let filter = match q.user.as_deref() {
        Some(_) if !w.ops => return Err(ApiError::forbidden("only operators may pass user")),
        Some("*") => None,
        Some(u) => Some(node_name(u)?),
        None => Some(w.user.clone()),
    };
    let node = st.node.clone();
    let list = blocking(move || sp.list()).await?;
    let files: Vec<_> = list
        .into_iter()
        .filter(|m| match &filter {
            None => true,
            Some(u) => m.to_node == node && &m.to_user == u,
        })
        .collect();
    Ok(Json(serde_json::json!({ "files": files })).into_response())
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "no such spool file".into())
}

async fn get_spool_file(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<u32>,
    axum::extract::Query(q): axum::extract::Query<SpoolQuery>,
) -> Result<Response, ApiError> {
    let w = who(&st, peer.uid)?;
    let sp = spool_of(&st)?;
    let sp2 = sp.clone();
    let meta = blocking(move || sp2.meta(id))
        .await?
        .ok_or_else(not_found)?;
    if !may_see(&st, &w, &meta) {
        return Err(not_found());
    }
    let recs = blocking(move || sp.records(id))
        .await?
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match q.format.as_deref().unwrap_or("text") {
        "text" => {
            let (kind, lines, error) = match crate::spool::content(&recs) {
                Ok(crate::spool::Content::Netdata(r)) => {
                    ("netdata", crate::spool::text_lines(&r), None)
                }
                Ok(crate::spool::Content::Records(r)) => {
                    ("records", crate::spool::text_lines(&r), None)
                }
                Err(e) => ("undecoded", Vec::new(), Some(e)),
            };
            Ok(Json(serde_json::json!({
                "file": meta, "content": kind, "lines": lines, "error": error,
            }))
            .into_response())
        }
        "raw" => {
            let recs: Vec<_> = recs
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "rcb": r.rcb, "srcb": r.srcb,
                        "data": r.data().map(|d| d.iter().map(|b| format!("{b:02X}")).collect::<String>()).unwrap_or_default(),
                    })
                })
                .collect();
            Ok(Json(serde_json::json!({ "file": meta, "records": recs })).into_response())
        }
        f => Err(ApiError::bad(&format!("unknown format {f:?} (text, raw)"))),
    }
}

async fn delete_spool_file(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<u32>,
) -> Result<Response, ApiError> {
    let w = who(&st, peer.uid)?;
    let sp = spool_of(&st)?;
    let sp2 = sp.clone();
    let meta = blocking(move || sp2.meta(id))
        .await?
        .ok_or_else(not_found)?;
    if !may_see(&st, &w, &meta) {
        return Err(not_found());
    }
    blocking(move || sp.delete(id))
        .await?
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    info!(id, user = %w.user, "spool file purged");
    Ok(Json(serde_json::json!({ "purged": id })).into_response())
}

/// Largest request that hands in a file (axum's default is 2 MB). The whole
/// file is in memory while it is queued.
const FILE_MAX: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct FileIn {
    /// `USER@NODE`.
    to: String,
    /// CMS file name and type.
    name: String,
    ftype: String,
    /// The file as text lines; each becomes one record (CP037).
    lines: Vec<String>,
    /// Last change of the file, RFC 3339; default now.
    changed: Option<String>,
    /// Record format: `V` (default) or `F`.
    recfm: Option<String>,
    /// Record length for `F`, default 80.
    lrecl: Option<u32>,
}

/// The fixed record length asked for, None for RECFM V.
fn fixed_lrecl(f: &FileIn) -> Result<Option<u32>, ApiError> {
    let recfm = f.recfm.as_deref().unwrap_or("V").to_uppercase();
    match (recfm.as_str(), f.lrecl) {
        ("V", None) => Ok(None),
        ("V", Some(_)) => Err(ApiError::bad("lrecl needs recfm F")),
        ("F", l) => match l.unwrap_or(80) {
            l @ 1..=65535 => Ok(Some(l)),
            _ => Err(ApiError::bad("lrecl must be 1 to 65535")),
        },
        _ => Err(ApiError::bad("recfm must be F or V")),
    }
}

/// CMS file name or type: 1-8 of A-Z 0-9 $ # @ + - : _ (upper-cased).
fn cms_name(s: &str, what: &str) -> Result<String, ApiError> {
    let n = s.trim().to_uppercase();
    if n.is_empty()
        || n.len() > 8
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "$#@+-:_".contains(c))
    {
        return Err(ApiError::bad(&format!(
            "{s:?} is not a CMS file {what} (1-8 of A-Z 0-9 $#@+-:_)"
        )));
    }
    Ok(n)
}

/// `yyyymmddhhmmss` in UTC.
fn digits(t: jiff::Timestamp) -> String {
    t.strftime("%Y%m%d%H%M%S").to_string()
}

async fn post_file(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(f): Json<FileIn>,
) -> Result<Response, ApiError> {
    let from_user = who(&st, peer.uid)?.user;
    let outbox = st
        .outbox
        .clone()
        .ok_or_else(|| ApiError::unavailable("no spool_dir configured"))?;
    let (to_user, to_node) =
        f.to.split_once('@')
            .ok_or_else(|| ApiError::bad("to must be USER@NODE"))?;
    let (to_user, to_node) = (node_name(to_user)?, node_name(to_node)?);
    let (name, ftype) = (cms_name(&f.name, "name")?, cms_name(&f.ftype, "type")?);
    let changed = match &f.changed {
        Some(c) => c
            .parse::<jiff::Timestamp>()
            .map_err(|e| ApiError::bad(&format!("changed: {e}")))?,
        None => jiff::Timestamp::now(),
    };
    if f.lines.is_empty() {
        // CMS has no empty files; no capture shows NETDATA without data.
        return Err(ApiError::bad("the file is empty"));
    }
    if let Some((i, _)) = f
        .lines
        .iter()
        .enumerate()
        .find(|(_, l)| l.chars().any(|c| c as u32 > 0xFF))
    {
        return Err(ApiError::bad(&format!(
            "line {} has characters outside CP037 (Latin-1)",
            i + 1
        )));
    }
    let records: Vec<Vec<u8>> = f
        .lines
        .iter()
        .map(|l| {
            // CMS has no empty records; an empty line is one blank.
            let l = if l.is_empty() { " " } else { l.as_str() };
            njord_proto::ebcdic::encode(l)
        })
        .collect();
    if records.iter().any(|r| r.len() > 65535) {
        return Err(ApiError::bad("a line is longer than 65535 bytes"));
    }
    let fixed = fixed_lrecl(&f)?;
    if let Some(l) = fixed {
        if let Some(i) = records.iter().position(|r| r.len() > l as usize) {
            return Err(ApiError::bad(&format!(
                "line {} has {} characters, more than lrecl {l}",
                i + 1,
                records[i].len()
            )));
        }
    }
    let local = to_node == st.node;
    if local {
        let login = st.users.read().unwrap().login_for(&to_user);
        if nix::unistd::User::from_name(&login)
            .ok()
            .flatten()
            .is_none()
        {
            return Err(ApiError(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("no local user {to_user} (login {login})"),
            ));
        }
    }
    let route = if local {
        None
    } else {
        let node = to_node.clone();
        Some(
            ask(&st, |reply| Request::RouteFile {
                node,
                job: false,
                reply,
            })
            .await?
            .map_err(|e| ApiError(StatusCode::UNPROCESSABLE_ENTITY, e))?,
        )
    };
    // Whole seconds, as RSCS stamps a file `[cap]`.
    let sent = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second())
        .expect("current time is valid");
    let file = njord_proto::sendfile::SendFile {
        job_id: 0,
        from_node: st.node.clone(),
        from_user: from_user.clone(),
        to_node,
        to_user,
        file_name: name,
        file_type: ftype,
        file_mode: "A".into(),
        mode_number: "1".into(),
        sent: digits(sent),
        sent_stck: njord_proto::sendfile::unix_micros_to_stck(sent.as_microsecond()),
        changed: digits(changed),
        records,
        fixed,
        style: Default::default(),
    };
    let Some((link, kick)) = route else {
        // For a user on this node: straight into the spool, as if it had
        // come in on a link, numbered by the spool.
        let spool = spool_of(&st)?;
        let n = st.node.clone();
        let meta = blocking(move || {
            spool.submit(&n, |id| {
                let mut file = file;
                file.job_id = id as u16;
                file.records()
            })
        })
        .await?
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        info!(
            id = meta.id,
            from = %from_user,
            to = format!("{}({})", meta.to_node, meta.to_user),
            records = meta.records,
            "file delivered locally"
        );
        let id = meta.id;
        st.router
            .send(Request::LocalFile(Box::new(meta)))
            .await
            .map_err(|_| ApiError::unavailable("router gone"))?;
        return Ok(Json(serde_json::json!({ "id": id, "local": true })).into_response());
    };
    let l = link.clone();
    let meta = blocking(move || {
        outbox.submit(&l, |id| {
            let mut file = file;
            file.job_id = id as u16;
            file.records()
        })
    })
    .await?
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    info!(
        id = meta.id,
        link,
        from = %from_user,
        to = format!("{}({})", meta.to_node, meta.to_user),
        records = meta.records,
        "file queued"
    );
    let _ = kick.try_send(()); // full: the link is told already
    Ok(Json(serde_json::json!({ "id": meta.id, "link": link })).into_response())
}

#[derive(Deserialize)]
struct JobIn {
    /// The node the job is to run on.
    node: String,
    /// The cards as text lines, at most 80 characters each (CP037).
    lines: Vec<String>,
}

/// Cards of a job in EBCDIC, without the padding.
fn job_cards(lines: &[String]) -> Result<Vec<Vec<u8>>, ApiError> {
    use njord_proto::sendfile::CARD;
    if lines.iter().all(|l| l.trim().is_empty()) {
        return Err(ApiError::bad("the job is empty"));
    }
    for (i, l) in lines.iter().enumerate() {
        let n = i + 1;
        if l.contains('\t') {
            return Err(ApiError::bad(&format!("line {n} has a tab; use blanks")));
        }
        if l.chars().any(|c| c.is_control() || c as u32 > 0xFF) {
            return Err(ApiError::bad(&format!(
                "line {n} has characters outside CP037 (Latin-1)"
            )));
        }
        // Blanks beyond column 80 carry nothing.
        let len = l.trim_end_matches(' ').chars().count();
        if len > CARD {
            return Err(ApiError::bad(&format!(
                "line {n} has {len} characters, a card has {CARD}"
            )));
        }
    }
    Ok(lines
        .iter()
        .map(|l| njord_proto::ebcdic::encode(l.trim_end_matches(' ')))
        .collect())
}

/// Send a job to another node. Who may run what there is for that node to
/// decide; njord names the real local user.
async fn post_job(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(j): Json<JobIn>,
) -> Result<Response, ApiError> {
    let from_user = who(&st, peer.uid)?.user;
    let outbox = st
        .outbox
        .clone()
        .ok_or_else(|| ApiError::unavailable("no spool_dir configured"))?;
    let to_node = node_name(&j.node)?;
    let cards = job_cards(&j.lines)?;
    let unprocessable = |e: String| ApiError(StatusCode::UNPROCESSABLE_ENTITY, e);
    if to_node == st.node {
        return Err(unprocessable(format!(
            "{to_node} is this node, and njord runs no jobs"
        )));
    }
    let node = to_node.clone();
    let (link, kick) = ask(&st, |reply| Request::RouteFile {
        node,
        job: true,
        reply,
    })
    .await?
    .map_err(unprocessable)?;
    let mut job = njord_proto::submit::SubmitJob {
        job_id: 0,
        from_node: st.node.clone(),
        from_user: from_user.clone(),
        to_node,
        job_name: njord_proto::submit::job_name(&j.lines[0]).unwrap_or_else(|| from_user.clone()),
        sent_stck: njord_proto::sendfile::unix_micros_to_stck(
            jiff::Timestamp::now().as_second() * 1_000_000,
        ),
        cards,
    };
    let l = link.clone();
    let meta = blocking(move || {
        outbox.submit(&l, |id| {
            job.job_id = id as u16;
            job.records()
        })
    })
    .await?
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    info!(
        id = meta.id,
        link,
        from = %from_user,
        to = %meta.to_node,
        job = %meta.job_name,
        cards = meta.records,
        "job queued"
    );
    let _ = kick.try_send(()); // full: the link is told already
    Ok(Json(serde_json::json!({
        "id": meta.id, "link": link, "job_name": meta.job_name,
    }))
    .into_response())
}

/// Whether `w` may see or cancel queued file `m`: their own, or all for
/// operators.
fn may_see_queued(st: &AppState, w: &Who, m: &crate::spool::FileMeta) -> bool {
    w.ops || (m.from_node == st.node && m.from_user == w.user)
}

async fn get_outbox(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
) -> Result<Response, ApiError> {
    let w = who(&st, peer.uid)?;
    let ob = st
        .outbox
        .clone()
        .ok_or_else(|| ApiError::unavailable("no spool_dir configured"))?;
    let list = blocking(move || ob.list()).await?;
    let files: Vec<_> = list
        .into_iter()
        .filter(|m| may_see_queued(&st, &w, m))
        .collect();
    Ok(Json(serde_json::json!({ "files": files })).into_response())
}

async fn delete_outbox(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<u32>,
) -> Result<Response, ApiError> {
    let w = who(&st, peer.uid)?;
    let ob = st
        .outbox
        .clone()
        .ok_or_else(|| ApiError::unavailable("no spool_dir configured"))?;
    let ob2 = ob.clone();
    let meta = blocking(move || ob2.meta(id))
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such queued file".into()))?;
    if !may_see_queued(&st, &w, &meta) {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "no such queued file".into(),
        ));
    }
    blocking(move || ob.delete(id))
        .await?
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    info!(id, user = %w.user, "queued file cancelled");
    Ok(Json(serde_json::json!({ "cancelled": id })).into_response())
}

/// Create the socket with its permissions. Errors here stop the daemon.
pub fn bind(cfg: &crate::config::Api) -> std::io::Result<UnixListener> {
    let path = &cfg.socket;
    if path.as_os_str().len() >= 100 {
        return Err(std::io::Error::other(format!(
            "API socket path too long ({} bytes, Unix sockets allow about 100): {}",
            path.as_os_str().len(),
            path.display()
        )));
    }
    if FsPath::new(path).exists() {
        std::fs::remove_file(path)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let listener = UnixListener::bind(path)?;
    let mode = u32::from_str_radix(cfg.mode.trim_start_matches("0o"), 8)
        .map_err(|_| std::io::Error::other(format!("api.mode {:?} is not octal", cfg.mode)))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    info!(socket = %path.display(), mode = format!("{mode:o}"), "API listening");
    Ok(listener)
}

pub async fn serve(
    listener: UnixListener,
    cfg: crate::config::Api,
    router: mpsc::Sender<Request>,
    status: crate::status::Registry,
    users: std::sync::Arc<std::sync::RwLock<crate::config::Users>>,
    node: crate::config::Node,
    mut stop: watch::Receiver<bool>,
) {
    let st = AppState {
        router,
        events: status.events(),
        status,
        users,
        spool: node.spool_dir.as_deref().map(crate::spool::Spool::new),
        outbox: node.spool_dir.as_deref().map(crate::spool::Spool::outbox),
        node: node.name,
    };
    let app = Router::new()
        .route("/v1/messages", post(post_message))
        .route("/v1/commands", post(post_command))
        .route("/v1/commands/{id}", get(get_command))
        .route("/v1/links", get(get_links))
        .route("/v1/links/{name}/{action}", post(post_link_control))
        .route("/v1/routes", get(get_routes))
        .route("/v1/status", get(get_status))
        .route("/v1/events", get(get_events))
        .route("/v1/inbox", get(get_inbox).delete(delete_inbox))
        .route("/v1/settings", get(settings).post(settings))
        .route("/v1/spool", get(get_spool))
        .route(
            "/v1/spool/{id}",
            get(get_spool_file).delete(delete_spool_file),
        )
        .route(
            "/v1/files",
            post(post_file).layer(DefaultBodyLimit::max(FILE_MAX)),
        )
        .route(
            "/v1/jobs",
            post(post_job).layer(DefaultBodyLimit::max(FILE_MAX)),
        )
        .route("/v1/outbox", get(get_outbox))
        .route("/v1/outbox/{id}", axum::routing::delete(delete_outbox))
        .with_state(st);
    let serve = axum::serve(listener, app.into_make_service_with_connect_info::<Peer>())
        .with_graceful_shutdown(async move {
            let _ = stop.changed().await;
        });
    if let Err(e) = serve.await {
        warn!("API server: {e}");
    }
    let _ = std::fs::remove_file(&cfg.socket);
}
