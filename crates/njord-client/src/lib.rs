//! Client for the njordd local API: HTTP/1.1 and JSON over a Unix socket,
//! events as Server-Sent Events. Blocking, no runtime, few dependencies.
//! See `internal/03-application-api.md`.

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default socket path.
pub const DEFAULT_SOCKET: &str = "/run/njord/njord.sock";

#[derive(Debug)]
pub enum Error {
    /// The daemon could not be reached.
    Connect(String),
    /// The daemon answered with an error status.
    Api { status: u16, message: String },
    /// Anything else (I/O, bad response).
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Connect(m) => write!(f, "cannot reach njordd: {m}"),
            Error::Api { message, .. } => write!(f, "{message}"),
            Error::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn other<E: std::fmt::Display>(e: E) -> Error {
    Error::Other(e.to_string())
}

#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

/// An HTTP response body reader that understands chunked encoding.
struct Body<R> {
    r: BufReader<R>,
    chunked: bool,
    left: Option<usize>, // remaining bytes of the current chunk / content
    done: bool,
}

impl<R: Read> Read for Body<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        if self.chunked && self.left == Some(0) {
            // Read the next chunk header (after the CRLF of the last one).
            let mut line = String::new();
            loop {
                line.clear();
                if self.r.read_line(&mut line)? == 0 {
                    self.done = true;
                    return Ok(0);
                }
                if !line.trim().is_empty() {
                    break;
                }
            }
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or("0"), 16)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if size == 0 {
                self.done = true;
                return Ok(0);
            }
            self.left = Some(size);
        }
        let want = match self.left {
            Some(n) => buf.len().min(n),
            None => buf.len(),
        };
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            self.done = true;
        }
        if let Some(l) = self.left.as_mut() {
            *l -= n;
            if !self.chunked && *l == 0 {
                self.done = true;
            }
        }
        Ok(n)
    }
}

impl Client {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Client {
            socket: socket.as_ref().to_path_buf(),
        }
    }

    /// Socket from `NJORD_SOCKET`, else `socket = "…"` in
    /// `~/.config/njord/client.toml`, else the default.
    pub fn from_env() -> Self {
        if let Ok(s) = std::env::var("NJORD_SOCKET") {
            return Client::new(s);
        }
        let file = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|d| d.join("njord/client.toml"));
        if let Ok(text) = file
            .and_then(|f| std::fs::read_to_string(f).map_err(|_| std::env::VarError::NotPresent))
        {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "socket" {
                        return Client::new(v.trim().trim_matches('"'));
                    }
                }
            }
        }
        Client::new(DEFAULT_SOCKET)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Body<UnixStream>)> {
        let mut s = UnixStream::connect(&self.socket)
            .map_err(|e| Error::Connect(format!("{}: {e}", self.socket.display())))?;
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: njordd\r\nConnection: close\r\n");
        if !body.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(&body);
        // A refused request (too big) is answered before it is read in full:
        // the answer says more than the write error.
        let written = s.write_all(req.as_bytes());
        let mut r = BufReader::new(s);
        let mut line = String::new();
        let read = r.read_line(&mut line);
        if line.is_empty() {
            written.map_err(other)?;
        }
        read.map_err(other)?;
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| Error::Other(format!("bad HTTP status line {line:?}")))?;
        let (mut chunked, mut len) = (false, None);
        loop {
            line.clear();
            r.read_line(&mut line).map_err(other)?;
            let l = line.trim_end();
            if l.is_empty() {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "transfer-encoding" if v.trim().eq_ignore_ascii_case("chunked") => {
                        chunked = true
                    }
                    "content-length" => len = v.trim().parse().ok(),
                    _ => {}
                }
            }
        }
        let left = if chunked { Some(0) } else { len };
        Ok((
            status,
            Body {
                r,
                chunked,
                left,
                done: !chunked && len == Some(0),
            },
        ))
    }

    fn json(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let (status, mut b) = self.request(method, path, body)?;
        let mut text = String::new();
        b.read_to_string(&mut text).map_err(other)?;
        let v: Value = if text.trim().is_empty() {
            Value::Null
        } else {
            match serde_json::from_str(&text) {
                Ok(v) => v,
                // Not from our handlers, e.g. HTTP 413 as plain text.
                Err(_) if !(200..300).contains(&status) => Value::Null,
                Err(e) => return Err(Error::Other(format!("bad JSON from njordd: {e}"))),
            }
        };
        if !(200..300).contains(&status) {
            let message = v
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| (status == 413).then(|| "too big for njordd to take".into()))
                // No error text: an endpoint this daemon lacks (older
                // version) or a proxy in between.
                .unwrap_or_else(|| format!("njordd answered HTTP {status} for {method} {path}"));
            return Err(Error::Api { status, message });
        }
        Ok(v)
    }

    /// Send a message to `USER@NODE`, or to the console of `NODE`.
    pub fn message(&self, to: &str, text: &str) -> Result<Value> {
        self.json(
            "POST",
            "/v1/messages",
            Some(&serde_json::json!({ "to": to, "text": text })),
        )
    }

    /// Send a command; returns its request id.
    pub fn command(&self, node: &str, text: &str) -> Result<u64> {
        let v = self.json(
            "POST",
            "/v1/commands",
            Some(&serde_json::json!({ "node": node, "text": text })),
        )?;
        v.get("request_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::Other("no request_id in answer".into()))
    }

    pub fn command_status(&self, id: u64) -> Result<Value> {
        self.json("GET", &format!("/v1/commands/{id}"), None)
    }

    pub fn links(&self) -> Result<Value> {
        self.json("GET", "/v1/links", None)
    }

    /// Start, stop or drain a link (`action`); operators only.
    pub fn link_control(&self, name: &str, action: &str) -> Result<Value> {
        self.json("POST", &format!("/v1/links/{name}/{action}"), None)
    }

    pub fn routes(&self) -> Result<Value> {
        self.json("GET", "/v1/routes", None)
    }

    /// Messages in the caller's inbox (operators: `user` for another).
    pub fn inbox(&self, user: Option<&str>) -> Result<Value> {
        let q = user.map(|u| format!("?user={u}")).unwrap_or_default();
        self.json("GET", &format!("/v1/inbox{q}"), None)
    }

    /// Return and delete the messages in the inbox.
    pub fn clear_inbox(&self, user: Option<&str>) -> Result<Value> {
        let q = user.map(|u| format!("?user={u}")).unwrap_or_default();
        self.json("DELETE", &format!("/v1/inbox{q}"), None)
    }

    /// Read (None) or set CP SET MSG for the caller.
    pub fn msg(&self, on: Option<bool>) -> Result<Value> {
        match on {
            None => self.json("GET", "/v1/settings", None),
            Some(b) => self.json(
                "POST",
                "/v1/settings",
                Some(&serde_json::json!({ "msg": b })),
            ),
        }
    }

    /// Files in the caller's spool (operators: `user`, or `*` for all).
    pub fn spool(&self, user: Option<&str>) -> Result<Value> {
        let q = user.map(|u| format!("?user={u}")).unwrap_or_default();
        self.json("GET", &format!("/v1/spool{q}"), None)
    }

    /// One spool file: `text` (decoded lines) or `raw` (stored records).
    pub fn spool_file(&self, id: u32, format: &str) -> Result<Value> {
        self.json("GET", &format!("/v1/spool/{id}?format={format}"), None)
    }

    pub fn purge(&self, id: u32) -> Result<Value> {
        self.json("DELETE", &format!("/v1/spool/{id}"), None)
    }

    /// Queue a text file for `USER@NODE` as CMS file `name ftype`, RECFM V;
    /// returns `{id, link}`. `changed` is RFC 3339.
    pub fn send_file(
        &self,
        to: &str,
        name: &str,
        ftype: &str,
        lines: &[String],
        changed: Option<&str>,
    ) -> Result<Value> {
        self.send_file_as(to, name, ftype, lines, changed, None)
    }

    /// As [`Client::send_file`], with fixed records of length `lrecl`
    /// (RECFM F) if given. A line longer than that is an error.
    pub fn send_file_as(
        &self,
        to: &str,
        name: &str,
        ftype: &str,
        lines: &[String],
        changed: Option<&str>,
        lrecl: Option<u32>,
    ) -> Result<Value> {
        let mut body = serde_json::json!({
            "to": to, "name": name, "ftype": ftype, "lines": lines, "changed": changed,
        });
        // Left out for V, so that an older njordd takes it too.
        if let Some(l) = lrecl {
            body["recfm"] = "F".into();
            body["lrecl"] = l.into();
        }
        self.json("POST", "/v1/files", Some(&body))
    }

    /// Send a job to `node`: text lines of at most 80 characters.
    pub fn submit(&self, node: &str, lines: &[String]) -> Result<Value> {
        let body = serde_json::json!({ "node": node, "lines": lines });
        self.json("POST", "/v1/jobs", Some(&body))
    }

    /// Files waiting to be sent (own, or all for operators).
    pub fn outbox(&self) -> Result<Value> {
        self.json("GET", "/v1/outbox", None)
    }

    /// Remove a file from the outbox before it is sent.
    pub fn cancel(&self, id: u32) -> Result<Value> {
        self.json("DELETE", &format!("/v1/outbox/{id}"), None)
    }

    pub fn status(&self) -> Result<Value> {
        self.json("GET", "/v1/status", None)
    }

    /// Open the event stream. Each item is one event as JSON (with a
    /// `type` field). `timeout` limits how long one read may block.
    pub fn events(&self, timeout: Option<Duration>) -> Result<Events> {
        let (status, body) = self.request("GET", "/v1/events", None)?;
        if status != 200 {
            return Err(Error::Api {
                status,
                message: "event stream refused".into(),
            });
        }
        body.r.get_ref().set_read_timeout(timeout).map_err(other)?;
        Ok(Events {
            r: BufReader::new(body),
        })
    }
}

/// Server-Sent Events, one JSON value per event.
pub struct Events {
    r: BufReader<Body<UnixStream>>,
}

impl Events {
    /// The next event; `Ok(None)` when the stream ended; `Err` with kind
    /// `WouldBlock`/`TimedOut` inside `Error::Other` on a read timeout.
    pub fn next_event(&mut self) -> std::io::Result<Option<Value>> {
        let mut data = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            if self.r.read_line(&mut line)? == 0 {
                return Ok(None);
            }
            let l = line.trim_end_matches(['\r', '\n']);
            if l.is_empty() {
                if data.is_empty() {
                    continue; // keep-alive or comment block
                }
                return Ok(serde_json::from_str(&data).ok().or(Some(Value::Null)));
            }
            if let Some(d) = l.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(d.trim_start());
            }
        }
    }
}
