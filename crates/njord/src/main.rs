//! njord: command line for the njordd daemon. See `internal/04-cli.md`.
//!
//! Exit codes: 0 ok, 1 error, 2 unknown destination / refused,
//! 3 timeout without any reply, 4 daemon not reachable, 64 usage.

use njord_client::{Client, Error};
use serde_json::Value;
use std::io::ErrorKind;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: njord [--socket PATH] [--json] COMMAND ...

  tell USER@NODE TEXT...     send a message (NODE alone: its operator)
  tell USER AT NODE TEXT...  the same, VM style
  cmd NODE TEXT... [--wait SECONDS]
                             send a command, print the replies (default 30 s)
  listen [--exec PROG]       show incoming messages, files and link changes;
                             with --exec run PROG per message and file,
                             the event as JSON on stdin
  rdrlist [--user USER|*]    files in your spool (reader)
  peek ID                    show a file without taking it
  receive ID [-o FILE]       take a file: write it as text (NETDATA unpacked)
                             to FILE (default name.type) and purge it
  purge ID                   delete a file
  sendfile FILE USER@NODE [--as NAME TYPE] [--recfm F|V] [--lrecl N]
  sendfile FILE [TO] USER AT NODE [--as NAME TYPE] [--recfm F|V] [--lrecl N]
                             send a text file as VM SENDFILE does (NETDATA);
                             CMS name and type default to FILE's name.ext
  submit FILE [TO] NODE      send a job (a deck of at most 80 columns) to run
                             there; its output comes back to you as files
  queue                      your files waiting to be sent
  cancel ID                  take a file out of the queue before it is sent
  messages [--clear] [--user USER]
                             show your inbox (--clear: and empty it)
  set [msg on|off]           show or set CP SET MSG (messages on your terminals)
  links                      links and their state
  link start|stop|drain NAME operators: start a stopped link, sign one off
                             (incoming connections refused), or finish the
                             files in flight, take no new ones, then stop
  routes                     routing table
  status                     own node

The socket is --socket, else $NJORD_SOCKET, else socket = \"...\" in
~/.config/njord/client.toml, else /run/njord/njord.sock.";

struct Opts {
    client: Client,
    json: bool,
    args: Vec<String>,
}

fn parse() -> Result<Opts, String> {
    let mut socket = None;
    let mut json = false;
    let mut args = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => socket = Some(it.next().ok_or("--socket needs a path")?),
            "--json" => json = true,
            "-h" | "--help" => return Err(String::new()),
            _ => args.push(a),
        }
    }
    // Busybox style: called as `tell`, `cmd` … via a symlink.
    let argv0 = std::env::args().next().unwrap_or_default();
    let name = std::path::Path::new(&argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("njord")
        .to_string();
    if name != "njord" {
        args.insert(0, name);
    }
    let client = match socket {
        Some(s) => Client::new(s),
        None => Client::from_env(),
    };
    Ok(Opts { client, json, args })
}

fn fail(e: Error) -> ExitCode {
    eprintln!("njord: {e}");
    match e {
        Error::Connect(_) => ExitCode::from(4),
        Error::Api { status: 422, .. } => ExitCode::from(2),
        _ => ExitCode::from(1),
    }
}

fn print(json: bool, v: &Value, human: impl Fn(&Value)) {
    if json {
        println!("{v}");
    } else {
        human(v);
    }
}

fn main() -> ExitCode {
    let o = match parse() {
        Ok(o) => o,
        Err(m) => {
            if !m.is_empty() {
                eprintln!("njord: {m}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(64);
        }
    };
    let args: Vec<&str> = o.args.iter().map(String::as_str).collect();
    match args.as_slice() {
        // VM style: TELL user AT node text
        ["tell", user, at, node, text @ ..]
            if at.eq_ignore_ascii_case("at") && !text.is_empty() =>
        {
            match o.client.message(&format!("{user}@{node}"), &text.join(" ")) {
                Ok(v) => {
                    print(o.json, &v, |_| {});
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        ["tell", to, text @ ..] if !text.is_empty() => {
            match o.client.message(to, &text.join(" ")) {
                Ok(v) => {
                    print(o.json, &v, |_| {});
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        ["cmd", node, rest @ ..] if !rest.is_empty() => cmd(&o, node, rest),
        ["listen"] => listen(&o, None),
        ["listen", "--exec", prog] => listen(&o, Some(prog)),
        ["messages", rest @ ..] => messages(&o, rest),
        ["set"] => simple(&o, o.client.msg(None), |v| {
            println!("msg {}", if v["msg"] == true { "on" } else { "off" })
        }),
        ["set", "msg", v] if ["on", "off"].contains(&v.to_lowercase().as_str()) => {
            simple(&o, o.client.msg(Some(v.eq_ignore_ascii_case("on"))), |v| {
                println!("msg {}", if v["msg"] == true { "on" } else { "off" })
            })
        }
        ["rdrlist"] | ["list"] => rdrlist(&o, None),
        ["rdrlist", "--user", u] | ["list", "--user", u] => rdrlist(&o, Some(u)),
        ["peek", id] => with_id(id, |id| peek(&o, id)),
        ["receive", id] => with_id(id, |id| receive(&o, id, None)),
        ["receive", id, "-o", f] => with_id(id, |id| receive(&o, id, Some(f))),
        ["sendfile", file, to, at @ ..] if !at.is_empty() && to.eq_ignore_ascii_case("to") => {
            match at {
                [user, a, node, rest @ ..] if a.eq_ignore_ascii_case("at") => {
                    sendfile(&o, file, &format!("{user}@{node}"), rest)
                }
                _ => {
                    eprintln!("{USAGE}");
                    ExitCode::from(64)
                }
            }
        }
        ["sendfile", file, user, at, node, rest @ ..] if at.eq_ignore_ascii_case("at") => {
            sendfile(&o, file, &format!("{user}@{node}"), rest)
        }
        ["sendfile", file, to, rest @ ..] if to.contains('@') => sendfile(&o, file, to, rest),
        ["submit", file, node] => submit(&o, file, node),
        ["submit", file, to, node] if to.eq_ignore_ascii_case("to") => submit(&o, file, node),
        ["queue"] => queue(&o),
        ["cancel", id] => with_id(id, |id| {
            simple(&o, o.client.cancel(id), |_| {
                println!("file {id:04} cancelled")
            })
        }),
        ["purge", id] => with_id(id, |id| {
            simple(&o, o.client.purge(id), |_| println!("file {id:04} purged"))
        }),
        ["link", action @ ("start" | "stop" | "drain"), name] => {
            simple(&o, o.client.link_control(name, action), |v| {
                println!(
                    "link {} {}",
                    v["name"].as_str().unwrap_or(name),
                    match v["mode"].as_str() {
                        Some("active") => "started",
                        Some("drain") => "draining",
                        _ => "stopped",
                    }
                )
            })
        }
        ["links"] => simple(&o, o.client.links(), |v| {
            for l in v.as_array().into_iter().flatten() {
                let up = l["up"].as_bool() == Some(true);
                println!(
                    "{:<8} {:<8} since {}  signons {}{}",
                    l["name"].as_str().unwrap_or(""),
                    match (l["mode"].as_str(), up) {
                        (Some("drain"), true) => "draining",
                        (Some("stopped"), false) => "stopped",
                        (_, true) => "connect",
                        (_, false) => "active",
                    },
                    l["since"].as_str().unwrap_or("-"),
                    l["signons"],
                    l["last_down"]
                        .as_str()
                        .map(|r| format!("  last down: {r}"))
                        .unwrap_or_default()
                );
            }
        }),
        ["routes"] => simple(&o, o.client.routes(), |v| {
            for r in v.as_array().into_iter().flatten() {
                println!(
                    "{:<8} {}",
                    r["node"].as_str().unwrap_or(""),
                    r["link"].as_str().unwrap_or("")
                );
            }
        }),
        ["status"] => simple(&o, o.client.status(), |v| {
            println!(
                "{} njord {}, up {} s, {} of {} links up",
                v["node"].as_str().unwrap_or("?"),
                v["version"].as_str().unwrap_or("?"),
                v["uptime_secs"],
                v["links_up"],
                v["links"]
            );
        }),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(64)
        }
    }
}

/// Remote text without control characters (no escape sequences).
fn clean(v: &Value) -> String {
    v.as_str()
        .unwrap_or("")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn simple(o: &Opts, r: njord_client::Result<Value>, human: impl Fn(&Value)) -> ExitCode {
    match r {
        Ok(v) => {
            print(o.json, &v, human);
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn cmd(o: &Opts, node: &str, rest: &[&str]) -> ExitCode {
    let mut wait = Duration::from_secs(30);
    let mut explicit_wait = false;
    let mut words = Vec::new();
    let mut it = rest.iter();
    while let Some(w) = it.next() {
        if *w == "--wait" {
            match it.next().and_then(|s| s.parse().ok()) {
                Some(s) => {
                    wait = Duration::from_secs(s);
                    explicit_wait = true;
                }
                None => {
                    eprintln!("njord: --wait needs seconds");
                    return ExitCode::from(64);
                }
            }
        } else {
            words.push(*w);
        }
    }
    // Subscribe before sending, so no early reply is missed.
    let mut events = match o.client.events(Some(Duration::from_millis(500))) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let id = match o.client.command(node, &words.join(" ")) {
        Ok(id) => id,
        Err(e) => return fail(e),
    };
    if !o.json {
        eprintln!(
            "njord: command {id} sent to {}, waiting up to {} s",
            node.to_uppercase(),
            wait.as_secs()
        );
    }
    // Without --wait, stop once replies have started and then stayed quiet
    // for QUIET; NJE has no end-of-reply marker.
    const QUIET: Duration = Duration::from_secs(3);
    let end = Instant::now() + wait;
    let mut last: Option<Instant> = None;
    let mut got = 0;
    while Instant::now() < end {
        if !explicit_wait && last.is_some_and(|t| t.elapsed() >= QUIET) {
            break;
        }
        match events.next_event() {
            Ok(Some(ev)) => {
                let t = ev["type"].as_str().unwrap_or("");
                let mine = (t == "command.reply" && ev["request_id"].as_u64() == Some(id))
                    || (t == "message.received" && ev["maybe_request_id"].as_u64() == Some(id));
                if !mine {
                    continue;
                }
                got += 1;
                last = Some(Instant::now());
                if o.json {
                    println!("{ev}");
                } else {
                    let flag = if ev["ambiguous"] == true { "? " } else { "" };
                    println!(
                        "{flag}{}: {}",
                        ev["from_node"].as_str().unwrap_or("?"),
                        clean(&ev["text"])
                    );
                }
            }
            Ok(None) => break,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => {
                eprintln!("njord: event stream: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if got == 0 {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

fn messages(o: &Opts, rest: &[&str]) -> ExitCode {
    let clear = rest.contains(&"--clear");
    let user = rest
        .iter()
        .position(|a| *a == "--user")
        .and_then(|i| rest.get(i + 1))
        .copied();
    let r = if clear {
        o.client.clear_inbox(user)
    } else {
        o.client.inbox(user)
    };
    simple(o, r, |v| {
        let list = v.as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            println!("no messages");
        }
        for m in list {
            let t = m["time"].as_str().unwrap_or("");
            println!(
                "{} From {}{}: {}",
                t.get(..19).unwrap_or(t).replace('T', " "),
                m["from_node"].as_str().unwrap_or("?"),
                m["from_user"]
                    .as_str()
                    .map(|u| format!("({u})"))
                    .unwrap_or_default(),
                clean(&m["text"])
            );
        }
    })
}

fn with_id(id: &str, f: impl FnOnce(u32) -> ExitCode) -> ExitCode {
    match id.parse() {
        Ok(n) => f(n),
        Err(_) => {
            eprintln!("njord: {id:?} is not a spool file number");
            ExitCode::from(64)
        }
    }
}

fn rdrlist(o: &Opts, user: Option<&str>) -> ExitCode {
    simple(o, o.client.spool(user), |v| {
        let files = v["files"].as_array().cloned().unwrap_or_default();
        if files.is_empty() {
            println!("no files");
            return;
        }
        println!("ID   From              Name     Type     Class Device  Recs Date       Time");
        for f in files {
            let t = f["time"].as_str().unwrap_or("");
            let (name, ftype) = names(&f);
            println!(
                "{:04} {:<17} {:<8} {:<8} {:<5} {:<6} {:>5} {} {}{}",
                f["id"].as_u64().unwrap_or(0),
                place(&f["from_node"], &f["from_user"]),
                name,
                ftype,
                f["class"].as_str().unwrap_or(""),
                f["device"].as_str().unwrap_or(""),
                f["records"].as_u64().unwrap_or(0),
                t.get(..10).unwrap_or(""),
                t.get(11..19).unwrap_or(""),
                if user.is_some() {
                    format!(
                        "  for {}({})",
                        f["to_node"].as_str().unwrap_or(""),
                        f["to_user"].as_str().unwrap_or("")
                    )
                } else {
                    String::new()
                }
            );
        }
    })
}

/// CMS name and type from a path's `name.ext`, if both fit (1-8 chars).
fn cms_names(path: &str) -> Option<(String, String)> {
    let f = std::path::Path::new(path).file_name()?.to_str()?;
    let (n, t) = f.rsplit_once('.')?;
    let ok = |s: &str| (1..=8).contains(&s.len());
    (ok(n) && ok(t)).then(|| (n.to_uppercase(), t.to_uppercase()))
}

/// The options after `sendfile FILE USER@NODE`, in any order.
#[derive(Debug, Default, PartialEq)]
struct SendOpts {
    names: Option<(String, String)>,
    /// Fixed record length; None for RECFM V.
    lrecl: Option<u32>,
}

impl SendOpts {
    fn parse(mut rest: &[&str]) -> Option<Self> {
        let mut names = None;
        let mut fixed = None;
        let mut lrecl = None;
        loop {
            rest = match rest {
                [] => break,
                ["--as", n, t, r @ ..] => {
                    names = Some((n.to_uppercase(), t.to_uppercase()));
                    r
                }
                ["--recfm", f, r @ ..] => {
                    fixed = Some(match f.to_uppercase().as_str() {
                        "F" => true,
                        "V" => false,
                        _ => return None,
                    });
                    r
                }
                ["--lrecl", n, r @ ..] => {
                    lrecl = Some(n.parse().ok()?);
                    r
                }
                _ => return None,
            };
        }
        let lrecl = match (fixed, lrecl) {
            (Some(true), l) => Some(l.unwrap_or(80)),
            // A length without RECFM F has no meaning.
            (_, Some(_)) => return None,
            _ => None,
        };
        Some(Self { names, lrecl })
    }
}

/// The lines of a text file, or the error already printed.
fn read_lines(file: &str) -> Result<Vec<String>, ExitCode> {
    let bytes = std::fs::read(file).map_err(|e| {
        eprintln!("njord: {file}: {e}");
        ExitCode::from(1)
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        eprintln!("njord: {file}: not UTF-8 text; only text files can be sent");
        ExitCode::from(1)
    })?;
    Ok(text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect())
}

fn submit(o: &Opts, file: &str, node: &str) -> ExitCode {
    let lines = match read_lines(file) {
        Ok(l) => l,
        Err(e) => return e,
    };
    simple(o, o.client.submit(node, &lines), |v| {
        println!(
            "Job {} queued as {:04} for {} on link {}",
            clean(&v["job_name"]),
            v["id"].as_u64().unwrap_or(0),
            node.to_uppercase(),
            v["link"].as_str().unwrap_or("?")
        )
    })
}

/// Name and type to show for a file. Job output has none (JES2), so its job
/// name and `JOBnnnn`; a job waiting to be sent is `name JOB`.
fn names(f: &Value) -> (String, String) {
    let (name, ftype) = (clean(&f["name"]), clean(&f["ftype"]));
    let job = clean(&f["job_name"]);
    if !name.is_empty() || job.is_empty() {
        return (name, ftype);
    }
    if f["device"] == "job" {
        return (job, "JOB".into());
    }
    (job, format!("JOB{:04}", f["job_id"].as_u64().unwrap_or(0)))
}

/// `NODE(USER)`; a job names no user.
fn place(node: &Value, user: &Value) -> String {
    let node = node.as_str().unwrap_or("?");
    match user.as_str() {
        Some("") => node.to_string(),
        u => format!("{node}({})", u.unwrap_or("?")),
    }
}

fn sendfile(o: &Opts, file: &str, to: &str, rest: &[&str]) -> ExitCode {
    let Some(opts) = SendOpts::parse(rest) else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    let (name, ftype) = match opts.names {
        None => match cms_names(file) {
            Some(nt) => nt,
            None => {
                eprintln!(
                    "njord: {file}: no CMS name and type (name.ext, 1-8 each); use --as NAME TYPE"
                );
                return ExitCode::from(64);
            }
        },
        Some(nt) => nt,
    };
    let lines = match read_lines(file) {
        Ok(l) => l,
        Err(e) => return e,
    };
    let changed = std::fs::metadata(file)
        .and_then(|m| m.modified())
        .ok()
        .map(|t| humantime::format_rfc3339_seconds(t).to_string());
    match o
        .client
        .send_file_as(to, &name, &ftype, &lines, changed.as_deref(), opts.lrecl)
    {
        Ok(v) => {
            print(o.json, &v, |v| {
                if v["local"].as_bool() == Some(true) {
                    println!(
                        "File {name} {ftype} spooled as {:04} to {}",
                        v["id"].as_u64().unwrap_or(0),
                        to.to_uppercase()
                    );
                    return;
                }
                println!(
                    "File {name} {ftype} queued as {:04} for {} on link {}",
                    v["id"].as_u64().unwrap_or(0),
                    to.to_uppercase(),
                    v["link"].as_str().unwrap_or("?")
                )
            });
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn queue(o: &Opts) -> ExitCode {
    simple(o, o.client.outbox(), |v| {
        let files = v["files"].as_array().cloned().unwrap_or_default();
        if files.is_empty() {
            println!("no files queued");
            return;
        }
        println!("ID   To                Name     Type     Link     Cards Queued");
        for f in files {
            let t = f["time"].as_str().unwrap_or("");
            let (name, ftype) = names(&f);
            println!(
                "{:04} {:<17} {:<8} {:<8} {:<8} {:>5} {} {}",
                f["id"].as_u64().unwrap_or(0),
                place(&f["to_node"], &f["to_user"]),
                name,
                ftype,
                f["link"].as_str().unwrap_or(""),
                f["records"].as_u64().unwrap_or(0),
                t.get(..10).unwrap_or(""),
                t.get(11..19).unwrap_or(""),
            );
        }
    })
}

fn peek(o: &Opts, id: u32) -> ExitCode {
    simple(o, o.client.spool_file(id, "text"), |v| {
        if let Some(e) = v["error"].as_str() {
            eprintln!("njord: file {id:04} not decoded: {e}");
        }
        for l in v["lines"].as_array().into_iter().flatten() {
            println!("{}", clean(l));
        }
    })
}

/// File name for `receive` without -o: name.type in lower case, as
/// RECEIVE writes "fn ft" on VM; only safe characters.
fn default_name(f: &Value, id: u32) -> String {
    let part = |s: String| -> String {
        s.to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "@#$_-".contains(*c))
            .collect()
    };
    let (name, ftype) = names(f);
    match (part(name), part(ftype)) {
        (n, t) if !n.is_empty() && !t.is_empty() => format!("{n}.{t}"),
        (n, _) if !n.is_empty() => n,
        _ => format!("file{id:04}"),
    }
}

fn receive(o: &Opts, id: u32, out: Option<&str>) -> ExitCode {
    let v = match o.client.spool_file(id, "text") {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if let Some(e) = v["error"].as_str() {
        eprintln!("njord: file {id:04} not decoded, not received: {e}");
        return ExitCode::from(1);
    }
    let path = out
        .map(str::to_string)
        .unwrap_or_else(|| default_name(&v["file"], id));
    if out.is_none() && std::path::Path::new(&path).exists() {
        eprintln!("njord: {path} exists; use -o FILE");
        return ExitCode::from(1);
    }
    let mut text = String::new();
    for l in v["lines"].as_array().into_iter().flatten() {
        text.push_str(&clean(l));
        text.push('\n');
    }
    if let Err(e) = std::fs::write(&path, text) {
        eprintln!("njord: {path}: {e}");
        return ExitCode::from(1);
    }
    match o.client.purge(id) {
        Ok(_) => {
            if !o.json {
                println!("file {id:04} received as {path}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// Run the user's hook for one event, JSON on stdin.
fn run_hook(prog: &str, ev: &Value) {
    use std::io::Write;
    match std::process::Command::new(prog)
        .stdin(std::process::Stdio::piped())
        .spawn()
    {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = writeln!(stdin, "{ev}");
            }
            let _ = child.wait();
        }
        Err(e) => eprintln!("njord: {prog}: {e}"),
    }
}

fn listen(o: &Opts, exec: Option<&str>) -> ExitCode {
    let mut events = match o.client.events(None) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    loop {
        match events.next_event() {
            Ok(Some(ev)) => {
                if let Some(prog) = exec {
                    if ev["type"] == "message.received" || ev["type"] == "file.received" {
                        run_hook(prog, &ev);
                    }
                    continue;
                }
                if o.json {
                    println!("{ev}");
                    continue;
                }
                let time = ev["time"].as_str().unwrap_or("");
                let time = time.get(11..19).unwrap_or(time);
                match ev["type"].as_str().unwrap_or("") {
                    "message.received" => println!(
                        "{time} From {}{}: {}",
                        ev["from_node"].as_str().unwrap_or("?"),
                        ev["from_user"]
                            .as_str()
                            .map(|u| format!("({u})"))
                            .unwrap_or_default(),
                        clean(&ev["text"])
                    ),
                    "command.reply" => println!(
                        "{time} From {} [cmd {}]: {}",
                        ev["from_node"].as_str().unwrap_or("?"),
                        ev["request_id"],
                        clean(&ev["text"])
                    ),
                    "file.received" => println!(
                        "{time} File {:04} from {}({}): {} {}, {} records{}",
                        ev["id"].as_u64().unwrap_or(0),
                        ev["from_node"].as_str().unwrap_or("?"),
                        ev["from_user"].as_str().unwrap_or("?"),
                        clean(&ev["name"]),
                        clean(&ev["ftype"]),
                        ev["records"],
                        if ev["netdata"] == true {
                            " (NETDATA)"
                        } else {
                            ""
                        }
                    ),
                    "file.sent" => println!(
                        "{time} File {:04} {} {} sent to {}({})",
                        ev["id"].as_u64().unwrap_or(0),
                        clean(&ev["name"]),
                        clean(&ev["ftype"]),
                        ev["to_node"].as_str().unwrap_or("?"),
                        ev["to_user"].as_str().unwrap_or("?")
                    ),
                    "link.up" => println!("{time} link {} up", ev["link"].as_str().unwrap_or("?")),
                    "link.down" => println!(
                        "{time} link {} down: {}",
                        ev["link"].as_str().unwrap_or("?"),
                        ev["reason"].as_str().unwrap_or("")
                    ),
                    _ => {}
                }
            }
            Ok(None) => {
                eprintln!("njord: event stream ended");
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("njord: event stream: {e}");
                return ExitCode::from(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sendfile_options() {
        let p = |a: &[&str]| SendOpts::parse(a);
        let names = Some(("A".to_string(), "B".to_string()));
        assert_eq!(p(&[]), Some(SendOpts::default()));
        assert_eq!(p(&["--recfm", "f"]).unwrap().lrecl, Some(80));
        assert_eq!(p(&["--recfm", "V"]).unwrap().lrecl, None);
        let all = p(&["--lrecl", "133", "--as", "a", "b", "--recfm", "F"]).unwrap();
        assert_eq!((all.names, all.lrecl), (names, Some(133)));
        for bad in [
            &["--lrecl", "80"][..],
            &["--recfm", "V", "--lrecl", "80"],
            &["--recfm", "U"],
            &["--recfm"],
            &["--recfm", "F", "--lrecl", "x"],
            &["--as", "A"],
        ] {
            assert_eq!(p(bad), None, "{bad:?}");
        }
    }
}
