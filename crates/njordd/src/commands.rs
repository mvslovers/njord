//! Commands addressed to our node: parsing, default commands, operator
//! commands. Pure functions except for running operator programs.
//! See `internal/12-commands.md`.

use crate::config::Command;
use std::time::Duration;

/// Longest line in one message NMR.
pub const MAX_LINE: usize = 132;

/// What the default commands need to know about the node.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub node: String,
    pub version: String,
    pub uptime: Duration,
    /// Links in configuration order, with "signed on".
    pub links: Vec<(String, bool)>,
    /// Explicit routes node → link (without `default`).
    pub routes: Vec<(String, String)>,
    pub default_route: Option<String>,
    /// Local time as CP shows it: `04:22:57 EST FRIDAY 11/20/26`.
    pub local_time: String,
    /// CPU time of the daemon: user, and user + system.
    pub cpu_user: Duration,
    pub cpu_total: Duration,
    /// Operating system, release, machine (uname).
    pub os: String,
    /// When the daemon started, in the CP time format.
    pub started: String,
}

impl Snapshot {
    /// The link a node is reached through, and whether that is the
    /// default route.
    pub fn route(&self, node: &str) -> Option<(String, bool)> {
        if self.links.iter().any(|(l, _)| l == node) {
            return Some((node.to_string(), false));
        }
        if let Some((_, l)) = self.routes.iter().find(|(n, _)| n == node) {
            return Some((l.clone(), false));
        }
        self.default_route.clone().map(|l| (l, true))
    }
}

/// Normalise a command: upper case, single blanks.
pub fn normalise(text: &str) -> String {
    text.split_whitespace()
        .map(str::to_uppercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// What to do with a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Lines(Vec<String>),
    /// Run an operator program; its output is the reply.
    Program {
        index: usize,
    },
}

fn uptime(d: Duration) -> String {
    let m = d.as_secs() / 60;
    let (days, h, m) = (m / 1440, (m / 60) % 24, m % 60);
    if days > 0 {
        format!("{days}d{h}h{m}m")
    } else {
        format!("{h}h{m}m")
    }
}

pub fn banner(s: &Snapshot) -> String {
    let up = s.links.iter().filter(|(_, u)| *u).count();
    format!(
        "NJORD {} node {}, up {}, {} of {} links active",
        s.version,
        s.node,
        uptime(s.uptime),
        up,
        s.links.len()
    )
}

/// Link table in the RSCS VM format.
pub fn link_table(s: &Snapshot) -> Vec<String> {
    let mut out = vec![
        "Link                         Line".to_string(),
        "Name     Status     Type     Addr LU Name  Logmode  Queueing".to_string(),
    ];
    for (name, up) in &s.links {
        let status = if *up { "connect" } else { "active" };
        out.push(format!(
            "{name:<8} {status:<10} TCPNJE   0000 ...      ...      priority"
        ));
    }
    let n = s.links.len();
    out.push(format!("{n} link{} found", if n == 1 { "" } else { "s" }));
    out
}

/// Route table in the NJE38 format.
pub fn route_table(s: &Snapshot) -> Vec<String> {
    let mut out = vec![
        format!("NJE020I  Routes status for node {}", s.node),
        "Node      Primary     Alternates".to_string(),
    ];
    for (name, _) in &s.links {
        out.push(format!("{name:<10}{name}"));
    }
    for (node, link) in &s.routes {
        if !s.links.iter().any(|(l, _)| l == node) {
            out.push(format!("{node:<10}{link}"));
        }
    }
    if let Some(d) = &s.default_route {
        out.push(format!("{:<10}{d}", "*"));
    }
    out
}

/// `Q SYS NODES` in the RSCS format (real reply from DEARN, 2026-11-20):
/// default route `*` first, then routed nodes, then direct links, then
/// `n nodes found`.
pub fn node_table(s: &Snapshot) -> Vec<String> {
    let mut rows: Vec<(String, String)> = Vec::new();
    if let Some(d) = &s.default_route {
        rows.push(("*".into(), d.clone()));
    }
    for (node, link) in &s.routes {
        if !s.links.iter().any(|(l, _)| l == node) {
            rows.push((node.clone(), link.clone()));
        }
    }
    for (l, _) in &s.links {
        rows.push((l.clone(), l.clone()));
    }
    let mut out = vec![
        "Node                                                  Alternate".to_string(),
        "Name     --------------- Primary Links -------------- Link".to_string(),
    ];
    for (node, link) in &rows {
        out.push(format!(
            "{node:<8} {link:<8} ...      ...      ...      ...      ..."
        ));
    }
    let n = rows.len();
    out.push(format!("{n} node{} found", if n == 1 { "" } else { "s" }));
    out
}

/// `Q <node>` in the RSCS formats (real replies from DEARN, 2026-11-20):
///
/// ```text
/// direct link:                         routed node:
/// Link                         Line    Node                                                  Alternate
/// Name     Status     Type     Addr Hold Trace Drain
/// DRNMIG3A connect    TCPNJE   0000 no   none  no
///                                      Name     --------------- Primary Links -------------- Link
///                                      IRLEARN  CEARN    ...      ...      ...      ...      ...
/// local node: "DEARN is the local node"
/// ```
///
/// RSCS shows unknown nodes with its default route (`*UNKNOWN` at DEARN,
/// also for `Q LEVEL`). njord answers only for nodes it really knows
/// (direct links and configured routes) and says `Location X is not
/// defined` otherwise (Mike's decision, 2026-11-20): with njord the default
/// route names a real link, which would look like knowledge of the node.
fn query_node(s: &Snapshot, node: &str) -> Vec<String> {
    if node == s.node {
        return vec![format!("{node} is the local node")];
    }
    if let Some((_, up)) = s.links.iter().find(|(l, _)| l == node) {
        let status = if *up { "connect" } else { "active" };
        return vec![
            "Link                         Line".to_string(),
            "Name     Status     Type     Addr Hold Trace Drain".to_string(),
            format!("{node:<8} {status:<10} TCPNJE   0000 no   none  no"),
        ];
    }
    match s.route(node) {
        Some((link, false)) => vec![
            "Node                                                  Alternate".to_string(),
            "Name     --------------- Primary Links -------------- Link".to_string(),
            format!("{node:<8} {link:<8} ...      ...      ...      ...      ..."),
        ],
        Some((_, true)) | None => vec![format!("Location {node} is not defined")],
    }
}

/// `CPQ TIME` as VM CP answers it (DEARN, 2026-11-20):
///
/// ```text
/// CPQ: TIME IS 04:22:57 EST FRIDAY 11/20/26
/// CPQ: CONNECT= 00:28:37 VIRTCPU= 000:01.73 TOTCPU= 000:03.07
/// ```
///
/// CONNECT is the daemon's uptime, the CPU times are the daemon's.
pub fn cpq_time(s: &Snapshot) -> Vec<String> {
    let up = s.uptime.as_secs();
    let cpu = |d: Duration| {
        let cs = d.as_millis() / 10;
        format!("{:03}:{:02}.{:02}", cs / 6000, (cs / 100) % 60, cs % 100)
    };
    vec![
        format!("CPQ: TIME IS {}", s.local_time),
        format!(
            "CPQ: CONNECT= {:02}:{:02}:{:02} VIRTCPU= {} TOTCPU= {}",
            up / 3600,
            (up / 60) % 60,
            up % 60,
            cpu(s.cpu_user),
            cpu(s.cpu_total)
        ),
    ]
}

/// `Q SYS LEVEL` after RSCS (`RSCS Networking Version 3, Release 2.0-9901`).
pub fn sys_level(s: &Snapshot) -> Vec<String> {
    vec![format!("NJORD Version {}", s.version)]
}

/// `CPQ CPLEVEL` after VM CP (DEARN, 2026-11-20):
///
/// ```text
/// CPQ: VM/ESA Version 2 Release 4.0, service level 9903
/// CPQ: Generated at 09/21/99 08:46:44 EST
/// CPQ: IPL at 01/26/21 13:56:42 EST
/// ```
///
/// njord: software and operating system; IPL is the daemon start. The
/// "Generated at" line is left out (no build time in the binary yet).
pub fn cpq_cplevel(s: &Snapshot) -> Vec<String> {
    vec![
        format!("CPQ: NJORD Version {} on {}", s.version, s.os),
        format!("CPQ: IPL at {}", s.started),
    ]
}

/// A time in the CP date format: `MM/DD/YY HH:MM:SS ZONE`.
pub fn cp_date(t: &jiff::ZonedDateTime) -> String {
    t.strftime("%m/%d/%y %H:%M:%S %Z").to_string()
}

/// The local time in the CP format, from the system time zone.
pub fn cp_local_time() -> String {
    jiff::ZonedDateTime::now()
        .strftime("%H:%M:%S %Z %A %m/%d/%y")
        .to_string()
        .to_uppercase()
}

fn valid_node(w: &str) -> bool {
    !w.is_empty()
        && w.len() <= 8
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "@#$".contains(c))
}

fn matches(pattern: &str, cmd: &str) -> bool {
    let p = normalise(pattern);
    match p.strip_suffix('*') {
        Some(prefix) => {
            let prefix = prefix.trim_end();
            cmd == prefix || cmd.starts_with(&format!("{prefix} "))
        }
        None => cmd == p,
    }
}

fn allowed(allow: &[String], from_user: &str, from_node: &str) -> bool {
    allow.iter().any(|a| {
        let a = a.to_uppercase();
        a == "*" || a == from_node || a == format!("{from_user}@{from_node}")
    })
}

/// Decide the reply to `text` from `from_user` at `from_node`.
pub fn dispatch(
    s: &Snapshot,
    own: &[Command],
    from_user: &str,
    from_node: &str,
    text: &str,
) -> Reply {
    let cmd = normalise(text);
    let mut cmd = cmd.as_str();
    let aliased;
    if let Some((i, c)) = own
        .iter()
        .enumerate()
        .find(|(_, c)| matches(&c.pattern, cmd))
    {
        if !allowed(&c.allow, from_user, from_node) {
            let word = cmd.split(' ').next().unwrap_or("");
            return Reply::Lines(vec![format!(
                "Command {word} not authorized for {from_node}"
            )]);
        }
        if let Some(t) = &c.text {
            return Reply::Lines(t.clone());
        }
        if c.program.is_some() {
            return Reply::Program { index: i };
        }
        aliased = normalise(c.alias.as_deref().unwrap_or(""));
        cmd = aliased.as_str();
    }
    let words: Vec<&str> = cmd.split(' ').collect();
    let lines = match words.as_slice() {
        ["Q" | "QUERY", "SYS" | "SYSTEM"] => {
            let mut v = vec![banner(s)];
            v.extend(link_table(s));
            v
        }
        ["Q" | "QUERY", "LINKS"] => link_table(s),
        ["CPQ" | "CPQUERY", "TIME"] => cpq_time(s),
        ["CPQ" | "CPQUERY", "CPLEVEL"] => cpq_cplevel(s),
        ["Q" | "QUERY", "SYS" | "SYSTEM", "LEVEL"] => sys_level(s),
        ["Q" | "QUERY", "SYS" | "SYSTEM", "NODES"] => node_table(s),
        ["D" | "DISPLAY", "ROUTES"] => route_table(s),
        ["HELP"] => {
            let mut v = vec![
                "Commands: Q SYS, Q SYS NODES, Q SYS LEVEL, Q LINKS, Q <node>, D ROUTES, CPQ TIME, CPQ CPLEVEL, HELP"
                    .to_string(),
            ];
            for c in own {
                v.push(format!("Also: {}", normalise(&c.pattern)));
            }
            v
        }
        ["Q" | "QUERY", node] if valid_node(node) => query_node(s, node),
        [] | [""] => vec!["Invalid command".to_string()],
        [w, ..] => vec![format!("Invalid command {w}")],
    };
    Reply::Lines(lines)
}

/// Cut lines to the NMR maximum.
pub fn clip(lines: Vec<String>, max_lines: usize) -> Vec<String> {
    lines
        .into_iter()
        .take(max_lines)
        .map(|l| l.chars().take(MAX_LINE).collect())
        .collect()
}

/// Run an operator program for a command and collect its output lines.
pub async fn run_program(
    c: &Command,
    from_user: &str,
    from_node: &str,
    to_node: &str,
    text: &str,
) -> Result<Vec<String>, String> {
    use tokio::io::AsyncWriteExt;
    let prog = c.program.as_ref().expect("program command");
    let input = format!(
        "{{\"from_node\":{},\"from_user\":{},\"to_node\":{},\"command\":{}}}\n",
        json_str(from_node),
        json_str(from_user),
        json_str(to_node),
        json_str(text)
    );
    let mut child = tokio::process::Command::new(prog)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{}: {e}", prog.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes()).await;
    }
    let out = tokio::time::timeout(
        Duration::from_secs(c.timeout_secs),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| format!("{}: timeout after {} s", prog.display(), c.timeout_secs))?
    .map_err(|e| format!("{}: {e}", prog.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{}: {} {}",
            prog.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    Ok(clip(lines, c.max_lines))
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap() -> Snapshot {
        Snapshot {
            node: "DRNMIG9A".into(),
            version: "0.1.0".into(),
            uptime: Duration::from_secs(3 * 3600 + 12 * 60 + 5),
            links: vec![("DEARN".into(), true), ("DRNMIG3A".into(), false)],
            routes: vec![("CEARN".into(), "DEARN".into())],
            default_route: Some("DEARN".into()),
            local_time: "04:22:57 EST FRIDAY 11/20/26".into(),
            cpu_user: Duration::from_millis(1730),
            cpu_total: Duration::from_millis(63_070),
            os: "Linux 6.12.113+deb13-amd64 (x86_64)".into(),
            started: "11/20/26 10:56:31 CET".into(),
        }
    }

    fn lines(r: Reply) -> Vec<String> {
        match r {
            Reply::Lines(l) => l,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn q_sys_matches_rscs_format() {
        let l = lines(dispatch(&snap(), &[], "RXSRV", "DEARN", " q   sys "));
        assert_eq!(
            l[0],
            "NJORD 0.1.0 node DRNMIG9A, up 3h12m, 1 of 2 links active"
        );
        assert_eq!(l[1], "Link                         Line");
        assert_eq!(
            l[2],
            "Name     Status     Type     Addr LU Name  Logmode  Queueing"
        );
        assert_eq!(
            l[3],
            "DEARN    connect    TCPNJE   0000 ...      ...      priority"
        );
        assert_eq!(
            l[4],
            "DRNMIG3A active     TCPNJE   0000 ...      ...      priority"
        );
        assert_eq!(l[5], "2 links found");
        // Same column layout as a real RSCS reply.
        let rscs = "CEARN    connect    TCPNJE   0000 ...      ...      size";
        assert_eq!(l[3].find("TCPNJE"), rscs.find("TCPNJE"));
    }

    #[test]
    fn routes_and_nodes() {
        let l = lines(dispatch(&snap(), &[], "OP", "DRNMIG3A", "D ROUTES"));
        assert_eq!(l[0], "NJE020I  Routes status for node DRNMIG9A");
        assert_eq!(l[2], "DEARN     DEARN");
        assert!(l.contains(&"CEARN     DEARN".to_string()));
        assert_eq!(l.last().unwrap(), "*         DEARN");
        assert_eq!(
            lines(dispatch(&snap(), &[], "", "X", "Q CEARN")),
            [
                "Node                                                  Alternate",
                "Name     --------------- Primary Links -------------- Link",
                "CEARN    DEARN    ...      ...      ...      ...      ...",
            ]
        );
        // Same columns as the real RSCS reply from DEARN.
        let rscs = "IRLEARN  CEARN    ...      ...      ...      ...      ...";
        let ours = &lines(dispatch(&snap(), &[], "", "X", "Q CEARN"))[2];
        assert_eq!(ours.len(), rscs.len());
        assert_eq!(&ours[9..14], "DEARN");
        // Only known nodes: the default route does not make LEVEL a node.
        assert_eq!(
            lines(dispatch(&snap(), &[], "", "X", "Q LEVEL")),
            ["Location LEVEL is not defined"]
        );
        // A direct link: the link line as RSCS shows it.
        assert_eq!(
            lines(dispatch(&snap(), &[], "", "X", "Q DEARN")),
            [
                "Link                         Line",
                "Name     Status     Type     Addr Hold Trace Drain",
                "DEARN    connect    TCPNJE   0000 no   none  no",
            ]
        );
        let mut s = snap();
        s.default_route = None;
        assert_eq!(
            lines(dispatch(&s, &[], "", "X", "Q FOO")),
            ["Location FOO is not defined"]
        );
        assert_eq!(
            lines(dispatch(&s, &[], "", "X", "Q DRNMIG9A")),
            ["DRNMIG9A is the local node"]
        );
    }

    #[test]
    fn system_nodes_like_rscs() {
        let l = lines(dispatch(&snap(), &[], "", "X", "Q SYSTEM NODES"));
        assert_eq!(
            l,
            [
                "Node                                                  Alternate",
                "Name     --------------- Primary Links -------------- Link",
                "*        DEARN    ...      ...      ...      ...      ...",
                "CEARN    DEARN    ...      ...      ...      ...      ...",
                "DEARN    DEARN    ...      ...      ...      ...      ...",
                "DRNMIG3A DRNMIG3A ...      ...      ...      ...      ...",
                "4 nodes found",
            ]
        );
        assert_eq!(lines(dispatch(&snap(), &[], "", "X", "q sys nodes")), l);
    }

    #[test]
    fn cpq_time_like_cp() {
        let l = lines(dispatch(&snap(), &[], "", "X", "cpquery time"));
        assert_eq!(l[0], "CPQ: TIME IS 04:22:57 EST FRIDAY 11/20/26");
        assert_eq!(
            l[1],
            "CPQ: CONNECT= 03:12:05 VIRTCPU= 000:01.73 TOTCPU= 001:03.07"
        );
        assert_eq!(lines(dispatch(&snap(), &[], "", "X", "CPQ TIME")), l);
        let t = cp_local_time();
        assert_eq!(t.split(' ').count(), 4, "{t}");
    }

    #[test]
    fn levels() {
        assert_eq!(
            lines(dispatch(&snap(), &[], "", "X", "q sys level")),
            ["NJORD Version 0.1.0"]
        );
        assert_eq!(
            lines(dispatch(&snap(), &[], "", "X", "CPQ CPLEVEL")),
            [
                "CPQ: NJORD Version 0.1.0 on Linux 6.12.113+deb13-amd64 (x86_64)",
                "CPQ: IPL at 11/20/26 10:56:31 CET"
            ]
        );
    }

    #[test]
    fn invalid_and_help() {
        assert_eq!(
            lines(dispatch(&snap(), &[], "", "X", "CPQ XYZ")),
            ["Invalid command CPQ"]
        );
        assert!(lines(dispatch(&snap(), &[], "", "X", "help"))[0].starts_with("Commands:"));
        // Normal replies never contain the parser's error words.
        for c in [
            "Q SYS",
            "Q LINKS",
            "Q SYS NODES",
            "D ROUTES",
            "HELP",
            "Q DEARN",
        ] {
            for l in lines(dispatch(&snap(), &[], "", "X", c)) {
                assert!(
                    !l.contains("not defined")
                        && !l.contains("Invalid")
                        && !l.contains("No active route"),
                    "{l}"
                );
            }
        }
    }

    #[test]
    fn own_commands() {
        let own = vec![
            Command {
                pattern: "Q WEATHER *".into(),
                allow: vec!["*".into()],
                text: Some(vec!["Sunny".into()]),
                alias: None,
                program: None,
                timeout_secs: 10,
                max_lines: 20,
            },
            Command {
                pattern: "Q SYS L".into(),
                allow: vec!["MAINT@DEARN".into()],
                text: None,
                alias: Some("Q LINKS".into()),
                program: None,
                timeout_secs: 10,
                max_lines: 20,
            },
        ];
        assert_eq!(
            lines(dispatch(&snap(), &own, "", "X", "q weather berlin")),
            ["Sunny"]
        );
        assert_eq!(
            lines(dispatch(&snap(), &own, "", "X", "Q WEATHER")),
            ["Sunny"]
        );
        assert_eq!(
            lines(dispatch(&snap(), &own, "MAINT", "DEARN", "Q SYS L"))[0],
            "Link                         Line"
        );
        assert_eq!(
            lines(dispatch(&snap(), &own, "RXSRV", "DEARN", "Q SYS L")),
            ["Command Q not authorized for DEARN"]
        );
    }

    #[test]
    fn clipping() {
        let l = clip(vec!["x".repeat(200), "y".into(), "z".into()], 2);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].len(), MAX_LINE);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn program_command() {
        let dir = std::env::temp_dir().join(format!("njord-cmd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("echo.sh");
        std::fs::write(
            &prog,
            "#!/bin/sh\nread line\necho \"got: $line\"\necho second\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        let c = Command {
            pattern: "CPQ *".into(),
            allow: vec!["*".into()],
            text: None,
            alias: None,
            program: Some(prog),
            timeout_secs: 5,
            max_lines: 20,
        };
        let out = run_program(&c, "RXSRV", "DEARN", "DRNMIG9A", "CPQ CPLEVEL")
            .await
            .unwrap();
        assert_eq!(
            out[0],
            r#"got: {"from_node":"DEARN","from_user":"RXSRV","to_node":"DRNMIG9A","command":"CPQ CPLEVEL"}"#
        );
        assert_eq!(out[1], "second");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
