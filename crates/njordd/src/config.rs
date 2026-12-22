//! TOML configuration. See `internal/05-operations.md`.

use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub node: Node,
    #[serde(rename = "link", default)]
    pub links: Vec<Link>,
    /// Static routes: node name → link name; key `default` for the rest.
    #[serde(default)]
    pub routes: std::collections::BTreeMap<String, String>,
    /// Local API (HTTP over a Unix socket).
    pub api: Option<Api>,
    /// Local users: operators and NJE user name mapping.
    #[serde(default)]
    pub users: Users,
    /// Own commands, checked before the default commands.
    #[serde(rename = "command", default)]
    pub commands: Vec<Command>,
}

/// Local users. NJE user = upper-cased Unix login unless mapped.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Users {
    /// Unix logins with operator rights (see all messages and events).
    /// The user njordd runs as and root are always operators.
    #[serde(default)]
    pub ops: Vec<String>,
    /// NJE user name → Unix login, for logins that are not 1-8 of
    /// A-Z 0-9 @#$ or should appear under another name.
    #[serde(default)]
    pub map: std::collections::BTreeMap<String, String>,
    /// Messages kept per user inbox; older ones are dropped.
    #[serde(default = "default_keep")]
    pub keep_messages: usize,
    /// Also write messages to the users' terminals (CP SET MSG). Users can
    /// still switch it off for themselves; this switches it off for all.
    #[serde(default = "default_true")]
    pub terminals: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Users {
    fn default() -> Self {
        Users {
            ops: Vec::new(),
            map: Default::default(),
            keep_messages: default_keep(),
            terminals: true,
        }
    }
}

fn default_keep() -> usize {
    500
}

impl Users {
    /// Unix login for an NJE user name.
    pub fn login_for(&self, nje_user: &str) -> String {
        self.map
            .get(nje_user)
            .cloned()
            .unwrap_or_else(|| nje_user.to_lowercase())
    }

    /// NJE user name for a Unix login.
    pub fn nje_for(&self, login: &str) -> String {
        self.map
            .iter()
            .find(|(_, l)| l.as_str() == login)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| login.to_uppercase())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Api {
    /// Path of the Unix socket.
    pub socket: PathBuf,
    /// Permission bits of the socket file, as an octal string.
    #[serde(default = "default_socket_mode")]
    pub mode: String,
}

fn default_socket_mode() -> String {
    "0660".into()
}

/// An operator-defined command. See `internal/12-commands.md`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// Upper-cased words; a trailing `*` matches the rest.
    pub pattern: String,
    /// `NODE`, `USER@NODE` or `*`.
    #[serde(default = "default_allow")]
    pub allow: Vec<String>,
    pub text: Option<Vec<String>>,
    pub alias: Option<String>,
    pub program: Option<PathBuf>,
    #[serde(default = "default_cmd_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_lines")]
    pub max_lines: usize,
}

fn default_allow() -> Vec<String> {
    vec!["*".into()]
}
fn default_cmd_timeout() -> u64 {
    10
}
fn default_max_lines() -> usize {
    20
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Own NJE node name, at most 8 characters.
    pub name: String,
    /// Address to accept TCPNJE connections on. None: no listener.
    pub listen: Option<SocketAddr>,
    /// Directory for per-link raw traces. None: no traces.
    pub trace_dir: Option<PathBuf>,
    /// Directory for received files.
    pub spool_dir: Option<PathBuf>,
    /// Files for other nodes whose hop count (NJHGHOPS, stores and
    /// forwards so far) would go above this are held, not forwarded, as
    /// JES2 holds a job over its threshold `[Z p.18]`.
    #[serde(default = "default_max_hops")]
    pub max_hops: u16,
    /// Days a file held as undeliverable (`*NOTHERE`, `*UNKNOWN`) is kept
    /// for its origin user to PURGE or TRANSFER; then it is deleted. The
    /// notice file names the date. 0: kept until an operator deletes it.
    #[serde(default = "default_hold_days")]
    pub hold_days: u16,
}

fn default_max_hops() -> u16 {
    16
}

fn default_hold_days() -> u16 {
    7
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// Remote node name, at most 8 characters.
    pub name: String,
    /// Address to dial, `host:port` (host name or IP; names are resolved
    /// at every dial). None: passive only.
    pub connect: Option<String>,
    /// TCP source addresses accepted for inbound connections. Empty: any.
    #[serde(default)]
    pub allow_from: Vec<IpAddr>,
    #[serde(default = "default_buffer")]
    pub buffer: u16,
    /// First byte of the signon feature field we offer.
    #[serde(default = "default_features")]
    pub features: u8,
    #[serde(default = "default_handshake")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_retry_min")]
    pub retry_min_secs: u64,
    #[serde(default = "default_retry_max")]
    pub retry_max_secs: u64,
    /// While the link is stopped, hold an incoming OPEN this many seconds
    /// before the NAK, so that a partner that redials at once does not
    /// loop.
    #[serde(default = "default_stopped_nak")]
    pub stopped_nak_secs: u64,
    /// Send a null buffer after this many seconds without sending. 0: never.
    #[serde(default)]
    pub idle_null_secs: u64,
    /// TCP keepalive idle time in seconds. 0: off.
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u64,
    /// Files sent at the same time, each on its own SYSOUT stream (1-7).
    /// More than one only if the partner takes it: NJE38 has one stream.
    #[serde(default = "default_streams")]
    pub streams: u8,
    /// First sequence after ACK when we dial: "soh-enq" (we become
    /// primary) or "syn-nak" (the partner becomes primary, like RSCS).
    #[serde(default)]
    pub hello: crate::session::Hello,
    /// Write a raw trace of this link (needs `node.trace_dir`).
    #[serde(default)]
    pub trace: bool,
}

fn default_buffer() -> u16 {
    1012
}
fn default_features() -> u8 {
    0x10
}
fn default_handshake() -> u64 {
    60
}
fn default_retry_min() -> u64 {
    5
}
fn default_retry_max() -> u64 {
    300
}
fn default_streams() -> u8 {
    1
}
fn default_stopped_nak() -> u64 {
    10
}
fn default_keepalive() -> u64 {
    60
}

impl Link {
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }
    pub fn idle_null(&self) -> Option<Duration> {
        (self.idle_null_secs > 0).then(|| Duration::from_secs(self.idle_null_secs))
    }
    pub fn keepalive(&self) -> Option<Duration> {
        (self.keepalive_secs > 0).then(|| Duration::from_secs(self.keepalive_secs))
    }
}

fn valid_node(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 8
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || "@#$".contains(c))
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if !valid_node(&c.node.name) {
            return Err(format!(
                "node.name {:?}: 1-8 characters A-Z 0-9 @#$",
                c.node.name
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for l in &c.links {
            if !valid_node(&l.name) {
                return Err(format!(
                    "link name {:?}: 1-8 characters A-Z 0-9 @#$",
                    l.name
                ));
            }
            if l.name == c.node.name {
                return Err(format!("link {:?} has the node's own name", l.name));
            }
            if !seen.insert(&l.name) {
                return Err(format!("link {:?} defined twice", l.name));
            }
            if l.buffer < 300 {
                return Err(format!("link {:?}: buffer must be at least 300", l.name));
            }
            if !(1..=7).contains(&l.streams) {
                return Err(format!("link {:?}: streams must be 1 to 7", l.name));
            }
            if l.retry_min_secs == 0 || l.retry_max_secs < l.retry_min_secs {
                return Err(format!(
                    "link {:?}: need 0 < retry_min_secs <= retry_max_secs",
                    l.name
                ));
            }
            if let Some(addr) = &l.connect {
                let ok = addr
                    .rsplit_once(':')
                    .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
                if !ok {
                    return Err(format!("link {:?}: connect must be host:port", l.name));
                }
            }
            if l.trace && c.node.trace_dir.is_none() {
                return Err(format!("link {:?}: trace needs node.trace_dir", l.name));
            }
        }
        for (node, link) in &c.routes {
            if node != "default" && !valid_node(node) {
                return Err(format!("route for {node:?}: not a node name"));
            }
            if !c.links.iter().any(|l| &l.name == link) {
                return Err(format!("route {node:?} → {link:?}: no such link"));
            }
        }
        for cmd in &c.commands {
            let n = [
                cmd.text.is_some(),
                cmd.alias.is_some(),
                cmd.program.is_some(),
            ]
            .iter()
            .filter(|x| **x)
            .count();
            if n != 1 {
                return Err(format!(
                    "command {:?}: exactly one of text, alias, program",
                    cmd.pattern
                ));
            }
            if cmd.pattern.trim().is_empty() {
                return Err("command with an empty pattern".into());
            }
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example() {
        let c = Config::parse(
            r#"
            [node]
            name = "DRNMIG9A"
            listen = "0.0.0.0:43175"

            [[link]]
            name = "DRNMIG3A"
            connect = "192.0.2.10:43176"
            allow_from = ["192.0.2.10"]
            "#,
        )
        .unwrap();
        assert_eq!(c.links[0].buffer, 1012);
        assert_eq!(c.links[0].features, 0x10);
        assert_eq!(c.links[0].idle_null(), None);
    }

    #[test]
    fn routes_and_commands() {
        let c = Config::parse(
            r#"
            [node]
            name = "A"
            [[link]]
            name = "B"
            [routes]
            default = "B"
            C = "B"
            [[command]]
            pattern = "Q WEATHER *"
            text = ["Sunny"]
            "#,
        )
        .unwrap();
        assert_eq!(c.routes["C"], "B");
        assert_eq!(c.commands[0].allow, vec!["*"]);
        assert!(Config::parse("[node]\nname = \"A\"\n[routes]\nX = \"B\"").is_err());
        assert!(
            Config::parse(
                "[node]\nname = \"A\"\n[[command]]\npattern = \"X\"\ntext = []\nalias = \"Q SYS\""
            )
            .is_err()
        );
    }

    #[test]
    fn rejects() {
        assert!(Config::parse("[node]\nname = \"toolongname\"").is_err());
        assert!(Config::parse("[node]\nname = \"A\"\n[[link]]\nname = \"A\"").is_err());
        assert!(Config::parse("[node]\nname = \"A\"\nbogus = 1").is_err());
        assert!(
            Config::parse("[node]\nname = \"A\"\n[[link]]\nname = \"B\"\nconnect = \"host\"")
                .is_err()
        );
        assert!(
            Config::parse(
                "[node]\nname = \"A\"\n[[link]]\nname = \"B\"\nconnect = \"dearn.example:44175\""
            )
            .is_ok()
        );
    }
}
