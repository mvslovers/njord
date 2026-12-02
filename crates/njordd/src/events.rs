//! Events for API clients (SSE). See `internal/03-application-api.md`.

use serde::Serialize;
use std::time::SystemTime;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum ApiEvent {
    /// A message NMR for our node that is not a matched command reply.
    #[serde(rename = "message.received")]
    MessageReceived {
        time: String,
        from_node: String,
        /// Sender as given in the message (RSCS puts the VM user there).
        from_user: Option<String>,
        /// Local user it is addressed to; None: the operator console.
        to_user: Option<String>,
        text: String,
        /// If exactly one command of this user is waiting for replies and
        /// this message came from another node (e.g. an error from an
        /// intermediate node), the command it may belong to.
        maybe_request_id: Option<u64>,
    },
    /// A message that njord assigns to a command it sent.
    #[serde(rename = "command.reply")]
    CommandReply {
        time: String,
        request_id: u64,
        /// Local user who sent the command.
        user: String,
        /// Several commands to the same node and user were open.
        ambiguous: bool,
        from_node: String,
        text: String,
    },
    /// A file was stored in the spool (and acknowledged to the sender).
    #[serde(rename = "file.received")]
    FileReceived {
        time: String,
        id: u32,
        link: String,
        from_node: String,
        from_user: String,
        to_node: String,
        /// Local user it is for; None if it is for another node.
        to_user: Option<String>,
        name: Option<String>,
        ftype: Option<String>,
        records: usize,
        netdata: bool,
    },
    /// A queued file was completed by the partner (C0).
    #[serde(rename = "file.sent")]
    FileSent {
        time: String,
        id: u32,
        link: String,
        from_user: String,
        to_node: String,
        to_user: String,
        name: Option<String>,
        ftype: Option<String>,
        records: usize,
    },
    #[serde(rename = "link.up")]
    LinkUp { time: String, link: String },
    #[serde(rename = "link.down")]
    LinkDown {
        time: String,
        link: String,
        reason: String,
    },
}

impl ApiEvent {
    /// Whether a client logged in as NJE user `user` may see this event.
    /// Operators see everything; others their own messages and replies
    /// and the link changes.
    pub fn visible_to(&self, user: &str, ops: bool) -> bool {
        ops || match self {
            ApiEvent::MessageReceived { to_user, .. } | ApiEvent::FileReceived { to_user, .. } => {
                to_user.as_deref() == Some(user)
            }
            ApiEvent::CommandReply { user: u, .. } => u == user,
            ApiEvent::FileSent { from_user, .. } => from_user == user,
            ApiEvent::LinkUp { .. } | ApiEvent::LinkDown { .. } => true,
        }
    }
}

pub fn now() -> String {
    humantime::format_rfc3339_millis(SystemTime::now()).to_string()
}

/// Sender side of the event stream; cheap to clone.
#[derive(Clone)]
pub struct Events(pub broadcast::Sender<ApiEvent>);

impl Default for Events {
    fn default() -> Self {
        Events(broadcast::channel(1024).0)
    }
}

impl Events {
    pub fn send(&self, e: ApiEvent) {
        let _ = self.0.send(e); // no subscribers is fine
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ApiEvent> {
        self.0.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility() {
        let m = ApiEvent::MessageReceived {
            time: now(),
            from_node: "DEARN".into(),
            from_user: None,
            to_user: Some("MIKE".into()),
            text: "x".into(),
            maybe_request_id: None,
        };
        assert!(m.visible_to("MIKE", false));
        assert!(!m.visible_to("ANNA", false));
        assert!(m.visible_to("ANNA", true));
        let console = ApiEvent::MessageReceived {
            time: now(),
            from_node: "DEARN".into(),
            from_user: None,
            to_user: None,
            text: "x".into(),
            maybe_request_id: None,
        };
        assert!(!console.visible_to("MIKE", false));
        let r = ApiEvent::CommandReply {
            time: now(),
            request_id: 1,
            user: "ANNA".into(),
            ambiguous: false,
            from_node: "DEARN".into(),
            text: "x".into(),
        };
        assert!(!r.visible_to("MIKE", false) && r.visible_to("ANNA", false));
        let up = ApiEvent::LinkUp {
            time: now(),
            link: "DEARN".into(),
        };
        assert!(up.visible_to("MIKE", false));
    }
}
