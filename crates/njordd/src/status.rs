//! Shared link status, read by tests now and by the API later.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct LinkStatus {
    pub up: bool,
    pub since: SystemTime,
    /// Completed signons since start.
    pub ups: u64,
    pub last_down: Option<String>,
}

/// What an operator wants a link to do. Set at runtime, not in the
/// config: a restart starts every link `Active` again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Dial and accept connections (the default).
    #[default]
    Active,
    /// Finish the streams in flight, take no new ones, then sign off.
    Drain,
    /// Signed off: no dialling, incoming connections refused.
    Stopped,
}

/// Link status plus the event stream; cheap to clone.
#[derive(Clone, Default)]
pub struct Registry(
    Arc<Mutex<HashMap<String, LinkStatus>>>,
    crate::events::Events,
    Arc<Mutex<HashMap<String, watch::Sender<Mode>>>>,
);

impl Registry {
    pub fn get(&self, link: &str) -> Option<LinkStatus> {
        self.0.lock().unwrap().get(link).cloned()
    }

    pub fn all(&self) -> HashMap<String, LinkStatus> {
        self.0.lock().unwrap().clone()
    }

    pub fn events(&self) -> crate::events::Events {
        self.1.clone()
    }

    /// Forget a link that a reload removed.
    pub(crate) fn remove(&self, link: &str) {
        self.0.lock().unwrap().remove(link);
        self.2.lock().unwrap().remove(link);
    }

    /// The mode control of a newly started link task. A link that is
    /// started again (changed by a reload) keeps the mode it had.
    pub(crate) fn control_for(&self, link: &str) -> watch::Receiver<Mode> {
        let mut m = self.2.lock().unwrap();
        let mode = m.get(link).map(|t| *t.borrow()).unwrap_or_default();
        let (tx, rx) = watch::channel(mode);
        m.insert(link.to_string(), tx);
        rx
    }

    /// The mode of a link, None if there is no such link.
    pub fn mode(&self, link: &str) -> Option<Mode> {
        self.2.lock().unwrap().get(link).map(|t| *t.borrow())
    }

    /// Set the mode of a link; false if there is no such link.
    pub fn set_mode(&self, link: &str, mode: Mode) -> bool {
        match self.2.lock().unwrap().get(link) {
            Some(t) => {
                t.send_replace(mode);
                true
            }
            None => false,
        }
    }

    pub(crate) fn set_up(&self, link: &str) {
        self.1.send(crate::events::ApiEvent::LinkUp {
            time: crate::events::now(),
            link: link.to_string(),
        });
        let mut m = self.0.lock().unwrap();
        let e = m.entry(link.to_string()).or_insert_with(|| LinkStatus {
            up: false,
            since: SystemTime::now(),
            ups: 0,
            last_down: None,
        });
        e.up = true;
        e.since = SystemTime::now();
        e.ups += 1;
    }

    pub(crate) fn set_down(&self, link: &str, reason: String) {
        let mut m = self.0.lock().unwrap();
        if m.get(link).is_some_and(|e| e.up) {
            self.1.send(crate::events::ApiEvent::LinkDown {
                time: crate::events::now(),
                link: link.to_string(),
                reason: reason.clone(),
            });
        }
        let e = m.entry(link.to_string()).or_insert_with(|| LinkStatus {
            up: false,
            since: SystemTime::now(),
            ups: 0,
            last_down: None,
        });
        if e.up {
            e.since = SystemTime::now();
        }
        e.up = false;
        e.last_down = Some(reason);
    }
}
