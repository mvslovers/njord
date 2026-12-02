//! Shared link status, read by tests now and by the API later.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

#[derive(Debug, Clone)]
pub struct LinkStatus {
    pub up: bool,
    pub since: SystemTime,
    /// Completed signons since start.
    pub ups: u64,
    pub last_down: Option<String>,
}

/// Link status plus the event stream; cheap to clone.
#[derive(Clone, Default)]
pub struct Registry(
    Arc<Mutex<HashMap<String, LinkStatus>>>,
    crate::events::Events,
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
