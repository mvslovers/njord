//! Per-user message inbox: one JSON-lines file per NJE user under
//! `<spool_dir>/messages/`, readable only by the daemon (0600 files in a
//! 0700 directory). Users read theirs through the API.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredMessage {
    pub time: String,
    pub from_node: String,
    pub from_user: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Inbox {
    dir: PathBuf,
    keep: usize,
}

fn valid(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 8
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@#$".contains(c))
}

impl Inbox {
    pub fn new(spool: &Path, keep: usize) -> Self {
        Inbox {
            dir: spool.join("messages"),
            keep,
        }
    }

    fn file(&self, user: &str) -> Option<PathBuf> {
        valid(user).then(|| self.dir.join(format!("{user}.jsonl")))
    }

    fn ensure_dir(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&self.dir)?;
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
    }

    pub fn store(&self, user: &str, m: &StoredMessage) -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self
            .file(user)
            .ok_or_else(|| std::io::Error::other("bad user name"))?;
        self.ensure_dir()?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)?;
        writeln!(
            f,
            "{}",
            serde_json::to_string(m).map_err(std::io::Error::other)?
        )?;
        drop(f);
        // Trim to the newest `keep` messages now and then.
        let all = self.list(user)?;
        if all.len() > self.keep + self.keep / 10 {
            self.rewrite(user, &all[all.len() - self.keep..])?;
        }
        Ok(())
    }

    pub fn list(&self, user: &str) -> std::io::Result<Vec<StoredMessage>> {
        let Some(path) = self.file(user) else {
            return Ok(Vec::new());
        };
        match std::fs::read_to_string(&path) {
            Ok(t) => Ok(t
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub fn clear(&self, user: &str) -> std::io::Result<usize> {
        let n = self.list(user)?.len();
        if let Some(path) = self.file(user) {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    /// CP SET MSG: whether messages are also written to the terminal.
    /// Default on; "off" is a marker file next to the inbox.
    pub fn msg_on(&self, user: &str) -> bool {
        self.file(user)
            .is_some_and(|p| !p.with_extension("msgoff").exists())
    }

    pub fn set_msg(&self, user: &str, on: bool) -> std::io::Result<()> {
        let path = self
            .file(user)
            .ok_or_else(|| std::io::Error::other("bad user name"))?;
        let marker = path.with_extension("msgoff");
        if on {
            match std::fs::remove_file(marker) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        } else {
            self.ensure_dir()?;
            std::fs::write(marker, b"")
        }
    }

    fn rewrite(&self, user: &str, keep: &[StoredMessage]) -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self
            .file(user)
            .ok_or_else(|| std::io::Error::other("bad user name"))?;
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        for m in keep {
            writeln!(
                f,
                "{}",
                serde_json::to_string(m).map_err(std::io::Error::other)?
            )?;
        }
        drop(f);
        std::fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_list_trim_clear() {
        let dir = std::env::temp_dir().join(format!("njord-inbox-{}", std::process::id()));
        let ib = Inbox::new(&dir, 10);
        for i in 0..25 {
            let m = StoredMessage {
                time: format!("t{i}"),
                from_node: "DEARN".into(),
                from_user: Some("MAINT".into()),
                text: format!("msg {i}"),
            };
            ib.store("MIKE", &m).unwrap();
        }
        let l = ib.list("MIKE").unwrap();
        assert!(l.len() <= 11 && l.len() >= 10, "{}", l.len());
        assert_eq!(l.last().unwrap().text, "msg 24");
        assert!(ib.list("NOBODY").unwrap().is_empty());
        assert!(ib.store("../X", &l[0]).is_err());
        assert!(ib.msg_on("MIKE"));
        ib.set_msg("MIKE", false).unwrap();
        assert!(!ib.msg_on("MIKE"));
        ib.set_msg("MIKE", true).unwrap();
        assert!(ib.msg_on("MIKE"));
        assert_eq!(ib.clear("MIKE").unwrap(), l.len());
        assert!(ib.list("MIKE").unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
