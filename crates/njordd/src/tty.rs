//! Write messages to a local user's terminals, like write(1) / CP SET MSG.
//!
//! Terminals are the user's `/dev/pts/N` (or macOS `/dev/ttysNNN`). A terminal is written only if the
//! daemon may open it for writing: its own user's terminals, or group-
//! writable ones (`mesg y`) when njordd runs with the `tty` group. A user
//! with `mesg n` gets nothing, exactly as with write(1).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// Make text safe for a terminal: no control characters (C0, DEL, C1),
/// so a remote node cannot send escape sequences.
pub fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Terminal devices owned by `uid`: `/dev/pts/N` (Linux) and
/// `/dev/ttysNNN` (macOS). Ownership is what login gives a user's
/// terminals; `who` is not used (Debian 13 no longer lists tty names).
pub fn terminals_of(uid: u32) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let candidates = std::fs::read_dir("/dev/pts")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .chain(
            std::fs::read_dir("/dev")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.starts_with("ttys") && n[4..].chars().all(|c| c.is_ascii_digit())
                    })
                }),
        );
    for p in candidates {
        let numeric = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()) || n.starts_with("ttys"));
        if numeric && std::fs::metadata(&p).is_ok_and(|m| m.uid() == uid) {
            out.push(p);
        }
    }
    out
}

/// Write one line to every writable terminal of `login`. Returns how many
/// terminals got it. Blocking; call from a blocking task.
pub fn notify(login: &str, line: &str) -> usize {
    let Some(uid) = nix::unistd::User::from_name(login)
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw())
    else {
        return 0;
    };
    let mut n = 0;
    for dev in terminals_of(uid) {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NOCTTY.bits() | nix::fcntl::OFlag::O_NONBLOCK.bits())
            .open(&dev);
        if let Ok(mut f) = f {
            if f.write_all(format!("\r\n\x07{}\r\n", sanitize(line)).as_bytes())
                .is_ok()
            {
                n += 1;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_escape_sequences() {
        assert_eq!(sanitize("hi\x1b[2Jthere\x07\u{9b}x"), "hi [2Jthere  x");
        assert_eq!(sanitize("Grüße"), "Grüße");
    }

    #[test]
    fn finds_nothing_for_unused_uid() {
        assert!(terminals_of(4_000_000_000).is_empty());
    }
}
