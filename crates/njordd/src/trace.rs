//! Raw per-link trace: one line per read, write or event.
//!
//! ```text
//! 1795096026.489123 > 0000001200000000000000020112d00000000
//! 1795096026.512000 < …
//! 1795096026.600000 * Up { … }
//! ```
//!
//! Passwords in the signon records are replaced by X'5C' (`*`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Trace {
    file: File,
    /// Until signon is complete: hides passwords, one per direction.
    masks: Option<[Mask; 2]>,
}

/// Finds a signon record (`10 02 bcb fcs fcs F0 C9|D1 length`) in a byte
/// stream, however it is cut into reads, and hides NCCILPAS and NCCINPAS.
#[derive(Default)]
struct Mask {
    last: [u8; 8],
    /// Offset of the next byte from the record's RCB, inside a signon.
    at: Option<usize>,
}

impl Mask {
    fn byte(&mut self, b: u8) -> u8 {
        if let Some(at) = self.at {
            self.at = (at + 1 < 36).then_some(at + 1);
            // 20: line password, 28: node password, 8 bytes each. Blanks
            // are no secret, and that a field is blank is worth seeing.
            return if at >= 20 && !matches!(b, 0 | 0x40) {
                0x5C
            } else {
                b
            };
        }
        self.last.rotate_left(1);
        self.last[7] = b;
        if let [0x10, 0x02, _, _, _, 0xF0, 0xC9 | 0xD1, 0x25..=0xFF] = self.last {
            self.at = Some(3);
            self.last = [0; 8];
        }
        b
    }
}

impl Trace {
    pub fn open(dir: &Path, link: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("{link}.trace")))?;
        Ok(Trace {
            file,
            masks: Some(Default::default()),
        })
    }

    fn stamp() -> String {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        format!("{}.{:06}", t.as_secs(), t.subsec_micros())
    }

    /// A new connection: a signon comes.
    pub fn session_start(&mut self) {
        self.masks = Some(Default::default());
    }

    /// No more signon records; data that looks like one is left alone.
    pub fn signed_on(&mut self) {
        self.masks = None;
    }

    pub fn data(&mut self, dir: char, bytes: &[u8]) {
        let mut mask = self.masks.as_mut().map(|m| &mut m[usize::from(dir == '<')]);
        let hex: String = bytes
            .iter()
            .map(|b| match &mut mask {
                Some(m) => m.byte(*b),
                None => *b,
            })
            .map(|b| format!("{b:02x}"))
            .collect();
        let _ = writeln!(self.file, "{} {dir} {hex}", Self::stamp());
    }

    pub fn note(&mut self, text: &str) {
        let _ = writeln!(self.file, "{} * {text}", Self::stamp());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use njord_proto::buffer::{FCS_ALL_ENABLED, NjeBuffer};
    use njord_proto::framing::Block;
    use njord_proto::nccr::{Password, Signon, SignonKind};

    fn signon(kind: SignonKind) -> Vec<u8> {
        let mut s = Signon::new(kind, "NODEA", 1012, 0x10).unwrap();
        s.line_password = Password::new("SECRET1").unwrap();
        let b = NjeBuffer::new(0x80, FCS_ALL_ENABLED, vec![s.to_record()]);
        Block::single(b.encode()).encode()
    }

    /// The password is hidden in both directions, however the bytes are cut
    /// into reads; the rest of the record is untouched.
    #[test]
    fn passwords_are_hidden() {
        let dir = std::env::temp_dir().join(format!("njord-mask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let i = signon(SignonKind::Initial);
        let mut want = i.clone();
        let at = i
            .windows(7)
            .position(|w| w == &Password::new("SECRET1").unwrap().0[..7]);
        want[at.unwrap()..][..7].fill(0x5C);
        for cut in 1..=i.len() {
            let mut t = Trace::open(&dir, &format!("C{cut}")).unwrap();
            for c in i.chunks(cut) {
                t.data('<', c);
            }
            t.data('>', &signon(SignonKind::Response));
            let text = std::fs::read_to_string(dir.join(format!("C{cut}.trace"))).unwrap();
            let hex = |d: &str| -> String {
                text.lines()
                    .filter_map(|l| l.split_once(d).map(|x| x.1))
                    .collect()
            };
            let h = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(hex(" < "), h(&want), "cut {cut}");
            assert!(!hex(" > ").contains(&h(&Password::new("SECRET1").unwrap().0[..7])));
            assert!(hex(" > ").contains("5c5c5c5c5c5c5c40"));
        }
        // After signon nothing is changed.
        let mut t = Trace::open(&dir, "UP").unwrap();
        t.signed_on();
        t.data('<', &i);
        let text = std::fs::read_to_string(dir.join("UP.trace")).unwrap();
        assert!(!text.contains("5c5c"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
