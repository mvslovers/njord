//! Raw per-link trace: one line per read, write or event.
//!
//! ```text
//! 1795096026.489123 > 0000001200000000000000020112d00000000
//! 1795096026.512000 < …
//! 1795096026.600000 * Up { … }
//! ```

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Trace {
    file: File,
}

impl Trace {
    pub fn open(dir: &Path, link: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("{link}.trace")))?;
        Ok(Trace { file })
    }

    fn stamp() -> String {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        format!("{}.{:06}", t.as_secs(), t.subsec_micros())
    }

    pub fn data(&mut self, dir: char, bytes: &[u8]) {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let _ = writeln!(self.file, "{} {dir} {hex}", Self::stamp());
    }

    pub fn note(&mut self, text: &str) {
        let _ = writeln!(self.file, "{} * {text}", Self::stamp());
    }
}
