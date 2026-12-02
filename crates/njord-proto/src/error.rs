use std::fmt;

/// Errors from decoding NJE data. Offsets are relative to the unit being
/// decoded (control record, block, buffer or record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input ended before the unit was complete.
    Truncated {
        what: &'static str,
        need: usize,
        have: usize,
    },
    /// A length field disagrees with the data around it.
    BadLength {
        what: &'static str,
        offset: usize,
        value: usize,
    },
    /// A byte has a value the format does not allow at this place.
    BadValue {
        what: &'static str,
        offset: usize,
        value: u8,
    },
    /// Bytes are left over after a unit that must end the input.
    Trailing {
        what: &'static str,
        offset: usize,
        len: usize,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated { what, need, have } => {
                write!(f, "{what}: truncated, need {need} bytes, have {have}")
            }
            Error::BadLength {
                what,
                offset,
                value,
            } => {
                write!(f, "{what}: bad length {value} at offset {offset}")
            }
            Error::BadValue {
                what,
                offset,
                value,
            } => {
                write!(f, "{what}: bad value X'{value:02X}' at offset {offset}")
            }
            Error::Trailing { what, offset, len } => {
                write!(f, "{what}: {len} trailing bytes at offset {offset}")
            }
        }
    }
}

impl std::error::Error for Error {}
