//! EBCDIC code page 037. Further code pages go here as data tables.

use crate::ebcdic_table::CP037_TO_UNICODE;
use std::sync::OnceLock;

/// EBCDIC blank.
pub const BLANK: u8 = 0x40;

fn unicode_to_cp037() -> &'static [u8; 256] {
    static TABLE: OnceLock<[u8; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u8; 256];
        for (e, c) in CP037_TO_UNICODE.iter().enumerate() {
            // CP037 maps onto U+0000..U+00FF one to one.
            t[*c as usize] = e as u8;
        }
        t
    })
}

/// Decode EBCDIC bytes to a string.
pub fn decode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| CP037_TO_UNICODE[*b as usize])
        .collect()
}

/// Encode a string to EBCDIC. Characters outside CP037 become `?`.
pub fn encode(s: &str) -> Vec<u8> {
    let t = unicode_to_cp037();
    s.chars()
        .map(|c| {
            if (c as u32) < 256 {
                t[c as usize]
            } else {
                t['?' as usize]
            }
        })
        .collect()
}

/// Encode a name into a fixed-width, blank-padded EBCDIC field.
/// Returns `None` if the name is longer than `N`.
pub fn encode_padded<const N: usize>(s: &str) -> Option<[u8; N]> {
    let e = encode(s);
    if e.len() > N {
        return None;
    }
    let mut out = [BLANK; N];
    out[..e.len()].copy_from_slice(&e);
    Some(out)
}

/// Decode a fixed-width EBCDIC field and strip trailing blanks and NULs.
pub fn decode_trimmed(bytes: &[u8]) -> String {
    decode(bytes).trim_end_matches([' ', '\0']).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_bytes() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(encode(&decode(&all)), all);
    }

    #[test]
    fn known_values() {
        assert_eq!(encode("DEARN"), [0xC4, 0xC5, 0xC1, 0xD9, 0xD5]);
        assert_eq!(encode("Q SYS"), [0xD8, 0x40, 0xE2, 0xE8, 0xE2]);
        assert_eq!(decode(&[0xF0, 0xF1, 0x81, 0xC1]), "01aA");
    }

    #[test]
    fn padded() {
        let f: [u8; 8] = encode_padded("NJORD").unwrap();
        assert_eq!(f, [0xD5, 0xD1, 0xD6, 0xD9, 0xC4, 0x40, 0x40, 0x40]);
        assert_eq!(decode_trimmed(&f), "NJORD");
        assert!(encode_padded::<8>("TOOLONGNAME").is_none());
    }
}
