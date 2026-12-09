use zeroize::Zeroizing;

use crate::Error;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 section 4 with padding, in a string allocated once at its final size.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let triple = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        // A chunk of n bytes fills n + 1 characters; padding completes the quantum of four.
        for index in 0..4 {
            if index > chunk.len() {
                text.push('=');
                continue;
            }
            text.push(char::from(ALPHABET[(triple >> (18 - 6 * index) & 0x3f) as usize]));
        }
    }
    text
}

/// Decodes RFC 4648 section 4, skipping the whitespace a PEM body carries between its lines.
/// Everything else is strict, so one byte string has exactly one accepted spelling: 4k+1 data
/// characters have no preimage, padding may only complete a partial quantum and nothing may follow
/// it, and the bits left over in a partial quantum must be zero.
pub(crate) fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Sized for the longest possible output up front: a decoded secret is never reallocated, so it
    // leaves no stale copy behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 4 * 3 + 3));
    let mut accumulator = 0u32;
    let mut bits = 0;
    let mut characters = 0usize;
    let mut padding = 0usize;
    for &character in text.as_bytes() {
        if matches!(character, b'\n' | b'\r' | b' ' | b'\t') {
            continue;
        }
        if character == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err(Error::Encoding);
        }
        accumulator = accumulator << 6 | value(character).ok_or(Error::Encoding)?;
        characters += 1;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((accumulator >> bits) as u8);
        }
    }
    let expected_padding = match characters % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return Err(Error::Encoding),
    };
    if padding != expected_padding || accumulator & ((1 << bits) - 1) != 0 {
        return Err(Error::Encoding);
    }
    Ok(bytes)
}

fn value(character: u8) -> Option<u32> {
    match character {
        b'A'..=b'Z' => Some(u32::from(character - b'A')),
        b'a'..=b'z' => Some(u32::from(character - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(character - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use crate::Error;

    #[test]
    fn rfc_4648_section_10_vectors_round_trip() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, output) in vectors {
            assert_eq!(encode(input.as_bytes()), output);
            assert_eq!(decode(output).unwrap().as_slice(), input.as_bytes());
        }
    }

    #[test]
    fn data_characters_four_k_plus_one_rejected() {
        assert_eq!(decode("QUJDR"), Err(Error::Encoding));
    }

    #[test]
    fn missing_padding_rejected() {
        assert_eq!(decode("QQ"), Err(Error::Encoding));
        assert_eq!(decode("QUI"), Err(Error::Encoding));
    }

    #[test]
    fn padding_on_a_full_quantum_rejected() {
        assert_eq!(decode("QUJD="), Err(Error::Encoding));
    }

    #[test]
    fn nonzero_leftover_bits_rejected() {
        assert_eq!(decode("QR=="), Err(Error::Encoding));
        assert_eq!(decode("QUJ="), Err(Error::Encoding));
    }

    #[test]
    fn data_after_padding_rejected() {
        assert_eq!(decode("QQ==QQ=="), Err(Error::Encoding));
    }

    #[test]
    fn character_outside_the_alphabet_rejected() {
        assert_eq!(decode("QQ-="), Err(Error::Encoding));
        assert_eq!(decode("Q\u{c}Q=="), Err(Error::Encoding));
    }

    #[test]
    fn canonical_padded_input_decodes() {
        assert_eq!(decode("QQ==").unwrap().as_slice(), b"A");
    }

    #[test]
    fn whitespace_inside_the_body_skipped() {
        assert_eq!(decode("QU\nJD\r\n").unwrap().as_slice(), b"ABC");
        assert_eq!(decode(" Q\tU JD ").unwrap().as_slice(), b"ABC");
    }
}
