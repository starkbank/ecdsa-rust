use crate::Error;

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex, two digits per byte, in a string allocated once at its final size.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// Reads hex the way `int(text, 16)` does in the Python reference: an odd digit count means a
/// leading half byte, and leading zero digits carry no value, so "1", "01" and "0001" denote the
/// same number. The value is right-aligned in `out`; anything wider, or any character that is not a
/// hex digit, is rejected.
pub(crate) fn decode(text: &str, out: &mut [u8]) -> Result<(), Error> {
    let bytes = text.as_bytes();
    let zeros = bytes.iter().take_while(|&&digit| digit == b'0').count();
    // One zero is kept, so "0" still reads as a digit rather than as an empty string.
    let digits = &bytes[zeros.min(bytes.len().saturating_sub(1))..];
    if digits.is_empty() || digits.len() > out.len() * 2 {
        return Err(Error::Encoding);
    }
    out.fill(0);
    let offset = out.len() * 2 - digits.len();
    for (index, &digit) in digits.iter().enumerate() {
        let nibble = char::from(digit).to_digit(16).ok_or(Error::Encoding)? as u8;
        let position = offset + index;
        out[position / 2] |= nibble << (4 * (1 - position % 2));
    }
    Ok(())
}
