use zeroize::Zeroizing;

use crate::{Error, base64};

const LINE_CHARACTERS: usize = 64;

/// Wraps DER in a PEM block with 64-character lines, starting at the BEGIN line and ending with a
/// line end. The string is allocated once at its final size and the intermediate base64 is wiped,
/// since either may carry a private key.
pub(crate) fn write(der: &[u8], label: &str) -> String {
    let body = Zeroizing::new(base64::encode(der));
    let lines = body.len().div_ceil(LINE_CHARACTERS);
    let mut pem =
        String::with_capacity("-----BEGIN -----\n-----END -----\n".len() + 2 * label.len() + body.len() + lines);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    let mut start = 0;
    while start < body.len() {
        let stop = body.len().min(start + LINE_CHARACTERS);
        pem.push_str(&body[start..stop]);
        pem.push('\n');
        start = stop;
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

/// Decodes the first block with this exact label. Searching by label is what skips the
/// EC PARAMETERS block OpenSSL writes ahead of a secp256k1 private key; whatever precedes the
/// BEGIN line or follows the END line is ignored, as ecdsa-c ignores it.
pub(crate) fn read(pem: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin).ok_or(Error::Encoding)? + begin.len();
    let length = pem[start..].find(&end).ok_or(Error::Encoding)?;
    base64::decode(&pem[start..start + length])
}
