//! Just enough DER for the two shapes Stark key files use. This is not a general ASN.1 parser and
//! should not become one: every tag is checked, every length is minimal and bounded, and every
//! structure must consume exactly its input, because these bytes arrive from disk and the checks
//! they carry are the ones that catch a wrong-curve key or a corrupted key pair.

use zeroize::Zeroizing;

use crate::Error;

pub(crate) const SECRET_BYTES: usize = 32;
/// An uncompressed SEC1 point: the 0x04 tag, then X and Y.
pub(crate) const POINT_BYTES: usize = 65;

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_1: u8 = 0xa1;

/// OBJECT IDENTIFIER 1.3.132.0.10, secp256k1.
const CURVE_OID: [u8; 7] = [OBJECT_IDENTIFIER, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
/// OBJECT IDENTIFIER 1.2.840.10045.2.1, id-ecPublicKey.
const PUBLIC_KEY_OID: [u8; 9] = [OBJECT_IDENTIFIER, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// BIT STRING 00 04 X Y: tag, length, the unused-bits count, then the point.
const POINT_FIELD_BYTES: usize = 3 + POINT_BYTES;
const PRIVATE_KEY_BODY_BYTES: usize = 3 + (2 + SECRET_BYTES) + (2 + CURVE_OID.len()) + (2 + POINT_FIELD_BYTES);
const ALGORITHM_BYTES: usize = PUBLIC_KEY_OID.len() + CURVE_OID.len();
const PUBLIC_KEY_BODY_BYTES: usize = (2 + ALGORITHM_BYTES) + POINT_FIELD_BYTES;

// The writers emit every length in DER's one-byte short form.
const _: () = assert!(PRIVATE_KEY_BODY_BYTES < 128 && PUBLIC_KEY_BODY_BYTES < 128);

/// Reads SEC1, `SEQUENCE { INTEGER 1, OCTET STRING secret, [0] { OID curve }, [1] { BIT STRING
/// 00 04 X Y } }`. RFC 5915 marks [0] and [1] OPTIONAL; both are required here, as the Python
/// reference effectively requires them, so the curve check and the key-pair check can never be
/// skipped by leaving one out. Returns the secret as stored, 1 to 32 bytes, and the point.
pub(crate) fn read_private_key(der: &[u8]) -> Result<(&[u8], [u8; POINT_BYTES]), Error> {
    let body = read_exact(der, SEQUENCE)?;
    let (version, rest) = read(body, INTEGER)?;
    if version != [1] {
        return Err(Error::Encoding);
    }
    let (secret, rest) = read(rest, OCTET_STRING)?;
    if secret.is_empty() || secret.len() > SECRET_BYTES {
        return Err(Error::Encoding);
    }
    let (curve, rest) = read(rest, CONTEXT_0)?;
    check_curve(read_exact(curve, OBJECT_IDENTIFIER)?)?;
    let (point, rest) = read(rest, CONTEXT_1)?;
    let point = read_point(point)?;
    if !rest.is_empty() {
        return Err(Error::Encoding);
    }
    Ok((secret, point))
}

/// Reads SubjectPublicKeyInfo, `SEQUENCE { SEQUENCE { OID ecPublicKey, OID curve }, BIT STRING
/// 00 04 X Y }`.
pub(crate) fn read_public_key(der: &[u8]) -> Result<[u8; POINT_BYTES], Error> {
    let body = read_exact(der, SEQUENCE)?;
    let (algorithm, point) = read(body, SEQUENCE)?;
    let (algorithm_oid, curve) = read(algorithm, OBJECT_IDENTIFIER)?;
    if algorithm_oid != &PUBLIC_KEY_OID[2..] {
        return Err(Error::Encoding);
    }
    check_curve(read_exact(curve, OBJECT_IDENTIFIER)?)?;
    read_point(point)
}

/// Writes SEC1 with the secret at full width, 32 bytes, as OpenSSL does. The buffer is allocated
/// once at its final size, so the secret is never left behind by a reallocation.
pub(crate) fn write_private_key(secret: &[u8; SECRET_BYTES], point: &[u8; POINT_BYTES]) -> Zeroizing<Vec<u8>> {
    let mut der = Zeroizing::new(Vec::with_capacity(2 + PRIVATE_KEY_BODY_BYTES));
    der.extend_from_slice(&[SEQUENCE, PRIVATE_KEY_BODY_BYTES as u8, INTEGER, 1, 1]);
    der.extend_from_slice(&[OCTET_STRING, SECRET_BYTES as u8]);
    der.extend_from_slice(secret);
    der.extend_from_slice(&[CONTEXT_0, CURVE_OID.len() as u8]);
    der.extend_from_slice(&CURVE_OID);
    der.extend_from_slice(&[CONTEXT_1, POINT_FIELD_BYTES as u8]);
    push_point(&mut der, point);
    der
}

pub(crate) fn write_public_key(point: &[u8; POINT_BYTES]) -> Vec<u8> {
    let mut der = Vec::with_capacity(2 + PUBLIC_KEY_BODY_BYTES);
    der.extend_from_slice(&[SEQUENCE, PUBLIC_KEY_BODY_BYTES as u8, SEQUENCE, ALGORITHM_BYTES as u8]);
    der.extend_from_slice(&PUBLIC_KEY_OID);
    der.extend_from_slice(&CURVE_OID);
    push_point(&mut der, point);
    der
}

fn push_point(der: &mut Vec<u8>, point: &[u8; POINT_BYTES]) {
    der.extend_from_slice(&[BIT_STRING, (1 + POINT_BYTES) as u8, 0]);
    der.extend_from_slice(point);
}

fn check_curve(oid: &[u8]) -> Result<(), Error> {
    if oid != &CURVE_OID[2..] {
        return Err(Error::Curve);
    }
    Ok(())
}

/// A BIT STRING holding a point: no unused bits, the 0x04 uncompressed tag, X and Y, and nothing
/// else.
fn read_point(der: &[u8]) -> Result<[u8; POINT_BYTES], Error> {
    let body = read_exact(der, BIT_STRING)?;
    let Some((0, point)) = body.split_first() else {
        return Err(Error::Encoding);
    };
    if point.first() != Some(&0x04) {
        return Err(Error::Encoding);
    }
    point.try_into().map_err(|_| Error::Encoding)
}

/// Reads one element that must account for every byte it was handed.
fn read_exact(der: &[u8], tag: u8) -> Result<&[u8], Error> {
    let (body, rest) = read(der, tag)?;
    if !rest.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(body)
}

/// Reads one element with this tag, returning its body and whatever follows it.
fn read(der: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Error> {
    let Some((&found, rest)) = der.split_first() else {
        return Err(Error::Encoding);
    };
    if found != tag {
        return Err(Error::Encoding);
    }
    let (length, content) = read_length(rest)?;
    if length > content.len() {
        return Err(Error::Encoding);
    }
    Ok(content.split_at(length))
}

/// DER lengths are minimal: the short form below 128, otherwise the long form with no leading zero
/// byte. Indefinite lengths and counts wider than four bytes are not DER this library emits.
fn read_length(der: &[u8]) -> Result<(usize, &[u8]), Error> {
    let Some((&first, rest)) = der.split_first() else {
        return Err(Error::Encoding);
    };
    if first & 0x80 == 0 {
        return Ok((usize::from(first), rest));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 || rest.len() < count || rest[0] == 0 {
        return Err(Error::Encoding);
    }
    let (digits, content) = rest.split_at(count);
    let length = digits
        .iter()
        .fold(0usize, |length, &digit| length << 8 | usize::from(digit));
    if length < 128 {
        return Err(Error::Encoding);
    }
    Ok((length, content))
}

#[cfg(test)]
mod tests {
    use super::{SEQUENCE, read};
    use crate::Error;

    fn element(header: &[u8], body_bytes: usize) -> Vec<u8> {
        let mut der = vec![SEQUENCE];
        der.extend_from_slice(header);
        der.resize(der.len() + body_bytes, 0);
        der
    }

    #[test]
    fn short_and_long_form_lengths_read() {
        assert_eq!(
            read(&element(&[0x7f], 127), SEQUENCE).map(|(body, _)| body.len()),
            Ok(127)
        );
        assert_eq!(
            read(&element(&[0x81, 0x80], 128), SEQUENCE).map(|(body, _)| body.len()),
            Ok(128)
        );
        assert_eq!(
            read(&element(&[0x82, 0x01, 0x00], 256), SEQUENCE).map(|(body, _)| body.len()),
            Ok(256)
        );
    }

    #[test]
    fn non_minimal_lengths_rejected() {
        assert_eq!(read(&element(&[0x81, 0x7f], 127), SEQUENCE), Err(Error::Encoding));
        assert_eq!(read(&element(&[0x82, 0x00, 0x80], 128), SEQUENCE), Err(Error::Encoding));
    }

    #[test]
    fn indefinite_and_oversized_lengths_rejected() {
        assert_eq!(read(&element(&[0x80], 0), SEQUENCE), Err(Error::Encoding));
        assert_eq!(
            read(&element(&[0x85, 0x01, 0x00, 0x00, 0x00, 0x00], 0), SEQUENCE),
            Err(Error::Encoding)
        );
    }

    #[test]
    fn length_past_the_input_rejected() {
        assert_eq!(read(&element(&[0x05], 4), SEQUENCE), Err(Error::Encoding));
        assert_eq!(read(&element(&[0x82, 0x01], 0), SEQUENCE), Err(Error::Encoding));
        assert_eq!(read(&[SEQUENCE], SEQUENCE), Err(Error::Encoding));
    }

    #[test]
    fn wrong_tag_rejected() {
        assert_eq!(read(&[0x31, 0x00], SEQUENCE), Err(Error::Encoding));
    }
}
