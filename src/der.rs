//! Just enough DER for the three shapes Stark keys and signatures use. This is not a general ASN.1
//! parser and should not become one: every tag is checked, every length is minimal and bounded, and
//! every structure must consume exactly its input, because these bytes arrive from disk and the
//! checks they carry are the ones that catch a wrong-curve key or a corrupted key pair.

use zeroize::Zeroizing;

use crate::{Curve, Error};

/// The widest secret, r, s or coordinate of any curve: secp384r1's.
pub(crate) const MAX_WIDTH: usize = 48;

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_1: u8 = 0xa1;
/// The first byte of a long-form length whose count fits one byte.
const LONG_FORM_ONE_BYTE: u8 = 0x81;

/// OBJECT IDENTIFIER 1.2.840.10045.2.1, id-ecPublicKey.
const PUBLIC_KEY_OID: [u8; 9] = [OBJECT_IDENTIFIER, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OBJECT IDENTIFIER 1.3.132.0.10, secp256k1.
const SECP256K1_OID: [u8; 7] = [OBJECT_IDENTIFIER, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
/// OBJECT IDENTIFIER 1.2.840.10045.3.1.7, prime256v1.
const PRIME256V1_OID: [u8; 10] = [OBJECT_IDENTIFIER, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OBJECT IDENTIFIER 1.3.132.0.34, secp384r1.
const SECP384R1_OID: [u8; 7] = [OBJECT_IDENTIFIER, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

// The writers emit a length in the short form below 128 and as 0x81 and one byte from 128, so every
// body must stay below 256: the widest key on the longest OID, and two 48-byte INTEGERs. Only a
// secp384r1 private key's SEQUENCE, 164 bytes, takes the long form.
const _: () = assert!(
    private_key_body_bytes(MAX_WIDTH, PRIME256V1_OID.len()) < 256
        && public_key_body_bytes(MAX_WIDTH, PRIME256V1_OID.len()) < 256
        && 2 * (3 + MAX_WIDTH) < 256
);

/// Reads SEC1, `SEQUENCE { INTEGER 1, OCTET STRING secret, [0] { OID curve }, [1] { BIT STRING
/// 00 04 X Y } }`. RFC 5915 marks [0] and [1] OPTIONAL; both are required here, as the Python
/// reference effectively requires them, so the curve check and the key-pair check can never be
/// skipped by leaving one out. Returns the curve, the secret as stored, 1 byte up to the curve's
/// width, and the point.
pub(crate) fn read_private_key(der: &[u8]) -> Result<(Curve, &[u8], &[u8]), Error> {
    let body = read_exact(der, SEQUENCE)?;
    let (version, rest) = read(body, INTEGER)?;
    if version != [1] {
        return Err(Error::Encoding);
    }
    let (secret, rest) = read(rest, OCTET_STRING)?;
    if secret.is_empty() {
        return Err(Error::Encoding);
    }
    // The curve is read before the secret's width is checked against it, so a key on a curve this
    // crate does not support is Error::Curve whatever the width of its secret.
    let (curve, rest) = read(rest, CONTEXT_0)?;
    let curve = read_curve(read_exact(curve, OBJECT_IDENTIFIER)?)?;
    if secret.len() > curve.width() {
        return Err(Error::Encoding);
    }
    let (point, rest) = read(rest, CONTEXT_1)?;
    let point = read_point(point, curve)?;
    if !rest.is_empty() {
        return Err(Error::Encoding);
    }
    Ok((curve, secret, point))
}

/// Reads SubjectPublicKeyInfo, `SEQUENCE { SEQUENCE { OID ecPublicKey, OID curve }, BIT STRING
/// 00 04 X Y }`.
pub(crate) fn read_public_key(der: &[u8]) -> Result<(Curve, &[u8]), Error> {
    let body = read_exact(der, SEQUENCE)?;
    let (algorithm, point) = read(body, SEQUENCE)?;
    let (algorithm_oid, curve) = read(algorithm, OBJECT_IDENTIFIER)?;
    if algorithm_oid != &PUBLIC_KEY_OID[2..] {
        return Err(Error::Encoding);
    }
    let curve = read_curve(read_exact(curve, OBJECT_IDENTIFIER)?)?;
    Ok((curve, read_point(point, curve)?))
}

/// Reads `SEQUENCE { INTEGER r, INTEGER s }` and returns r and s right-aligned at the widest
/// curve's width. The whole structure is checked before either value, so malformed DER is
/// [`Error::Encoding`] whatever its integers hold, as libsecp256k1 reports it. A negative integer,
/// or one wider than [`MAX_WIDTH`] once its sign byte is dropped, is [`Error::Range`]. Zero parses;
/// whether a value is below the curve's order is for verification to decide, since DER carries no
/// curve.
pub(crate) fn read_signature(der: &[u8]) -> Result<([u8; MAX_WIDTH], [u8; MAX_WIDTH]), Error> {
    let body = read_exact(der, SEQUENCE)?;
    let (r, rest) = read_integer(body)?;
    let (s, rest) = read_integer(rest)?;
    if !rest.is_empty() {
        return Err(Error::Encoding);
    }
    Ok((read_unsigned(r)?, read_unsigned(s)?))
}

/// Writes SEC1 with the secret at the curve's full width, as OpenSSL does. The buffer is allocated
/// once at its final size, so the secret is never left behind by a reallocation.
pub(crate) fn write_private_key(curve: Curve, secret: &[u8], point: &[u8]) -> Zeroizing<Vec<u8>> {
    let oid = curve_oid(curve);
    let body_bytes = private_key_body_bytes(curve.width(), oid.len());
    let mut der = Zeroizing::new(Vec::with_capacity(header_bytes(body_bytes) + body_bytes));
    push_header(&mut der, SEQUENCE, body_bytes);
    der.extend_from_slice(&[INTEGER, 1, 1]);
    push_header(&mut der, OCTET_STRING, secret.len());
    der.extend_from_slice(secret);
    push_header(&mut der, CONTEXT_0, oid.len());
    der.extend_from_slice(oid);
    push_header(&mut der, CONTEXT_1, point_field_bytes(curve.width()));
    push_point(&mut der, point);
    der
}

pub(crate) fn write_public_key(curve: Curve, point: &[u8]) -> Vec<u8> {
    let oid = curve_oid(curve);
    let body_bytes = public_key_body_bytes(curve.width(), oid.len());
    let mut der = Vec::with_capacity(header_bytes(body_bytes) + body_bytes);
    push_header(&mut der, SEQUENCE, body_bytes);
    push_header(&mut der, SEQUENCE, PUBLIC_KEY_OID.len() + oid.len());
    der.extend_from_slice(&PUBLIC_KEY_OID);
    der.extend_from_slice(oid);
    push_point(&mut der, point);
    der
}

/// Writes r and s as minimal INTEGERs: no leading zero byte except the one that keeps a value with
/// its top bit set positive.
pub(crate) fn write_signature(r: &[u8; MAX_WIDTH], s: &[u8; MAX_WIDTH]) -> Vec<u8> {
    let (r, s) = (magnitude(r), magnitude(s));
    let body_bytes = integer_bytes(r) + integer_bytes(s);
    let mut der = Vec::with_capacity(header_bytes(body_bytes) + body_bytes);
    push_header(&mut der, SEQUENCE, body_bytes);
    push_integer(&mut der, r);
    push_integer(&mut der, s);
    der
}

/// INTEGER 1, the secret, [0] around the OID and [1] around the BIT STRING.
const fn private_key_body_bytes(width: usize, oid_bytes: usize) -> usize {
    3 + (2 + width) + (2 + oid_bytes) + (2 + point_field_bytes(width))
}

/// The algorithm SEQUENCE around both OIDs, then the BIT STRING.
const fn public_key_body_bytes(width: usize, oid_bytes: usize) -> usize {
    (2 + PUBLIC_KEY_OID.len() + oid_bytes) + point_field_bytes(width)
}

/// BIT STRING 00 04 X Y: tag, length, the unused-bits count, then the point.
const fn point_field_bytes(width: usize) -> usize {
    3 + 1 + 2 * width
}

fn header_bytes(length: usize) -> usize {
    if length < 128 {
        return 2;
    }
    3
}

/// Every length the writers emit is below 256, as the assertion above guarantees.
fn push_header(der: &mut Vec<u8>, tag: u8, length: usize) {
    if length < 128 {
        der.extend_from_slice(&[tag, length as u8]);
        return;
    }
    der.extend_from_slice(&[tag, LONG_FORM_ONE_BYTE, length as u8]);
}

fn push_point(der: &mut Vec<u8>, point: &[u8]) {
    push_header(der, BIT_STRING, 1 + point.len());
    der.push(0);
    der.extend_from_slice(point);
}

/// The value without its leading zero bytes, keeping one byte so that zero is still written.
fn magnitude(value: &[u8; MAX_WIDTH]) -> &[u8] {
    let zeros = value.iter().take_while(|&&byte| byte == 0).count();
    &value[zeros.min(MAX_WIDTH - 1)..]
}

fn integer_bytes(magnitude: &[u8]) -> usize {
    2 + usize::from(magnitude[0] >= 0x80) + magnitude.len()
}

fn push_integer(der: &mut Vec<u8>, magnitude: &[u8]) {
    let sign_byte = magnitude[0] >= 0x80;
    push_header(der, INTEGER, usize::from(sign_byte) + magnitude.len());
    if sign_byte {
        der.push(0);
    }
    der.extend_from_slice(magnitude);
}

fn curve_oid(curve: Curve) -> &'static [u8] {
    match curve {
        Curve::Secp256k1 => &SECP256K1_OID,
        Curve::Prime256v1 => &PRIME256V1_OID,
        Curve::Secp384r1 => &SECP384R1_OID,
    }
}

/// The curve an OID body names, or [`Error::Curve`] for any curve this crate does not support.
fn read_curve(oid: &[u8]) -> Result<Curve, Error> {
    [Curve::Secp256k1, Curve::Prime256v1, Curve::Secp384r1]
        .into_iter()
        .find(|&curve| curve_oid(curve)[2..] == *oid)
        .ok_or(Error::Curve)
}

/// A BIT STRING holding a point on `curve`: no unused bits, the 0x04 uncompressed tag, X and Y at
/// the curve's width, and nothing else.
fn read_point(der: &[u8], curve: Curve) -> Result<&[u8], Error> {
    let body = read_exact(der, BIT_STRING)?;
    let Some((0, point)) = body.split_first() else {
        return Err(Error::Encoding);
    };
    if point.first() != Some(&0x04) || point.len() != 1 + 2 * curve.width() {
        return Err(Error::Encoding);
    }
    Ok(point)
}

/// One INTEGER's content as written: at least one byte, and no leading 0x00 or 0xff that only
/// repeats the sign of the byte after it, the two paddings libsecp256k1 refuses.
fn read_integer(der: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (integer, rest) = read(der, INTEGER)?;
    match integer {
        [] => Err(Error::Encoding),
        [0x00, next, ..] if next & 0x80 == 0 => Err(Error::Encoding),
        [0xff, next, ..] if next & 0x80 != 0 => Err(Error::Encoding),
        _ => Ok((integer, rest)),
    }
}

/// A minimal INTEGER's value, right-aligned: negative or wider than [`MAX_WIDTH`] bytes once the
/// one allowed 0x00 sign byte is dropped is [`Error::Range`].
fn read_unsigned(integer: &[u8]) -> Result<[u8; MAX_WIDTH], Error> {
    if integer.first().is_some_and(|&first| first & 0x80 != 0) {
        return Err(Error::Range);
    }
    let digits = integer.strip_prefix(&[0]).unwrap_or(integer);
    if digits.len() > MAX_WIDTH {
        return Err(Error::Range);
    }
    let mut value = [0u8; MAX_WIDTH];
    value[MAX_WIDTH - digits.len()..].copy_from_slice(digits);
    Ok(value)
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
