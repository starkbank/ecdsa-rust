use ecdsa_core::elliptic_curve::sec1::ToSec1Point;
use zeroize::Zeroizing;

use crate::der::{self, MAX_WIDTH};
use crate::private_key::Secret;
use crate::{Curve, Error, hex, pem};

const PEM_LABEL: &str = "PUBLIC KEY";
/// The sibling libraries print the encoded form as "0004" followed by X and Y.
const ENCODED_PREFIX: &str = "0004";

/// A public key on one of the supported [`Curve`]s. Every constructor checks that the point is on
/// the curve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key: Key,
}

/// The point, one arm per curve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Secp256k1(secp256k1::PublicKey),
    Prime256v1(p256::PublicKey),
    Secp384r1(p384::PublicKey),
}

impl PublicKey {
    /// Reads a SubjectPublicKeyInfo `PUBLIC KEY` PEM block. The curve comes from the key's OID.
    pub fn from_pem(pem: &str) -> Result<PublicKey, Error> {
        let der = pem::read(pem, PEM_LABEL)?;
        PublicKey::from_der(&der)
    }

    /// Reads SubjectPublicKeyInfo DER. A key for a curve this crate does not support fails with
    /// [`Error::Curve`].
    pub fn from_der(der: &[u8]) -> Result<PublicKey, Error> {
        let (curve, point) = der::read_public_key(der)?;
        PublicKey::from_sec1(curve, point)
    }

    /// Reads a secp256k1 point, as [`PublicKey::from_hex_on_curve`] does. 128 digits always mean
    /// secp256k1, never prime256v1: that curve must be named.
    pub fn from_hex(hex: &str) -> Result<PublicKey, Error> {
        PublicKey::from_hex_on_curve(hex, Curve::Secp256k1)
    }

    /// Reads X and Y on `curve` as hex at the curve's full width, 128 digits on secp256k1 and
    /// prime256v1 and 192 on secp384r1, bare or behind the "0004" prefix of the encoded form.
    pub fn from_hex_on_curve(hex: &str, curve: Curve) -> Result<PublicKey, Error> {
        let digits = 4 * curve.width();
        let encoded = hex.strip_prefix(ENCODED_PREFIX).filter(|rest| rest.len() == digits);
        let coordinates = encoded.unwrap_or(hex);
        if coordinates.len() != digits {
            return Err(Error::Encoding);
        }
        let mut point = [0u8; 1 + 2 * MAX_WIDTH];
        let point = &mut point[..1 + 2 * curve.width()];
        point[0] = 0x04;
        hex::decode(coordinates, &mut point[1..])?;
        PublicKey::from_sec1(curve, point)
    }

    /// Reads the secp256k1 compressed form, as [`PublicKey::from_compressed_on_curve`] does.
    pub fn from_compressed(hex: &str) -> Result<PublicKey, Error> {
        PublicKey::from_compressed_on_curve(hex, Curve::Secp256k1)
    }

    /// Reads the compressed form on `curve` as hex starting with 02 or 03: 66 digits on secp256k1
    /// and prime256v1, 98 on secp384r1.
    pub fn from_compressed_on_curve(hex: &str, curve: Curve) -> Result<PublicKey, Error> {
        let bytes = 1 + curve.width();
        if hex.len() != 2 * bytes {
            return Err(Error::Encoding);
        }
        let mut compressed = [0u8; 1 + MAX_WIDTH];
        let compressed = &mut compressed[..bytes];
        hex::decode(hex, compressed)?;
        // The point parsers below would also take an uncompressed point; the form is checked here.
        if !matches!(compressed[0], 0x02 | 0x03) {
            return Err(Error::Encoding);
        }
        PublicKey::from_sec1(curve, compressed)
    }

    /// SubjectPublicKeyInfo PEM, starting at the `-----BEGIN` line.
    pub fn to_pem(&self) -> String {
        pem::write(&self.to_der(), PEM_LABEL)
    }

    /// SubjectPublicKeyInfo DER with the uncompressed point.
    pub fn to_der(&self) -> Vec<u8> {
        der::write_public_key(self.curve(), &self.to_point())
    }

    /// X and Y as lower-case hex at the curve's full width, behind "0004" when `encoded` is true.
    pub fn to_hex(&self, encoded: bool) -> String {
        let coordinates = hex::encode(&self.to_point()[1..]);
        if !encoded {
            return coordinates;
        }
        format!("{ENCODED_PREFIX}{coordinates}")
    }

    /// The compressed form as lower-case hex: 66 digits on secp256k1 and prime256v1, 98 on
    /// secp384r1.
    pub fn to_compressed(&self) -> String {
        match &self.key {
            Key::Secp256k1(key) => hex::encode(&key.serialize()),
            Key::Prime256v1(key) => hex::encode(key.to_sec1_point(true).as_bytes()),
            Key::Secp384r1(key) => hex::encode(key.to_sec1_point(true).as_bytes()),
        }
    }

    /// The curve the key is on.
    pub fn curve(&self) -> Curve {
        match self.key {
            Key::Secp256k1(_) => Curve::Secp256k1,
            Key::Prime256v1(_) => Curve::Prime256v1,
            Key::Secp384r1(_) => Curve::Secp384r1,
        }
    }

    pub(crate) fn from_secret(secret: &Secret) -> PublicKey {
        let key = match secret {
            Secret::Secp256k1(secret) => Key::Secp256k1(secp256k1::PublicKey::from_secret_key(secret)),
            Secret::Prime256v1(secret) => {
                let scalar = Zeroizing::new(secret.to_nonzero_scalar());
                Key::Prime256v1(p256::PublicKey::from_secret_scalar(&scalar))
            }
            Secret::Secp384r1(secret) => {
                let scalar = Zeroizing::new(secret.to_nonzero_scalar());
                Key::Secp384r1(p384::PublicKey::from_secret_scalar(&scalar))
            }
        };
        PublicKey { key }
    }

    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// The uncompressed point: 0x04, then X and Y at the curve's full width.
    pub(crate) fn to_point(&self) -> Vec<u8> {
        match &self.key {
            Key::Secp256k1(key) => key.serialize_uncompressed().to_vec(),
            Key::Prime256v1(key) => key.to_sec1_point(false).as_bytes().to_vec(),
            Key::Secp384r1(key) => key.to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    // Every key read from bytes passes through here, so a point off the curve is refused in one place.
    // The callers have already checked the form and the length for the curve.
    fn from_sec1(curve: Curve, point: &[u8]) -> Result<PublicKey, Error> {
        let key = match curve {
            Curve::Secp256k1 => Key::Secp256k1(secp256k1_point(point)?),
            Curve::Prime256v1 => Key::Prime256v1(p256::PublicKey::from_sec1_bytes(point).map_err(|_| Error::Curve)?),
            Curve::Secp384r1 => Key::Secp384r1(p384::PublicKey::from_sec1_bytes(point).map_err(|_| Error::Curve)?),
        };
        Ok(PublicKey { key })
    }
}

/// libsecp256k1's parsers for the two forms, as before the other curves were added.
fn secp256k1_point(point: &[u8]) -> Result<secp256k1::PublicKey, Error> {
    let parsed = match point.len() {
        33 => secp256k1::PublicKey::from_byte_array_compressed(point.try_into().map_err(|_| Error::Encoding)?),
        _ => secp256k1::PublicKey::from_byte_array_uncompressed(point.try_into().map_err(|_| Error::Encoding)?),
    };
    parsed.map_err(|_| Error::Curve)
}
