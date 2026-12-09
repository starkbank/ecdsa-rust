use secp256k1::SecretKey;

use crate::der::{self, POINT_BYTES};
use crate::{Error, hex, pem};

const PEM_LABEL: &str = "PUBLIC KEY";
/// The sibling libraries print the encoded form as "0004" followed by X and Y.
const ENCODED_PREFIX: &str = "0004";
const COORDINATE_DIGITS: usize = 2 * (POINT_BYTES - 1);
const COMPRESSED_BYTES: usize = 33;

/// A secp256k1 public key. Every constructor checks that the point is on the curve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key: secp256k1::PublicKey,
}

impl PublicKey {
    /// Reads a SubjectPublicKeyInfo `PUBLIC KEY` PEM block.
    pub fn from_pem(pem: &str) -> Result<PublicKey, Error> {
        let der = pem::read(pem, PEM_LABEL)?;
        PublicKey::from_der(&der)
    }

    /// Reads SubjectPublicKeyInfo DER. A key for a curve other than secp256k1 fails with
    /// [`Error::Curve`].
    pub fn from_der(der: &[u8]) -> Result<PublicKey, Error> {
        PublicKey::from_point(der::read_public_key(der)?)
    }

    /// Reads X and Y as 128 hex digits, bare or behind the "0004" prefix of the encoded form.
    pub fn from_hex(hex: &str) -> Result<PublicKey, Error> {
        let encoded = hex
            .strip_prefix(ENCODED_PREFIX)
            .filter(|rest| rest.len() == COORDINATE_DIGITS);
        let coordinates = encoded.unwrap_or(hex);
        if coordinates.len() != COORDINATE_DIGITS {
            return Err(Error::Encoding);
        }
        let mut point = [0u8; POINT_BYTES];
        point[0] = 0x04;
        hex::decode(coordinates, &mut point[1..])?;
        PublicKey::from_point(point)
    }

    /// Reads the 33-byte compressed form as 66 hex digits, starting with 02 or 03.
    pub fn from_compressed(hex: &str) -> Result<PublicKey, Error> {
        if hex.len() != 2 * COMPRESSED_BYTES {
            return Err(Error::Encoding);
        }
        let mut compressed = [0u8; COMPRESSED_BYTES];
        hex::decode(hex, &mut compressed)?;
        if !matches!(compressed[0], 0x02 | 0x03) {
            return Err(Error::Encoding);
        }
        let key = secp256k1::PublicKey::from_byte_array_compressed(compressed).map_err(|_| Error::Curve)?;
        Ok(PublicKey { key })
    }

    /// SubjectPublicKeyInfo PEM, starting at the `-----BEGIN` line.
    pub fn to_pem(&self) -> String {
        pem::write(&self.to_der(), PEM_LABEL)
    }

    /// SubjectPublicKeyInfo DER with the uncompressed point.
    pub fn to_der(&self) -> Vec<u8> {
        der::write_public_key(&self.to_point())
    }

    /// X and Y as 128 lower-case hex digits, behind "0004" when `encoded` is true.
    pub fn to_hex(&self, encoded: bool) -> String {
        let coordinates = hex::encode(&self.to_point()[1..]);
        if !encoded {
            return coordinates;
        }
        format!("{ENCODED_PREFIX}{coordinates}")
    }

    /// The compressed form as 66 lower-case hex digits.
    pub fn to_compressed(&self) -> String {
        hex::encode(&self.key.serialize())
    }

    pub(crate) fn from_secret(secret: &SecretKey) -> PublicKey {
        PublicKey {
            key: secp256k1::PublicKey::from_secret_key(secret),
        }
    }

    pub(crate) fn key(&self) -> &secp256k1::PublicKey {
        &self.key
    }

    pub(crate) fn to_point(&self) -> [u8; POINT_BYTES] {
        self.key.serialize_uncompressed()
    }

    // Every key read from bytes passes through here, so a point off the curve is refused in one place.
    fn from_point(point: [u8; POINT_BYTES]) -> Result<PublicKey, Error> {
        let key = secp256k1::PublicKey::from_byte_array_uncompressed(point).map_err(|_| Error::Curve)?;
        Ok(PublicKey { key })
    }
}
