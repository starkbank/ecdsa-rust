use secp256k1::ecdsa;

use crate::{Error, base64};

/// The byte ahead of the DER in the recoverable form is this plus the recovery id.
const RECOVERY_ID_BASE: u8 = 27;
const RECOVERY_ID_MAX: u8 = 3;

/// An ECDSA signature, r and s, with the recovery id when it is known.
///
/// r and s are kept exactly as they arrived, never normalized on the way in: a signature produced
/// by OpenSSL may carry an s in the upper half of the range, and rewriting it would still verify
/// but would no longer reproduce the bytes it was read from. [`crate::ecdsa::verify`] normalizes a
/// copy instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    signature: ecdsa::Signature,
    recovery_id: Option<u8>,
}

impl Signature {
    /// Reads base64 DER. The `Digital-Signature` header carries the bare form: pass `false`.
    pub fn from_base64(base64: &str, with_recovery_id: bool) -> Result<Signature, Error> {
        let der = base64::decode(base64)?;
        Signature::from_der(&der, with_recovery_id)
    }

    /// Reads DER, behind a `27 + recovery id` byte when `with_recovery_id` is true. An integer out
    /// of range or negative fails with [`Error::Range`].
    pub fn from_der(der: &[u8], with_recovery_id: bool) -> Result<Signature, Error> {
        let (recovery_id, der) = split_recovery_id(der, with_recovery_id)?;
        let signature = ecdsa::Signature::from_der(der).map_err(|_| Error::Encoding)?;
        // libsecp256k1 parses an out-of-range or negative integer as zero, a value that can never
        // verify. Serializing again and comparing refuses such input instead of silently rewriting
        // it, as ecdsa-c and the Python reference do.
        if *signature.serialize_der() != *der {
            return Err(Error::Range);
        }
        Ok(Signature { signature, recovery_id })
    }

    /// Base64 DER. The `Digital-Signature` header carries the bare form: pass `false`; the Stark
    /// API rejects a recovery byte. Asking for the recovery byte of a signature that has none fails
    /// with [`Error::Range`].
    pub fn to_base64(&self, with_recovery_id: bool) -> Result<String, Error> {
        Ok(base64::encode(&self.to_der(with_recovery_id)?))
    }

    /// DER, behind a `27 + recovery id` byte when `with_recovery_id` is true. Asking for the
    /// recovery byte of a signature that has none fails with [`Error::Range`].
    pub fn to_der(&self, with_recovery_id: bool) -> Result<Vec<u8>, Error> {
        let der = self.signature.serialize_der();
        if !with_recovery_id {
            return Ok(der.to_vec());
        }
        let recovery_id = self.recovery_id.ok_or(Error::Range)?;
        let mut bytes = Vec::with_capacity(1 + der.len());
        bytes.push(RECOVERY_ID_BASE + recovery_id);
        bytes.extend_from_slice(&der);
        Ok(bytes)
    }

    /// The recovery id, 0 to 3: set by signing and by reading the recoverable form, absent
    /// otherwise.
    pub fn recovery_id(&self) -> Option<u8> {
        self.recovery_id
    }

    pub(crate) fn from_signed(signature: ecdsa::Signature, recovery_id: u8) -> Signature {
        Signature {
            signature,
            recovery_id: Some(recovery_id),
        }
    }

    /// A copy with s in the lower half of the range, the only form libsecp256k1 verifies.
    pub(crate) fn normalized(&self) -> ecdsa::Signature {
        let mut normalized = self.signature;
        normalized.normalize_s();
        normalized
    }
}

fn split_recovery_id(der: &[u8], with_recovery_id: bool) -> Result<(Option<u8>, &[u8]), Error> {
    if !with_recovery_id {
        return Ok((None, der));
    }
    let Some((&first, rest)) = der.split_first() else {
        return Err(Error::Encoding);
    };
    if !(RECOVERY_ID_BASE..=RECOVERY_ID_BASE + RECOVERY_ID_MAX).contains(&first) {
        return Err(Error::Encoding);
    }
    Ok((Some(first - RECOVERY_ID_BASE), rest))
}
