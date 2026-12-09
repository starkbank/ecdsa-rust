use crate::der::{self, MAX_WIDTH};
use crate::{Error, base64};

/// The byte ahead of the DER in the recoverable form is this plus the recovery id.
const RECOVERY_ID_BASE: u8 = 27;
const RECOVERY_ID_MAX: u8 = 3;

/// An ECDSA signature, r and s, with the recovery id when it is known. Only secp256k1 signatures
/// carry one.
///
/// r and s are kept exactly as they arrived, never normalized on the way in: a signature produced
/// by OpenSSL may carry an s in the upper half of the range, and rewriting it would still verify
/// but would no longer reproduce the bytes it was read from. [`crate::ecdsa::verify`] accepts
/// either half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    // Right-aligned at the widest curve's width; DER carries no curve, so verification checks them
    // against the key's.
    r: [u8; MAX_WIDTH],
    s: [u8; MAX_WIDTH],
    recovery_id: Option<u8>,
}

impl Signature {
    /// Reads base64 DER. The `Digital-Signature` header carries the bare form: pass `false`.
    pub fn from_base64(base64: &str, with_recovery_id: bool) -> Result<Signature, Error> {
        let der = base64::decode(base64)?;
        Signature::from_der(&der, with_recovery_id)
    }

    /// Reads DER, behind a `27 + recovery id` byte when `with_recovery_id` is true. A negative
    /// integer, or one wider than 48 bytes, fails with [`Error::Range`]. Whether r and s are below
    /// the order of the key's curve is checked by [`crate::ecdsa::verify`], which returns `false`
    /// when they are not.
    pub fn from_der(der: &[u8], with_recovery_id: bool) -> Result<Signature, Error> {
        let (recovery_id, der) = split_recovery_id(der, with_recovery_id)?;
        let (r, s) = der::read_signature(der)?;
        Ok(Signature { r, s, recovery_id })
    }

    /// Base64 DER. The `Digital-Signature` header carries the bare form: pass `false`; the Stark
    /// API rejects a recovery byte. Asking for the recovery byte of a signature that has none fails
    /// with [`Error::Range`].
    pub fn to_base64(&self, with_recovery_id: bool) -> Result<String, Error> {
        Ok(base64::encode(&self.to_der(with_recovery_id)?))
    }

    /// DER, behind a `27 + recovery id` byte when `with_recovery_id` is true. Asking for the
    /// recovery byte of a signature that has none, as no prime256v1 or secp384r1 signature has,
    /// fails with [`Error::Range`].
    pub fn to_der(&self, with_recovery_id: bool) -> Result<Vec<u8>, Error> {
        let der = der::write_signature(&self.r, &self.s);
        if !with_recovery_id {
            return Ok(der);
        }
        let recovery_id = self.recovery_id.ok_or(Error::Range)?;
        let mut bytes = Vec::with_capacity(1 + der.len());
        bytes.push(RECOVERY_ID_BASE + recovery_id);
        bytes.extend_from_slice(&der);
        Ok(bytes)
    }

    /// The recovery id, 0 to 3: set by signing on secp256k1 and by reading the recoverable form,
    /// absent otherwise.
    pub fn recovery_id(&self) -> Option<u8> {
        self.recovery_id
    }

    /// A signature just made, from r and s at its curve's width.
    pub(crate) fn from_signed(r: &[u8], s: &[u8], recovery_id: Option<u8>) -> Signature {
        Signature {
            r: right_aligned(r),
            s: right_aligned(s),
            recovery_id,
        }
    }

    /// r and s at `width` bytes, or `None` when either is wider, which no signature on a curve of
    /// that width can verify.
    pub(crate) fn scalars(&self, width: usize) -> Option<(&[u8], &[u8])> {
        let (r_high, r) = self.r.split_at(MAX_WIDTH - width);
        let (s_high, s) = self.s.split_at(MAX_WIDTH - width);
        if r_high.iter().chain(s_high).any(|&byte| byte != 0) {
            return None;
        }
        Some((r, s))
    }
}

/// `value` right-aligned. Signing hands it 32 or 48 bytes, the curve's width.
fn right_aligned(value: &[u8]) -> [u8; MAX_WIDTH] {
    let mut aligned = [0u8; MAX_WIDTH];
    aligned[MAX_WIDTH - value.len()..].copy_from_slice(value);
    aligned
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
