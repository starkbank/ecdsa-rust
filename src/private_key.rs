use std::fmt;

use secp256k1::SecretKey;
use zeroize::Zeroizing;

use crate::der::{self, SECRET_BYTES};
use crate::{Error, PublicKey, hex, pem};

const PEM_LABEL: &str = "EC PRIVATE KEY";
/// Rejection sampling gives up after this many draws outside [1, n-1]. Each draw falls outside with
/// probability about 2^-128, so reaching the limit means the random source is broken.
const DRAW_ATTEMPTS: usize = 64;

/// A secp256k1 private key. The secret is erased when the key is dropped, and `Debug` never prints
/// it.
pub struct PrivateKey {
    secret: SecretKey,
    // Derived once at construction, after the context is blinded, so public_key() does no secret-key
    // operation. Not secret.
    public: PublicKey,
}

impl PrivateKey {
    /// Generates a key from the system random number generator.
    ///
    /// A draw outside [1, n-1] is discarded rather than reduced, which would bias the low end of
    /// the range. A second draw blinds the context before the public key is derived. Fails with
    /// [`Error::Entropy`] when the generator is unavailable for either.
    pub fn new() -> Result<PrivateKey, Error> {
        let mut bytes = Zeroizing::new([0u8; SECRET_BYTES]);
        for _ in 0..DRAW_ATTEMPTS {
            getrandom::fill(bytes.as_mut()).map_err(|_| Error::Entropy)?;
            if let Ok(secret) = SecretKey::from_secret_bytes(*bytes) {
                return PrivateKey::from_valid_secret(secret);
            }
        }
        Err(Error::Entropy)
    }

    /// Reads a SEC1 `EC PRIVATE KEY` PEM block, skipping an `EC PARAMETERS` block ahead of it as
    /// OpenSSL writes one.
    ///
    /// Loading draws 32 bytes from the system random number generator to blind the context before
    /// the public key is derived, and fails with [`Error::Entropy`] when the generator is
    /// unavailable, as [`PrivateKey::from_der`] and [`PrivateKey::from_hex`] do.
    pub fn from_pem(pem: &str) -> Result<PrivateKey, Error> {
        let der = pem::read(pem, PEM_LABEL)?;
        PrivateKey::from_der(&der)
    }

    /// Reads SEC1 DER. The curve OID and the public point must be present, the curve must be
    /// secp256k1 ([`Error::Curve`]) and the point must be the one the secret derives
    /// ([`Error::KeyPair`]). Draws from the system random number generator to blind the context,
    /// and fails with [`Error::Entropy`] when it is unavailable.
    pub fn from_der(der: &[u8]) -> Result<PrivateKey, Error> {
        let (stored, point) = der::read_private_key(der)?;
        let mut bytes = Zeroizing::new([0u8; SECRET_BYTES]);
        bytes[SECRET_BYTES - stored.len()..].copy_from_slice(stored);
        let key = PrivateKey::from_secret(&bytes)?;
        if key.public.to_point() != point {
            return Err(Error::KeyPair);
        }
        Ok(key)
    }

    /// Reads the secret as hex, the way `int(text, 16)` does in the Python reference: leading zeros
    /// are optional, so "1" and 64 hex digits ending in 1 are the same key. Draws from the system
    /// random number generator to blind the context, and fails with [`Error::Entropy`] when it is
    /// unavailable.
    pub fn from_hex(hex: &str) -> Result<PrivateKey, Error> {
        let mut bytes = Zeroizing::new([0u8; SECRET_BYTES]);
        hex::decode(hex, bytes.as_mut())?;
        PrivateKey::from_secret(&bytes)
    }

    /// SEC1 PEM, starting at the `-----BEGIN` line.
    pub fn to_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(pem::write(&self.to_der(), PEM_LABEL))
    }

    /// SEC1 DER with the secret at full width, 32 bytes, and the public point included.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        der::write_private_key(self.secret.as_secret_bytes(), &self.public.to_point())
    }

    /// The secret as 64 lower-case hex digits, leading zeros included.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.secret.as_secret_bytes()))
    }

    /// The public key this secret derives.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }

    fn from_secret(bytes: &[u8; SECRET_BYTES]) -> Result<PrivateKey, Error> {
        let secret = SecretKey::from_secret_bytes(*bytes).map_err(|_| Error::Range)?;
        PrivateKey::from_valid_secret(secret)
    }

    /// Seeds libsecp256k1's blinding from the system generator before the first secret-key
    /// operation, as ecdsa-c blinds its context before any use, then derives the public key.
    fn from_valid_secret(secret: SecretKey) -> Result<PrivateKey, Error> {
        let mut blinding = Zeroizing::new([0u8; 32]);
        getrandom::fill(blinding.as_mut()).map_err(|_| Error::Entropy)?;
        secp256k1::rerandomize_global_context(&blinding);
        let public = PublicKey::from_secret(&secret);
        Ok(PrivateKey { secret, public })
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // A volatile write behind a compiler fence, as zeroize does. The name warns only that
        // copies the compiler made elsewhere are out of its reach.
        self.secret.non_secure_erase();
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrivateKey(..)")
    }
}
