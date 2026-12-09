use std::fmt;

use zeroize::Zeroizing;

use crate::der::{self, MAX_WIDTH};
use crate::{Curve, Error, PublicKey, hex, pem};

const PEM_LABEL: &str = "EC PRIVATE KEY";
/// Rejection sampling gives up after this many draws outside [1, n-1]. A draw falls outside with
/// probability about 2^-32 on prime256v1, whose order is furthest below 2^256, and about 2^-128 or
/// less on the other two curves, so reaching the limit means the random source is broken.
const DRAW_ATTEMPTS: usize = 64;

/// A private key on one of the supported [`Curve`]s. The secret is erased when the key is dropped,
/// and `Debug` never prints it.
pub struct PrivateKey {
    secret: Secret,
    // Derived once at construction, after the context is blinded on secp256k1, so public_key() does
    // no secret-key operation. Not secret.
    public: PublicKey,
}

/// The secret, one arm per curve. Deliberately not `Debug`.
pub(crate) enum Secret {
    Secp256k1(secp256k1::SecretKey),
    Prime256v1(p256::SecretKey),
    Secp384r1(p384::SecretKey),
}

impl PrivateKey {
    /// Generates a secp256k1 key from the system random number generator, as
    /// [`PrivateKey::new_on_curve`] does.
    pub fn new() -> Result<PrivateKey, Error> {
        PrivateKey::new_on_curve(Curve::Secp256k1)
    }

    /// Generates a key on `curve` from the system random number generator.
    ///
    /// A draw outside [1, n-1] is discarded rather than reduced, which would bias the low end of
    /// the range. On secp256k1 a second draw blinds the context before the public key is derived.
    /// Fails with [`Error::Entropy`] when the generator is unavailable for either.
    pub fn new_on_curve(curve: Curve) -> Result<PrivateKey, Error> {
        let mut bytes = Zeroizing::new([0u8; MAX_WIDTH]);
        let draw = &mut bytes[..curve.width()];
        for _ in 0..DRAW_ATTEMPTS {
            getrandom::fill(draw).map_err(|_| Error::Entropy)?;
            if let Ok(secret) = Secret::from_bytes(curve, draw) {
                return PrivateKey::from_valid_secret(secret);
            }
        }
        Err(Error::Entropy)
    }

    /// Reads a SEC1 `EC PRIVATE KEY` PEM block, skipping an `EC PARAMETERS` block ahead of it as
    /// OpenSSL writes one. The curve comes from the key's OID.
    ///
    /// Loading a secp256k1 key draws 32 bytes from the system random number generator to blind the
    /// context before the public key is derived, and fails with [`Error::Entropy`] when the
    /// generator is unavailable, as [`PrivateKey::from_der`] and [`PrivateKey::from_hex`] do.
    /// Loading a prime256v1 or secp384r1 key draws nothing: there is no context to blind.
    pub fn from_pem(pem: &str) -> Result<PrivateKey, Error> {
        let der = pem::read(pem, PEM_LABEL)?;
        PrivateKey::from_der(&der)
    }

    /// Reads SEC1 DER. The curve OID and the public point must be present, the curve must be one
    /// of the supported [`Curve`]s ([`Error::Curve`]) and the point must be the one the secret
    /// derives ([`Error::KeyPair`]). On secp256k1, draws from the system random number generator to
    /// blind the context, and fails with [`Error::Entropy`] when it is unavailable.
    pub fn from_der(der: &[u8]) -> Result<PrivateKey, Error> {
        let (curve, stored, point) = der::read_private_key(der)?;
        let width = curve.width();
        let mut bytes = Zeroizing::new([0u8; MAX_WIDTH]);
        bytes[width - stored.len()..width].copy_from_slice(stored);
        let key = PrivateKey::from_secret(curve, &bytes[..width])?;
        if key.public.to_point() != point {
            return Err(Error::KeyPair);
        }
        Ok(key)
    }

    /// Reads a secp256k1 secret as hex, as [`PrivateKey::from_hex_on_curve`] does. A 64-digit
    /// secret always means secp256k1, never prime256v1: that curve must be named.
    pub fn from_hex(hex: &str) -> Result<PrivateKey, Error> {
        PrivateKey::from_hex_on_curve(hex, Curve::Secp256k1)
    }

    /// Reads a secret on `curve` as hex, the way `int(text, 16)` does in the Python reference:
    /// leading zeros are optional, so "1" and a full-width secret ending in 1 are the same key. On
    /// secp256k1, draws from the system random number generator to blind the context, and fails
    /// with [`Error::Entropy`] when it is unavailable.
    pub fn from_hex_on_curve(hex: &str, curve: Curve) -> Result<PrivateKey, Error> {
        let mut bytes = Zeroizing::new([0u8; MAX_WIDTH]);
        let secret = &mut bytes[..curve.width()];
        hex::decode(hex, secret)?;
        PrivateKey::from_secret(curve, secret)
    }

    /// SEC1 PEM, starting at the `-----BEGIN` line.
    pub fn to_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(pem::write(&self.to_der(), PEM_LABEL))
    }

    /// SEC1 DER with the secret at the curve's full width and the public point included.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        der::write_private_key(self.curve(), &self.secret.to_bytes(), &self.public.to_point())
    }

    /// The secret as lower-case hex at the curve's full width, leading zeros included: 64 digits on
    /// secp256k1 and prime256v1, 96 on secp384r1.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.secret.to_bytes()))
    }

    /// The public key this secret derives.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// The curve the key is on.
    pub fn curve(&self) -> Curve {
        self.public.curve()
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }

    fn from_secret(curve: Curve, bytes: &[u8]) -> Result<PrivateKey, Error> {
        PrivateKey::from_valid_secret(Secret::from_bytes(curve, bytes)?)
    }

    /// On secp256k1, seeds libsecp256k1's blinding from the system generator before the first
    /// secret-key operation, as ecdsa-c blinds its context before any use. Then derives the public
    /// key.
    fn from_valid_secret(secret: Secret) -> Result<PrivateKey, Error> {
        if let Secret::Secp256k1(_) = secret {
            let mut blinding = Zeroizing::new([0u8; 32]);
            getrandom::fill(blinding.as_mut()).map_err(|_| Error::Entropy)?;
            secp256k1::rerandomize_global_context(&blinding);
        }
        let public = PublicKey::from_secret(&secret);
        Ok(PrivateKey { secret, public })
    }
}

impl Secret {
    /// A secret in [1, n-1] at `curve`'s full width; anything else is [`Error::Range`].
    fn from_bytes(curve: Curve, bytes: &[u8]) -> Result<Secret, Error> {
        match curve {
            Curve::Secp256k1 => {
                let bytes = bytes.try_into().map_err(|_| Error::Range)?;
                let secret = secp256k1::SecretKey::from_secret_bytes(bytes).map_err(|_| Error::Range)?;
                Ok(Secret::Secp256k1(secret))
            }
            Curve::Prime256v1 => {
                let bytes = <&p256::FieldBytes>::try_from(bytes).map_err(|_| Error::Range)?;
                let secret = p256::SecretKey::from_bytes(bytes).map_err(|_| Error::Range)?;
                Ok(Secret::Prime256v1(secret))
            }
            Curve::Secp384r1 => {
                let bytes = <&p384::FieldBytes>::try_from(bytes).map_err(|_| Error::Range)?;
                let secret = p384::SecretKey::from_bytes(bytes).map_err(|_| Error::Range)?;
                Ok(Secret::Secp384r1(secret))
            }
        }
    }

    /// The secret at its curve's full width, in a buffer allocated once and wiped when dropped.
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Secret::Secp256k1(secret) => Zeroizing::new(secret.as_secret_bytes().to_vec()),
            Secret::Prime256v1(secret) => Zeroizing::new(Zeroizing::new(secret.to_bytes()).to_vec()),
            Secret::Secp384r1(secret) => Zeroizing::new(Zeroizing::new(secret.to_bytes()).to_vec()),
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // A volatile write behind a compiler fence, as zeroize does. The name warns only that copies
        // the compiler made elsewhere are out of its reach. The p256 and p384 secret keys wipe
        // themselves on drop.
        if let Secret::Secp256k1(secret) = self {
            secret.non_secure_erase();
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrivateKey(..)")
    }
}
