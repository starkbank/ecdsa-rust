/// The curves keys and signatures can be on. Every constructor without an explicit curve means
/// secp256k1, so new keys are secp256k1 unless asked otherwise; the PEM and DER readers take the
/// curve from the key's OID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
    /// secp256k1, the curve the Stark APIs use. Signs and verifies with SHA-256.
    Secp256k1,
    /// prime256v1, NIST P-256. Signs and verifies with SHA-256.
    Prime256v1,
    /// secp384r1, NIST P-384. Signs and verifies with SHA-384.
    Secp384r1,
}

impl Curve {
    /// The name OpenSSL and the other Stark ECDSA libraries give the curve.
    pub fn name(self) -> &'static str {
        match self {
            Curve::Secp256k1 => "secp256k1",
            Curve::Prime256v1 => "prime256v1",
            Curve::Secp384r1 => "secp384r1",
        }
    }

    /// The width in bytes of a secret, of r and s, and of each coordinate of a point.
    pub(crate) fn width(self) -> usize {
        match self {
            Curve::Secp256k1 | Curve::Prime256v1 => 32,
            Curve::Secp384r1 => 48,
        }
    }
}
