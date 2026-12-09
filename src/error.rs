use std::fmt;

/// Why an operation failed. The variants are ecdsa-c's error codes, minus the
/// three that Rust's types make unreachable (argument, memory and internal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The system random number generator was unavailable: when a key was generated, when a
    /// secp256k1 key was loaded (the draw that blinds the context before the public key is derived;
    /// loading a prime256v1 or secp384r1 key draws nothing) or when signing.
    Entropy,
    /// The input was not valid DER, PEM, hex or base64.
    Encoding,
    /// The value was outside the range the curve allows.
    Range,
    /// The public key does not match the private key it was stored with.
    KeyPair,
    /// The key was issued for a curve this crate does not support, or its point is not on its
    /// curve.
    Curve,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Error::Entropy => "the system random number generator was unavailable",
            Error::Encoding => "the input was not valid DER, PEM, hex or base64",
            Error::Range => "the value was outside the range the curve allows",
            Error::KeyPair => "the public key does not match the private key it was stored with",
            Error::Curve => "the curve is not supported, or the point is not on it",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for Error {}
