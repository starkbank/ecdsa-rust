//! ECDSA over secp256k1, prime256v1 (NIST P-256) and secp384r1 (NIST P-384), used to authenticate
//! requests to the Stark Bank and Stark Infra APIs.
//!
//! The curve arithmetic is libsecp256k1's on secp256k1, through the `secp256k1` crate, and
//! RustCrypto's `p256` and `p384` crates' on the other two. Keys and signatures read and write the
//! same PEM, DER, hex and base64 forms as the other Stark ECDSA libraries. Every constructor
//! without an explicit [`Curve`] means secp256k1; the PEM and DER readers take the curve from the
//! key, and [`ecdsa::sign`] and [`ecdsa::verify`] hash with the curve's hash, SHA-256 or SHA-384.
//!
//! ```
//! use starkbank_ecdsa::{PrivateKey, ecdsa};
//!
//! let private_key = PrivateKey::new()?;
//! let message = br#"{"transfer":{"amount":100}}"#;
//! let signature = ecdsa::sign(message, &private_key)?;
//!
//! // The Digital-Signature request header carries the bare DER, in base64.
//! let header = signature.to_base64(false)?;
//! assert!(ecdsa::verify(message, &signature, &private_key.public_key()));
//! # let _ = header;
//! # Ok::<(), starkbank_ecdsa::Error>(())
//! ```

#![forbid(unsafe_code)]

mod base64;
mod curve;
mod der;
pub mod ecdsa;
mod error;
mod hex;
mod pem;
mod private_key;
mod public_key;
mod signature;

pub use curve::Curve;
pub use error::Error;
pub use private_key::PrivateKey;
pub use public_key::PublicKey;
pub use signature::Signature;
