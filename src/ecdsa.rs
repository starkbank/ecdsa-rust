//! Signing and verification. The message is hashed with the hash of the key's curve: SHA-256 on
//! secp256k1 and prime256v1, SHA-384 on secp384r1.

use ecdsa_core::elliptic_curve::{CurveArithmetic, FieldBytes, PublicKey as CurvePublicKey, SecretKey};
use ecdsa_core::{EcdsaCurve, hazmat};
use p256::NistP256;
use p384::NistP384;
use secp256k1::Message;
use secp256k1::ecdsa::RecoverableSignature;
use sha2::digest::block_api::BlockSizeUser;
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

use crate::private_key::Secret;
use crate::public_key::Key;
use crate::{Error, PrivateKey, PublicKey, Signature};

/// Hashes `message` with the hash of the key's curve, SHA-256 or SHA-384, and signs the digest.
///
/// The nonce follows hedged RFC 6979: derived deterministically from the key and the digest, with 32
/// fresh bytes from the system random number generator mixed into the derivation as section 3.6
/// allows. A repeated message therefore does not repeat the signature, while a broken generator
/// still cannot repeat a nonce. When the generator is unavailable, signing fails with
/// [`Error::Entropy`] rather than falling back to anything weaker.
///
/// s is always in the lower half of the range. A secp256k1 signature carries its recovery id; a
/// prime256v1 or secp384r1 signature has none.
pub fn sign(message: &[u8], key: &PrivateKey) -> Result<Signature, Error> {
    match key.secret() {
        Secret::Secp256k1(secret) => sign_secp256k1(message, secret),
        Secret::Prime256v1(secret) => sign_nist::<NistP256, Sha256>(message, secret),
        Secret::Secp384r1(secret) => sign_nist::<NistP384, Sha384>(message, secret),
    }
}

/// Checks `signature` over the digest of `message`, hashed with the hash of the key's curve.
/// Returns `false` for anything that does not verify, including a signature whose r or s is zero or
/// not below the order of the key's curve, and a signature made on another curve.
///
/// libsecp256k1 accepts only an s in the lower half of the range, to keep its own signatures
/// non-malleable. OpenSSL and other producers do not normalize, and replacing s with n - s leaves
/// ECDSA verification unchanged, so on secp256k1 a normalized copy is checked: their signatures
/// verify and the check is not weakened. prime256v1 and secp384r1 accept either half as they are.
pub fn verify(message: &[u8], signature: &Signature, key: &PublicKey) -> bool {
    let Some((r, s)) = signature.scalars(key.curve().width()) else {
        return false;
    };
    match key.key() {
        Key::Secp256k1(key) => verify_secp256k1(message, r, s, key),
        Key::Prime256v1(key) => verify_nist::<NistP256, Sha256>(message, r, s, key),
        Key::Secp384r1(key) => verify_nist::<NistP384, Sha384>(message, r, s, key),
    }
}

fn sign_secp256k1(message: &[u8], secret: &secp256k1::SecretKey) -> Result<Signature, Error> {
    let mut entropy = Zeroizing::new([[0u8; 32]; 2]);
    getrandom::fill(entropy.as_flattened_mut()).map_err(|_| Error::Entropy)?;
    let [nonce_data, blinding] = &*entropy;
    // secp256k1's per-thread context starts with libsecp256k1's fixed blinding and re-randomizes
    // only from the key and digest after each signature. Seeding it from the system generator first
    // blinds every signature, the first on a thread included, as ecdsa-c's context is blinded.
    secp256k1::rerandomize_global_context(blinding);
    let recoverable = RecoverableSignature::sign_ecdsa_recoverable_with_noncedata(
        Message::from_digest(digest(message)),
        secret,
        nonce_data,
    );
    let (recovery_id, compact) = recoverable.serialize_compact();
    let (r, s) = compact.split_at(32);
    Ok(Signature::from_signed(r, s, Some(recovery_id.to_u8())))
}

/// The 32 fresh bytes are RFC 6979's additional data, as they are libsecp256k1's nonce data on
/// secp256k1.
fn sign_nist<C, D>(message: &[u8], secret: &SecretKey<C>) -> Result<Signature, Error>
where
    C: EcdsaCurve + CurveArithmetic,
    D: Digest + BlockSizeUser,
{
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(entropy.as_mut()).map_err(|_| Error::Entropy)?;
    Ok(sign_prehashed::<C, D>(secret, &D::digest(message), entropy.as_ref()))
}

/// RFC 6979 over `digest` with `entropy` as its additional data, then s moved to the lower half:
/// these curves' `NORMALIZE_S` is false, so the signer leaves s wherever it fell.
fn sign_prehashed<C, D>(secret: &SecretKey<C>, digest: &[u8], entropy: &[u8]) -> Signature
where
    C: EcdsaCurve + CurveArithmetic,
    D: Digest + BlockSizeUser,
{
    let d = Zeroizing::new(secret.to_nonzero_scalar());
    let (signature, _) = hazmat::sign_prehashed_rfc6979::<C, D>(&d, digest, entropy);
    let (r, s) = signature.normalize_s().split_bytes();
    Signature::from_signed(&r, &s, None)
}

fn verify_secp256k1(message: &[u8], r: &[u8], s: &[u8], key: &secp256k1::PublicKey) -> bool {
    // The compact parser refuses an r or s at or above n; verification refuses zero.
    let Ok(mut signature) = secp256k1::ecdsa::Signature::from_compact(&[r, s].concat()) else {
        return false;
    };
    signature.normalize_s();
    secp256k1::ecdsa::verify(&signature, Message::from_digest(digest(message)), key).is_ok()
}

fn verify_nist<C, D>(message: &[u8], r: &[u8], s: &[u8], key: &CurvePublicKey<C>) -> bool
where
    C: EcdsaCurve + CurveArithmetic,
    D: Digest,
{
    let (Ok(r), Ok(s)) = (FieldBytes::<C>::try_from(r), FieldBytes::<C>::try_from(s)) else {
        return false;
    };
    // Refuses zero and anything at or above n.
    let Ok(signature) = ecdsa_core::Signature::<C>::from_scalars(r, s) else {
        return false;
    };
    hazmat::verify_prehashed(&key.to_projective(), &D::digest(message), &signature).is_ok()
}

fn digest(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

#[cfg(test)]
mod tests {
    use ecdsa_core::EcdsaCurve;
    use ecdsa_core::elliptic_curve::ff::PrimeField;
    use ecdsa_core::elliptic_curve::{CurveArithmetic, FieldBytes, Scalar, SecretKey};
    use p256::NistP256;
    use p384::NistP384;
    use sha2::digest::block_api::BlockSizeUser;
    use sha2::{Digest, Sha256, Sha384};

    use super::{digest, sign_prehashed};
    use crate::hex;

    /// RFC 6979 A.2.5, prime256v1 with SHA-256: the secret, then "sample" and "test" as (r, s).
    const PRIME256V1_SECRET: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    const PRIME256V1_SIGNATURES: [(&[u8], &str, &str); 2] = [
        (
            b"sample",
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
            "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        ),
        (
            b"test",
            "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
            "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
        ),
    ];
    /// RFC 6979 A.2.6, secp384r1 with SHA-384.
    const SECP384R1_SECRET: &str =
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
    const SECP384R1_SIGNATURES: [(&[u8], &str, &str); 2] = [
        (
            b"sample",
            "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
            "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
        ),
        (
            b"test",
            "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db",
            "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5",
        ),
    ];

    #[test]
    fn sha256_matches_fips_180_4() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let million = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        assert_eq!(hex::encode(&digest(b"")), empty);
        assert_eq!(hex::encode(&digest(b"abc")), abc);
        assert_eq!(hex::encode(&digest(&vec![b'a'; 1_000_000])), million);
    }

    #[test]
    fn sha384_matches_fips_180_4() {
        let abc = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
        assert_eq!(hex::encode(&Sha384::digest(b"abc")), abc);
    }

    #[test]
    fn rfc_6979_a_2_5_prime256v1_with_sha256() {
        rfc_6979::<NistP256, Sha256>(PRIME256V1_SECRET, &PRIME256V1_SIGNATURES);
    }

    #[test]
    fn rfc_6979_a_2_6_secp384r1_with_sha384() {
        rfc_6979::<NistP384, Sha384>(SECP384R1_SECRET, &SECP384R1_SIGNATURES);
    }

    /// With no additional data the signer is plain RFC 6979, so r is the vector's exactly and s is
    /// the vector's or n - s, whichever is in the lower half. Fixed additional data moves the nonce.
    fn rfc_6979<C, D>(secret: &str, signatures: &[(&[u8], &str, &str)])
    where
        C: EcdsaCurve + CurveArithmetic,
        D: Digest + BlockSizeUser,
    {
        let width = secret.len() / 2;
        let secret = SecretKey::<C>::from_slice(&bytes(secret)).unwrap();
        for &(message, r, s) in signatures {
            let signature = sign_prehashed::<C, D>(&secret, &D::digest(message), &[]);
            let (signed_r, signed_s) = signature.scalars(width).unwrap();
            assert_eq!(hex::encode(signed_r), r);
            assert_eq!(hex::encode(signed_s), lower_half::<C>(s));

            let hedged = sign_prehashed::<C, D>(&secret, &D::digest(message), &[0x01; 32]);
            assert_ne!(hex::encode(hedged.scalars(width).unwrap().0), r);
        }
    }

    /// min(s, n - s), computed with the curve's own negation rather than the normalization under
    /// test. Equal-width lower-case hex compares as the numbers do.
    fn lower_half<C: CurveArithmetic>(s: &str) -> String {
        let repr = FieldBytes::<C>::try_from(bytes(s).as_slice()).unwrap();
        let negated = -Scalar::<C>::from_repr(repr).unwrap();
        s.to_string().min(hex::encode(&negated.to_repr()))
    }

    fn bytes(text: &str) -> Vec<u8> {
        let mut bytes = vec![0u8; text.len() / 2];
        hex::decode(text, &mut bytes).unwrap();
        bytes
    }
}
