//! Signing and verification of a message's SHA-256 digest.

use secp256k1::Message;
use secp256k1::ecdsa::RecoverableSignature;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, PrivateKey, PublicKey, Signature};

/// Hashes `message` with SHA-256 and signs the digest.
///
/// The nonce follows hedged RFC 6979: derived deterministically from the key and the digest, with 32
/// fresh bytes from the system random number generator mixed into the derivation as section 3.6
/// allows. A repeated message therefore does not repeat the signature, while a broken generator
/// still cannot repeat a nonce. When the generator is unavailable, signing fails with
/// [`Error::Entropy`] rather than falling back to anything weaker.
///
/// s is always in the lower half of the range, and the signature carries its recovery id.
pub fn sign(message: &[u8], key: &PrivateKey) -> Result<Signature, Error> {
    let mut entropy = Zeroizing::new([[0u8; 32]; 2]);
    getrandom::fill(entropy.as_flattened_mut()).map_err(|_| Error::Entropy)?;
    let [nonce_data, blinding] = &*entropy;
    // secp256k1's per-thread context starts with libsecp256k1's fixed blinding and re-randomizes
    // only from the key and digest after each signature. Seeding it from the system generator first
    // blinds every signature, the first on a thread included, as ecdsa-c's context is blinded.
    secp256k1::rerandomize_global_context(blinding);
    let recoverable = RecoverableSignature::sign_ecdsa_recoverable_with_noncedata(
        Message::from_digest(digest(message)),
        key.secret(),
        nonce_data,
    );
    let (recovery_id, _) = recoverable.serialize_compact();
    Ok(Signature::from_signed(recoverable.to_standard(), recovery_id.to_u8()))
}

/// Checks `signature` over the SHA-256 digest of `message`. Returns `false` for anything that does
/// not verify, including a signature whose r or s is zero.
///
/// libsecp256k1 accepts only an s in the lower half of the range, to keep its own signatures
/// non-malleable. OpenSSL and other producers do not normalize, and replacing s with n - s leaves
/// ECDSA verification unchanged, so a normalized copy is checked: their signatures verify and the
/// check is not weakened.
pub fn verify(message: &[u8], signature: &Signature, key: &PublicKey) -> bool {
    secp256k1::ecdsa::verify(
        &signature.normalized(),
        Message::from_digest(digest(message)),
        key.key(),
    )
    .is_ok()
}

fn digest(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

#[cfg(test)]
mod tests {
    use super::digest;
    use crate::hex;

    #[test]
    fn sha256_matches_fips_180_4() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let million = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        assert_eq!(hex::encode(&digest(b"")), empty);
        assert_eq!(hex::encode(&digest(b"abc")), abc);
        assert_eq!(hex::encode(&digest(&vec![b'a'; 1_000_000])), million);
    }
}
