//! prime256v1 and secp384r1, against the fixtures the other Stark ECDSA libraries share. OpenSSL
//! produced every key and signature here, and each signature is of message.txt:
//!
//!   openssl ecparam -name secp384r1 -genkey -out p384PrivateKey.pem
//!   openssl ec -in p384PrivateKey.pem -pubout -out p384PublicKey.pem
//!   openssl dgst -sha384 -sign p384PrivateKey.pem -out p384SignatureDer.txt message.txt
//!
//! and the same with prime256v1 and -sha256 for the p256 files. A P-384 signature is 101 to 104
//! bytes as its integers are 47 to 49 bytes long; p384SignatureDer.txt is the 104-byte one, with a
//! high s, and p384SignatureDer101.txt to p384SignatureDer103.txt are one of each other length.

use std::thread;

use ecdsa_core::elliptic_curve::ff::PrimeField;
use ecdsa_core::elliptic_curve::ops::Reduce;
use p256::NistP256;
use p384::NistP384;
use secp256k1::Message;
use sha2::{Digest, Sha256, Sha384};
use starkbank_ecdsa::{Curve, Error, PrivateKey, PublicKey, Signature, ecdsa};

const MESSAGE: &[u8] = include_bytes!("fixtures/message.txt");
const SECP256K1_PUBLIC_PEM: &str = include_str!("fixtures/publicKey.pem");
const SECP256K1_SIGNATURE: &[u8] = include_bytes!("fixtures/signatureDer.txt");
const P256_PRIVATE_PEM: &str = include_str!("fixtures/p256PrivateKey.pem");
const P256_PUBLIC_PEM: &str = include_str!("fixtures/p256PublicKey.pem");
const P256_SIGNATURE: &[u8] = include_bytes!("fixtures/p256SignatureDer.txt");
const P384_PRIVATE_PEM: &str = include_str!("fixtures/p384PrivateKey.pem");
const P384_PUBLIC_PEM: &str = include_str!("fixtures/p384PublicKey.pem");
const P384_SIGNATURES: [&[u8]; 4] = [
    include_bytes!("fixtures/p384SignatureDer.txt"),
    include_bytes!("fixtures/p384SignatureDer101.txt"),
    include_bytes!("fixtures/p384SignatureDer102.txt"),
    include_bytes!("fixtures/p384SignatureDer103.txt"),
];

/// RFC 6979 A.2.6: the secp384r1 secret, its public point, and the SHA-384 signatures of "sample"
/// and "test".
const RFC_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
const RFC_UX: &str = "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13";
const RFC_UY: &str = "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720";
const RFC_SIGNATURES: [(&[u8], &str, &str); 2] = [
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

/// The orders n and n / 2 rounded down, as lower-case hex at the curve's width, which compares as
/// the numbers do.
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_HALF_ORDER: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
const P384_ORDER: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const P384_HALF_ORDER: &str =
    "7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9";
/// The generators' X, and their Y plus one, which puts the point off the curve.
const P256_GX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const P256_GY_PLUS_ONE: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f6";
const P384_GX: &str =
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";
const P384_GY_PLUS_ONE: &str =
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e60";

// ------------------------------------------------------------------ the curves

#[test]
fn curves_are_named_as_openssl_names_them() {
    assert_eq!(Curve::Secp256k1.name(), "secp256k1");
    assert_eq!(Curve::Prime256v1.name(), "prime256v1");
    assert_eq!(Curve::Secp384r1.name(), "secp384r1");
}

#[test]
fn new_keys_and_bare_constructors_mean_secp256k1() {
    assert_eq!(PrivateKey::new().unwrap().curve(), Curve::Secp256k1);

    // A 64-digit prime256v1 secret or a 128-digit point read without a curve is read as secp256k1.
    let p256_key = PrivateKey::from_pem(P256_PRIVATE_PEM).unwrap();
    assert_eq!(
        PrivateKey::from_hex(&p256_key.to_hex()).unwrap().curve(),
        Curve::Secp256k1
    );
    let secp256k1_point = PublicKey::from_pem(SECP256K1_PUBLIC_PEM).unwrap().to_hex(false);
    assert_eq!(PublicKey::from_hex(&secp256k1_point).unwrap().curve(), Curve::Secp256k1);
}

#[test]
fn oid_lookup_finds_secp384r1() {
    // S18: the key files name 1.3.132.0.34 and 1.2.840.10045.3.1.7.
    assert_eq!(
        PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap().curve(),
        Curve::Secp384r1
    );
    assert_eq!(PublicKey::from_pem(P384_PUBLIC_PEM).unwrap().curve(), Curve::Secp384r1);
    assert_eq!(PublicKey::from_pem(P256_PUBLIC_PEM).unwrap().curve(), Curve::Prime256v1);
}

// ------------------------------------------------------------------ secp384r1 against OpenSSL

#[test]
fn p384_openssl_signature_verifies_with_the_default_hash() {
    // S1: OpenSSL signed with -sha384 and left s in the upper half.
    let public_key = PublicKey::from_pem(P384_PUBLIC_PEM).unwrap();
    let signature = Signature::from_der(P384_SIGNATURES[0], false).unwrap();
    assert!(integers(P384_SIGNATURES[0], 48).1.as_str() > P384_HALF_ORDER);
    assert!(ecdsa::verify(MESSAGE, &signature, &public_key));
    assert!(!ecdsa::verify(b"another message", &signature, &public_key));
}

#[test]
fn p384_private_key_pem_reproduces_its_bytes() {
    // S3, and OpenSSL's 167-byte key with the long-form SEQUENCE length written back byte for byte.
    let private_key = PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap();
    assert_eq!(private_key.curve(), Curve::Secp384r1);
    let der = private_key.to_der();
    assert_eq!(der.len(), 167);
    assert_eq!(der[..3], [0x30, 0x81, 0xa4]);
    let key_block = &P384_PRIVATE_PEM[P384_PRIVATE_PEM.find("-----BEGIN EC PRIVATE KEY-----").unwrap()..];
    assert_eq!(*private_key.to_pem(), key_block);

    assert_eq!(private_key.to_hex().len(), 96);
    let reloaded = PrivateKey::from_pem(&private_key.to_pem()).unwrap();
    assert_eq!(reloaded.to_hex(), private_key.to_hex());
    let from_hex = PrivateKey::from_hex_on_curve(&private_key.to_hex(), Curve::Secp384r1).unwrap();
    assert_eq!(from_hex.to_der(), private_key.to_der());
}

#[test]
fn p384_derived_public_key_matches_openssl() {
    // S4
    let public_key = PublicKey::from_pem(P384_PUBLIC_PEM).unwrap();
    assert_eq!(PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap().public_key(), public_key);
    assert_eq!(public_key.to_pem(), P384_PUBLIC_PEM);
    assert_eq!(public_key.to_der().len(), 120);
    assert_eq!(public_key.to_hex(false).len(), 192);
    assert_eq!(public_key.to_hex(true), format!("0004{}", public_key.to_hex(false)));
    assert_eq!(
        PublicKey::from_hex_on_curve(&public_key.to_hex(true), Curve::Secp384r1).unwrap(),
        public_key
    );
}

#[test]
fn p384_signature_lengths_reproduce_their_bytes() {
    // S13: one signature for each DER length.
    let public_key = PublicKey::from_pem(P384_PUBLIC_PEM).unwrap();
    for (der, length) in P384_SIGNATURES.iter().zip([104, 101, 102, 103]) {
        assert_eq!(der.len(), length);
        let signature = Signature::from_der(der, false).unwrap();
        assert!(ecdsa::verify(MESSAGE, &signature, &public_key));
        assert_eq!(signature.to_der(false).unwrap(), *der);
    }
}

#[test]
fn rfc_6979_a_2_6_vectors_verify() {
    // S8
    let public_key = PrivateKey::from_hex_on_curve(RFC_X, Curve::Secp384r1)
        .unwrap()
        .public_key();
    assert_eq!(public_key.to_hex(false), format!("{RFC_UX}{RFC_UY}"));
    for (message, r, s) in RFC_SIGNATURES {
        let signature = Signature::from_der(&signature_der(&bytes(r), &bytes(s)), false).unwrap();
        assert!(ecdsa::verify(message, &signature, &public_key));
        let s_plus_one = plus_one(&bytes(s));
        let tampered = Signature::from_der(&signature_der(&bytes(r), &s_plus_one), false).unwrap();
        assert!(!ecdsa::verify(message, &tampered, &public_key));
    }
}

// ------------------------------------------------------------------ prime256v1 against OpenSSL

#[test]
fn p256_fixtures_load_sign_and_verify() {
    // S19
    let private_key = PrivateKey::from_pem(P256_PRIVATE_PEM).unwrap();
    let public_key = PublicKey::from_pem(P256_PUBLIC_PEM).unwrap();
    assert_eq!(private_key.curve(), Curve::Prime256v1);
    assert_eq!(private_key.public_key(), public_key);
    assert_eq!(public_key.to_pem(), P256_PUBLIC_PEM);
    let key_block = &P256_PRIVATE_PEM[P256_PRIVATE_PEM.find("-----BEGIN EC PRIVATE KEY-----").unwrap()..];
    assert_eq!(*private_key.to_pem(), key_block);
    assert_eq!(
        PrivateKey::from_pem(&private_key.to_pem()).unwrap().to_hex(),
        private_key.to_hex()
    );

    let openssl = Signature::from_der(P256_SIGNATURE, false).unwrap();
    assert!(ecdsa::verify(MESSAGE, &openssl, &public_key));
    assert_eq!(openssl.to_der(false).unwrap(), P256_SIGNATURE);

    let new_key = PrivateKey::new_on_curve(Curve::Prime256v1).unwrap();
    assert_eq!(new_key.curve(), Curve::Prime256v1);
    assert_eq!(new_key.to_hex().len(), 64);
    let signature = ecdsa::sign(MESSAGE, &new_key).unwrap();
    assert!(ecdsa::verify(MESSAGE, &signature, &new_key.public_key()));
    assert!(!ecdsa::verify(MESSAGE, &signature, &public_key));
}

#[test]
fn p256_high_s_verifies_and_keeps_its_bytes() {
    // OpenSSL's s here is low; n - s is the high form of the same signature.
    let public_key = PublicKey::from_pem(P256_PUBLIC_PEM).unwrap();
    let (r, s) = integers(P256_SIGNATURE, 32);
    assert!(s.as_str() < P256_HALF_ORDER);
    let high_s = (-p256::Scalar::from_repr(scalar_bytes::<32>(&s).into()).unwrap()).to_repr();
    assert!(hex(&high_s).as_str() > P256_HALF_ORDER);

    let der = signature_der(&bytes(&r), &high_s);
    let signature = Signature::from_der(&der, false).unwrap();
    assert!(ecdsa::verify(MESSAGE, &signature, &public_key));
    assert_eq!(signature.to_der(false).unwrap(), der);
}

// ------------------------------------------------------------------ signing on the NIST curves

#[test]
fn sign_then_verify_roundtrip_with_low_s() {
    // S5, s asserted in the lower half on both curves.
    for (pem, width, half_order) in [
        (P384_PRIVATE_PEM, 48, P384_HALF_ORDER),
        (P256_PRIVATE_PEM, 32, P256_HALF_ORDER),
    ] {
        let private_key = PrivateKey::from_pem(pem).unwrap();
        let public_key = private_key.public_key();
        for _ in 0..16 {
            let signature = ecdsa::sign(MESSAGE, &private_key).unwrap();
            assert!(ecdsa::verify(MESSAGE, &signature, &public_key));
            assert_eq!(signature.recovery_id(), None);
            let (_, s) = integers(&signature.to_der(false).unwrap(), width);
            assert!(s.as_str() <= half_order);
        }
        let signature = ecdsa::sign(MESSAGE, &private_key).unwrap();
        let mut changed = MESSAGE.to_vec();
        changed[0] ^= 0x01;
        assert!(!ecdsa::verify(&changed, &signature, &public_key));
    }
}

#[test]
fn same_message_twice_differs_on_every_curve() {
    // S17
    for pem in [P384_PRIVATE_PEM, P256_PRIVATE_PEM] {
        let private_key = PrivateKey::from_pem(pem).unwrap();
        let first = ecdsa::sign(MESSAGE, &private_key).unwrap();
        let second = ecdsa::sign(MESSAGE, &private_key).unwrap();
        assert_ne!(first, second);
        assert!(ecdsa::verify(MESSAGE, &second, &private_key.public_key()));
    }
}

#[test]
fn default_hashes_are_sha256_sha256_and_sha384() {
    // S15, and the hash each curve signs with, checked by verifiers outside this crate's dispatch.
    let secp256k1_key = PrivateKey::new().unwrap();
    let signature = ecdsa::sign(MESSAGE, &secp256k1_key).unwrap();
    let standard = secp256k1::ecdsa::Signature::from_der(&signature.to_der(false).unwrap()).unwrap();
    let point = secp256k1::PublicKey::from_slice(&sec1(&secp256k1_key.public_key())).unwrap();
    let digest = Message::from_digest(Sha256::digest(MESSAGE).into());
    assert!(secp256k1::ecdsa::verify(&standard, digest, &point).is_ok());

    let p256_key = PrivateKey::new_on_curve(Curve::Prime256v1).unwrap();
    let signature = ecdsa::sign(MESSAGE, &p256_key).unwrap();
    let (r, s) = integers(&signature.to_der(false).unwrap(), 32);
    let point = p256::PublicKey::from_sec1_bytes(&sec1(&p256_key.public_key())).unwrap();
    let rustcrypto = p256::ecdsa::Signature::from_scalars(scalar_bytes::<32>(&r), scalar_bytes::<32>(&s)).unwrap();
    let verify = |digest: &[u8]| ecdsa_core::hazmat::verify_prehashed::<NistP256>(&point.into(), digest, &rustcrypto);
    assert!(verify(&Sha256::digest(MESSAGE)).is_ok());
    assert!(verify(&Sha384::digest(MESSAGE)).is_err());

    let p384_key = PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap();
    let signature = ecdsa::sign(MESSAGE, &p384_key).unwrap();
    let (r, s) = integers(&signature.to_der(false).unwrap(), 48);
    let point = p384::PublicKey::from_sec1_bytes(&sec1(&p384_key.public_key())).unwrap();
    let rustcrypto = p384::ecdsa::Signature::from_scalars(scalar_bytes::<48>(&r), scalar_bytes::<48>(&s)).unwrap();
    let verify = |digest: &[u8]| ecdsa_core::hazmat::verify_prehashed::<NistP384>(&point.into(), digest, &rustcrypto);
    assert!(verify(&Sha384::digest(MESSAGE)).is_ok());
    assert!(verify(&Sha256::digest(MESSAGE)).is_err());
}

#[test]
fn p384_nonces_and_new_secrets_are_wider_than_256_bits() {
    // S16: k' = s^-1 (z + r d) mod n is the nonce, or n - k where s was normalized.
    let private_key = PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap();
    let d = p384_scalar(&private_key.to_hex());
    let z = <p384::Scalar as Reduce<p384::FieldBytes>>::reduce(&Sha384::digest(MESSAGE));
    for _ in 0..16 {
        let signature = ecdsa::sign(MESSAGE, &private_key).unwrap();
        let (r, s) = integers(&signature.to_der(false).unwrap(), 48);
        let nonce = p384_scalar(&s).invert().unwrap() * (z + p384_scalar(&r) * d);
        let narrowest = bit_length(&nonce.to_repr()).min(bit_length(&(-nonce).to_repr()));
        assert!(narrowest >= 320, "a {narrowest}-bit nonce");
    }

    let wide = (0..16)
        .map(|_| PrivateKey::new_on_curve(Curve::Secp384r1).unwrap().to_hex())
        .filter(|secret| secret[..32] != "0".repeat(32))
        .count();
    assert!(wide >= 1);
}

#[test]
fn nist_signatures_carry_no_recovery_id() {
    for curve in [Curve::Prime256v1, Curve::Secp384r1] {
        let signature = ecdsa::sign(MESSAGE, &PrivateKey::new_on_curve(curve).unwrap()).unwrap();
        assert_eq!(signature.recovery_id(), None);
        assert_eq!(signature.to_der(true), Err(Error::Range));
        assert_eq!(signature.to_base64(true), Err(Error::Range));
    }
}

#[test]
fn p384_threads_sign_and_verify_concurrently() {
    let private_key = PrivateKey::new_on_curve(Curve::Secp384r1).unwrap();
    let public_key = private_key.public_key();
    let message = b"shared keys, many threads";
    thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    (0..25).all(|_| {
                        let signature = ecdsa::sign(message, &private_key).unwrap();
                        ecdsa::verify(message, &signature, &public_key)
                    })
                })
            })
            .collect();
        for worker in workers {
            assert!(worker.join().unwrap());
        }
    });
}

#[test]
fn p384_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    let private_key = PrivateKey::new_on_curve(Curve::Secp384r1).unwrap();
    let signature = ecdsa::sign(MESSAGE, &private_key).unwrap();
    assert_send_sync(&private_key);
    assert_send_sync(&private_key.public_key());
    assert_send_sync(&signature);
    assert_send_sync(&Curve::Secp384r1);
}

// ------------------------------------------------------------------ verify says no, never fails

#[test]
fn cross_curve_verify_is_false() {
    // S10
    let secp256k1_key = PublicKey::from_pem(SECP256K1_PUBLIC_PEM).unwrap();
    let p256_key = PublicKey::from_pem(P256_PUBLIC_PEM).unwrap();
    let p384_key = PublicKey::from_pem(P384_PUBLIC_PEM).unwrap();
    let p384_signature = Signature::from_der(P384_SIGNATURES[0], false).unwrap();
    let secp256k1_signature = Signature::from_der(SECP256K1_SIGNATURE, false).unwrap();
    let p256_signature = Signature::from_der(P256_SIGNATURE, false).unwrap();

    assert!(!ecdsa::verify(MESSAGE, &p384_signature, &secp256k1_key));
    assert!(!ecdsa::verify(MESSAGE, &secp256k1_signature, &p384_key));
    assert!(!ecdsa::verify(MESSAGE, &p256_signature, &p384_key));
    assert!(!ecdsa::verify(MESSAGE, &p384_signature, &p256_key));
    assert!(!ecdsa::verify(MESSAGE, &p256_signature, &secp256k1_key));
    assert!(!ecdsa::verify(MESSAGE, &secp256k1_signature, &p256_key));
}

#[test]
fn nist_out_of_range_integers_do_not_verify() {
    // S11, and r = n + 1.
    let curves = [
        (P256_PUBLIC_PEM, P256_SIGNATURE, P256_ORDER, 32),
        (P384_PUBLIC_PEM, P384_SIGNATURES[0], P384_ORDER, 48),
    ];
    for (public_pem, der, order, width) in curves {
        let public_key = PublicKey::from_pem(public_pem).unwrap();
        let (r, s) = integers(der, width);
        let (r, s, order) = (bytes(&r), bytes(&s), bytes(order));
        let cases = [
            (vec![0], s.clone()),
            (r.clone(), vec![0]),
            (order.clone(), s.clone()),
            (r.clone(), order.clone()),
            (plus_one(&order), s.clone()),
        ];
        for (r, s) in cases {
            let signature = Signature::from_der(&signature_der(&r, &s), false).unwrap();
            assert!(!ecdsa::verify(MESSAGE, &signature, &public_key));
        }
    }
}

#[test]
fn secp256k1_r_above_the_order_does_not_verify() {
    let public_key = PublicKey::from_pem(SECP256K1_PUBLIC_PEM).unwrap();
    let order_plus_one = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142";
    let (_, s) = integers(SECP256K1_SIGNATURE, 32);
    let signature = Signature::from_der(&signature_der(&bytes(order_plus_one), &bytes(&s)), false).unwrap();
    assert!(!ecdsa::verify(MESSAGE, &signature, &public_key));
}

#[test]
fn invalid_points_rejected() {
    // S12
    let off_curve = format!("{P384_GX}{P384_GY_PLUS_ONE}");
    assert_eq!(
        PublicKey::from_hex_on_curve(&off_curve, Curve::Secp384r1).unwrap_err(),
        Error::Curve
    );
    let off_curve = format!("{P256_GX}{P256_GY_PLUS_ONE}");
    assert_eq!(
        PublicKey::from_hex_on_curve(&off_curve, Curve::Prime256v1).unwrap_err(),
        Error::Curve
    );
    // x = 1 has no point on secp384r1.
    let no_point = format!("02{}1", "0".repeat(95));
    assert_eq!(
        PublicKey::from_compressed_on_curve(&no_point, Curve::Secp384r1).unwrap_err(),
        Error::Curve
    );

    // The P-384 point inside a key that declares secp256k1 is twice that curve's width plus one:
    // refused as malformed, as a secp256k1 point of the wrong length is.
    let mut der = PublicKey::from_pem(P384_PUBLIC_PEM).unwrap().to_der();
    assert_eq!(der[19], 0x22);
    der[19] = 0x0a;
    assert_eq!(PublicKey::from_der(&der).unwrap_err(), Error::Encoding);
}

// ------------------------------------------------------------------ encodings

#[test]
fn compressed_keys_roundtrip() {
    // S9
    for (pem, curve, digits) in [
        (P384_PUBLIC_PEM, Curve::Secp384r1, 98),
        (P256_PUBLIC_PEM, Curve::Prime256v1, 66),
    ] {
        let public_key = PublicKey::from_pem(pem).unwrap();
        let compressed = public_key.to_compressed();
        assert_eq!(compressed.len(), digits);
        assert!(compressed.starts_with("02") || compressed.starts_with("03"));
        assert_eq!(
            PublicKey::from_compressed_on_curve(&compressed, curve).unwrap(),
            public_key
        );

        // Only the compressed form: the uncompressed point, and a compressed length behind 04.
        let uncompressed = format!("04{}", public_key.to_hex(false));
        assert_eq!(
            PublicKey::from_compressed_on_curve(&uncompressed, curve).unwrap_err(),
            Error::Encoding
        );
        let tagged = format!("04{}", &compressed[2..]);
        assert_eq!(
            PublicKey::from_compressed_on_curve(&tagged, curve).unwrap_err(),
            Error::Encoding
        );
    }
}

#[test]
fn p384_secret_range_and_width_enforced() {
    assert_eq!(
        PrivateKey::from_hex_on_curve(P384_ORDER, Curve::Secp384r1).unwrap_err(),
        Error::Range
    );
    assert_eq!(
        PrivateKey::from_hex_on_curve("0", Curve::Secp384r1).unwrap_err(),
        Error::Range
    );
    assert_eq!(
        PrivateKey::from_hex_on_curve(&format!("1{}", "0".repeat(96)), Curve::Secp384r1).unwrap_err(),
        Error::Encoding
    );

    // A 49-byte secret inside a secp384r1 key: the curve is read first, then the width checked.
    let der = PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap().to_der().to_vec();
    assert_eq!(der[..8], [0x30, 0x81, 0xa4, 0x02, 0x01, 0x01, 0x04, 0x30]);
    let wide = [&[0x30, 0x81, 0xa5, 0x02, 0x01, 0x01, 0x04, 0x31, 0x00][..], &der[8..]].concat();
    assert_eq!(PrivateKey::from_der(&wide).unwrap_err(), Error::Encoding);
}

#[test]
fn nist_secret_encodings_are_allocated_at_their_final_size() {
    // A buffer that grew would leave its earlier copy of the secret behind, unwiped.
    for curve in [Curve::Prime256v1, Curve::Secp384r1] {
        let private_key = PrivateKey::new_on_curve(curve).unwrap();
        let (pem, der, hex) = (private_key.to_pem(), private_key.to_der(), private_key.to_hex());
        assert_eq!(pem.len(), pem.capacity());
        assert_eq!(der.len(), der.capacity());
        assert_eq!(hex.len(), hex.capacity());
    }
    // The secp384r1 SEQUENCE length takes the long form, one byte more than 2 + body.
    let der = PrivateKey::new_on_curve(Curve::Secp384r1).unwrap().to_der();
    assert_eq!(der[..3], [0x30, 0x81, 0xa4]);
    assert_eq!(der.len(), 3 + 0xa4);
}

#[test]
fn nist_debug_redacts_secret() {
    for curve in [Curve::Prime256v1, Curve::Secp384r1] {
        let private_key = PrivateKey::new_on_curve(curve).unwrap();
        let printed = format!("{private_key:?}");
        assert_eq!(printed, "PrivateKey(..)");
        assert!(!format!("{private_key:#?}").contains(private_key.to_hex().as_str()));
    }
}

// ------------------------------------------------------------------ secp256k1 regression

#[test]
fn secp256k1_signature_der_stays_strict() {
    // libsecp256k1's own rules, which this codec now applies: padding that only repeats the sign
    // is malformed, and the whole structure is checked before a value.
    let excess_zero = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    let excess_ff = [0x30, 0x07, 0x02, 0x02, 0xff, 0x80, 0x02, 0x01, 0x01];
    let empty_integer = [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01];
    let negative_then_trailing = [0x30, 0x07, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01, 0x00];
    let long_form_short_length = [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    for der in [
        &excess_zero[..],
        &excess_ff,
        &empty_integer,
        &negative_then_trailing,
        &long_form_short_length,
    ] {
        assert_eq!(Signature::from_der(der, false).unwrap_err(), Error::Encoding);
    }

    let private_key = PrivateKey::new().unwrap();
    let signature = ecdsa::sign(MESSAGE, &private_key).unwrap();
    let recoverable = signature.to_der(true).unwrap();
    assert_eq!(recoverable[0], 27 + signature.recovery_id().unwrap());
    let reread = Signature::from_der(&recoverable, true).unwrap();
    assert_eq!(reread, signature);
    assert!(ecdsa::verify(MESSAGE, &reread, &private_key.public_key()));
    assert_ne!(ecdsa::sign(MESSAGE, &private_key).unwrap(), signature);
}

// ------------------------------------------------------------------ helpers

/// r and s from DER, as lower-case hex at `width` bytes.
fn integers(der: &[u8], width: usize) -> (String, String) {
    let r_length = usize::from(der[3]);
    let s_start = 4 + r_length;
    let s_length = usize::from(der[s_start + 1]);
    let r = &der[4..s_start];
    let s = &der[s_start + 2..s_start + 2 + s_length];
    (full_width(r, width), full_width(s, width))
}

fn full_width(integer: &[u8], width: usize) -> String {
    let digits = integer.strip_prefix(&[0]).unwrap_or(integer);
    format!("{}{}", "00".repeat(width - digits.len()), hex(digits))
}

/// Minimal DER for two non-negative integers given big-endian.
fn signature_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let body = [der_integer(r), der_integer(s)].concat();
    [vec![0x30, body.len() as u8], body].concat()
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let zeros = value.iter().take_while(|&&byte| byte == 0).count();
    let mut digits = value[zeros.min(value.len() - 1)..].to_vec();
    if digits[0] >= 0x80 {
        digits.insert(0, 0x00);
    }
    [vec![0x02, digits.len() as u8], digits].concat()
}

/// `value` + 1, one byte wider when it carries out of the top.
fn plus_one(value: &[u8]) -> Vec<u8> {
    let mut sum = value.to_vec();
    for byte in sum.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return sum;
        }
    }
    [vec![1], sum].concat()
}

fn bit_length(value: &[u8]) -> usize {
    let zeros = value.iter().take_while(|&&byte| byte == 0).count();
    let Some(first) = value.get(zeros) else {
        return 0;
    };
    8 * (value.len() - zeros) - first.leading_zeros() as usize
}

fn p384_scalar(hex: &str) -> p384::Scalar {
    p384::Scalar::from_repr(scalar_bytes::<48>(hex).into()).unwrap()
}

fn scalar_bytes<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().unwrap()
}

/// The uncompressed SEC1 point: 04, then X and Y.
fn sec1(public_key: &PublicKey) -> Vec<u8> {
    bytes(&format!("04{}", public_key.to_hex(false)))
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
