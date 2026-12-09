//! The fixtures are byte-identical to the ones ecdsa-c and the other Stark ECDSA libraries test
//! against, and signatureDer.txt was produced by OpenSSL rather than by any of them:
//!
//!   openssl ecparam -name secp256k1 -genkey -out privateKey.pem
//!   openssl ec -in privateKey.pem -pubout -out publicKey.pem
//!   openssl dgst -sha256 -sign privateKey.pem -out signatureDer.txt message.txt
//!
//! So `openssl_signature_verifies` shows this crate agrees with OpenSSL and with its siblings, not
//! merely with itself.

use std::thread;

use starkbank_ecdsa::{Error, PrivateKey, PublicKey, Signature, ecdsa};

const PRIVATE_PEM: &str = include_str!("fixtures/privateKey.pem");
const PUBLIC_PEM: &str = include_str!("fixtures/publicKey.pem");
const MESSAGE: &[u8] = include_bytes!("fixtures/message.txt");
const OPENSSL_SIGNATURE: &[u8] = include_bytes!("fixtures/signatureDer.txt");
const WRONG_CURVE_PEM: &str = include_str!("fixtures/wrongCurve.pem");
const FOREIGN_POINT_DER: &[u8] = include_bytes!("fixtures/foreignPoint.der");

const FIXTURE_SECRET: &str = "cc2e094d893b178fee79f2897979dca38207fde57482261519e39c825fee7651";
const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
/// n, the curve order, which no secret and no signature integer may reach.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
/// n / 2, rounded down: libsecp256k1 signs with s at or below it.
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e,
    0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];
const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ------------------------------------------------------------------ OpenSSL interop

#[test]
fn openssl_signature_verifies() {
    let private_key = PrivateKey::from_pem(PRIVATE_PEM).unwrap();
    let public_key = PublicKey::from_pem(PUBLIC_PEM).unwrap();
    assert_eq!(private_key.public_key().to_hex(false), public_key.to_hex(false));

    let signature = Signature::from_der(OPENSSL_SIGNATURE, false).unwrap();
    assert_eq!(signature.to_der(false).unwrap(), OPENSSL_SIGNATURE);
    assert!(ecdsa::verify(MESSAGE, &signature, &public_key));

    let ours = ecdsa::sign(MESSAGE, &private_key).unwrap();
    assert!(ecdsa::verify(MESSAGE, &ours, &private_key.public_key()));
}

#[test]
fn openssl_key_with_parameters_loads() {
    assert!(PRIVATE_PEM.starts_with("-----BEGIN EC PARAMETERS-----"));
    let private_key = PrivateKey::from_pem(PRIVATE_PEM).unwrap();
    assert_eq!(*private_key.to_hex(), FIXTURE_SECRET);
    assert_eq!(private_key.public_key(), PublicKey::from_pem(PUBLIC_PEM).unwrap());
}

#[test]
fn crlf_pem_matches_ecdsa_c() {
    let private_key = PrivateKey::from_pem(&PRIVATE_PEM.replace('\n', "\r\n")).unwrap();
    assert_eq!(*private_key.to_hex(), FIXTURE_SECRET);
    let public_key = PublicKey::from_pem(&PUBLIC_PEM.replace('\n', "\r\n")).unwrap();
    assert_eq!(public_key, PublicKey::from_pem(PUBLIC_PEM).unwrap());

    // pem.c skips spaces and tabs inside the body as well, and nothing else.
    let spaced = PUBLIC_PEM.replacen("MFYw", " \tMFYw", 1);
    assert_eq!(PublicKey::from_pem(&spaced).unwrap(), public_key);
    let form_feed = PUBLIC_PEM.replacen("MFYw", "\u{c}MFYw", 1);
    assert_eq!(PublicKey::from_pem(&form_feed).unwrap_err(), Error::Encoding);
}

// ------------------------------------------------------------------ sign and verify

#[test]
fn sign_then_verify_roundtrip() {
    let private_key = PrivateKey::new().unwrap();
    let public_key = private_key.public_key();
    let signature = ecdsa::sign(b"This is the right message", &private_key).unwrap();

    assert!(ecdsa::verify(b"This is the right message", &signature, &public_key));
    assert!(!ecdsa::verify(b"This is the wrong message", &signature, &public_key));
    assert!(!ecdsa::verify(
        b"This is the right message",
        &signature,
        &PrivateKey::new().unwrap().public_key()
    ));
    assert!(signature.recovery_id().is_some_and(|id| id <= 3));
}

#[test]
fn same_message_twice_differs() {
    let private_key = PrivateKey::new().unwrap();
    let first = ecdsa::sign(b"This is the right message", &private_key).unwrap();
    let second = ecdsa::sign(b"This is the right message", &private_key).unwrap();

    assert_ne!(first.to_base64(false).unwrap(), second.to_base64(false).unwrap());
    assert!(ecdsa::verify(
        b"This is the right message",
        &second,
        &private_key.public_key()
    ));
}

#[test]
fn signatures_are_low_s() {
    let private_key = PrivateKey::new().unwrap();
    for _ in 0..16 {
        let signature = ecdsa::sign(b"low s", &private_key).unwrap();
        let (_, s) = integers(&signature.to_der(false).unwrap());
        assert!(s <= HALF_ORDER);
    }
}

#[test]
fn high_s_signature_verifies() {
    let private_key = PrivateKey::new().unwrap();
    let signature = ecdsa::sign(b"high s", &private_key).unwrap();
    let (r, s) = integers(&signature.to_der(false).unwrap());
    let high_s = subtract_from_order(&s);
    assert!(high_s > HALF_ORDER);

    let der = signature_der(&r, &high_s);
    let flipped = Signature::from_der(&der, false).unwrap();
    assert_eq!(flipped.to_der(false).unwrap(), der);
    assert!(ecdsa::verify(b"high s", &flipped, &private_key.public_key()));
    assert!(!ecdsa::verify(b"another message", &flipped, &private_key.public_key()));
}

#[test]
fn zero_signature_does_not_verify() {
    let public_key = PrivateKey::new().unwrap().public_key();
    let zero = Signature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00], false).unwrap();
    assert!(!ecdsa::verify(b"This is the wrong message", &zero, &public_key));
}

#[test]
fn threads_sign_and_verify_concurrently() {
    let private_key = PrivateKey::new().unwrap();
    let public_key = private_key.public_key();
    let message = b"shared keys, many threads";
    thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    (0..50).all(|_| {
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
fn types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PrivateKey>();
    assert_send_sync::<PublicKey>();
    assert_send_sync::<Signature>();
    assert_send_sync::<Error>();
}

// ------------------------------------------------------------------ round trips

#[test]
fn pem_der_hex_roundtrip() {
    let private_key = PrivateKey::new().unwrap();
    let from_pem = PrivateKey::from_pem(&private_key.to_pem()).unwrap();
    let from_der = PrivateKey::from_der(&private_key.to_der()).unwrap();
    let from_hex = PrivateKey::from_hex(&private_key.to_hex()).unwrap();
    assert_eq!(from_pem.to_hex(), private_key.to_hex());
    assert_eq!(from_der.to_hex(), private_key.to_hex());
    assert_eq!(from_hex.to_hex(), private_key.to_hex());
    assert!(private_key.to_pem().starts_with("-----BEGIN EC PRIVATE KEY-----\n"));
    assert!(private_key.to_pem().ends_with("-----END EC PRIVATE KEY-----\n"));

    let public_key = private_key.public_key();
    assert_eq!(PublicKey::from_pem(&public_key.to_pem()).unwrap(), public_key);
    assert_eq!(PublicKey::from_der(&public_key.to_der()).unwrap(), public_key);
    assert_eq!(PublicKey::from_hex(&public_key.to_hex(false)).unwrap(), public_key);
    assert_eq!(PublicKey::from_hex(&public_key.to_hex(true)).unwrap(), public_key);
    assert_eq!(
        PublicKey::from_compressed(&public_key.to_compressed()).unwrap(),
        public_key
    );
    assert_eq!(public_key.to_hex(false).len(), 128);
    assert_eq!(public_key.to_hex(true), format!("0004{}", public_key.to_hex(false)));
    assert_eq!(public_key.to_compressed().len(), 66);
    assert!(public_key.to_compressed().starts_with("02") || public_key.to_compressed().starts_with("03"));
}

#[test]
fn fixture_encodings_reproduce_their_bytes() {
    let public_key = PublicKey::from_pem(PUBLIC_PEM).unwrap();
    assert_eq!(public_key.to_pem(), PUBLIC_PEM);
    let private_key = PrivateKey::from_pem(PRIVATE_PEM).unwrap();
    let key_block = &PRIVATE_PEM[PRIVATE_PEM.find("-----BEGIN EC PRIVATE KEY-----").unwrap()..];
    assert_eq!(*private_key.to_pem(), key_block);
}

#[test]
fn signature_encoding_roundtrip() {
    let private_key = PrivateKey::new().unwrap();
    let public_key = private_key.public_key();
    let signature = ecdsa::sign(b"round trip", &private_key).unwrap();

    let bare = Signature::from_base64(&signature.to_base64(false).unwrap(), false).unwrap();
    assert!(ecdsa::verify(b"round trip", &bare, &public_key));
    assert_eq!(bare.recovery_id(), None);

    let recoverable = Signature::from_base64(&signature.to_base64(true).unwrap(), true).unwrap();
    assert!(ecdsa::verify(b"round trip", &recoverable, &public_key));
    assert_eq!(recoverable.recovery_id(), signature.recovery_id());

    // Base64 pads to a multiple of four, so one extra byte often encodes to the same number of
    // characters: assert the byte itself.
    let bare_der = signature.to_der(false).unwrap();
    let recovery_der = signature.to_der(true).unwrap();
    assert_eq!(recovery_der[0], 27 + signature.recovery_id().unwrap());
    assert_eq!(recovery_der[1..], bare_der[..]);
    assert!(signature.to_base64(false).unwrap().starts_with("ME"));
}

#[test]
fn public_key_text_forms_rejected() {
    let public_key = PublicKey::from_pem(PUBLIC_PEM).unwrap();
    let coordinates = public_key.to_hex(false);
    let compressed = public_key.to_compressed();

    assert_eq!(PublicKey::from_hex(&coordinates[2..]).unwrap_err(), Error::Encoding);
    assert_eq!(
        PublicKey::from_hex(&format!("{coordinates}00")).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(
        PublicKey::from_hex(&format!("0005{coordinates}")).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(
        PublicKey::from_hex(&coordinates.replacen('f', "g", 1)).unwrap_err(),
        Error::Encoding
    );

    assert_eq!(
        PublicKey::from_compressed(&format!("04{}", &compressed[2..])).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(
        PublicKey::from_compressed(&format!("00{}", &compressed[2..])).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(
        PublicKey::from_compressed(&compressed[2..]).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(PublicKey::from_compressed(&coordinates).unwrap_err(), Error::Encoding);
}

#[test]
fn leading_zero_secret_is_full_width() {
    let one = PrivateKey::from_hex("1").unwrap();
    assert_eq!(one.to_hex().len(), 64);
    assert_eq!(*one.to_hex(), format!("{}1", "0".repeat(63)));

    let secret = format!("00{}", "ab".repeat(31));
    let private_key = PrivateKey::from_hex(&secret).unwrap();
    assert_eq!(*private_key.to_hex(), secret);
    let der = private_key.to_der();
    assert_eq!(der.len(), 118);
    assert_eq!(der[5..8], [0x04, 0x20, 0x00]);
}

#[test]
fn python_key_forms_load() {
    // ecdsa-python strips a secret's leading zero bytes in DER and begins its PEM with a newline.
    let secret = format!("00{}", "ab".repeat(31));
    let der = PrivateKey::from_hex(&secret).unwrap().to_der();
    let short = splice(&der, 7, 1, &[], &[1, 6]);
    assert_eq!(*PrivateKey::from_der(&short).unwrap().to_hex(), secret);

    let private_key = PrivateKey::from_pem(&format!("\n{}", *PrivateKey::from_hex(&secret).unwrap().to_pem())).unwrap();
    assert_eq!(*private_key.to_hex(), secret);
    let public_key = PublicKey::from_pem(&format!("\n{PUBLIC_PEM}")).unwrap();
    assert_eq!(public_key, PublicKey::from_pem(PUBLIC_PEM).unwrap());
}

#[test]
fn hex_secret_reads_as_python_int() {
    let one = PrivateKey::from_hex(&format!("{}1", "0".repeat(63))).unwrap();
    assert_eq!(PrivateKey::from_hex("1").unwrap().to_hex(), one.to_hex());
    assert_eq!(PrivateKey::from_hex("0001").unwrap().to_hex(), one.to_hex());
    assert_eq!(
        *PrivateKey::from_hex("abc").unwrap().to_hex(),
        format!("{}abc", "0".repeat(61))
    );
    assert_eq!(
        *PrivateKey::from_hex("ABC").unwrap().to_hex(),
        format!("{}abc", "0".repeat(61))
    );
    assert_eq!(
        PrivateKey::from_hex(&format!("0{FIXTURE_SECRET}")).unwrap().to_hex(),
        PrivateKey::from_hex(FIXTURE_SECRET).unwrap().to_hex()
    );

    assert_eq!(
        PrivateKey::from_hex(&format!("1{}", "0".repeat(64))).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(PrivateKey::from_hex("").unwrap_err(), Error::Encoding);
    assert_eq!(PrivateKey::from_hex("12g4").unwrap_err(), Error::Encoding);
    assert_eq!(PrivateKey::from_hex("0x12").unwrap_err(), Error::Encoding);
    assert_eq!(PrivateKey::from_hex(" 12").unwrap_err(), Error::Encoding);
}

// ------------------------------------------------------------------ malformed input

#[test]
fn secret_out_of_range_rejected() {
    assert_eq!(PrivateKey::from_hex(&"0".repeat(64)).unwrap_err(), Error::Range);
    assert_eq!(PrivateKey::from_hex("0").unwrap_err(), Error::Range);
    assert_eq!(PrivateKey::from_hex(ORDER_HEX).unwrap_err(), Error::Range);
    assert_eq!(PrivateKey::from_hex(&"f".repeat(64)).unwrap_err(), Error::Range);
}

#[test]
fn pem_without_key_block_rejected() {
    assert_eq!(PrivateKey::from_pem("not a pem at all").unwrap_err(), Error::Encoding);
    assert_eq!(PrivateKey::from_pem(PUBLIC_PEM).unwrap_err(), Error::Encoding);
    assert_eq!(PublicKey::from_pem(PRIVATE_PEM).unwrap_err(), Error::Encoding);
    let unterminated = &PUBLIC_PEM[..PUBLIC_PEM.find("-----END").unwrap()];
    assert_eq!(PublicKey::from_pem(unterminated).unwrap_err(), Error::Encoding);
}

#[test]
fn wrong_curve_is_curve_error() {
    assert_eq!(PrivateKey::from_pem(WRONG_CURVE_PEM).unwrap_err(), Error::Curve);

    let mut der = PrivateKey::new().unwrap().to_der().to_vec();
    der[47] = 0x07;
    assert_eq!(PrivateKey::from_der(&der).unwrap_err(), Error::Curve);

    let mut der = PublicKey::from_pem(PUBLIC_PEM).unwrap().to_der();
    assert_eq!(der[19], 0x0a);
    der[19] = 0x07;
    assert_eq!(PublicKey::from_der(&der).unwrap_err(), Error::Curve);
}

#[test]
fn foreign_point_rejected() {
    assert_eq!(PrivateKey::from_der(FOREIGN_POINT_DER).unwrap_err(), Error::KeyPair);

    let off_curve = format!("{}1", "0".repeat(127));
    assert_eq!(PublicKey::from_hex(&off_curve).unwrap_err(), Error::Curve);
    let off_curve = format!("02{}05", "0".repeat(62));
    assert_eq!(PublicKey::from_compressed(&off_curve).unwrap_err(), Error::Curve);

    let mut der = PublicKey::from_pem(PUBLIC_PEM).unwrap().to_der();
    der[87] ^= 0x01;
    assert_eq!(PublicKey::from_der(&der).unwrap_err(), Error::Curve);
}

#[test]
fn private_key_der_structure_is_enforced() {
    let der = PrivateKey::new().unwrap().to_der().to_vec();
    assert_eq!((der.len(), der[39], der[48]), (118, 0xa0, 0xa1));
    let rejected = |der: &[u8]| PrivateKey::from_der(der).unwrap_err();

    // Offsets: SEQUENCE length at 1, OCTET STRING length at 6 with the secret at 7, [0] at 39 with
    // its length at 40, [1] at 48 with its length at 49, BIT STRING length at 51.
    assert_eq!(rejected(&splice(&der, 118, 0, &[0x00], &[1])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 39, 9, &[], &[1])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 48, 70, &[], &[1])), Error::Encoding);
    assert_eq!(rejected(&[&[0x30, 0x81][..], &der[1..]].concat()), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 4, 1, &[0x00], &[])), Error::Encoding);

    // The secret: empty, or wider than 32 bytes.
    assert_eq!(rejected(&splice(&der, 6, 33, &[0x00], &[1])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 7, 0, &[0x00], &[1, 6])), Error::Encoding);

    // A byte after the OID inside [0], and after the BIT STRING inside [1].
    assert_eq!(rejected(&splice(&der, 48, 0, &[0x00], &[1, 40])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 118, 0, &[0x00], &[1, 49])), Error::Encoding);

    // The BIT STRING one byte short and one byte long, and a point without the 0x04 tag.
    assert_eq!(rejected(&splice(&der, 117, 1, &[], &[1, 49, 51])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 118, 0, &[0x00], &[1, 49, 51])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 53, 1, &[0x02], &[])), Error::Encoding);
}

#[test]
fn public_key_der_structure_is_enforced() {
    let der = PublicKey::from_pem(PUBLIC_PEM).unwrap().to_der();
    assert_eq!(der.len(), 88);
    let rejected = |der: &[u8]| PublicKey::from_der(der).unwrap_err();

    // Offsets: SEQUENCE length at 1, algorithm SEQUENCE length at 3 with ecPublicKey ending at 12 and
    // the curve OID ending at 19, BIT STRING length at 21, unused bits at 22, the point tag at 23.
    assert_eq!(rejected(&splice(&der, 12, 1, &[0x02], &[])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 20, 0, &[0x00], &[1, 3])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 22, 1, &[0x01], &[])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 23, 1, &[0x02], &[])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 87, 1, &[], &[1, 21])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 88, 0, &[0x00], &[1, 21])), Error::Encoding);
    assert_eq!(rejected(&splice(&der, 88, 0, &[0x00], &[1])), Error::Encoding);
}

#[test]
fn trailing_der_bytes_rejected() {
    let private_der = [&PrivateKey::new().unwrap().to_der()[..], &[0x00][..]].concat();
    assert_eq!(PrivateKey::from_der(&private_der).unwrap_err(), Error::Encoding);

    let public_der = [&PublicKey::from_pem(PUBLIC_PEM).unwrap().to_der()[..], &[0x00][..]].concat();
    assert_eq!(PublicKey::from_der(&public_der).unwrap_err(), Error::Encoding);

    let signature_der = [OPENSSL_SIGNATURE, &[0x00][..]].concat();
    assert_eq!(Signature::from_der(&signature_der, false).unwrap_err(), Error::Encoding);
}

#[test]
fn truncated_signature_der_rejected() {
    assert_eq!(Signature::from_der(&[0x30, 0x44], false).unwrap_err(), Error::Encoding);
    assert_eq!(
        Signature::from_der(&OPENSSL_SIGNATURE[..70], false).unwrap_err(),
        Error::Encoding
    );
    assert_eq!(Signature::from_der(&[], false).unwrap_err(), Error::Encoding);
}

#[test]
fn signature_out_of_range_rejected() {
    // DER carries no curve, so r or s at or above n parses and verify refuses it against the key.
    let public_key = PublicKey::from_pem(PUBLIC_PEM).unwrap();
    let mut one = [0u8; 32];
    one[31] = 1;
    let r_equals_order = signature_der(&ORDER, &one);
    assert_eq!(r_equals_order[..5], [0x30, 0x26, 0x02, 0x21, 0x00]);
    let signature = Signature::from_der(&r_equals_order, false).unwrap();
    assert_eq!(signature.to_der(false).unwrap(), r_equals_order);
    assert!(!ecdsa::verify(MESSAGE, &signature, &public_key));

    let s_equals_order = signature_der(&one, &ORDER);
    let signature = Signature::from_der(&s_equals_order, false).unwrap();
    assert!(!ecdsa::verify(MESSAGE, &signature, &public_key));

    let negative_r = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
    assert_eq!(Signature::from_der(&negative_r, false).unwrap_err(), Error::Range);

    // 49 bytes once the sign byte is dropped: wider than any curve's order.
    let wide_r = [&[0x30, 0x36, 0x02, 0x31, 0x01][..], &[0x00; 48], &[0x02, 0x01, 0x01]].concat();
    assert_eq!(Signature::from_der(&wide_r, false).unwrap_err(), Error::Range);
}

#[test]
fn recovery_id_absent_is_range_error() {
    let signature = Signature::from_der(OPENSSL_SIGNATURE, false).unwrap();
    assert_eq!(signature.recovery_id(), None);
    assert_eq!(signature.to_der(true), Err(Error::Range));
    assert_eq!(signature.to_base64(true), Err(Error::Range));
    assert_eq!(signature.to_der(false).unwrap(), OPENSSL_SIGNATURE);
}

#[test]
fn recovery_byte_out_of_range_rejected() {
    for byte in [0, 26, 31, 255] {
        let der = [&[byte][..], OPENSSL_SIGNATURE].concat();
        assert_eq!(Signature::from_der(&der, true).unwrap_err(), Error::Encoding);
    }
    assert_eq!(Signature::from_der(&[27], true).unwrap_err(), Error::Encoding);
    assert_eq!(Signature::from_der(&[], true).unwrap_err(), Error::Encoding);
    let der = [&[30][..], OPENSSL_SIGNATURE].concat();
    assert_eq!(Signature::from_der(&der, true).unwrap().recovery_id(), Some(3));
}

#[test]
fn noncanonical_base64_rejected() {
    // 71 DER bytes end in a partial quantum: three data characters and one '='. A lax decoder reads
    // every spelling below as the same bytes and the same valid signature.
    let canonical = Signature::from_der(OPENSSL_SIGNATURE, false)
        .unwrap()
        .to_base64(false)
        .unwrap();
    assert!(canonical.ends_with('=') && !canonical.ends_with("=="));
    assert!(Signature::from_base64(&canonical, false).is_ok());

    let unpadded = canonical.trim_end_matches('=');
    assert_eq!(Signature::from_base64(unpadded, false).unwrap_err(), Error::Encoding);

    let last = unpadded.chars().last().unwrap();
    let leftover = ALPHABET.chars().nth(ALPHABET.find(last).unwrap() + 1).unwrap();
    let leftover_bits = format!("{}{leftover}=", &unpadded[..unpadded.len() - 1]);
    assert_eq!(
        Signature::from_base64(&leftover_bits, false).unwrap_err(),
        Error::Encoding
    );

    let after_padding = format!("{canonical}QQ==");
    assert_eq!(
        Signature::from_base64(&after_padding, false).unwrap_err(),
        Error::Encoding
    );

    let extra_padding = format!("{canonical}=");
    assert_eq!(
        Signature::from_base64(&extra_padding, false).unwrap_err(),
        Error::Encoding
    );

    // The bare form of this signature has no '+' or '/'; behind its recovery byte it has.
    let recoverable = Signature::from_der(&[&[27][..], OPENSSL_SIGNATURE].concat(), true)
        .unwrap()
        .to_base64(true)
        .unwrap();
    let url_safe = recoverable.replace('+', "-").replace('/', "_");
    assert_ne!(url_safe, recoverable);
    assert_eq!(Signature::from_base64(&url_safe, true).unwrap_err(), Error::Encoding);
}

// ------------------------------------------------------------------ the rest of the surface

#[test]
fn secret_encodings_are_allocated_at_their_final_size() {
    // A buffer that grew would leave its earlier copy of the secret behind, unwiped.
    let private_key = PrivateKey::new().unwrap();
    let (pem, der, hex) = (private_key.to_pem(), private_key.to_der(), private_key.to_hex());
    assert_eq!(pem.len(), pem.capacity());
    assert_eq!(der.len(), der.capacity());
    assert_eq!(hex.len(), hex.capacity());
}

#[test]
fn debug_redacts_secret() {
    let private_key = PrivateKey::new().unwrap();
    let printed = format!("{private_key:?}");
    assert_eq!(printed, "PrivateKey(..)");
    assert!(!printed.contains(private_key.to_hex().as_str()));
    assert!(!format!("{private_key:#?}").contains(private_key.to_hex().as_str()));
}

#[test]
fn error_messages_are_distinct() {
    let messages: Vec<String> = [
        Error::Entropy,
        Error::Encoding,
        Error::Range,
        Error::KeyPair,
        Error::Curve,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    for (index, message) in messages.iter().enumerate() {
        assert!(!message.is_empty());
        assert!(!messages[index + 1..].contains(message));
    }
    let boxed: Box<dyn std::error::Error> = Box::new(Error::Curve);
    assert_eq!(
        boxed.to_string(),
        "the curve is not supported, or the point is not on it"
    );
}

// ------------------------------------------------------------------ helpers

/// `der` with `remove` bytes at `at` replaced by `insert`, and each length byte at `lengths`, all
/// ahead of `at`, adjusted by the change in size.
fn splice(der: &[u8], at: usize, remove: usize, insert: &[u8], lengths: &[usize]) -> Vec<u8> {
    let mut edited = [&der[..at], insert, &der[at + remove..]].concat();
    let change = insert.len() as i64 - remove as i64;
    for &index in lengths {
        edited[index] = u8::try_from(i64::from(edited[index]) + change).unwrap();
    }
    edited
}

/// r and s, at full width, from a DER signature this crate wrote.
fn integers(der: &[u8]) -> ([u8; 32], [u8; 32]) {
    let r_length = usize::from(der[3]);
    let s_start = 4 + r_length;
    let s_length = usize::from(der[s_start + 1]);
    let r = &der[4..s_start];
    let s = &der[s_start + 2..s_start + 2 + s_length];
    (full_width(r), full_width(s))
}

fn full_width(integer: &[u8]) -> [u8; 32] {
    let digits = &integer[integer.len().saturating_sub(32)..];
    let mut value = [0u8; 32];
    value[32 - digits.len()..].copy_from_slice(digits);
    value
}

fn subtract_from_order(value: &[u8; 32]) -> [u8; 32] {
    let mut difference = [0u8; 32];
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let digit = i16::from(ORDER[index]) - i16::from(value[index]) - borrow;
        borrow = i16::from(digit < 0);
        difference[index] = digit.rem_euclid(256) as u8;
    }
    difference
}

fn signature_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let body = [der_integer(r), der_integer(s)].concat();
    [vec![0x30, body.len() as u8], body].concat()
}

fn der_integer(value: &[u8; 32]) -> Vec<u8> {
    let zeros = value.iter().take_while(|&&byte| byte == 0).count().min(31);
    let mut digits = value[zeros..].to_vec();
    if digits[0] >= 0x80 {
        digits.insert(0, 0x00);
    }
    [vec![0x02, digits.len() as u8], digits].concat()
}
