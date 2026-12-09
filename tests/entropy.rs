//! The failure paths of the system random number generator, which nothing else can reach. Built
//! only with `RUSTFLAGS='--cfg getrandom_backend="custom"'`, which routes every getrandom call in
//! this binary to the source defined below:
//!
//!   RUSTFLAGS='--cfg getrandom_backend="custom"' cargo test --test entropy

#![cfg(getrandom_backend = "custom")]

use std::cell::Cell;

use starkbank_ecdsa::{Curve, Error, PrivateKey, ecdsa};

const PRIVATE_PEM: &str = include_str!("fixtures/privateKey.pem");
const P384_PRIVATE_PEM: &str = include_str!("fixtures/p384PrivateKey.pem");

#[derive(Clone, Copy)]
enum Source {
    Failing,
    Filling(u8),
    /// Fills with 0x01 for the first n draws of the test, then fails.
    FailingAfter(usize),
}

thread_local! {
    // Per thread, so the tests running in parallel each draw from the source they chose.
    static SOURCE: Cell<Source> = const { Cell::new(Source::Failing) };
    static DRAWS: Cell<usize> = const { Cell::new(0) };
}

fn use_source(source: Source) {
    SOURCE.set(source);
    DRAWS.set(0);
}

#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    DRAWS.set(DRAWS.get() + 1);
    let byte = match SOURCE.get() {
        Source::Filling(byte) => byte,
        Source::FailingAfter(draws) if DRAWS.get() <= draws => 0x01,
        _ => return Err(getrandom::Error::UNSUPPORTED),
    };
    unsafe { std::ptr::write_bytes(dest, byte, len) };
    Ok(())
}

#[test]
fn sign_fails_when_the_generator_fails() {
    use_source(Source::Filling(0x01));
    let private_key = PrivateKey::from_pem(PRIVATE_PEM).unwrap();
    use_source(Source::Failing);
    assert_eq!(ecdsa::sign(b"no fallback", &private_key), Err(Error::Entropy));
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn from_der_fails_when_the_generator_fails() {
    use_source(Source::Filling(0x01));
    let der = PrivateKey::from_pem(PRIVATE_PEM).unwrap().to_der();
    use_source(Source::Failing);
    assert_eq!(PrivateKey::from_der(&der).unwrap_err(), Error::Entropy);
    // The blinding draw is the only one, so it is the draw that failed.
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn from_pem_fails_when_the_generator_fails() {
    use_source(Source::Failing);
    assert_eq!(PrivateKey::from_pem(PRIVATE_PEM).unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn from_hex_fails_when_the_generator_fails() {
    use_source(Source::Failing);
    assert_eq!(PrivateKey::from_hex(&"01".repeat(32)).unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn public_key_draws_nothing() {
    use_source(Source::Filling(0x01));
    let private_key = PrivateKey::from_pem(PRIVATE_PEM).unwrap();
    use_source(Source::Failing);
    private_key.public_key();
    assert_eq!(DRAWS.get(), 0);
}

#[test]
fn new_key_fails_when_the_generator_fails() {
    use_source(Source::Failing);
    assert_eq!(PrivateKey::new().unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn new_key_fails_when_the_blinding_draw_fails() {
    // The first draw is an in-range secret and is accepted; the second, which blinds the context before the
    // public key is derived, fails.
    use_source(Source::FailingAfter(1));
    assert_eq!(PrivateKey::new().unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 2);
}

#[test]
fn new_key_gives_up_after_64_draws_outside_the_range() {
    // 32 bytes of 0xff are above the curve order, so every draw is discarded.
    use_source(Source::Filling(0xff));
    assert_eq!(PrivateKey::new().unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 64);
}

#[test]
fn new_key_takes_an_in_range_draw_as_it_is() {
    use_source(Source::Filling(0x01));
    assert_eq!(*PrivateKey::new().unwrap().to_hex(), "01".repeat(32));
    // One draw for the secret, one for the context blinding.
    assert_eq!(DRAWS.get(), 2);

    let private_key = PrivateKey::from_pem(PRIVATE_PEM).unwrap();
    let signature = ecdsa::sign(b"custom source", &private_key).unwrap();
    assert!(ecdsa::verify(b"custom source", &signature, &private_key.public_key()));
}

#[test]
fn secp384r1_key_loads_without_drawing() {
    // There is no context to blind, so a failing generator does not stop a key from loading.
    use_source(Source::Failing);
    let private_key = PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap();
    assert_eq!(private_key.curve(), Curve::Secp384r1);
    assert_eq!(DRAWS.get(), 0);
}

#[test]
fn secp384r1_sign_fails_when_the_generator_fails() {
    use_source(Source::Failing);
    let private_key = PrivateKey::from_pem(P384_PRIVATE_PEM).unwrap();
    assert_eq!(ecdsa::sign(b"no fallback", &private_key), Err(Error::Entropy));
    // The hedge's 32 bytes are the only draw, so it is the draw that failed.
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn secp384r1_new_key_fails_when_the_generator_fails() {
    use_source(Source::Failing);
    assert_eq!(PrivateKey::new_on_curve(Curve::Secp384r1).unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 1);
}

#[test]
fn secp384r1_new_key_gives_up_after_64_draws_outside_the_range() {
    // 48 bytes of 0xff are above the curve order, so every draw is discarded.
    use_source(Source::Filling(0xff));
    assert_eq!(PrivateKey::new_on_curve(Curve::Secp384r1).unwrap_err(), Error::Entropy);
    assert_eq!(DRAWS.get(), 64);
}

#[test]
fn secp384r1_new_key_takes_an_in_range_draw_as_it_is() {
    use_source(Source::Filling(0x01));
    let private_key = PrivateKey::new_on_curve(Curve::Secp384r1).unwrap();
    assert_eq!(*private_key.to_hex(), "01".repeat(48));
    // One draw for the secret, and none for blinding.
    assert_eq!(DRAWS.get(), 1);

    let signature = ecdsa::sign(b"custom source", &private_key).unwrap();
    assert!(ecdsa::verify(b"custom source", &signature, &private_key.public_key()));
}
