# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]

## [0.2.0] - 2026-12-09
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default
- prime256v1 (P-256) curve, signing and verifying with SHA-256
- `Curve`, with `PrivateKey::new_on_curve`, `PrivateKey::from_hex_on_curve`, `PublicKey::from_hex_on_curve`, `PublicKey::from_compressed_on_curve` and `curve()` on both keys; every constructor without a curve still means secp256k1
- The RustCrypto p256, p384 and ecdsa crates as the engine for prime256v1 and secp384r1, with hedged RFC 6979 nonces and low-s signatures; secp256k1 stays on libsecp256k1
### Changed
- The range check against the key's curve moves from `Signature::from_der` to `ecdsa::verify`: a secp256k1 r or s at or above n now parses, and verify returns false.
- prime256v1 key files load instead of failing with Error::Curve
- `Error::Curve` reads "the curve is not supported, or the point is not on it"

## [0.1.0] - 2026-12-09

The first version of the crate.

### Added
- ECDSA sign and verify over secp256k1, delegated to libsecp256k1, which the secp256k1 crate compiles from source with no system library needed: hedged RFC 6979 nonces, low-s signatures, and high-s signatures from other producers accepted
- The libsecp256k1 context re-randomized from the system random number generator when a key is generated or loaded, before its public key is derived, and before every signature; generating a key, loading one and signing fail with `Error::Entropy`, with no fallback, when the generator is unavailable
- Private and public keys from and to PEM, DER, hex and compressed hex; signatures from and to DER and base64, with the optional recovery byte
- ecdsa-c's rules, ported: strict SEC1 and SubjectPublicKeyInfo readers with the curve OID and public point required, trailing bytes and non-minimal lengths rejected, canonical base64 only
- Private keys wiped on drop, secret encodings returned as `Zeroizing`, and a `Debug` that never prints the secret
- No `unsafe` code
- Continuous integration on Linux and macOS: rustfmt, clippy, docs and the test suite

### Differences from the C and Python libraries
- Private key hex and DER are always full width and PEM output starts at the `-----BEGIN` line, as in the C library; the Python library strips leading zero bytes and starts PEM with a newline. Both forms parse here.
- The C library's argument, memory and internal errors have no counterpart: an empty signature is `Error::Encoding`.
- Text after a NUL byte is read, where a C string ends at the NUL; a NUL inside a hex or base64 value is refused.
- One libsecp256k1 context per thread, the secp256k1 crate's own, where the C library keeps one for the process.
