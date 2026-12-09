## A lightweight ECDSA implementation in Rust

### Overview

This is a Rust implementation of the elliptic curve digital signature algorithm
over secp256k1, used to authenticate requests to the Stark Bank and Stark Infra
APIs. It is the Rust member of the same family as our C, Python, Node, PHP,
Java, Ruby, Elixir, .NET, Go and Clojure libraries. It ports the C library rule
for rule, and it is tested against the same fixtures they are.

### Security

The curve arithmetic is not ours. Signing and verification delegate to
[libsecp256k1](https://github.com/bitcoin-core/secp256k1), the library Bitcoin
Core has run in production since 2015: constant-time by design in every
operation that touches a secret, and among the most widely deployed and
reviewed elliptic-curve code in existence. The
[secp256k1](https://crates.io/crates/secp256k1) crate compiles it from the C
sources it bundles. Writing 256 bit modular arithmetic by hand is the single
most dangerous thing a library like this can do, and we do not do it. This
crate itself forbids `unsafe` code.

The libsecp256k1 context is the secp256k1 crate's own: one per thread, so
concurrent calls share no state and there is nothing to initialize. When a key
is generated or loaded, before its public key is derived, and again before every
signature, 32 fresh bytes from the operating system's random number generator
re-randomize that context, so every scalar multiplication that touches the key
is blinded, the first on a thread included.

Nonces follow hedged RFC 6979: derived deterministically from the key and the
message, with 32 more fresh bytes mixed into the derivation as section 3.6
allows. A repeated message therefore does not repeat the signature, while a
failing system RNG still cannot produce a repeated nonce. If the system RNG is
unavailable, generating a key, loading one from PEM, DER or hex (the blinding
draw) and signing all fail with `Error::Entropy` rather than falling back to
something weaker.

SHA-256 comes from the RustCrypto [sha2](https://crates.io/crates/sha2) crate
and is checked here against the three FIPS 180-4 example digests. Base64 is
implemented here, from the C library's decoder, and checked against the
RFC 4648 section 10 vectors. Both are checked end to end against a signature
OpenSSL produced.

Key files are read by a parser that accepts exactly the two shapes Stark key
files use, a SEC1 `EC PRIVATE KEY` and a SubjectPublicKeyInfo `PUBLIC KEY`. It
requires the curve OID and the public point to be present, checks the point
against the secret, and rejects trailing bytes, non-minimal lengths,
out-of-range signature integers and any base64 spelling other than the
canonical one (whitespace aside, which a PEM body carries between its lines).
A key issued for another curve fails with `Error::Curve`, a
corrupted pair with `Error::KeyPair`.

#### Limitations

- Secrets live in ordinary memory. A `PrivateKey` wipes its secret when it is
  dropped, and `to_pem`, `to_der` and `to_hex` return it as
  `zeroize::Zeroizing`, wiped when it goes out of scope. The crate wipes its own
  intermediate buffers and the secret it owns on drop; copies made inside the
  `secp256k1` crate, by libsecp256k1, or by compiler moves are out of its reach.
  Nothing is locked against paging or core dumps. `PrivateKey` is not `Clone`,
  so the secret is copied only where you ask.
- Every type is `Send` and `Sync`, and the context is per thread, so the crate
  is safe to call from several threads at once.
- Malformed input never panics: every failure comes back as an `Error`.
  libsecp256k1's illegal-argument callback, which the secp256k1 crate turns into
  a panic, cannot be reached through this API, whose types rule out the
  arguments that would trigger it.
- Entropy comes from the operating system through
  [getrandom](https://crates.io/crates/getrandom). There is no user-supplied RNG
  and no fallback.

To report a vulnerability, see [SECURITY.md](SECURITY.md). Third-party
licences are listed in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).

### Installation

```toml
[dependencies]
starkbank-ecdsa = "0.1.0"
```

Rust 1.88 or later. libsecp256k1 is compiled from source as part of the build,
so a C compiler must be available; no system library is needed.

### Curves

secp256k1 only, which is the curve the Stark APIs use.

### Sample code

```rust
use starkbank_ecdsa::{Error, PrivateKey, ecdsa};

fn main() -> Result<(), Error> {
    let pem = "-----BEGIN EC PRIVATE KEY-----\n\
               MHQCAQEEIODvZuS34wFbt0X53+P5EnSj6tMjfVK01dD1dgDH02RzoAcGBSuBBAAK\n\
               oUQDQgAE/nvHu/SQQaos9TUljQsUuKI15Zr5SabPrbwtbfT/408rkVVzq8vAisbB\n\
               RmpeRREXj5aog/Mq8RrdYy75W9q/Ig==\n\
               -----END EC PRIVATE KEY-----\n";
    let message = br#"{"transfer":{"amount":100}}"#;

    let private_key = PrivateKey::from_pem(pem)?;
    let signature = ecdsa::sign(message, &private_key)?;

    // This is what the Digital-Signature request header carries.
    println!("Digital-Signature: {}", signature.to_base64(false)?);

    let public_key = private_key.public_key();
    println!("verifies: {}", ecdsa::verify(message, &signature, &public_key));
    Ok(())
}
```

Keys read and write PEM, DER and hex, and a public key also the 33-byte
compressed form. A signature reads and writes DER and base64. The
`Digital-Signature` header carries the bare DER: pass `false` for
`with_recovery_id`. The Stark API rejects a signature behind a recovery byte;
`true` prepends `27 + recovery id` for callers that need the recoverable form
for their own purposes.

Every fallible function returns `Result<_, Error>`, whose five variants are the
C library's error codes: `Entropy`, `Encoding`, `Range`, `KeyPair` and `Curve`.
`ecdsa::verify` returns a `bool` and never `true` for malformed input.

### OpenSSL

Keys and signatures interoperate with OpenSSL, and the test suite proves it
against a signature OpenSSL produced:

```bash
openssl ecparam -name secp256k1 -genkey -out privateKey.pem
openssl ec -in privateKey.pem -pubout -out publicKey.pem
openssl dgst -sha256 -sign privateKey.pem -out signatureDer.txt message.txt
```

Note that a private key file written this way begins with an `EC PARAMETERS`
block before the key itself, which this crate skips. OpenSSL does not
normalize s into the lower half of the range; such a signature verifies here,
and reading and writing it reproduces its bytes exactly.

Two byte-level differences from the Python sibling are deliberate and inert,
the same two the C library has: private key hex and DER here are always full
width (64 hex characters, a 32 byte OCTET STRING) where Python strips leading
zero bytes, and PEM output here starts at the `-----BEGIN` line where Python's
begins with a newline. Both libraries parse either form, so keys, signatures
and derived public keys agree; only the serialized bytes of a key differ, for
roughly one key in 256.

Against the C library, every input is accepted or refused alike, with three
differences that follow from Rust's types:

- The C library's argument, memory and internal errors have no counterpart. An
  empty signature, which C refuses as an argument error, is `Error::Encoding`
  here.
- A Rust string carries its length, so text after a NUL byte is read here,
  where a C string ends at the NUL. A NUL inside a hex or base64 value is
  refused.
- The C library keeps one libsecp256k1 context for the process; this crate uses
  the secp256k1 crate's context, one per thread.

### Run unit tests

```bash
cargo test
```

CI also runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
and `cargo doc --no-deps`.
