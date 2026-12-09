## A lightweight ECDSA implementation in Rust

### Overview

This is a Rust implementation of the elliptic curve digital signature algorithm
over secp256k1, prime256v1 (NIST P-256) and secp384r1 (NIST P-384), used to
authenticate requests to the Stark Bank and Stark Infra APIs. It is the Rust member of the same family as our C, Python, Node, PHP,
Java, Ruby, Elixir, .NET, Go and Clojure libraries. It ports the C library rule
for rule, and it is tested against the same fixtures they are.

### Security

The curve arithmetic is not ours. On secp256k1, signing and verification
delegate to [libsecp256k1](https://github.com/bitcoin-core/secp256k1), the library Bitcoin
Core has run in production since 2015: constant-time by design in every
operation that touches a secret, and among the most widely deployed and
reviewed elliptic-curve code in existence. The
[secp256k1](https://crates.io/crates/secp256k1) crate compiles it from the C
sources it bundles. Writing 256 bit modular arithmetic by hand is the single
most dangerous thing a library like this can do, and we do not do it. This
crate itself forbids `unsafe` code.

On prime256v1 and secp384r1, signing and verification delegate to RustCrypto's
[p256](https://crates.io/crates/p256) and [p384](https://crates.io/crates/p384)
crates, through the [ecdsa](https://crates.io/crates/ecdsa) crate's low-level
signer and verifier: pure Rust, with no system library. Their arithmetic is
designed to be constant time, as the crates describe it, but has not been
assessed at the assembly level, and p256, p384 and ecdsa have not been
independently audited. That is a weaker footing than libsecp256k1's, and it is
the reason secp256k1 stays on libsecp256k1.

The libsecp256k1 context is the secp256k1 crate's own: one per thread, so
concurrent calls share no state and there is nothing to initialize. When a
secp256k1 key is generated or loaded, before its public key is derived, and
again before every signature, 32 fresh bytes from the operating system's random
number generator re-randomize that context, so every scalar multiplication that
touches the key is blinded, the first on a thread included. Only secp256k1 has
such a context: p256 and p384 keep none, so loading a prime256v1 or secp384r1
key draws nothing.

Nonces follow hedged RFC 6979 on every curve: derived deterministically from
the key and the message, with 32 more fresh bytes mixed into the derivation as
section 3.6 allows, as libsecp256k1's nonce data on secp256k1 and as the
additional data of the ecdsa crate's RFC 6979 signer on the other two. A
repeated message therefore does not repeat the signature, while a failing system
RNG still cannot produce a repeated nonce. If the system RNG is unavailable,
generating a key, loading a secp256k1 one from PEM, DER or hex (the blinding
draw) and signing all fail with `Error::Entropy` rather than falling back to
something weaker. Signatures come out with s in the lower half of the order on
every curve.

SHA-256 and SHA-384 come from the RustCrypto
[sha2](https://crates.io/crates/sha2) crate and are checked here against FIPS
180-4 example digests. Base64 is implemented here, from the C library's
decoder, and checked against the RFC 4648 section 10 vectors. Both are checked
end to end against signatures OpenSSL produced on each curve, and the
prime256v1 and secp384r1 signers against the RFC 6979 A.2.5 and A.2.6
vectors.

Key files are read by a parser that accepts exactly the two shapes Stark key
files use, a SEC1 `EC PRIVATE KEY` and a SubjectPublicKeyInfo `PUBLIC KEY`. It
takes the curve from the OID, requires the OID and the public point to be
present, checks the point against the secret, and rejects trailing bytes,
non-minimal lengths and any base64 spelling other than the canonical one
(whitespace aside, which a PEM body carries between its lines). Signature
integers that no curve accepts, negative or wider than 48 bytes, are refused
when read, and verify refuses an r or s that is zero or not below the key's
order. A key issued for any curve other than the three fails with
`Error::Curve`, a corrupted pair with `Error::KeyPair`.

#### Limitations

- Secrets live in ordinary memory. A `PrivateKey` wipes its secret when it is
  dropped, and `to_pem`, `to_der` and `to_hex` return it as
  `zeroize::Zeroizing`, wiped when it goes out of scope. The crate wipes its own
  intermediate buffers, its copies of the secret scalar and the secret it owns
  on drop. Copies made inside the `secp256k1` crate, by libsecp256k1, or by
  compiler moves are out of its reach, and so, on prime256v1 and secp384r1, are
  the ecdsa crate signer's own: the encoded secret it hands to RFC 6979, the
  nonce k and its inverse, and the HMAC-DRBG state that derives k. Nothing is
  locked against paging or core dumps. `PrivateKey` is not `Clone`, so the
  secret is copied only where you ask.
- Every type is `Send` and `Sync`, and the only context, secp256k1's, is per
  thread, so the crate is safe to call from several threads at once.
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
so a C compiler must be available; p256 and p384 are pure Rust. No system
library is needed.

### Curves

| Curve | Also known as | Default hash | Engine |
|---|---|---|---|
| secp256k1 | | SHA-256 | libsecp256k1 |
| prime256v1 | NIST P-256 | SHA-256 | RustCrypto p256 |
| secp384r1 | NIST P-384 | SHA-384 | RustCrypto p384 |

secp256k1 is the curve the Stark APIs use today, and every constructor without
`_on_curve` means it, so new keys are still secp256k1. `from_hex` and
`from_compressed` without a curve read a secp256k1 key and never infer
prime256v1 from a 32-byte value. The PEM and DER readers take the curve from the
key's OID; `PrivateKey::new_on_curve` and `from_hex_on_curve`, and the public
key's `from_hex_on_curve` and `from_compressed_on_curve`, take a `Curve`.
`ecdsa::sign` and `ecdsa::verify` hash with the key's default, as the other
Stark libraries do when no hash is given. Only secp256k1 signatures carry a
recovery id.

### Sample code

```rust
use std::error::Error;
use std::fs;

use starkbank_ecdsa::{PrivateKey, ecdsa};

fn main() -> Result<(), Box<dyn Error>> {
    // The contents of your private key file, for example one made with
    // `openssl ecparam -name secp256k1 -genkey -out privateKey.pem`.
    let pem = fs::read_to_string("privateKey.pem")?;
    let message = br#"{"transfer":{"amount":100}}"#;

    let private_key = PrivateKey::from_pem(&pem)?;
    let signature = ecdsa::sign(message, &private_key)?;

    // This is what the Digital-Signature request header carries.
    println!("Digital-Signature: {}", signature.to_base64(false)?);

    let public_key = private_key.public_key();
    println!("verifies: {}", ecdsa::verify(message, &signature, &public_key));
    Ok(())
}
```

A secp384r1 key is made with `PrivateKey::new_on_curve(Curve::Secp384r1)`, or
read from a file OpenSSL wrote with `-name secp384r1`; the rest of the sample is
the same.

Keys read and write PEM, DER and hex, and a public key also the compressed form,
33 bytes or 49 on secp384r1. A signature reads and writes DER and base64. The
`Digital-Signature` header carries the bare DER: pass `false` for
`with_recovery_id`. The Stark API rejects a signature behind a recovery byte;
`true` prepends `27 + recovery id` for callers that need the recoverable form
for their own purposes.

Every fallible function returns `Result<_, Error>`, whose five variants are the
C library's error codes: `Entropy`, `Encoding`, `Range`, `KeyPair` and `Curve`.
`ecdsa::verify` returns a `bool` and never `true` for malformed input.

### OpenSSL

Keys and signatures interoperate with OpenSSL, and the test suite proves it
against signatures OpenSSL produced on each curve:

```bash
openssl ecparam -name secp256k1 -genkey -out privateKey.pem
openssl ec -in privateKey.pem -pubout -out publicKey.pem
openssl dgst -sha256 -sign privateKey.pem -out signatureDer.txt message.txt
```

On secp384r1, sign with `-sha384`, the hash this crate uses for that curve.

Note that a private key file written this way begins with an `EC PARAMETERS`
block before the key itself, which this crate skips. OpenSSL does not
normalize s into the lower half of the range; such a signature verifies here,
and reading and writing it reproduces its bytes exactly.

Two byte-level differences from the Python sibling are deliberate and inert,
the same two the C library has: private key hex and DER here are always full
width (64 hex characters and a 32 byte OCTET STRING, or 96 and 48 on
secp384r1) where Python strips leading zero bytes, and PEM output here starts at the `-----BEGIN` line where Python's
begins with a newline. Both libraries parse either form, so keys, signatures
and derived public keys agree; only the serialized bytes of a key differ, for
roughly one key in 256.

Against the C library, every input is accepted or refused alike, with these
differences, the first three of which follow from Rust's types:

- The C library's argument, memory and internal errors have no counterpart. An
  empty signature, which C refuses as an argument error, is `Error::Encoding`
  here.
- A Rust string carries its length, so text after a NUL byte is read here,
  where a C string ends at the NUL. A NUL inside a hex or base64 value is
  refused.
- The C library keeps one libsecp256k1 context for the process; this crate uses
  the secp256k1 crate's context, one per thread.
- A signature whose r or s is zero parses here and never verifies, where the C
  library refuses it when reading it; and an integer behind a redundant 0x00 or
  0xff byte is `Error::Encoding` here, as libsecp256k1 reports it, where the C
  library reports a range error.
- On prime256v1 and secp384r1 the C library takes OpenSSL's nonce, hedged with
  64 fresh bytes; this crate takes hedged RFC 6979. Signatures from either
  verify in the other.

### Run unit tests

```bash
cargo test
```

CI also runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
and `cargo doc --no-deps`.
