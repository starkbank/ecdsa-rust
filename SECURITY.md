# Security policy

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this
repository. Please do not open a public issue for anything that could affect a
key or a signature. Every report is acknowledged, and a confirmed issue is
fixed in the next release with credit to the reporter unless they prefer none.

## Scope

- Signing, verification, and key and signature encoding in this repository.
- Issues in libsecp256k1 itself belong upstream:
  https://github.com/bitcoin-core/secp256k1/security
- Issues in the secp256k1 Rust crate that bundles it belong upstream too:
  https://github.com/rust-bitcoin/rust-secp256k1/security

## Supported versions

Only the latest release receives security fixes.
