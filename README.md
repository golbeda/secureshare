# ⬡ SecureShare

**PKI-based secure document signing and file encryption — no server, no database.**

Built in Rust with `egui` (GUI), `rsa` (RSA-2048), `aes-gcm` (AES-256-GCM),
and `pbkdf2` (password-protected keystores).

[![CI](https://github.com/your-org/secureshare/actions/workflows/ci.yml/badge.svg)](https://github.com/your-org/secureshare/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## Features

| Feature | Detail |
|---|---|
| **User registration** | RSA-2048 key pair + CA-signed certificate |
| **User authentication** | PBKDF2-protected keystore + certificate validation |
| **Certificate Authority** | In-process CA issues and validates X.509-style certificates |
| **Certificate revocation** | Per-account `revoked` flag enforced at auth time |
| **Document signing** | RSA-PSS-SHA-256, certificate embedded in `.ssd` envelope |
| **Document verification** | CA cert validation + subject check + hash check + PSS verify |
| **File encryption** | Hybrid: AES-256-GCM + RSA-OAEP key wrapping + RSA-PSS signature |
| **MITM defence** | All keys are CA-certified; forged keys are rejected |
| **Secure keystore** | PBKDF2-HMAC-SHA-256 (100 000 iterations) + AES-256-GCM |

---

## Cryptographic Algorithms

```
AES-256-GCM           Authenticated symmetric file encryption
RSA-2048 OAEP         AES key wrapping (hybrid encryption)
RSA-2048 PSS          Digital signatures (SHA-256)
PBKDF2-HMAC-SHA-256   Password → AES key derivation (100 000 rounds)
SHA-256               Hashing, payload construction, fingerprints
```

---

## Use Cases

### Use Case 1 — Legal Document Signing

**Problem:** Law firms need to share contracts with clients and prove in court that a
document has not been altered since signing, and that it was signed by an authorised party.

**How SecureShare solves it:**
- Each lawyer registers and receives a CA certificate binding their identity to their RSA key
- Documents are signed with RSA-PSS; the signature covers the document hash, the signer's
  name, and a timestamp
- Any modification to the document invalidates the GCM authentication tag and the PSS signature
- The embedded CA certificate proves the signer's identity was verified at registration time
- Certificate revocation prevents a dismissed employee from signing documents after leaving

---

### Use Case 2 — Healthcare Patient Record Distribution

**Problem:** Hospitals must share patient records between departments and external
specialists while ensuring that records are not intercepted (confidentiality),
not altered in transit (integrity), and only accessible by the intended recipient.

**How SecureShare solves it:**
- Records are encrypted with AES-256-GCM (authenticated encryption); any byte-flip
  is detected by the GCM authentication tag
- The AES key is wrapped with the recipient's RSA public key (OAEP); only the holder
  of the matching private key can unwrap it
- The sender's RSA-PSS signature on the bundle confirms the record was not altered
  after the sender released it
- PBKDF2-protected keystores mean that a stolen laptop does not expose patient data
  unless the attacker also knows the doctor's password

---

### Use Case 3 — Secure Corporate File Sharing

**Problem:** A company's remote teams need to share sensitive internal files (financial
reports, source code, IP documents) over untrusted channels such as email or cloud storage
without exposing the contents to the storage provider or a network eavesdropper.

**How SecureShare solves it:**
- The `.ssx` bundle can be uploaded to any cloud storage or sent via any channel;
  the AES-256-GCM ciphertext is unreadable without the `.privkey` file
- Per-file key isolation: each encrypted file has its own RSA key pair; compromise
  of one file's key reveals nothing about any other file
- The RSA-PSS signature in every bundle detects tampering before decryption;
  a malicious storage provider cannot silently alter files
- The two-channel model (`.ssx` over cloud, `.privkey` via secure out-of-band channel)
  provides defence in depth analogous to a password-protected PGP key

---

## Getting Started

### Prerequisites

- Rust 1.75+ (`rustup update stable`)
- On Linux: `sudo apt-get install libgtk-3-dev`

### Run

```bash
git clone https://github.com/your-org/secureshare
cd secureshare
cargo run
```

### Build release binary

```bash
cargo build --release
./target/release/secureshare
```

### Run all tests

```bash
cargo test --all -- --nocapture
```

---

## Project Structure

```
src/
├── crypto.rs      Low-level primitives (AES-GCM, RSA, PBKDF2, SHA-256)
├── ca.rs          Certificate Authority — key issuance and validation
├── user.rs        Registration, authentication, PBKDF2 keystore
├── signing.rs     Document signing and verification
├── package.rs     Hybrid-encrypted file bundles (.ssx / .privkey)
├── ui.rs          egui GUI application
├── lib.rs         Public library interface
└── main.rs        Binary entry point

tests/
├── crypto_tests.rs        38 unit tests for all crypto primitives
├── package_tests.rs       31 integration tests for file encryption
└── auth_signing_tests.rs  48 integration tests for auth, signing, multi-user
```

---

## How the Cryptography Works

### Password-Protected Keystore

```
password  ──PBKDF2-HMAC-SHA256──►  256-bit AES key
                (100 000 rounds,
                 fresh 128-bit salt)
AES key + private key PEM  ──AES-256-GCM──►  encrypted blob
Storage: base64( salt[16] || nonce[12] || gcm_ciphertext )
```

This is equivalent in intent to a PKCS#12 (PFX) container.

### Hybrid File Encryption

```
Encrypt:
  plaintext  ──AES-256-GCM──►  ciphertext
  AES-key    ──RSA-OAEP──►     encrypted_aes_key
  SHA-256(metadata || SHA-256(ciphertext))  ──RSA-PSS──►  signature
  → pack into .ssx (JSON, shareable)
  → save private key to .privkey (keep secret)

Decrypt:
  verify RSA-PSS signature (abort if tampered)
  decrypt AES-key with RSA-OAEP
  decrypt ciphertext with AES-256-GCM
```

### Document Signing

```
Sign:
  payload = SHA-256( tbs_bytes || SHA-256(content) )
  signature = RSA-PSS-SHA256( private_key, payload )
  embed certificate in .ssd envelope

Verify:
  1. CA validates certificate (RSA-PSS + expiry)
  2. cert.subject == doc.signer
  3. SHA-256(content) == doc.document_hash
  4. RSA-PSS verify signature
```

---

## Contributing

Contributions are welcome.  Please follow the guidelines below.

### Extension Points

| Feature | Where to start |
|---|---|
| Add Argon2 KDF support | `crypto.rs` — add `argon2_derive_key()` alongside `pbkdf2_derive_key()` |
| ECDSA signatures | `crypto.rs` — add P-256 signing using `p256` crate |
| Forward secrecy (ECDH) | New `session.rs` module — ephemeral DH per encryption session |
| Certificate Revocation List (CRL) | `ca.rs` — add `revoked_serials: Vec<String>` to `Ca` |
| Persistent user store | `user.rs` — `UserStore::save_to_file()` / `load_from_file()` |
| REST API | New `api.rs` — expose signing/verification over HTTP |

### Guidelines

1. Every public function must have a doc comment (`///`)
2. New modules must have a module-level doc comment (`//!`)
3. Add unit tests for every new cryptographic function
4. Run `cargo fmt`, `cargo clippy -- -D warnings`, and `cargo test --all` before opening a PR
5. Update this README with any new use cases or architecture changes

### Running the Test Suite

```bash
# All tests
cargo test --all -- --nocapture

# Only crypto primitives
cargo test --test crypto_tests

# Only file encryption / decryption
cargo test --test package_tests

# Only auth, signing, multi-user
cargo test --test auth_signing_tests
```

### CI/CD

GitHub Actions runs on every push and pull request:

| Stage | Description |
|---|---|
| **Lint** | `cargo fmt --check` + `cargo clippy -D warnings` |
| **Test** | `cargo test --all` on Ubuntu, Windows, macOS |
| **Audit** | `cargo audit` against RustSec advisory database |
| **Coverage** | `cargo tarpaulin` — uploaded to Codecov |
| **Release** | Cross-compile binaries on `v*` tags for 4 platforms |

---

## Security Notes

- **Key storage:** Private keys are never written to disk in plaintext.
  They are AES-256-GCM encrypted under a PBKDF2-derived key.
- **Key isolation:** Every encrypted file gets its own RSA key pair.
  One compromised file does not compromise others.
- **MITM defence:** The CA certificate binds every public key to an identity.
  Substituting a different public key requires forging an RSA-2048 CA signature.
- **Tamper detection:** AES-GCM auth tags and RSA-PSS signatures independently
  cover every piece of sensitive data.  Both must be valid for decryption to proceed.

---

## License

MIT — see [LICENSE](LICENSE).
