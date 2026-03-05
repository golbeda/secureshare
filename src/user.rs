//! user.rs — User registration, authentication, and password-protected keystore.
//!
//! ## Design
//! Each user account stores:
//! - A username (unique, immutable after registration)
//! - A CA-issued certificate binding the username to the user's public key
//! - The private key encrypted with the user's password (password-protected keystore)
//! - A `revoked` flag for certificate revocation
//!
//! ## Password-protected keystore (PKCS#12 equivalent)
//! The private key is encrypted using:
//! 1. **PBKDF2-HMAC-SHA-256** (100 000 iterations) to derive a 256-bit AES key from the password + salt
//! 2. **AES-256-GCM** to encrypt the PKCS#8 PEM private key bytes
//! 3. Storage format: `base64( salt[16] || nonce[12] || ciphertext )`
//!
//! This is equivalent in security intent to PKCS#12 / PFX containers,
//! which also use a password-derived key to protect the private key.
//!
//! ## Authentication flow
//! 1. Look up the `UserRecord` by username
//! 2. Check the `revoked` flag — bail if true (certificate revocation)
//! 3. Decrypt the private key with the supplied password — fails on wrong password
//! 4. Parse and validate the CA certificate — fails if forged or expired
//! 5. Return an `AuthenticatedUser` session token
//!
//! ## Forward secrecy note
//! Per-file RSA key pairs (in `package.rs`) provide key isolation: compromise
//! of one file's key does not expose any other file.  True Diffie-Hellman forward
//! secrecy is an extension point documented in CONTRIBUTING.md.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::ca::{Ca, Certificate};
use crate::crypto::{self, AES_KEY_LEN, NONCE_LEN, SALT_LEN, KeyPair};

// ── Persistent user record ────────────────────────────────────────────────────

/// All data stored on disk for one user.
///
/// The `encrypted_privkey` field is the password-protected keystore.
/// Format: `base64( PBKDF2-salt[16] || AES-GCM-nonce[12] || ciphertext )`
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct UserRecord {
    /// Unique username — set at registration, never changed.
    pub username:          String,
    /// PKCS#8 PEM of the user's RSA-2048 public key (safe to store in plaintext).
    pub public_key_pem:    String,
    /// JSON-serialised `Certificate` issued by the CA.
    pub certificate_json:  String,
    /// AES-256-GCM encrypted PKCS#8 private key, key derived via PBKDF2.
    /// Layout: base64( salt[16] || nonce[12] || gcm_ciphertext )
    pub encrypted_privkey: String,
    /// RFC 3339 timestamp of when the user registered.
    pub registered_at:     String,
    /// When `true`, this account is revoked and cannot authenticate.
    pub revoked:           bool,
}

// ── Authenticated session ─────────────────────────────────────────────────────

/// In-memory proof that a user has authenticated successfully.
///
/// Holds the plaintext private key for the duration of the session only.
/// Never persisted to disk.
#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub username:        String,
    pub certificate:     Certificate,
    /// PKCS#8 PEM private key — kept in memory for signing/decryption.
    pub private_key_pem: String,
    pub public_key_pem:  String,
}

// ── User store ────────────────────────────────────────────────────────────────

/// In-memory collection of all registered users.
///
/// In a production deployment this would be backed by an encrypted file or
/// a database.  For demonstration purposes it is kept in memory and can be
/// serialised/deserialised as JSON.
pub struct UserStore {
    pub users: Vec<UserRecord>,
}

impl Default for UserStore {
    fn default() -> Self { Self::new() }
}

impl UserStore {
    pub fn new() -> Self { Self { users: Vec::new() } }

    /// Deserialise a user store from JSON (e.g. loaded from disk).
    pub fn load_from_json(json: &str) -> Result<Self> {
        let users: Vec<UserRecord> = serde_json::from_str(json)
            .context("User store JSON parse")?;
        Ok(Self { users })
    }

    /// Serialise the user store to JSON for persistence.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(&self.users).context("User store → JSON")
    }

    pub fn find(&self, username: &str) -> Option<&UserRecord> {
        self.users.iter().find(|u| u.username == username)
    }

    pub fn exists(&self, username: &str) -> bool {
        self.find(username).is_some()
    }

    // ── Register ──────────────────────────────────────────────────────────────

    /// Register a new user account.
    ///
    /// Steps:
    /// 1. Validate `username` (non-empty, not taken) and `password` (≥ 6 chars)
    /// 2. Generate RSA-2048 key pair via OS CSPRNG
    /// 3. Encrypt private key with PBKDF2-derived AES key (password-protected keystore)
    /// 4. Request CA-signed certificate
    /// 5. Store `UserRecord`
    /// 6. Return an `AuthenticatedUser` session token
    pub fn register(
        &mut self,
        username: &str,
        password: &str,
        ca:       &Ca,
    ) -> Result<AuthenticatedUser> {
        if username.trim().is_empty() {
            bail!("Username cannot be empty");
        }
        if password.len() < 6 {
            bail!("Password must be at least 6 characters");
        }
        if self.exists(username) {
            bail!("Username '{}' is already registered", username);
        }

        // Step 2 — key pair
        let keypair  = KeyPair::generate().context("Key pair generation")?;
        let pub_pem  = keypair.public_pem()?;
        let priv_pem = keypair.private_pem()?;

        // Step 3 — password-protected keystore
        let enc = encrypt_keystore(&priv_pem, password)?;

        // Step 4 — CA certificate
        let cert      = ca.issue_certificate(username, &pub_pem)?;
        let cert_json = cert.to_json()?;

        // Step 5 — persist
        self.users.push(UserRecord {
            username:          username.to_string(),
            public_key_pem:    pub_pem.clone(),
            certificate_json:  cert_json,
            encrypted_privkey: enc,
            registered_at:     chrono::Utc::now().to_rfc3339(),
            revoked:           false,
        });

        Ok(AuthenticatedUser {
            username:        username.to_string(),
            certificate:     cert,
            private_key_pem: priv_pem,
            public_key_pem:  pub_pem,
        })
    }

    // ── Authenticate ──────────────────────────────────────────────────────────

    /// Authenticate a user by username + password.
    ///
    /// Steps:
    /// 1. Find the `UserRecord` (fails with "not found" if username unknown)
    /// 2. Reject if account is revoked
    /// 3. Decrypt private key with PBKDF2 + AES-GCM (fails on wrong password)
    /// 4. Validate the CA certificate (fails if forged, expired, or subject mismatch)
    /// 5. Return `AuthenticatedUser` session token
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        ca:       &Ca,
    ) -> Result<AuthenticatedUser> {
        let record = self.find(username)
            .ok_or_else(|| anyhow::anyhow!("User '{}' not found", username))?;

        // Revocation check
        if record.revoked {
            bail!("Account '{}' has been revoked — authentication denied", username);
        }

        // Decrypt private key — this proves knowledge of the correct password
        let priv_pem = decrypt_keystore(&record.encrypted_privkey, password)
            .context("Authentication failed — incorrect password")?;

        // Validate certificate against the CA
        let cert = Certificate::from_json(&record.certificate_json)?;
        ca.validate_for_user(&cert, username)
            .context("Certificate validation failed during authentication")?;

        Ok(AuthenticatedUser {
            username:        username.to_string(),
            certificate:     cert,
            private_key_pem: priv_pem,
            public_key_pem:  record.public_key_pem.clone(),
        })
    }

    // ── Revocation ────────────────────────────────────────────────────────────

    /// Revoke a user account.
    ///
    /// After revocation the account cannot authenticate and any signed documents
    /// or bundles from this user should be treated as untrusted.
    pub fn revoke(&mut self, username: &str) -> Result<()> {
        self.users.iter_mut()
            .find(|u| u.username == username)
            .ok_or_else(|| anyhow::anyhow!("User '{}' not found", username))
            .map(|u| { u.revoked = true; })
    }
}

// ── Password-protected keystore (PBKDF2 + AES-256-GCM) ───────────────────────
//
// Storage format:  base64( salt[16] || nonce[12] || gcm_ciphertext )
//
// The GCM tag is included inside `gcm_ciphertext` (appended by aes-gcm crate).
// Any modification to the ciphertext will fail the GCM tag check, making the
// keystore tamper-evident.

/// Encrypt `priv_pem` into a password-protected keystore blob.
pub fn encrypt_keystore(priv_pem: &str, password: &str) -> Result<String> {
    // Fresh salt every time — prevents precomputed dictionary attacks
    let salt = crypto::random_salt();
    // Derive a 256-bit AES key from the password
    let key  = crypto::pbkdf2_derive_key(password, &salt);
    // Encrypt with AES-256-GCM
    let bundle = crypto::aes_encrypt_with_key(priv_pem.as_bytes(), &key)?;

    // Pack: salt || nonce || ciphertext
    let mut combined = Vec::with_capacity(SALT_LEN + NONCE_LEN + bundle.ciphertext.len());
    combined.extend_from_slice(&salt);
    combined.extend_from_slice(&bundle.nonce);
    combined.extend_from_slice(&bundle.ciphertext);
    Ok(B64.encode(&combined))
}

/// Decrypt a password-protected keystore blob back to a PEM private key.
pub fn decrypt_keystore(enc: &str, password: &str) -> Result<String> {
    let combined = B64.decode(enc).context("Base64 decode keystore")?;
    if combined.len() < SALT_LEN + NONCE_LEN + 1 {
        bail!("Keystore blob is too short — data may be corrupted");
    }

    let (salt, rest)         = combined.split_at(SALT_LEN);
    let (nonce_bytes, ct)    = rest.split_at(NONCE_LEN);

    // Re-derive the key from the stored salt — this is the only way to decrypt
    let key = crypto::pbkdf2_derive_key(password, salt);

    let mut key_arr   = [0u8; AES_KEY_LEN];
    let mut nonce_arr = [0u8; NONCE_LEN];
    key_arr.copy_from_slice(&key);
    nonce_arr.copy_from_slice(nonce_bytes);

    use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_arr));
    let plain  = cipher
        .decrypt(Nonce::from_slice(&nonce_arr), ct)
        .map_err(|_| anyhow::anyhow!("Wrong password — keystore decryption failed"))?;

    String::from_utf8(plain).context("Private key UTF-8 decode")
}
