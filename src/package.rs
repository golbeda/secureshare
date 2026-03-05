//! package.rs — Hybrid-encrypted file bundle (.ssx / .privkey).
//!
//! ## Hybrid encryption scheme
//! ```
//! plaintext  ──AES-256-GCM──►  ciphertext + GCM-tag
//! AES-key    ──RSA-2048-OAEP──►  encrypted_aes_key
//! metadata + SHA-256(ciphertext)  ──RSA-PSS──►  signature
//! ```
//! All three outputs, plus the nonce and the RSA public key, are packed into
//! a single JSON file (`.ssx`).  The RSA private key goes into a separate
//! `.privkey` file that the sender keeps secret.
//!
//! ## Per-file key isolation
//! A brand-new RSA-2048 key pair is generated for every encryption.
//! Compromise of one file's private key reveals nothing about any other file.
//! This is the key-isolation property required for forward secrecy at rest.
//!
//! ## .ssx JSON layout
//! ```json
//! {
//!   "version": "1",
//!   "id":      "<uuid>",
//!   "metadata": { "original_name", "original_size", "encrypted_at", "sender_label" },
//!   "public_key_pem":    "-----BEGIN PUBLIC KEY-----\n...",
//!   "encrypted_aes_key": "<base64 RSA-OAEP>",
//!   "nonce":             "<base64 12 bytes>",
//!   "ciphertext":        "<base64 AES-GCM output>",
//!   "signature":         "<base64 RSA-PSS>"
//! }
//! ```

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{self, AesBundle, KeyPair};

// ── Data structures ───────────────────────────────────────────────────────────

/// Bundle metadata — informational fields included in the RSA-PSS signature.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Metadata {
    pub original_name: String,
    pub original_size: u64,
    pub encrypted_at:  String,
    pub sender_label:  String,
}

/// The shareable `.ssx` bundle (all fields are safe to transmit over any channel).
#[derive(Serialize, Deserialize)]
pub struct SsxBundle {
    pub version:           String,
    pub id:                String,
    pub metadata:          Metadata,
    /// SubjectPublicKeyInfo PEM — the per-file RSA public key.
    pub public_key_pem:    String,
    /// RSA-OAEP encrypted AES-256 key (base64).
    pub encrypted_aes_key: String,
    /// AES-GCM nonce (base64, 12 bytes).
    pub nonce:             String,
    /// AES-256-GCM ciphertext including GCM authentication tag (base64).
    pub ciphertext:        String,
    /// RSA-PSS-SHA-256 signature over `SHA-256(metadata_json || SHA-256(ciphertext))` (base64).
    pub signature:         String,
}

/// The secret `.privkey` file — keep this away from the bundle.
#[derive(Serialize, Deserialize)]
pub struct PrivkeyFile {
    pub bundle_id:       String,
    pub original_name:   String,
    pub private_key_pem: String,
}

/// Returned to the UI after a successful encryption.
pub struct EncryptResult {
    pub bundle_json:  String,
    pub privkey_json: String,
    pub bundle_id:    String,
    pub file_hash:    String,
    pub cipher_hash:  String,
    pub aes_key_hex:  String,
    pub pub_key_pem:  String,
    pub priv_key_pem: String,
}

/// Returned to the UI after a successful decryption.
pub struct DecryptResult {
    pub plaintext:     Vec<u8>,
    pub original_name: String,
    pub file_hash:     String,
    pub verified:      bool,
    pub sender_label:  String,
    pub encrypted_at:  String,
}

// ── Encrypt ───────────────────────────────────────────────────────────────────

/// Encrypt `plaintext` using hybrid encryption and return a bundle + privkey pair.
///
/// Steps:
/// 1. Generate a fresh RSA-2048 key pair (per-file key isolation)
/// 2. Encrypt the file with AES-256-GCM (random key + nonce)
/// 3. Wrap the AES key with RSA-2048-OAEP using the per-file public key
/// 4. Sign `SHA-256(metadata || SHA-256(ciphertext))` with RSA-PSS
/// 5. Pack everything into `.ssx` JSON
/// 6. Return the private key separately as `.privkey` JSON
pub fn encrypt_file(
    plaintext:     &[u8],
    original_name: &str,
    sender_label:  &str,
) -> Result<EncryptResult> {
    // Step 1 — per-file key pair
    let keypair  = KeyPair::generate().context("Per-file key generation")?;
    let pub_pem  = keypair.public_pem()?;
    let priv_pem = keypair.private_pem()?;

    // Step 2 — AES-256-GCM encrypt
    let aes       = crypto::aes_encrypt(plaintext).context("AES-256-GCM encrypt")?;

    // Step 3 — RSA-OAEP wrap the AES key
    let wrapped   = crypto::rsa_wrap_key(&keypair.public_key, &aes.key)
        .context("RSA-OAEP key wrap")?;

    // Step 4 — RSA-PSS sign metadata + ciphertext hash
    let bundle_id = Uuid::new_v4().to_string();
    let meta = Metadata {
        original_name: original_name.to_string(),
        original_size: plaintext.len() as u64,
        encrypted_at:  Utc::now().to_rfc3339(),
        sender_label:  sender_label.to_string(),
    };
    let meta_json = serde_json::to_vec(&meta)?;
    let payload   = crypto::build_signed_payload(&meta_json, &aes.ciphertext);
    let sig       = crypto::rsa_sign(&keypair.private_key, &payload)
        .context("RSA-PSS sign")?;

    // Step 5 — pack bundle
    let bundle = SsxBundle {
        version:           "1".into(),
        id:                bundle_id.clone(),
        metadata:          meta,
        public_key_pem:    pub_pem.clone(),
        encrypted_aes_key: B64.encode(&wrapped),
        nonce:             B64.encode(aes.nonce),
        ciphertext:        B64.encode(&aes.ciphertext),
        signature:         B64.encode(&sig),
    };
    let bundle_json = serde_json::to_string_pretty(&bundle)?;

    // Step 6 — private key file
    let privkey_json = serde_json::to_string_pretty(&PrivkeyFile {
        bundle_id:       bundle_id.clone(),
        original_name:   original_name.to_string(),
        private_key_pem: priv_pem.clone(),
    })?;

    Ok(EncryptResult {
        bundle_json,
        privkey_json,
        bundle_id,
        file_hash:    crypto::sha256_hex(plaintext),
        cipher_hash:  crypto::sha256_hex(&aes.ciphertext),
        aes_key_hex:  hex::encode(aes.key),
        pub_key_pem:  pub_pem,
        priv_key_pem: priv_pem,
    })
}

// ── Decrypt ───────────────────────────────────────────────────────────────────

/// Decrypt a `.ssx` bundle using the matching `.privkey` file.
///
/// Steps:
/// 1. Parse both JSON files
/// 2. Verify bundle IDs match
/// 3. Verify RSA-PSS signature (abort if tampered)
/// 4. Unwrap AES key with RSA-OAEP private key
/// 5. Decrypt with AES-256-GCM (fails if ciphertext tampered)
pub fn decrypt_file(bundle_json: &str, privkey_json: &str) -> Result<DecryptResult> {
    let bundle: SsxBundle    = serde_json::from_str(bundle_json).context("Parse .ssx")?;
    let privkey: PrivkeyFile = serde_json::from_str(privkey_json).context("Parse .privkey")?;

    // Step 2 — ID sanity check
    if bundle.id != privkey.bundle_id {
        anyhow::bail!(
            "Bundle ID mismatch — .ssx has '{}' but .privkey has '{}'",
            bundle.id, privkey.bundle_id
        );
    }

    // Decode base64 fields
    let ciphertext  = B64.decode(&bundle.ciphertext).context("Ciphertext decode")?;
    let nonce_bytes = B64.decode(&bundle.nonce).context("Nonce decode")?;
    let wrapped_key = B64.decode(&bundle.encrypted_aes_key).context("Wrapped key decode")?;
    let sig_bytes   = B64.decode(&bundle.signature).context("Signature decode")?;
    let pub_key     = crypto::public_key_from_pem(&bundle.public_key_pem)?;

    // Step 3 — RSA-PSS signature verification
    let meta_json = serde_json::to_vec(&bundle.metadata)?;
    let payload   = crypto::build_signed_payload(&meta_json, &ciphertext);
    let verified  = crypto::rsa_verify(&pub_key, &payload, &sig_bytes).is_ok();
    if !verified {
        anyhow::bail!(
            "RSA-PSS signature verification FAILED — bundle metadata or ciphertext \
             has been tampered with.  Decryption aborted."
        );
    }

    // Step 4 — RSA-OAEP unwrap
    let priv_key      = crypto::private_key_from_pem(&privkey.private_key_pem)?;
    let aes_key_bytes = crypto::rsa_unwrap_key(&priv_key, &wrapped_key)?;

    let mut aes_key = [0u8; 32];
    if aes_key_bytes.len() != 32 {
        anyhow::bail!("Unwrapped AES key has unexpected length: {}", aes_key_bytes.len());
    }
    aes_key.copy_from_slice(&aes_key_bytes);

    let mut nonce = [0u8; 12];
    if nonce_bytes.len() != 12 {
        anyhow::bail!("Nonce has unexpected length: {}", nonce_bytes.len());
    }
    nonce.copy_from_slice(&nonce_bytes);

    // Step 5 — AES-256-GCM decrypt
    let plaintext = crypto::aes_decrypt(&AesBundle { key: aes_key, nonce, ciphertext })?;

    Ok(DecryptResult {
        file_hash:     crypto::sha256_hex(&plaintext),
        original_name: bundle.metadata.original_name.clone(),
        verified,
        sender_label:  bundle.metadata.sender_label.clone(),
        encrypted_at:  bundle.metadata.encrypted_at.clone(),
        plaintext,
    })
}
