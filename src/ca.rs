//! ca.rs — Certificate Authority (CA)
//!
//! The CA is the trust anchor of the entire system.  It holds a long-lived
//! RSA-2048 key pair and uses it to sign certificates that bind a username
//! to a public key.  Every authentication event, document signature, and
//! encrypted file bundle is ultimately validated against this CA.
//!
//! ## Certificate JSON structure
//! ```json
//! {
//!   "serial":       "<uuid-v4>",
//!   "subject":      "alice",
//!   "public_key":   "-----BEGIN PUBLIC KEY-----\n...",
//!   "issued_at":    "2025-01-01T00:00:00+00:00",
//!   "expires_at":   "2026-01-01T00:00:00+00:00",
//!   "ca_signature": "<base64-RSA-PSS>"
//! }
//! ```
//!
//! **TBS bytes** (what the CA actually signs):
//! `"serial|subject|public_key|issued_at|expires_at"`
//!
//! ## MITM defence
//! Any attacker that intercepts a bundle and substitutes their own public key
//! cannot forge a valid CA signature for the new key.  The recipient always
//! validates the certificate before trusting the embedded public key.
//!
//! ## Key revocation
//! The `UserStore` holds a `revoked` flag per user.  `Ca::validate_certificate`
//! is intentionally kept pure (signature + expiry only); revocation is enforced
//! at the call-site in `UserStore::authenticate` so the CA remains stateless.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{self, KeyPair};

/// Certificates are valid for one year from issuance.
const CERT_VALIDITY_DAYS: i64 = 365;

// ── Certificate ───────────────────────────────────────────────────────────────

/// A CA-issued certificate binding a `subject` (username) to a `public_key`.
///
/// Modelled after X.509 but represented as compact JSON for simplicity.
/// The `ca_signature` field is an RSA-PSS-SHA-256 signature over the
/// TBS bytes (all other fields pipe-concatenated).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Certificate {
    /// Globally unique identifier (UUIDv4).
    pub serial:       String,
    /// Username this certificate belongs to.
    pub subject:      String,
    /// PKCS#8 PEM of the user's public key.
    pub public_key:   String,
    /// RFC 3339 timestamp when the certificate was issued.
    pub issued_at:    String,
    /// RFC 3339 timestamp when the certificate expires.
    pub expires_at:   String,
    /// Base64-encoded RSA-PSS signature from the CA over the TBS bytes.
    pub ca_signature: String,
}

impl Certificate {
    /// Bytes the CA signs: `"serial|subject|public_key|issued_at|expires_at"`.
    pub fn tbs_bytes(&self) -> Vec<u8> {
        format!("{}|{}|{}|{}|{}",
            self.serial, self.subject, self.public_key,
            self.issued_at, self.expires_at)
            .into_bytes()
    }

    /// Returns `true` if the certificate's `expires_at` is in the past.
    pub fn is_expired(&self) -> bool {
        chrono::DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|t| Utc::now() > t)
            .unwrap_or(true)
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("Certificate → JSON")
    }

    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).context("JSON → Certificate")
    }
}

// ── CA persistence ────────────────────────────────────────────────────────────

/// Serialisable snapshot of the CA key pair (save to disk for persistence).
#[derive(Serialize, Deserialize)]
pub struct CaStore {
    pub private_key_pem: String,
    pub public_key_pem:  String,
}

// ── Certificate Authority ─────────────────────────────────────────────────────

/// The Certificate Authority.  Keeps its private key in memory only.
pub struct Ca {
    /// PEM of the CA public key — safe to share with verifiers.
    pub public_key_pem: String,
    keypair: KeyPair,
}

impl Ca {
    // ── Construction ──────────────────────────────────────────────────────────

    /// Bootstrap a brand-new CA with a freshly generated RSA-2048 key pair.
    pub fn new() -> Result<Self> {
        let keypair        = KeyPair::generate().context("CA key generation")?;
        let public_key_pem = keypair.public_pem()?;
        Ok(Self { keypair, public_key_pem })
    }

    /// Serialise CA keys for persistence (e.g. save to `ca.json`).
    pub fn to_store(&self) -> Result<CaStore> {
        Ok(CaStore {
            private_key_pem: self.keypair.private_pem()?,
            public_key_pem:  self.keypair.public_pem()?,
        })
    }

    /// Restore a CA from a previously saved `CaStore`.
    pub fn from_store(store: &CaStore) -> Result<Self> {
        let private_key = crypto::private_key_from_pem(&store.private_key_pem)?;
        let public_key  = crypto::public_key_from_pem(&store.public_key_pem)?;
        Ok(Self {
            keypair:        KeyPair { private_key, public_key },
            public_key_pem: store.public_key_pem.clone(),
        })
    }

    // ── Certificate issuance ──────────────────────────────────────────────────

    /// Issue a certificate binding `username` to `user_public_key_pem`.
    ///
    /// The CA signs the TBS bytes with RSA-PSS-SHA-256 and embeds the
    /// signature as `ca_signature`.  The certificate is valid for
    /// `CERT_VALIDITY_DAYS` days from now.
    pub fn issue_certificate(
        &self,
        username:           &str,
        user_public_key_pem: &str,
    ) -> Result<Certificate> {
        let now     = Utc::now();
        let expires = now + Duration::days(CERT_VALIDITY_DAYS);

        // Build unsigned certificate first so we can hash TBS bytes
        let mut cert = Certificate {
            serial:       Uuid::new_v4().to_string(),
            subject:      username.to_string(),
            public_key:   user_public_key_pem.to_string(),
            issued_at:    now.to_rfc3339(),
            expires_at:   expires.to_rfc3339(),
            ca_signature: String::new(),  // filled below
        };

        let sig = crypto::rsa_sign(&self.keypair.private_key, &cert.tbs_bytes())
            .context("CA signing failed")?;
        cert.ca_signature = B64.encode(&sig);
        Ok(cert)
    }

    // ── Certificate validation ────────────────────────────────────────────────

    /// Verify the CA signature and expiry of a certificate.
    ///
    /// Does **not** check revocation — that is the caller's responsibility
    /// (see `UserStore::authenticate`).
    pub fn validate_certificate(&self, cert: &Certificate) -> Result<()> {
        if cert.is_expired() {
            bail!("Certificate for '{}' has expired (expired: {})",
                cert.subject, cert.expires_at);
        }
        let sig = B64.decode(&cert.ca_signature)
            .context("Base64-decode CA signature")?;
        crypto::rsa_verify(&self.keypair.public_key, &cert.tbs_bytes(), &sig)
            .with_context(|| format!(
                "CA signature invalid — certificate for '{}' may have been forged",
                cert.subject
            ))
    }

    /// Like `validate_certificate` but also checks that `cert.subject == expected`.
    ///
    /// Call this during authentication to prevent a valid certificate for user B
    /// being accepted as proof of identity for user A.
    pub fn validate_for_user(&self, cert: &Certificate, expected: &str) -> Result<()> {
        self.validate_certificate(cert)?;
        if cert.subject != expected {
            bail!(
                "Certificate subject '{}' does not match the expected user '{}' \
                 — possible certificate substitution attack",
                cert.subject, expected
            );
        }
        Ok(())
    }
}
