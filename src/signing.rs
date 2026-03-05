//! signing.rs — Document signing and verification.
//!
//! ## Signed document envelope (.ssd file)
//! ```json
//! {
//!   "id":            "<uuid-v4>",
//!   "signer":        "alice",
//!   "document_name": "contract.pdf",
//!   "document_hash": "<sha256-hex>",
//!   "signed_at":     "<rfc3339>",
//!   "certificate":   { ...Certificate... },
//!   "signature":     "<base64-RSA-PSS>",
//!   "content_b64":   "<base64-document-bytes>"
//! }
//! ```
//!
//! ## What is signed
//! ```
//! payload = SHA-256( tbs_bytes || SHA-256(document_bytes) )
//! tbs_bytes = "id|signer|document_name|document_hash|signed_at"
//! ```
//! Binding the UUID `id` and `signed_at` timestamp into the payload
//! means that re-playing an old signed document produces a *different*
//! payload — the verifier can reject documents whose `signed_at` is
//! outside an acceptable window.
//!
//! ## Verification steps
//! 1. Validate the embedded CA certificate (signature + expiry)
//! 2. Assert `certificate.subject == signer` (prevents cert substitution)
//! 3. Decode content and recompute SHA-256 — detects payload tampering
//! 4. Verify RSA-PSS signature using the public key in the certificate
//!
//! ## MITM defence
//! The certificate is issued by the CA and RSA-PSS-signed.  An attacker
//! cannot substitute a different public key without invalidating the
//! CA signature on the certificate.

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ca::{Ca, Certificate};
use crate::crypto;
use crate::user::AuthenticatedUser;

// ── Signed Document ───────────────────────────────────────────────────────────

/// Self-contained signed document envelope saved as a `.ssd` file.
///
/// Everything a verifier needs is inside: the document content, the signer's
/// certificate (issued by the CA), and the RSA-PSS signature.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignedDocument {
    /// UUIDv4 — unique per signing event.  Included in the signed payload
    /// so that two signings of the same file produce different signatures.
    pub id:            String,
    /// Username of the signer.
    pub signer:        String,
    /// Original filename (informational; also included in the signed payload).
    pub document_name: String,
    /// SHA-256 hex digest of the plaintext document bytes.
    pub document_hash: String,
    /// RFC 3339 timestamp of when the document was signed.
    pub signed_at:     String,
    /// CA-issued certificate for the signer.
    pub certificate:   Certificate,
    /// Base64-encoded RSA-PSS-SHA-256 signature.
    pub signature:     String,
    /// Base64-encoded original document bytes (inline storage).
    pub content_b64:   String,
}

impl SignedDocument {
    /// Canonical TBS bytes: `"id|signer|document_name|document_hash|signed_at"`.
    ///
    /// These are combined with `SHA-256(content)` to form the full signed payload.
    pub fn tbs_bytes(&self) -> Vec<u8> {
        format!("{}|{}|{}|{}|{}",
            self.id, self.signer, self.document_name,
            self.document_hash, self.signed_at)
            .into_bytes()
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("SignedDocument → JSON")
    }

    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).context("JSON → SignedDocument")
    }
}

// ── Sign ──────────────────────────────────────────────────────────────────────

/// Sign `content` as `user` and return a `SignedDocument` envelope.
///
/// The envelope embeds the signer's CA certificate so that any recipient
/// can verify the signature without contacting the CA directly.
pub fn sign_document(
    content:       &[u8],
    document_name: &str,
    user:          &AuthenticatedUser,
) -> Result<SignedDocument> {
    let priv_key      = crypto::private_key_from_pem(&user.private_key_pem)?;
    let document_hash = crypto::sha256_hex(content);

    // Build the envelope (signature field is empty until we sign)
    let mut doc = SignedDocument {
        id:            Uuid::new_v4().to_string(),
        signer:        user.username.clone(),
        document_name: document_name.to_string(),
        document_hash: document_hash.clone(),
        signed_at:     chrono::Utc::now().to_rfc3339(),
        certificate:   user.certificate.clone(),
        signature:     String::new(),
        content_b64:   B64.encode(content),
    };

    // payload = SHA-256( tbs_bytes || SHA-256(content) )
    let payload   = crypto::build_signed_payload(&doc.tbs_bytes(), content);
    let sig_bytes = crypto::rsa_sign(&priv_key, &payload)?;
    doc.signature = B64.encode(&sig_bytes);

    Ok(doc)
}

// ── Verify ────────────────────────────────────────────────────────────────────

/// Structured result returned by `verify_document`.
pub struct VerifyResult {
    /// `true` if every check passed.
    pub valid:         bool,
    pub signer:        String,
    pub document_name: String,
    pub document_hash: String,
    pub signed_at:     String,
    pub cert_subject:  String,
    pub cert_serial:   String,
    /// Human-readable verdict message.
    pub message:       String,
}

/// Verify a `SignedDocument` against the CA.
///
/// Performs four independent checks in order:
/// 1. CA certificate validity (RSA-PSS signature + expiry)
/// 2. Certificate subject matches claimed signer
/// 3. Document hash matches embedded content (integrity)
/// 4. Document RSA-PSS signature matches payload (authenticity)
///
/// Returns a `VerifyResult` — `valid: false` with a descriptive message on any failure.
pub fn verify_document(doc: &SignedDocument, ca: &Ca) -> VerifyResult {
    // Helper closure to build a failed result
    let fail = |msg: String| VerifyResult {
        valid:         false,
        signer:        doc.signer.clone(),
        document_name: doc.document_name.clone(),
        document_hash: doc.document_hash.clone(),
        signed_at:     doc.signed_at.clone(),
        cert_subject:  doc.certificate.subject.clone(),
        cert_serial:   doc.certificate.serial.clone(),
        message:       msg,
    };

    // ── Step 1: Validate CA certificate ──────────────────────────────────────
    if let Err(e) = ca.validate_certificate(&doc.certificate) {
        return fail(format!("Certificate invalid: {e}"));
    }

    // ── Step 2: Certificate subject must match claimed signer ─────────────────
    // Prevents a valid certificate for user B being passed off as user A.
    if doc.certificate.subject != doc.signer {
        return fail(format!(
            "Certificate subject '{}' does not match claimed signer '{}' \
             — possible certificate substitution attack",
            doc.certificate.subject, doc.signer
        ));
    }

    // ── Step 3: Verify document hash (integrity) ──────────────────────────────
    let content = match B64.decode(&doc.content_b64) {
        Ok(c)  => c,
        Err(e) => return fail(format!("Content base64 decode failed: {e}")),
    };
    let actual_hash = crypto::sha256_hex(&content);
    if actual_hash != doc.document_hash {
        return fail(format!(
            "Document integrity check FAILED — content has been altered.\n\
             Expected hash: {}\n\
             Actual hash:   {}",
            doc.document_hash, actual_hash
        ));
    }

    // ── Step 4: Verify RSA-PSS signature (authenticity) ───────────────────────
    let pub_key = match crypto::public_key_from_pem(&doc.certificate.public_key) {
        Ok(k)  => k,
        Err(e) => return fail(format!("Public key parse failed: {e}")),
    };
    let sig_bytes = match B64.decode(&doc.signature) {
        Ok(s)  => s,
        Err(e) => return fail(format!("Signature base64 decode failed: {e}")),
    };
    let payload = crypto::build_signed_payload(&doc.tbs_bytes(), &content);
    if let Err(e) = crypto::rsa_verify(&pub_key, &payload, &sig_bytes) {
        return fail(format!(
            "RSA-PSS signature verification FAILED: {e}\n\
             The document may have been tampered with or signed by a different key."
        ));
    }

    VerifyResult {
        valid:         true,
        signer:        doc.signer.clone(),
        document_name: doc.document_name.clone(),
        document_hash: doc.document_hash.clone(),
        signed_at:     doc.signed_at.clone(),
        cert_subject:  doc.certificate.subject.clone(),
        cert_serial:   doc.certificate.serial.clone(),
        message:       "✅ Signature is VALID. \
                        Document is authentic, unmodified, and the signer's \
                        identity is confirmed by the CA.".to_string(),
    }
}
