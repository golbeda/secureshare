//! crypto.rs — Low-level cryptographic primitives.
//!
//! Every algorithm used in SecureShare is centralised here so the
//! rest of the codebase never touches raw cipher details.
//!
//! ## Algorithms
//! | Algorithm           | Role                                    |
//! |---------------------|-----------------------------------------|
//! | AES-256-GCM         | Authenticated symmetric encryption      |
//! | RSA-2048 OAEP       | Asymmetric AES-key wrapping (SHA-256)   |
//! | RSA-2048 PSS        | Digital signatures (SHA-256)            |
//! | PBKDF2-HMAC-SHA-256 | Password → AES key derivation (100 000 iterations) |
//! | SHA-256             | Hashing and payload construction        |

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{Context, Result};
use rand::RngCore;
use rsa::{
    oaep::Oaep,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    pss::{BlindedSigningKey, VerifyingKey},
    signature::{RandomizedSigner, Verifier},
    RsaPrivateKey, RsaPublicKey,
};
use rsa::signature::SignatureEncoding;
use sha2::{Digest, Sha256};

// ── Public constants ──────────────────────────────────────────────────────────

pub const RSA_BITS:    usize = 2048;
pub const AES_KEY_LEN: usize = 32;   // AES-256 → 32 bytes
pub const NONCE_LEN:   usize = 12;   // GCM 96-bit nonce
pub const SALT_LEN:    usize = 16;   // PBKDF2 salt length

/// PBKDF2 iteration count — high enough to slow brute-force,
/// low enough to keep the UI responsive.
const PBKDF2_ITERATIONS: u32 = 100_000;

// ── RSA Key Pair ──────────────────────────────────────────────────────────────

/// An RSA-2048 key pair.  Generated fresh for every user and every file.
pub struct KeyPair {
    pub private_key: RsaPrivateKey,
    pub public_key:  RsaPublicKey,
}

impl KeyPair {
    /// Generate a fresh RSA-2048 key pair using the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut rng     = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, RSA_BITS)
            .context("RSA-2048 key generation failed")?;
        let public_key  = RsaPublicKey::from(&private_key);
        Ok(Self { private_key, public_key })
    }

    /// Export as PKCS#8 PEM (private key).
    pub fn private_pem(&self) -> Result<String> {
        Ok(self.private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .context("PKCS#8 PEM encode (private)")?
            .to_string())
    }

    /// Export as SubjectPublicKeyInfo PEM (public key).
    pub fn public_pem(&self) -> Result<String> {
        self.public_key
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .context("PKCS#8 PEM encode (public)")
    }
}

// ── AES-256-GCM ───────────────────────────────────────────────────────────────

/// Carries the AES key, nonce, and resulting ciphertext as a unit.
pub struct AesBundle {
    pub key:        [u8; AES_KEY_LEN],
    pub nonce:      [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,   // includes 16-byte GCM authentication tag
}

/// Encrypt `plaintext` with a fresh random AES-256 key and 96-bit nonce.
///
/// The GCM authentication tag is appended to the ciphertext automatically.
/// Any modification to the ciphertext will cause `aes_decrypt` to fail.
pub fn aes_encrypt(plaintext: &[u8]) -> Result<AesBundle> {
    let mut key   = [0u8; AES_KEY_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut nonce);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|e| anyhow::anyhow!("AES-256-GCM encrypt failed: {e}"))?;

    Ok(AesBundle { key, nonce, ciphertext })
}

/// Encrypt with a **caller-supplied** key (used by the PBKDF2 keystore path).
pub fn aes_encrypt_with_key(plaintext: &[u8], key: &[u8; AES_KEY_LEN]) -> Result<AesBundle> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|e| anyhow::anyhow!("AES-256-GCM (pw-key) encrypt failed: {e}"))?;

    Ok(AesBundle { key: *key, nonce, ciphertext })
}

/// Decrypt and **authenticate**.
///
/// Returns `Err` if the GCM tag does not match — indicating tampering or wrong key.
pub fn aes_decrypt(b: &AesBundle) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&b.key));
    cipher
        .decrypt(Nonce::from_slice(&b.nonce), b.ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!(
            "AES-256-GCM decryption failed — data has been tampered with or the key is wrong"
        ))
}

// ── PBKDF2-HMAC-SHA-256 ───────────────────────────────────────────────────────

/// Derive a 32-byte AES key from a password and random salt using
/// PBKDF2-HMAC-SHA-256 with `PBKDF2_ITERATIONS` rounds.
///
/// This is the password-protected keystore mechanism (PKCS#12 equivalent).
/// The salt must be stored alongside the ciphertext and re-supplied on decryption.
pub fn pbkdf2_derive_key(password: &str, salt: &[u8]) -> [u8; AES_KEY_LEN] {
    use hmac::Hmac;
    use pbkdf2::pbkdf2;

    let mut key = [0u8; AES_KEY_LEN];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        salt,
        PBKDF2_ITERATIONS,
        &mut key,
    ).expect("PBKDF2 length is valid");
    key
}

/// Generate a fresh random salt for PBKDF2.
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

// ── RSA-OAEP ──────────────────────────────────────────────────────────────────

/// Wrap (encrypt) an AES key with an RSA-2048 public key using OAEP-SHA-256.
///
/// Used in hybrid encryption: the AES key encrypts the payload,
/// the RSA key encrypts the AES key.
pub fn rsa_wrap_key(pub_key: &RsaPublicKey, aes_key: &[u8]) -> Result<Vec<u8>> {
    pub_key
        .encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), aes_key)
        .context("RSA-OAEP wrap (encrypt) failed")
}

/// Unwrap (decrypt) a wrapped AES key with the matching RSA-2048 private key.
pub fn rsa_unwrap_key(priv_key: &RsaPrivateKey, wrapped: &[u8]) -> Result<Vec<u8>> {
    priv_key
        .decrypt(Oaep::new::<Sha256>(), wrapped)
        .context("RSA-OAEP unwrap failed — wrong key or corrupted ciphertext")
}

// ── RSA-PSS ───────────────────────────────────────────────────────────────────

/// Construct the canonical signed payload used by both signing and verification:
///
/// `SHA-256( data_a  ||  SHA-256(data_b) )`
///
/// Separating the two inputs prevents length-extension attacks.
pub fn build_signed_payload(data_a: &[u8], data_b: &[u8]) -> Vec<u8> {
    let hash_b = Sha256::digest(data_b);
    let mut combined = Vec::with_capacity(data_a.len() + 32);
    combined.extend_from_slice(data_a);
    combined.extend_from_slice(&hash_b);
    Sha256::digest(&combined).to_vec()
}

/// Sign `payload` with RSA-PSS-SHA-256.  Returns raw signature bytes.
///
/// Uses a blinded signing key to resist timing side-channel attacks.
pub fn rsa_sign(priv_key: &RsaPrivateKey, payload: &[u8]) -> Result<Vec<u8>> {
    let sig = BlindedSigningKey::<Sha256>::new(priv_key.clone())
        .sign_with_rng(&mut rand::thread_rng(), payload);
    Ok(sig.to_bytes().to_vec())
}

/// Verify an RSA-PSS-SHA-256 signature.  Returns `Ok(())` on success.
pub fn rsa_verify(pub_key: &RsaPublicKey, payload: &[u8], sig_bytes: &[u8]) -> Result<()> {
    let sig = rsa::pss::Signature::try_from(sig_bytes)
        .map_err(|e| anyhow::anyhow!("Malformed signature bytes: {e}"))?;
    VerifyingKey::<Sha256>::new(pub_key.clone())
        .verify(payload, &sig)
        .map_err(|_| anyhow::anyhow!("RSA-PSS signature verification FAILED"))
}

// ── PEM helpers ───────────────────────────────────────────────────────────────

/// Parse a PKCS#8 PEM string back into an `RsaPrivateKey`.
pub fn private_key_from_pem(pem: &str) -> Result<RsaPrivateKey> {
    RsaPrivateKey::from_pkcs8_pem(pem).context("Parse RSA private key from PKCS#8 PEM")
}

/// Parse a SubjectPublicKeyInfo PEM string back into an `RsaPublicKey`.
pub fn public_key_from_pem(pem: &str) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_pem(pem).context("Parse RSA public key from PEM")
}

/// Return the SHA-256 digest of `data` as a lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
