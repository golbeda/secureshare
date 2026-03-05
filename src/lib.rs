//! SecureShare — PKI-based document signing and file encryption library.
//!
//! ## Module overview
//! - [`crypto`]   — Low-level primitives (AES-GCM, RSA, PBKDF2, SHA-256)
//! - [`ca`]       — Certificate Authority
//! - [`user`]     — User registration, authentication, keystore
//! - [`signing`]  — Document signing and verification
//! - [`package`]  — Hybrid-encrypted file bundles
pub mod crypto;
pub mod ca;
pub mod user;
pub mod signing;
pub mod package;
