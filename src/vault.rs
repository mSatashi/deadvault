//! DeadVault core: seal, check-in, status and open.
//!
//! The payload is encrypted with XChaCha20-Poly1305 under a key derived from a
//! passphrase via Argon2id. A *check-in token* (a separate secret) can extend the
//! deadline without being able to read the payload — that's the capability
//! separation that makes a dead-man's switch work: you keep the passphrase for
//! yourself, and hand the token to a friend/watchdog who can only prove you're
//! alive, never read your secrets.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAGIC: &str = "DEADVAULT";

#[derive(Serialize, Deserialize, Clone)]
pub struct Vault {
    pub magic: String,
    pub version: u32,
    pub kdf_salt: String,
    pub nonce: String,
    pub ciphertext: String,
    pub token_hash: String,
    pub deadline: u64,
    pub grace_seconds: u64,
    pub label: String,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    // 19 MiB memory, t=2, p=1 — OWASP-aligned Argon2id parameters.
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}

/// Seal a payload into a vault. Returns the vault and the check-in token.
pub fn seal(
    payload: &[u8],
    passphrase: &str,
    grace_seconds: u64,
    label: &str,
    now: u64,
) -> Result<(Vault, [u8; 32]), String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);

    let key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), payload)
        .map_err(|_| "encryption failed".to_string())?;

    let mut token = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token);
    let token_hash = hex::encode(Sha256::digest(token));

    let vault = Vault {
        magic: MAGIC.into(),
        version: 1,
        kdf_salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: STANDARD.encode(&ct),
        token_hash,
        deadline: now + grace_seconds,
        grace_seconds,
        label: label.to_string(),
    };
    Ok((vault, token))
}

/// Open (release) the payload. Refuses to open before the deadline unless forced.
pub fn open(vault: &Vault, passphrase: &str, now: u64, force: bool) -> Result<Vec<u8>, String> {
    if vault.magic != MAGIC {
        return Err("not a DeadVault file".into());
    }
    if !force && now < vault.deadline {
        return Err(format!(
            "the dead-man's switch has not fired yet ({}s remaining). \
             Check in to keep it dormant, or pass --force to open early.",
            vault.deadline - now
        ));
    }
    let salt = hex::decode(&vault.kdf_salt).map_err(|_| "bad salt")?;
    let nonce = hex::decode(&vault.nonce).map_err(|_| "bad nonce")?;
    let ct = STANDARD.decode(&vault.ciphertext).map_err(|_| "bad ciphertext")?;
    let key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    cipher
        .decrypt(XNonce::from_slice(&nonce), ct.as_ref())
        .map_err(|_| "decryption failed (wrong passphrase?)".into())
}

/// Extend the deadline using the check-in token (cannot read the payload).
pub fn checkin(vault: &mut Vault, token: &[u8], now: u64) -> Result<(), String> {
    let h = hex::encode(Sha256::digest(token));
    if h != vault.token_hash {
        return Err("invalid check-in token".into());
    }
    vault.deadline = now + vault.grace_seconds;
    Ok(())
}

/// Human-readable switch state.
pub fn status(vault: &Vault, now: u64) -> String {
    if now >= vault.deadline {
        format!(
            "FIRED — the switch tripped {}s ago",
            now.saturating_sub(vault.deadline)
        )
    } else {
        format!(
            "dormant — {}s until it fires (grace {}s)",
            vault.deadline - now,
            vault.grace_seconds
        )
    }
}
