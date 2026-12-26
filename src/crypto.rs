use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{HushError, Result};

pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;

/// Minimum safe Argon2id parameters enforced during validation.
pub const MIN_KDF_MEMORY_KIB: u32 = 19_456; // 19 MiB (OWASP baseline)
pub const MIN_KDF_ITERATIONS: u32 = 1;
pub const MIN_KDF_PARALLELISM: u32 = 1;

/// Default client-side vault Argon2id parameters (OWASP/RFC 9106 vault-grade).
pub const DEFAULT_KDF_MEMORY_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_KDF_ITERATIONS: u32 = 3;
pub const DEFAULT_KDF_PARALLELISM: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_KDF_MEMORY_KIB,
            iterations: DEFAULT_KDF_ITERATIONS,
            parallelism: DEFAULT_KDF_PARALLELISM,
        }
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<()> {
        if self.memory_kib < MIN_KDF_MEMORY_KIB {
            return Err(HushError::Kdf(format!(
                "memory_kib must be at least {MIN_KDF_MEMORY_KIB} KiB (got {})",
                self.memory_kib
            )));
        }
        if self.iterations < MIN_KDF_ITERATIONS {
            return Err(HushError::Kdf("iterations must be at least 1".into()));
        }
        if self.parallelism < MIN_KDF_PARALLELISM {
            return Err(HushError::Kdf("parallelism must be at least 1".into()));
        }
        if self.memory_kib < 8 * self.parallelism {
            return Err(HushError::Kdf(
                "memory_kib must be at least 8 * parallelism".into(),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn fast_for_test() -> Self {
        Self {
            memory_kib: MIN_KDF_MEMORY_KIB,
            iterations: 1,
            parallelism: 1,
        }
    }
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Derives a 256-bit key from a master password using Argon2id v0x13.
pub fn derive_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    params.validate()?;
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| HushError::Kdf(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, &mut *key)
        .map_err(|e| HushError::Kdf(e.to_string()))?;
    Ok(key)
}

/// Encrypts `plaintext` with XChaCha20-Poly1305, authenticating `aad` alongside it.
pub fn encrypt_with_aad(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| HushError::Encryption("AEAD encryption failed".into()))
}

/// Decrypts `ciphertext` with XChaCha20-Poly1305, verifying `aad` and Poly1305 tag.
pub fn decrypt_with_aad(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    let plaintext = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| HushError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Computes SHA-256 hash of `data` (used for clipboard verification and duplicate detection).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
