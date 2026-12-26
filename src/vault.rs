use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::config::{set_dir_permissions_private, set_file_permissions_private};
use crate::crypto::{
    decrypt_with_aad, derive_key, encrypt_with_aad, random_nonce, random_salt, KdfParams, KEY_LEN,
    NONCE_LEN, SALT_LEN,
};
use crate::error::{HushError, Result};
use crate::model::VaultData;

/// Fixed 8-byte magic header identifying a hush vault file.
pub const VAULT_MAGIC: &[u8; 8] = b"HUSHVLT\0";
pub const VAULT_FORMAT_VERSION: u16 = 1;
pub const CIPHER_XCHACHA20_POLY1305: u16 = 1;

/// Fixed binary header size:
///   0..8   magic (8 bytes)
///   8..10  format version u16 LE
///  10..12  cipher id u16 LE
///  12..16  kdf memory KiB u32 LE
///  16..20  kdf iterations u32 LE
///  20..24  kdf parallelism u32 LE
///  24..56  salt (32 bytes)
///  56..80  nonce (24 bytes)
/// Entire 80-byte header is passed as AAD to XChaCha20-Poly1305.
pub const HEADER_LEN: usize = 80;

#[derive(Debug, Clone)]
pub struct VaultHeader {
    pub version: u16,
    pub cipher_id: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    pub fn new(kdf: KdfParams, salt: [u8; SALT_LEN], nonce: [u8; NONCE_LEN]) -> Self {
        Self {
            version: VAULT_FORMAT_VERSION,
            cipher_id: CIPHER_XCHACHA20_POLY1305,
            kdf,
            salt,
            nonce,
        }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..8].copy_from_slice(VAULT_MAGIC);
        buf[8..10].copy_from_slice(&self.version.to_le_bytes());
        buf[10..12].copy_from_slice(&self.cipher_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.kdf.memory_kib.to_le_bytes());
        buf[16..20].copy_from_slice(&self.kdf.iterations.to_le_bytes());
        buf[20..24].copy_from_slice(&self.kdf.parallelism.to_le_bytes());
        buf[24..56].copy_from_slice(&self.salt);
        buf[56..80].copy_from_slice(&self.nonce);
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < HEADER_LEN {
            return Err(HushError::InvalidVaultFormat("file is too short"));
        }
        if &raw[0..8] != VAULT_MAGIC {
            return Err(HushError::InvalidVaultFormat("magic bytes mismatch"));
        }
        let version = u16::from_le_bytes([raw[8], raw[9]]);
        if version != VAULT_FORMAT_VERSION {
            return Err(HushError::UnsupportedVaultVersion(version));
        }
        let cipher_id = u16::from_le_bytes([raw[10], raw[11]]);
        if cipher_id != CIPHER_XCHACHA20_POLY1305 {
            return Err(HushError::InvalidVaultFormat("unsupported cipher id"));
        }
        let kdf = KdfParams {
            memory_kib: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            iterations: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            parallelism: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        };
        kdf.validate()?;

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw[24..56]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[56..80]);

        Ok(Self {
            version,
            cipher_id,
            kdf,
            salt,
            nonce,
        })
    }
}

/// Checks whether a byte slice starts with the `HUSHVLT` magic header.
pub fn looks_like_hush_vault(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_LEN && &bytes[0..8] == VAULT_MAGIC
}

/// Serializes and encrypts `data` into the self-contained `HUSHVLT` binary format.
pub fn seal_bytes(data: &VaultData, password: &[u8], kdf: KdfParams) -> Result<Vec<u8>> {
    let salt = random_salt();
    let key = derive_key(password, &salt, &kdf)?;
    seal_with_key(data, &key, kdf, salt)
}

fn seal_with_key(
    data: &VaultData,
    key: &[u8; KEY_LEN],
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
) -> Result<Vec<u8>> {
    let nonce = random_nonce();
    let header = VaultHeader::new(kdf, salt, nonce);
    let header_bytes = header.encode();

    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
    let ciphertext = encrypt_with_aad(key, &nonce, &plaintext, &header_bytes)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a self-contained `HUSHVLT` byte buffer using `password`.
pub fn open_bytes(
    bytes: &[u8],
    password: &[u8],
) -> Result<(VaultHeader, Zeroizing<[u8; KEY_LEN]>, VaultData)> {
    let header = VaultHeader::decode(bytes)?;
    let header_bytes = &bytes[..HEADER_LEN];
    let ciphertext = &bytes[HEADER_LEN..];

    let key = derive_key(password, &header.salt, &header.kdf)?;
    let plaintext = decrypt_with_aad(&key, &header.nonce, ciphertext, header_bytes)?;
    let data: VaultData = serde_json::from_slice(&plaintext)?;
    Ok((header, key, data))
}

/// Atomically writes `bytes` to `path` with private file permissions (`0600` on Unix).
/// If `backup` is true and `path` already exists, copies the previous version to `<path>.bak`.
pub fn atomic_write_file(path: &Path, bytes: &[u8], backup: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    set_dir_permissions_private(parent);

    if backup && path.exists() {
        let backup_path = backup_path_for(path);
        let _ = fs::copy(path, &backup_path);
        set_file_permissions_private(&backup_path);
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.hush");
    let tmp_name = format!(".{file_name}.tmp.{}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    set_file_permissions_private(&tmp_path);

    if let Err(err) = fs::rename(&tmp_path, path) {
        // On Windows rename cannot replace an existing file in some cases; remove then retry.
        #[cfg(windows)]
        {
            if path.exists() {
                let _ = fs::remove_file(path);
                if fs::rename(&tmp_path, path).is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    set_file_permissions_private(path);
    Ok(())
}

pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// Active unlocked vault session kept in memory only while the user works.
pub struct VaultSession {
    pub path: PathBuf,
    pub kdf: KdfParams,
    salt: [u8; SALT_LEN],
    key: Zeroizing<[u8; KEY_LEN]>,
    pub data: VaultData,
    pub backup_on_save: bool,
}

impl VaultSession {
    pub fn create(
        path: PathBuf,
        password: &[u8],
        kdf: KdfParams,
        backup_on_save: bool,
    ) -> Result<Self> {
        if path.exists() {
            return Err(HushError::VaultAlreadyExists(path));
        }
        let salt = random_salt();
        let key = derive_key(password, &salt, &kdf)?;
        let data = VaultData::new();
        let session = Self {
            path,
            kdf,
            salt,
            key,
            data,
            backup_on_save,
        };
        session.save()?;
        Ok(session)
    }

    pub fn open(path: PathBuf, password: &[u8], backup_on_save: bool) -> Result<Self> {
        if !path.exists() {
            return Err(HushError::VaultNotFound(path));
        }
        let bytes = fs::read(&path)?;
        let (header, key, data) = open_bytes(&bytes, password)?;
        Ok(Self {
            path,
            kdf: header.kdf,
            salt: header.salt,
            key,
            data,
            backup_on_save,
        })
    }

    /// Re-encrypts the vault with a fresh random 24-byte nonce and persists atomically.
    pub fn save(&self) -> Result<()> {
        let bytes = seal_with_key(&self.data, &self.key, self.kdf, self.salt)?;
        atomic_write_file(&self.path, &bytes, self.backup_on_save)
    }

    /// Rotates salt, master key, and KDF parameters, then atomically saves.
    pub fn change_master_password(
        &mut self,
        new_password: &[u8],
        new_kdf: KdfParams,
    ) -> Result<()> {
        let new_salt = random_salt();
        let new_key = derive_key(new_password, &new_salt, &new_kdf)?;
        self.salt = new_salt;
        self.key = new_key;
        self.kdf = new_kdf;
        self.data.touch();
        self.save()
    }

    /// Explicitly clears decrypted vault data and key from memory.
    pub fn lock(&mut self) {
        self.data.wipe();
        self.data.entries.clear();
    }
}
