use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, HushError>;

#[derive(Debug, Error)]
pub enum HushError {
    #[error("Vault not found at {0}. Run `hush init` to create one.")]
    VaultNotFound(PathBuf),

    #[error("Vault already exists at {0}.")]
    VaultAlreadyExists(PathBuf),

    #[error("Invalid vault format: {0}")]
    InvalidVaultFormat(&'static str),

    #[error("Unsupported vault version: {0}")]
    UnsupportedVaultVersion(u16),

    #[error("Wrong master password or corrupted vault.")]
    DecryptionFailed,

    #[error("Key derivation error: {0}")]
    Kdf(String),

    #[error("Encryption error: {0}")]
    Encryption(String),

    #[error("Entry not found: {0}")]
    EntryNotFound(String),

    #[error("Ambiguous query '{query}'. Matches: {matches}")]
    AmbiguousQuery { query: String, matches: String },

    #[error("Clipboard error: {0}")]
    Clipboard(String),

    #[error("Config error: {0}")]
    Config(String),

    #[error("Import/export error: {0}")]
    Portability(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Operation cancelled.")]
    Cancelled,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("TOML deserialize error: {0}")]
    TomlDe(#[from] toml::de::Error),
}
