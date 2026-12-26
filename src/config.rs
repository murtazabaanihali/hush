use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    KdfParams, DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_KIB, DEFAULT_KDF_PARALLELISM,
};
use crate::error::{HushError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorConfig {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub passphrase_words: usize,
    pub passphrase_separator: String,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
            passphrase_words: 6,
            passphrase_separator: "-".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub max_password_age_days: i64,
    pub min_entropy_bits: f64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_password_age_days: 180,
            min_entropy_bits: 60.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub setup_completed: bool,
    pub vault_path: PathBuf,
    pub clipboard_ttl_secs: u64,
    pub auto_lock_secs: u64,
    pub backup_on_save: bool,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub generator: GeneratorConfig,
    pub audit: AuditConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            setup_completed: false,
            vault_path: default_vault_path(),
            clipboard_ttl_secs: 15,
            auto_lock_secs: 300,
            backup_on_save: true,
            kdf_memory_kib: DEFAULT_KDF_MEMORY_KIB,
            kdf_iterations: DEFAULT_KDF_ITERATIONS,
            kdf_parallelism: DEFAULT_KDF_PARALLELISM,
            generator: GeneratorConfig::default(),
            audit: AuditConfig::default(),
        }
    }
}

impl Config {
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.kdf_memory_kib,
            iterations: self.kdf_iterations,
            parallelism: self.kdf_parallelism,
        }
    }

    pub fn load_or_default() -> Result<Self> {
        let path = config_file_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)?;
        let cfg: Config = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        let path = config_file_path();
        self.save_to(&path)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                set_dir_permissions_private(parent);
            }
        }
        let raw = toml::to_string_pretty(self)?;
        fs::write(path, raw)?;
        set_file_permissions_private(path);
        Ok(())
    }

    pub fn effective_vault_path(&self, override_path: Option<&Path>) -> PathBuf {
        if let Some(p) = override_path {
            return expand_tilde(p);
        }
        expand_tilde(&self.vault_path)
    }

    pub fn set_value(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "vault_path" => {
                self.vault_path = expand_tilde(Path::new(value));
            }
            "clipboard_ttl_secs" | "clipboard_ttl" => {
                self.clipboard_ttl_secs = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
            }
            "auto_lock_secs" | "auto_lock" => {
                self.auto_lock_secs = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
            }
            "backup_on_save" => {
                self.backup_on_save = parse_bool(value)?;
            }
            "kdf_memory_kib" => {
                let v: u32 = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
                let mut params = self.kdf_params();
                params.memory_kib = v;
                params.validate()?;
                self.kdf_memory_kib = v;
            }
            "kdf_iterations" => {
                let v: u32 = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
                let mut params = self.kdf_params();
                params.iterations = v;
                params.validate()?;
                self.kdf_iterations = v;
            }
            "kdf_parallelism" => {
                let v: u32 = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
                let mut params = self.kdf_params();
                params.parallelism = v;
                params.validate()?;
                self.kdf_parallelism = v;
            }
            "generator.length" => {
                let v: usize = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
                if !(4..=256).contains(&v) {
                    return Err(HushError::Config("generator.length must be 4..=256".into()));
                }
                self.generator.length = v;
            }
            "generator.symbols" => self.generator.symbols = parse_bool(value)?,
            "generator.digits" => self.generator.digits = parse_bool(value)?,
            "generator.uppercase" => self.generator.uppercase = parse_bool(value)?,
            "generator.lowercase" => self.generator.lowercase = parse_bool(value)?,
            "generator.avoid_ambiguous" => self.generator.avoid_ambiguous = parse_bool(value)?,
            "generator.passphrase_words" => {
                let v: usize = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
                if !(3..=24).contains(&v) {
                    return Err(HushError::Config(
                        "generator.passphrase_words must be 3..=24".into(),
                    ));
                }
                self.generator.passphrase_words = v;
            }
            "generator.passphrase_separator" => {
                self.generator.passphrase_separator = value.to_string();
            }
            "audit.max_password_age_days" => {
                let v: i64 = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid integer: {value}")))?;
                if v < 1 {
                    return Err(HushError::Config(
                        "audit.max_password_age_days must be >= 1".into(),
                    ));
                }
                self.audit.max_password_age_days = v;
            }
            "audit.min_entropy_bits" => {
                let v: f64 = value
                    .parse()
                    .map_err(|_| HushError::Config(format!("Invalid number: {value}")))?;
                if !(20.0..=256.0).contains(&v) {
                    return Err(HushError::Config(
                        "audit.min_entropy_bits must be 20..=256".into(),
                    ));
                }
                self.audit.min_entropy_bits = v;
            }
            _ => {
                return Err(HushError::Config(format!(
                    "Unknown config key '{key}'. Run `hush config show` to see available keys."
                )))
            }
        }
        Ok(())
    }
}

fn parse_bool(s: &str) -> Result<bool> {
    match s.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" | "y" | "on" => Ok(true),
        "false" | "0" | "no" | "n" | "off" => Ok(false),
        _ => Err(HushError::Config(format!(
            "Invalid boolean: '{s}' (use true/false)"
        ))),
    }
}

pub fn config_file_path() -> PathBuf {
    if let Ok(custom) = std::env::var("HUSH_CONFIG") {
        if !custom.trim().is_empty() {
            return expand_tilde(Path::new(&custom));
        }
    }
    if let Some(dirs) = ProjectDirs::from("io", "hush", "hush") {
        dirs.config_dir().join("config.toml")
    } else {
        PathBuf::from(".hush-config.toml")
    }
}

pub fn default_vault_path() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("io", "hush", "hush") {
        dirs.data_local_dir().join("vault.hush")
    } else {
        PathBuf::from("vault.hush")
    }
}

pub fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    } else if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    path.to_path_buf()
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

#[cfg(unix)]
pub fn set_file_permissions_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn set_file_permissions_private(_path: &Path) {}

#[cfg(unix)]
pub fn set_dir_permissions_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn set_dir_permissions_private(_path: &Path) {}
