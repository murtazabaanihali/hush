use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "hush",
    version,
    author = "Murtaza Baanihali (https://dhem.io)",
    about = "Lean, fast, zero-metadata-leak terminal password manager",
    long_about = "hush is a cross-platform, offline-first CLI & TUI password manager encrypted with Argon2id + XChaCha20-Poly1305.\nRun `hush` with no arguments to launch the interactive TUI (or first-run setup).",
    after_help = "Made by Murtaza Baanihali · https://dhem.io"
)]
pub struct Cli {
    /// Override vault file path (also via HUSH_VAULT env var).
    #[arg(long, global = true, env = "HUSH_VAULT")]
    pub vault: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run interactive setup wizard (vault path, clipboard timeout, auto-lock, master password).
    #[command(alias = "setup")]
    Init {
        /// Skip interactive prompts and use defaults/flags (requires HUSH_PASSWORD or prompt).
        #[arg(long)]
        non_interactive: bool,
        /// Clipboard auto-clear timeout in seconds (0 = disabled).
        #[arg(long)]
        clipboard_ttl: Option<u64>,
        /// Vault idle auto-lock timeout in seconds (0 = disabled).
        #[arg(long)]
        auto_lock: Option<u64>,
        /// Default generated password length.
        #[arg(long)]
        gen_length: Option<usize>,
    },

    /// Add a new vault entry.
    Add(AddArgs),

    /// Fetch or copy an entry's password, username, or custom field.
    Get(GetArgs),

    /// List vault entries with optional filtering.
    #[command(alias = "ls")]
    List {
        /// Fuzzy filter query.
        #[arg(short, long)]
        filter: Option<String>,
        /// Filter by tag.
        #[arg(short, long)]
        tag: Option<String>,
        /// Show favorites only.
        #[arg(long)]
        favorites: bool,
        /// Print JSON metadata (passwords are omitted).
        #[arg(long)]
        json: bool,
    },

    /// Fuzzy-search entries (shorthand for `list --filter`).
    Search {
        /// Query string.
        query: String,
    },

    /// Update an existing entry.
    Edit(EditArgs),

    /// Remove an entry from the vault.
    #[command(alias = "remove", alias = "del")]
    Rm {
        /// Entry title, ID, or unique query.
        query: String,
        /// Skip confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },

    /// Generate random passwords or diceware passphrases.
    Gen {
        /// Character length for random passwords.
        #[arg(short, long)]
        length: Option<usize>,
        /// Generate a memorable diceware passphrase instead of random characters.
        #[arg(short, long)]
        passphrase: bool,
        /// Word count for passphrase mode.
        #[arg(short, long)]
        words: Option<usize>,
        /// Word separator for passphrase mode.
        #[arg(long)]
        separator: Option<String>,
        /// Exclude symbols from random passwords.
        #[arg(long)]
        no_symbols: bool,
        /// Avoid ambiguous characters (0, O, 1, l, I).
        #[arg(long)]
        no_ambiguous: bool,
        /// Number of candidates to generate.
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        /// Copy the first generated value to clipboard (with expiry).
        #[arg(short, long)]
        copy: bool,
    },

    /// Run a 100% offline password health audit (weak, reused, old, empty).
    Audit {
        /// Minimum acceptable entropy in bits.
        #[arg(long)]
        min_entropy: Option<f64>,
        /// Maximum acceptable password age in days.
        #[arg(long)]
        max_age_days: Option<i64>,
        /// Output audit report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Export vault (encrypted .hush by default, or plain JSON/CSV).
    Export {
        /// Output file path.
        path: PathBuf,
        /// Export format.
        #[arg(short, long, value_enum, default_value_t = CliExportFormat::Hush)]
        format: CliExportFormat,
        /// Acknowledge exporting plaintext (required for JSON/CSV unless confirmed).
        #[arg(long)]
        plain: bool,
        /// Optional fuzzy filter query for partial export.
        #[arg(long)]
        filter: Option<String>,
        /// Optional tag filter for partial export.
        #[arg(long)]
        tag: Option<String>,
        /// Skip interactive warning prompt.
        #[arg(short, long)]
        yes: bool,
    },

    /// Import entries from encrypted .hush, plain JSON (hush/Bitwarden), or CSV.
    Import {
        /// Input file path.
        path: PathBuf,
        /// Input format (auto-detected by default).
        #[arg(short, long, value_enum, default_value_t = CliImportFormat::Auto)]
        format: CliImportFormat,
        /// How to handle entries with matching title + username.
        #[arg(long, value_enum, default_value_t = CliConflictMode::Skip)]
        on_conflict: CliConflictMode,
    },

    /// Change master password (rotates salt, nonce, and KDF params).
    Passwd,

    /// View or modify hush configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Immediately clear the OS clipboard.
    Clear,

    /// Internal hidden helper that clears clipboard after TTL expiry.
    #[command(name = "__clipboard-clear", hide = true)]
    ClipboardClear {
        #[arg(long)]
        hash: String,
        #[arg(long)]
        ttl: u64,
    },
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// Entry title (e.g. "GitHub").
    pub title: String,
    /// Username or email.
    #[arg(short, long, default_value = "")]
    pub username: String,
    /// Generate a strong password instead of prompting.
    #[arg(short, long)]
    pub gen: bool,
    /// Website or service URL.
    #[arg(long, default_value = "")]
    pub url: String,
    /// Comma-separated tags (e.g. "work,dev").
    #[arg(short, long)]
    pub tags: Option<String>,
    /// Freeform note (e.g. recovery instructions).
    #[arg(short, long, default_value = "")]
    pub note: String,
    /// Custom field as key=value (can repeat).
    #[arg(long = "field")]
    pub fields: Vec<String>,
    /// Masked secret custom field as key=value (API keys, SSH passphrases, etc.).
    #[arg(long = "secret-field")]
    pub secret_fields: Vec<String>,
    /// Mark entry as favorite.
    #[arg(long)]
    pub favorite: bool,
    /// Copy password to clipboard after adding.
    #[arg(short, long)]
    pub copy: bool,
}

#[derive(Debug, Args)]
pub struct GetArgs {
    /// Entry title, ID, or unique query.
    pub query: String,
    /// Copy value to clipboard (default behavior when --show/--json not passed).
    #[arg(short, long)]
    pub copy: bool,
    /// Target username instead of password.
    #[arg(short, long)]
    pub user: bool,
    /// Target URL instead of password.
    #[arg(long)]
    pub url: bool,
    /// Target a custom field by name.
    #[arg(long)]
    pub field: Option<String>,
    /// Print secret directly to stdout instead of copying.
    #[arg(short, long)]
    pub show: bool,
    /// Print full entry as JSON.
    #[arg(long)]
    pub json: bool,
    /// Override clipboard auto-clear timeout (seconds, 0 = never).
    #[arg(long)]
    pub ttl: Option<u64>,
}

#[derive(Debug, Args)]
pub struct EditArgs {
    /// Entry title, ID, or unique query.
    pub query: String,
    /// New title.
    #[arg(long)]
    pub title: Option<String>,
    /// New username.
    #[arg(short, long)]
    pub username: Option<String>,
    /// Prompt for a new password.
    #[arg(short, long)]
    pub password: bool,
    /// Generate a new random password.
    #[arg(short, long)]
    pub gen: bool,
    /// New URL.
    #[arg(long)]
    pub url: Option<String>,
    /// Replace tags (comma-separated).
    #[arg(short, long)]
    pub tags: Option<String>,
    /// Replace note.
    #[arg(short, long)]
    pub note: Option<String>,
    /// Set/update custom field as key=value (can repeat).
    #[arg(long = "field")]
    pub fields: Vec<String>,
    /// Set/update secret custom field as key=value (can repeat).
    #[arg(long = "secret-field")]
    pub secret_fields: Vec<String>,
    /// Remove a custom field by name (can repeat).
    #[arg(long = "rm-field")]
    pub rm_fields: Vec<String>,
    /// Mark/unmark as favorite (true/false).
    #[arg(long)]
    pub favorite: Option<bool>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Print current configuration.
    Show,
    /// Print config file path.
    Path,
    /// Update a configuration value (e.g. `hush config set clipboard_ttl_secs 30`).
    Set { key: String, value: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExportFormat {
    Hush,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliImportFormat {
    Auto,
    Hush,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliConflictMode {
    Skip,
    Overwrite,
    KeepBoth,
}
