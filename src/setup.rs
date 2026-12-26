use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::config::{expand_tilde, Config};
use crate::error::{HushError, Result};
use crate::generator::{estimate_entropy_bits, strength_for_entropy};
use crate::vault::VaultSession;

/// Prompts for a hidden password from stdin (with fallback check).
pub fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    let pw = rpassword::prompt_password(prompt).map_err(|e| HushError::Io(io::Error::other(e)))?;
    Ok(Zeroizing::new(pw))
}

/// Prompts twice to confirm a new master password, showing its estimated strength.
pub fn prompt_new_master_password() -> Result<Zeroizing<String>> {
    loop {
        let pw = prompt_password("Master password: ")?;
        if pw.is_empty() {
            eprintln!("Master password cannot be empty.");
            continue;
        }
        let entropy = estimate_entropy_bits(&pw);
        let strength = strength_for_entropy(entropy);
        if entropy < 45.0 {
            eprintln!(
                "  Strength: {} (~{:.0} bits) — consider a longer passphrase.",
                strength.label(),
                entropy
            );
            let proceed = prompt_yes_no("  Use this password anyway?", false)?;
            if !proceed {
                continue;
            }
        } else {
            eprintln!("  Strength: {} (~{:.0} bits)", strength.label(), entropy);
        }

        let confirm = prompt_password("Confirm master password: ")?;
        if pw.as_str() != confirm.as_str() {
            eprintln!("Passwords do not match. Please try again.\n");
            continue;
        }
        return Ok(pw);
    }
}

pub fn prompt_line(label: &str, default: Option<&str>) -> Result<String> {
    let mut stdout = io::stdout();
    match default {
        Some(def) if !def.is_empty() => write!(stdout, "{label} [{def}]: ")?,
        _ => write!(stdout, "{label}: ")?,
    }
    stdout.flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

pub fn prompt_yes_no(question: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let mut stdout = io::stdout();
    write!(stdout, "{question} [{hint}]: ")?;
    stdout.flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim().to_lowercase();
    if trimmed.is_empty() {
        return Ok(default_yes);
    }
    match trimmed.as_str() {
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => Ok(default_yes),
    }
}

/// Interactive first-run setup wizard.
/// Configures vault path, clipboard buffer expiry, auto-lock timeout, generator length,
/// backup preference, and creates the encrypted vault if it doesn't already exist.
pub fn run_interactive_setup(cfg: &mut Config, vault_override: Option<&Path>) -> Result<PathBuf> {
    println!();
    println!("  ╭──────────────────────────────────────────────────╮");
    println!("  │  hush — lean, encrypted terminal password vault  │");
    println!("  │     made by Murtaza Baanihali · https://dhem.io  │");
    println!("  ╰──────────────────────────────────────────────────╯");
    println!();
    println!("  Let's configure hush (press Enter to accept defaults).\n");

    let current_vault = cfg.effective_vault_path(vault_override);
    let vault_str = current_vault.to_string_lossy().to_string();
    let chosen_vault = expand_tilde(Path::new(&prompt_line(
        "  Vault file path",
        Some(&vault_str),
    )?));

    let ttl_str = cfg.clipboard_ttl_secs.to_string();
    let clipboard_ttl: u64 = loop {
        let raw = prompt_line(
            "  Clipboard auto-clear timeout in seconds (0 = never)",
            Some(&ttl_str),
        )?;
        match raw.parse::<u64>() {
            Ok(v) => break v,
            Err(_) => eprintln!("  Please enter a non-negative integer."),
        }
    };

    let lock_str = cfg.auto_lock_secs.to_string();
    let auto_lock: u64 = loop {
        let raw = prompt_line(
            "  Vault idle auto-lock in seconds (0 = disabled)",
            Some(&lock_str),
        )?;
        match raw.parse::<u64>() {
            Ok(v) => break v,
            Err(_) => eprintln!("  Please enter a non-negative integer."),
        }
    };

    let gen_str = cfg.generator.length.to_string();
    let gen_len: usize = loop {
        let raw = prompt_line("  Default generated password length", Some(&gen_str))?;
        match raw.parse::<usize>() {
            Ok(v) if (8..=128).contains(&v) => break v,
            _ => eprintln!("  Please enter a length between 8 and 128."),
        }
    };

    let backup = prompt_yes_no(
        "  Keep a rolling encrypted .bak backup on save?",
        cfg.backup_on_save,
    )?;

    cfg.vault_path = chosen_vault.clone();
    cfg.clipboard_ttl_secs = clipboard_ttl;
    cfg.auto_lock_secs = auto_lock;
    cfg.generator.length = gen_len;
    cfg.backup_on_save = backup;
    cfg.setup_completed = true;
    cfg.save()?;

    if chosen_vault.exists() {
        println!(
            "\n  Config saved. Existing vault detected at {}.",
            chosen_vault.display()
        );
    } else {
        println!("\n  Create a master password for your new vault.");
        println!("  (Zero recovery: if forgotten, your encrypted vault cannot be opened.)\n");
        let master = prompt_new_master_password()?;
        println!("\n  Encrypting vault with Argon2id + XChaCha20-Poly1305...");
        let mut session = VaultSession::create(
            chosen_vault.clone(),
            master.as_bytes(),
            cfg.kdf_params(),
            cfg.backup_on_save,
        )?;
        session.lock();
        println!("  ✓ Vault created at {}", chosen_vault.display());
    }

    println!();
    println!("  Quick start:");
    println!("    hush              Open interactive TUI");
    println!("    hush add github   Add an entry");
    println!(
        "    hush get github   Copy password (auto-clears in {}s)",
        cfg.clipboard_ttl_secs
    );
    println!("    hush audit        Run offline password health audit");
    println!("    hush --help       See all commands");
    println!();

    Ok(chosen_vault)
}
