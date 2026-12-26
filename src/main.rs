mod audit;
mod cli;
mod clipboard;
mod config;
mod crypto;
mod error;
mod generator;
mod model;
mod portability;
mod setup;
#[cfg(test)]
mod tests;
mod tui;
mod vault;

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use zeroize::Zeroizing;

use crate::audit::run_audit;
use crate::cli::{
    AddArgs, Cli, CliConflictMode, CliExportFormat, CliImportFormat, Commands, ConfigAction,
    EditArgs, GetArgs,
};
use crate::config::{config_file_path, Config};
use crate::error::{HushError, Result};
use crate::generator::{
    estimate_entropy_bits, generate_passphrase, generate_password, strength_for_entropy,
};
use crate::model::{parse_key_value, parse_tags, CustomField, Entry, FieldKind};
use crate::portability::{
    export_to_path, filter_entries_for_export, is_encrypted_file, merge_entries,
    read_entries_from_path, ConflictMode, ExportFormat, ImportFormat,
};
use crate::setup::{
    prompt_new_master_password, prompt_password, prompt_yes_no, run_interactive_setup,
};
use crate::vault::VaultSession;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(HushError::Cancelled) => {
            eprintln!("Cancelled.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let mut cfg = Config::load_or_default()?;
    let vault_override = cli.vault.as_deref();

    let Some(command) = cli.command else {
        let vault_path = cfg.effective_vault_path(vault_override);
        if !cfg.setup_completed && !vault_path.exists() {
            if std::io::stdin().is_terminal() {
                run_interactive_setup(&mut cfg, vault_override)?;
            } else {
                return Err(HushError::VaultNotFound(vault_path));
            }
        }
        let vault_path = cfg.effective_vault_path(vault_override);
        if !vault_path.exists() {
            if std::io::stdin().is_terminal() {
                run_interactive_setup(&mut cfg, vault_override)?;
            } else {
                return Err(HushError::VaultNotFound(vault_path));
            }
        }
        return tui::run_tui(&mut cfg, vault_override);
    };

    match command {
        Commands::ClipboardClear { hash, ttl } => clipboard::run_clear_helper(&hash, ttl),

        Commands::Clear => {
            clipboard::clear_now()?;
            println!("Clipboard cleared.");
            Ok(())
        }

        Commands::Init {
            non_interactive,
            clipboard_ttl,
            auto_lock,
            gen_length,
        } => {
            if non_interactive {
                if let Some(ttl) = clipboard_ttl {
                    cfg.clipboard_ttl_secs = ttl;
                }
                if let Some(lock) = auto_lock {
                    cfg.auto_lock_secs = lock;
                }
                if let Some(len) = gen_length {
                    cfg.generator.length = len;
                }
                let path = cfg.effective_vault_path(vault_override);
                cfg.vault_path = path.clone();
                cfg.setup_completed = true;
                cfg.save()?;
                if !path.exists() {
                    let pw = read_password_from_env_or_prompt("Master password: ")?;
                    let mut s = VaultSession::create(
                        path.clone(),
                        pw.as_bytes(),
                        cfg.kdf_params(),
                        cfg.backup_on_save,
                    )?;
                    s.lock();
                }
                println!("Initialized hush vault at {}", path.display());
                Ok(())
            } else {
                run_interactive_setup(&mut cfg, vault_override)?;
                Ok(())
            }
        }

        Commands::Config { action } => handle_config(&mut cfg, action),

        Commands::Gen {
            length,
            passphrase,
            words,
            separator,
            no_symbols,
            no_ambiguous,
            count,
            copy,
        } => {
            let mut gen_cfg = cfg.generator.clone();
            if let Some(l) = length {
                gen_cfg.length = l;
            }
            if no_symbols {
                gen_cfg.symbols = false;
            }
            if no_ambiguous {
                gen_cfg.avoid_ambiguous = true;
            }
            let sep = separator.unwrap_or_else(|| gen_cfg.passphrase_separator.clone());
            let word_count = words.unwrap_or(gen_cfg.passphrase_words);

            let total = count.max(1);
            let mut first = String::new();
            for i in 0..total {
                let value = if passphrase {
                    generate_passphrase(word_count, &sep)?
                } else {
                    generate_password(&gen_cfg)?
                };
                if i == 0 {
                    first = value.clone();
                }
                let entropy = estimate_entropy_bits(&value);
                if total == 1 && copy {
                    clipboard::copy_secret_with_ttl(&value, cfg.clipboard_ttl_secs)?;
                    println!(
                        "Copied generated value (~{:.0} bits, {}). Clears in {}s.",
                        entropy,
                        strength_for_entropy(entropy).label(),
                        cfg.clipboard_ttl_secs
                    );
                } else {
                    println!("{value}");
                }
            }
            if total > 1 && copy {
                clipboard::copy_secret_with_ttl(&first, cfg.clipboard_ttl_secs)?;
                eprintln!(
                    "Copied first generated value (clears in {}s).",
                    cfg.clipboard_ttl_secs
                );
            }
            Ok(())
        }

        Commands::Add(args) => handle_add(&cfg, vault_override, args),
        Commands::Get(args) => handle_get(&cfg, vault_override, args),
        Commands::List {
            filter,
            tag,
            favorites,
            json,
        } => handle_list(
            &cfg,
            vault_override,
            filter.as_deref(),
            tag.as_deref(),
            favorites,
            json,
        ),
        Commands::Search { query } => {
            handle_list(&cfg, vault_override, Some(&query), None, false, false)
        }
        Commands::Edit(args) => handle_edit(&cfg, vault_override, args),
        Commands::Rm { query, yes } => handle_rm(&cfg, vault_override, &query, yes),
        Commands::Audit {
            min_entropy,
            max_age_days,
            json,
        } => handle_audit(&cfg, vault_override, min_entropy, max_age_days, json),
        Commands::Export {
            path,
            format,
            plain,
            filter,
            tag,
            yes,
        } => handle_export(
            &cfg,
            vault_override,
            &path,
            format,
            plain,
            filter.as_deref(),
            tag.as_deref(),
            yes,
        ),
        Commands::Import {
            path,
            format,
            on_conflict,
        } => handle_import(&cfg, vault_override, &path, format, on_conflict),
        Commands::Passwd => handle_passwd(&cfg, vault_override),
    }
}

fn read_password_from_env_or_prompt(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(pw) = std::env::var("HUSH_PASSWORD") {
        return Ok(Zeroizing::new(pw));
    }
    prompt_password(prompt)
}

fn open_vault(cfg: &Config, vault_override: Option<&Path>) -> Result<VaultSession> {
    let path = cfg.effective_vault_path(vault_override);
    if !path.exists() {
        return Err(HushError::VaultNotFound(path));
    }
    let pw = read_password_from_env_or_prompt("Master password: ")?;
    VaultSession::open(path, pw.as_bytes(), cfg.backup_on_save)
}

fn handle_config(cfg: &mut Config, action: ConfigAction) -> Result<()> {
    match action {
        ConfigAction::Path => {
            println!("{}", config_file_path().display());
            Ok(())
        }
        ConfigAction::Show => {
            println!("# {}", config_file_path().display());
            println!("{}", toml::to_string_pretty(cfg)?);
            Ok(())
        }
        ConfigAction::Set { key, value } => {
            cfg.set_value(&key, &value)?;
            cfg.save()?;
            println!("Updated {key} = {value}");
            Ok(())
        }
    }
}

fn handle_add(cfg: &Config, vault_override: Option<&Path>, args: AddArgs) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let password = if args.gen {
        generate_password(&cfg.generator)?
    } else if let Ok(p) = std::env::var("HUSH_ENTRY_PASSWORD") {
        p
    } else {
        prompt_password("Entry password: ")?.to_string()
    };

    let mut entry = Entry::new(args.title, args.username, password);
    entry.url = args.url;
    entry.notes = args.note;
    entry.favorite = args.favorite;
    if let Some(raw_tags) = args.tags {
        entry.tags = parse_tags(&raw_tags);
    }
    for raw in args.fields {
        let (k, v) = parse_key_value(&raw)?;
        entry
            .custom_fields
            .push(CustomField::new(k, v, FieldKind::Text));
    }
    for raw in args.secret_fields {
        let (k, v) = parse_key_value(&raw)?;
        entry
            .custom_fields
            .push(CustomField::new(k, v, FieldKind::Secret));
    }

    let id_short = entry.short_id().to_string();
    let title = entry.title.clone();
    let copied_pw = if args.copy {
        Some(entry.password.clone())
    } else {
        None
    };

    session.data.entries.push(entry);
    session.data.touch();
    session.save()?;

    println!("Added '{title}' [{id_short}]");
    if let Some(pw) = copied_pw {
        let pw = Zeroizing::new(pw);
        clipboard::copy_secret_with_ttl(&pw, cfg.clipboard_ttl_secs)?;
        println!("Password copied (clears in {}s).", cfg.clipboard_ttl_secs);
    }
    session.lock();
    Ok(())
}

fn handle_get(cfg: &Config, vault_override: Option<&Path>, args: GetArgs) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let idx = session.data.resolve_index(&args.query)?;
    let entry = &session.data.entries[idx];

    if args.json {
        println!("{}", serde_json::to_string_pretty(entry)?);
        session.lock();
        return Ok(());
    }

    let (label, value, is_secret) = if let Some(field_name) = &args.field {
        let field = entry.field_by_name(field_name).ok_or_else(|| {
            HushError::InvalidInput(format!(
                "Custom field '{field_name}' not found on '{}'",
                entry.title
            ))
        })?;
        (
            field.name.clone(),
            field.value.clone(),
            field.kind.is_secret(),
        )
    } else if args.user {
        ("username".to_string(), entry.username.clone(), false)
    } else if args.url {
        ("url".to_string(), entry.url.clone(), false)
    } else {
        ("password".to_string(), entry.password.clone(), true)
    };

    let value = Zeroizing::new(value);
    let title = entry.title.clone();
    session.lock();

    if args.show && !args.copy {
        println!("{}", value.as_str());
        return Ok(());
    }

    let ttl = args.ttl.unwrap_or(cfg.clipboard_ttl_secs);
    if is_secret {
        clipboard::copy_secret_with_ttl(&value, ttl)?;
        if ttl > 0 {
            eprintln!("Copied {label} for '{title}' (auto-clears in {ttl}s).");
        } else {
            eprintln!("Copied {label} for '{title}'.");
        }
    } else {
        clipboard::copy_plain(&value)?;
        eprintln!("Copied {label} for '{title}'.");
    }
    Ok(())
}

fn handle_list(
    cfg: &Config,
    vault_override: Option<&Path>,
    filter: Option<&str>,
    tag: Option<&str>,
    favorites_only: bool,
    json: bool,
) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let indices = session
        .data
        .filtered_indices(filter.unwrap_or(""), tag, favorites_only);

    if json {
        let items: Vec<serde_json::Value> = indices
            .iter()
            .map(|&i| {
                let e = &session.data.entries[i];
                serde_json::json!({
                    "id": e.id,
                    "title": e.title,
                    "username": e.username,
                    "url": e.url,
                    "tags": e.tags,
                    "favorite": e.favorite,
                    "custom_fields": e.custom_fields.iter().map(|f| serde_json::json!({
                        "name": f.name,
                        "kind": f.kind,
                    })).collect::<Vec<_>>(),
                    "updated_at": e.updated_at,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        session.lock();
        return Ok(());
    }

    if indices.is_empty() {
        println!("No matching entries.");
        session.lock();
        return Ok(());
    }

    println!(
        "{:<10} {:<2} {:<26} {:<28} TAGS",
        "ID", "", "TITLE", "USERNAME"
    );
    println!("{}", "-".repeat(78));
    for i in indices {
        let e = &session.data.entries[i];
        let fav = if e.favorite { "★" } else { " " };
        let tags = e.tags.join(", ");
        println!(
            "{:<10} {:<2} {:<26} {:<28} {}",
            e.short_id(),
            fav,
            truncate(&e.title, 25),
            truncate(&e.username, 27),
            tags
        );
    }
    session.lock();
    Ok(())
}

fn handle_edit(cfg: &Config, vault_override: Option<&Path>, args: EditArgs) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let idx = session.data.resolve_index(&args.query)?;

    let new_pw = if args.gen {
        Some(generate_password(&cfg.generator)?)
    } else if args.password {
        Some(prompt_password("New password: ")?.to_string())
    } else {
        None
    };

    let entry = &mut session.data.entries[idx];
    if let Some(title) = args.title {
        entry.title = title;
    }
    if let Some(user) = args.username {
        entry.username = user;
    }
    if let Some(pw) = new_pw {
        entry.set_password(pw);
    }
    if let Some(url) = args.url {
        entry.url = url;
    }
    if let Some(raw_tags) = args.tags {
        entry.tags = parse_tags(&raw_tags);
    }
    if let Some(note) = args.note {
        entry.notes = note;
    }
    if let Some(fav) = args.favorite {
        entry.favorite = fav;
    }
    for name in args.rm_fields {
        entry
            .custom_fields
            .retain(|f| !f.name.eq_ignore_ascii_case(&name));
    }
    for raw in args.fields {
        let (k, v) = parse_key_value(&raw)?;
        upsert_custom_field(entry, k, v, FieldKind::Text);
    }
    for raw in args.secret_fields {
        let (k, v) = parse_key_value(&raw)?;
        upsert_custom_field(entry, k, v, FieldKind::Secret);
    }

    entry.touch();
    let title = entry.title.clone();
    let short_id = entry.short_id().to_string();
    session.data.touch();
    session.save()?;
    session.lock();

    println!("Updated '{title}' [{short_id}]");
    Ok(())
}

fn upsert_custom_field(entry: &mut Entry, name: String, value: String, kind: FieldKind) {
    if let Some(existing) = entry
        .custom_fields
        .iter_mut()
        .find(|f| f.name.eq_ignore_ascii_case(&name))
    {
        existing.value = value;
        existing.kind = kind;
    } else {
        entry
            .custom_fields
            .push(CustomField::new(name, value, kind));
    }
}

fn handle_rm(cfg: &Config, vault_override: Option<&Path>, query: &str, yes: bool) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let idx = session.data.resolve_index(query)?;
    let title = session.data.entries[idx].title.clone();
    let short_id = session.data.entries[idx].short_id().to_string();

    if !yes {
        let ok = prompt_yes_no(&format!("Delete '{title}' [{short_id}]?"), false)?;
        if !ok {
            session.lock();
            return Err(HushError::Cancelled);
        }
    }

    let mut removed = session.data.entries.remove(idx);
    removed.wipe();
    session.data.touch();
    session.save()?;
    session.lock();

    println!("Deleted '{title}' [{short_id}]");
    Ok(())
}

fn handle_audit(
    cfg: &Config,
    vault_override: Option<&Path>,
    min_entropy: Option<f64>,
    max_age_days: Option<i64>,
    json: bool,
) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let mut audit_cfg = cfg.audit.clone();
    if let Some(e) = min_entropy {
        audit_cfg.min_entropy_bits = e;
    }
    if let Some(d) = max_age_days {
        audit_cfg.max_password_age_days = d;
    }

    let report = run_audit(&session.data, &audit_cfg);
    session.lock();

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("hush offline health audit");
    println!("─────────────────────────");
    println!(
        "Entries: {}  |  Score: {}/100",
        report.total_entries, report.score
    );
    println!();

    if report.is_clean() {
        println!("✓ No issues found. Your vault looks healthy!");
        return Ok(());
    }

    if !report.empty.is_empty() {
        println!("Empty passwords ({}):", report.empty.len());
        for e in &report.empty {
            println!("  • {} [{}]", e.title, e.short_id);
        }
        println!();
    }
    if !report.reused.is_empty() {
        println!("Reused passwords ({} groups):", report.reused.len());
        for g in &report.reused {
            let names = g
                .entries
                .iter()
                .map(|e| format!("{} [{}]", e.title, e.short_id))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  • {} entries share a password: {names}", g.count);
        }
        println!();
    }
    if !report.weak.is_empty() {
        println!(
            "Weak passwords ({}, < {:.0} bits):",
            report.weak.len(),
            report.min_entropy_bits
        );
        for w in &report.weak {
            let extra = if w.has_common_pattern {
                ", common pattern"
            } else {
                ""
            };
            println!(
                "  • {} [{}] — ~{:.0} bits ({}{})",
                w.entry.title, w.entry.short_id, w.entropy_bits, w.strength, extra
            );
        }
        println!();
    }
    if !report.old.is_empty() {
        println!(
            "Old passwords ({}, >= {} days):",
            report.old.len(),
            report.max_password_age_days
        );
        for o in &report.old {
            println!(
                "  • {} [{}] — {} days old",
                o.entry.title, o.entry.short_id, o.age_days
            );
        }
        println!();
    }
    if !report.custom_field_issues.is_empty() {
        println!(
            "Secret custom field issues ({}):",
            report.custom_field_issues.len()
        );
        for c in &report.custom_field_issues {
            println!(
                "  • {} [{}] field '{}': {}",
                c.entry.title, c.entry.short_id, c.field_name, c.reason
            );
        }
        println!();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_export(
    cfg: &Config,
    vault_override: Option<&Path>,
    path: &Path,
    format: CliExportFormat,
    plain: bool,
    filter: Option<&str>,
    tag: Option<&str>,
    yes: bool,
) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    let subset = filter_entries_for_export(&session.data, filter, tag);
    let count = subset.entries.len();
    session.lock();

    let fmt = match format {
        CliExportFormat::Hush => ExportFormat::Hush,
        CliExportFormat::Json => ExportFormat::Json,
        CliExportFormat::Csv => ExportFormat::Csv,
    };

    match fmt {
        ExportFormat::Hush => {
            let pw = if let Ok(p) = std::env::var("HUSH_EXPORT_PASSWORD") {
                Zeroizing::new(p)
            } else {
                println!("Set a password to protect the exported .hush archive:");
                prompt_new_master_password()?
            };
            export_to_path(&subset, path, fmt, Some(pw.as_bytes()), cfg.kdf_params())?;
            println!("Exported {count} entries (encrypted) to {}", path.display());
        }
        ExportFormat::Json | ExportFormat::Csv => {
            if !plain && !yes {
                eprintln!(
                    "WARNING: Exporting in {:?} writes ALL PASSWORDS IN PLAINTEXT to {}.",
                    fmt,
                    path.display()
                );
                let ok = prompt_yes_no("Continue with plaintext export?", false)?;
                if !ok {
                    return Err(HushError::Cancelled);
                }
            }
            export_to_path(&subset, path, fmt, None, cfg.kdf_params())?;
            println!(
                "Exported {count} entries (PLAINTEXT) to {}. Delete it securely once done.",
                path.display()
            );
        }
    }
    Ok(())
}

fn handle_import(
    cfg: &Config,
    vault_override: Option<&Path>,
    path: &Path,
    format: CliImportFormat,
    conflict: CliConflictMode,
) -> Result<()> {
    let fmt = match format {
        CliImportFormat::Auto => ImportFormat::Auto,
        CliImportFormat::Hush => ImportFormat::Hush,
        CliImportFormat::Json => ImportFormat::Json,
        CliImportFormat::Csv => ImportFormat::Csv,
    };
    let mode = match conflict {
        CliConflictMode::Skip => ConflictMode::Skip,
        CliConflictMode::Overwrite => ConflictMode::Overwrite,
        CliConflictMode::KeepBoth => ConflictMode::KeepBoth,
    };

    let needs_pw = matches!(fmt, ImportFormat::Hush)
        || (matches!(fmt, ImportFormat::Auto) && is_encrypted_file(path)?);
    let import_pw = if needs_pw {
        if let Ok(p) = std::env::var("HUSH_IMPORT_PASSWORD") {
            Some(Zeroizing::new(p))
        } else {
            Some(prompt_password("Archive password: ")?)
        }
    } else {
        None
    };

    let incoming = read_entries_from_path(path, fmt, import_pw.as_deref().map(|p| p.as_bytes()))?;

    let mut session = open_vault(cfg, vault_override)?;
    let summary = merge_entries(&mut session.data, incoming, mode);
    if summary.added > 0 || summary.overwritten > 0 {
        session.save()?;
    }
    session.lock();

    println!(
        "Import complete ({} found): {} added, {} overwritten, {} skipped.",
        summary.source_total, summary.added, summary.overwritten, summary.skipped
    );
    Ok(())
}

fn handle_passwd(cfg: &Config, vault_override: Option<&Path>) -> Result<()> {
    let mut session = open_vault(cfg, vault_override)?;
    println!("Enter a new master password (KDF parameters from config will be applied):");
    let new_pw = prompt_new_master_password()?;
    session.change_master_password(new_pw.as_bytes(), cfg.kdf_params())?;
    session.lock();
    println!("Master password updated and vault re-encrypted.");
    Ok(())
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
