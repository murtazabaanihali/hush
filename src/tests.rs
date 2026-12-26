use chrono::{Duration, Utc};
use tempfile::tempdir;

use crate::audit::run_audit;
use crate::config::{AuditConfig, GeneratorConfig};
use crate::crypto::{
    constant_time_eq, decrypt_with_aad, derive_key, encrypt_with_aad, random_nonce, random_salt,
    KdfParams,
};
use crate::error::HushError;
use crate::generator::{
    contains_common_pattern, estimate_entropy_bits, generate_passphrase, generate_password,
    strength_for_entropy, Strength,
};
use crate::model::{CustomField, Entry, FieldKind, VaultData};
use crate::portability::{
    export_to_path, merge_entries, read_entries_from_path, ConflictMode, ExportFormat, ImportFormat,
};
use crate::vault::{backup_path_for, open_bytes, seal_bytes, VaultSession};

#[test]
fn crypto_roundtrip_and_aad_tamper_detection() {
    let params = KdfParams::fast_for_test();
    let salt = random_salt();
    let nonce = random_nonce();
    let key = derive_key(b"correct-horse-battery-staple", &salt, &params).unwrap();
    let aad = b"hush-header-v1";
    let plaintext = b"super-secret-payload";

    let ct = encrypt_with_aad(&key, &nonce, plaintext, aad).unwrap();
    let pt = decrypt_with_aad(&key, &nonce, &ct, aad).unwrap();
    assert_eq!(pt.as_slice(), plaintext);

    // Wrong AAD fails
    assert!(matches!(
        decrypt_with_aad(&key, &nonce, &ct, b"tampered-header"),
        Err(HushError::DecryptionFailed)
    ));

    // Wrong key fails
    let wrong_key = derive_key(b"wrong-password", &salt, &params).unwrap();
    assert!(matches!(
        decrypt_with_aad(&wrong_key, &nonce, &ct, aad),
        Err(HushError::DecryptionFailed)
    ));

    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
}

#[test]
fn vault_lifecycle_password_rotation_and_backup() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.hush");
    let kdf = KdfParams::fast_for_test();

    let mut session = VaultSession::create(path.clone(), b"initial-pass", kdf, true).unwrap();
    let mut entry = Entry::new("GitHub", "octocat", "gh_pass_9988");
    entry.custom_fields.push(CustomField::new(
        "ssh_key_pass",
        "ssh_secret",
        FieldKind::Secret,
    ));
    session.data.entries.push(entry);
    session.save().unwrap();
    assert!(backup_path_for(&path).exists());

    // Re-open with original password
    let mut reopened = VaultSession::open(path.clone(), b"initial-pass", true).unwrap();
    assert_eq!(reopened.data.entries.len(), 1);
    assert_eq!(
        reopened.data.entries[0].custom_fields[0].value,
        "ssh_secret"
    );

    // Rotate master password
    reopened
        .change_master_password(b"rotated-pass!", kdf)
        .unwrap();
    drop(reopened);

    // Old password rejected, new password succeeds
    assert!(matches!(
        VaultSession::open(path.clone(), b"initial-pass", true),
        Err(HushError::DecryptionFailed)
    ));
    let after = VaultSession::open(path, b"rotated-pass!", true).unwrap();
    assert_eq!(after.data.entries[0].title, "GitHub");
}

#[test]
fn vault_header_tamper_fails_seal_open() {
    let mut data = VaultData::new();
    data.entries.push(Entry::new("Bank", "me", "s3cr3t!"));
    let mut sealed = seal_bytes(&data, b"master", KdfParams::fast_for_test()).unwrap();

    // Flip a bit in KDF memory field (part of AAD)
    sealed[13] ^= 0x01;
    assert!(open_bytes(&sealed, b"master").is_err());
}

#[test]
fn model_search_ambiguity_and_password_age_tracking() {
    let mut data = VaultData::new();
    let mut e1 = Entry::new("GitHub Personal", "alice", "pw1");
    e1.tags = vec!["dev".into(), "personal".into()];
    e1.favorite = true;
    let e2 = Entry::new("GitHub Work", "alice@corp.io", "pw2");
    data.entries.push(e1);
    data.entries.push(e2);

    // Ambiguous query returns AmbiguousQuery error
    assert!(matches!(
        data.resolve_index("GitHub"),
        Err(HushError::AmbiguousQuery { .. })
    ));
    // Exact title succeeds
    assert_eq!(data.resolve_index("github personal").unwrap(), 0);
    // Tag filter works
    assert_eq!(data.filtered_indices("", Some("dev"), false), vec![0]);
    // Favorites filter works
    assert_eq!(data.filtered_indices("", None, true), vec![0]);

    // Updating password resets password_updated_at only if value changes
    let entry = &mut data.entries[0];
    let old_ts = Utc::now() - Duration::days(200);
    entry.password_updated_at = old_ts;
    entry.set_password("pw1".to_string()); // unchanged
    assert_eq!(entry.password_updated_at, old_ts);
    entry.set_password("pw1-new".to_string()); // changed
    assert!(entry.password_updated_at > old_ts);
}

#[test]
fn generator_and_entropy_behavior() {
    let cfg = GeneratorConfig {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: true,
        ..Default::default()
    };
    let pw = generate_password(&cfg).unwrap();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
    assert!(!pw
        .chars()
        .any(|c| matches!(c, '0' | 'O' | '1' | 'l' | 'I' | '|')));
    assert!(matches!(
        strength_for_entropy(estimate_entropy_bits(&pw)),
        Strength::Strong | Strength::Excellent
    ));

    let phrase = generate_passphrase(6, "-").unwrap();
    assert_eq!(phrase.split('-').count(), 6);
    assert!(estimate_entropy_bits(&phrase) >= 50.0);

    assert!(contains_common_pattern("MyPassword123!"));
    assert!(estimate_entropy_bits("password123") < 35.0);
}

#[test]
fn audit_flags_all_categories() {
    let mut data = VaultData::new();
    let e_empty = Entry::new("Empty", "u", "");
    let e_dup1 = Entry::new("Dup1", "u", "password123");
    let mut e_dup2 = Entry::new("Dup2", "u", "password123");
    e_dup2
        .custom_fields
        .push(CustomField::new("api", "password123", FieldKind::Secret));
    e_dup2
        .custom_fields
        .push(CustomField::new("token", "   ", FieldKind::Secret));
    let mut e_old = Entry::new("Old", "u", "X!9vK2#mL7@qP4$zR8");
    e_old.password_updated_at = Utc::now() - Duration::days(365);

    data.entries.extend([e_empty, e_dup1, e_dup2, e_old]);

    let report = run_audit(&data, &AuditConfig::default());
    assert_eq!(report.empty.len(), 1);
    assert_eq!(report.reused.len(), 1);
    assert_eq!(report.reused[0].count, 2);
    assert_eq!(report.weak.len(), 2);
    assert_eq!(report.old.len(), 1);
    assert_eq!(report.custom_field_issues.len(), 2);
    assert!(report.score < 60);
}

#[test]
fn portability_conflict_modes_and_roundtrips() {
    let dir = tempdir().unwrap();
    let json_path = dir.path().join("dump.json");
    let csv_path = dir.path().join("dump.csv");
    let hush_path = dir.path().join("dump.hush");

    let mut source = VaultData::new();
    let mut e = Entry::new("Notion", "me@x.io", "pw-new");
    e.tags = vec!["notes".into()];
    e.custom_fields
        .push(CustomField::new("recovery", "ABCD-1234", FieldKind::Secret));
    source.entries.push(e);

    let kdf = KdfParams::fast_for_test();
    export_to_path(&source, &json_path, ExportFormat::Json, None, kdf).unwrap();
    export_to_path(&source, &csv_path, ExportFormat::Csv, None, kdf).unwrap();
    export_to_path(
        &source,
        &hush_path,
        ExportFormat::Hush,
        Some(b"exp-pw"),
        kdf,
    )
    .unwrap();

    let from_json = read_entries_from_path(&json_path, ImportFormat::Auto, None).unwrap();
    let from_csv = read_entries_from_path(&csv_path, ImportFormat::Auto, None).unwrap();
    let from_hush =
        read_entries_from_path(&hush_path, ImportFormat::Auto, Some(b"exp-pw")).unwrap();
    assert_eq!(from_json[0].custom_fields[0].value, "ABCD-1234");
    assert_eq!(from_csv[0].custom_fields[0].value, "ABCD-1234");
    assert_eq!(from_hush[0].custom_fields[0].value, "ABCD-1234");

    // Skip
    let mut target = VaultData::new();
    target
        .entries
        .push(Entry::new("Notion", "me@x.io", "pw-old"));
    let s = merge_entries(&mut target, from_json.clone(), ConflictMode::Skip);
    assert_eq!(s.skipped, 1);
    assert_eq!(target.entries[0].password, "pw-old");

    // Overwrite
    let s = merge_entries(&mut target, from_csv, ConflictMode::Overwrite);
    assert_eq!(s.overwritten, 1);
    assert_eq!(target.entries[0].password, "pw-new");

    // KeepBoth
    let s = merge_entries(&mut target, from_hush, ConflictMode::KeepBoth);
    assert_eq!(s.added, 1);
    assert_eq!(target.entries.len(), 2);
}

#[test]
fn cli_command_definitions_are_valid() {
    use clap::CommandFactory;
    crate::cli::Cli::command().debug_assert();
}
