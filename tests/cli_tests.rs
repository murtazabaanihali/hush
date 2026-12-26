use std::fs;
use std::process::Command;

use tempfile::tempdir;

fn hush_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hush"))
}

#[test]
fn end_to_end_cli_lifecycle() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let vault_path = dir.path().join("test.hush");
    let export_enc = dir.path().join("backup.hush");
    let export_json = dir.path().join("plain.json");
    let export_csv = dir.path().join("plain.csv");
    let vault2_path = dir.path().join("restored.hush");
    // Use OWASP minimum KDF params in debug tests to keep test runtime fast while
    // exercising the full Argon2id + XChaCha20-Poly1305 path.
    fs::write(
        &cfg_path,
        "kdf_memory_kib = 19456\nkdf_iterations = 1\nkdf_parallelism = 1\n",
    )
    .unwrap();

    let run = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = hush_cmd();
        cmd.args(args)
            .env("HUSH_CONFIG", &cfg_path)
            .env("HUSH_VAULT", &vault_path)
            .env("HUSH_PASSWORD", "Str0ng!Master#Pass99");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("failed to execute hush")
    };

    // 1. Non-interactive init
    let out = run(
        &[
            "init",
            "--non-interactive",
            "--clipboard-ttl",
            "10",
            "--auto-lock",
            "120",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(vault_path.exists());
    assert!(cfg_path.exists());

    // 2. Add entry with custom fields, secret field, tags, notes, favorite
    let out = run(
        &[
            "add",
            "GitHub",
            "-u",
            "dev@example.com",
            "--url",
            "https://github.com",
            "-t",
            "dev,code",
            "-n",
            "Primary coding account",
            "--field",
            "org=hush-oss",
            "--secret-field",
            "api_token=ghp_super_secret_1234567890",
            "--favorite",
        ],
        &[("HUSH_ENTRY_PASSWORD", "password123")],
    );
    assert!(
        out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Add a second entry sharing the same weak password + generated strong entry
    let out = run(
        &["add", "GitLab", "-u", "dev@example.com"],
        &[("HUSH_ENTRY_PASSWORD", "password123")],
    );
    assert!(out.status.success());

    let out = run(
        &["add", "Cloudflare", "-u", "ops@example.com", "--gen"],
        &[],
    );
    assert!(out.status.success());

    // 4. Get password, username, custom secret field
    let out = run(&["get", "GitHub", "--show"], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "password123");

    let out = run(&["get", "GitHub", "--field", "api_token", "--show"], &[]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ghp_super_secret_1234567890"
    );

    // 5. List & filter JSON
    let out = run(&["list", "--filter", "git", "--json"], &[]);
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 2);

    // 6. Audit catches reused + weak passwords
    let out = run(&["audit", "--json"], &[]);
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["total_entries"], 3);
    assert_eq!(report["reused"].as_array().unwrap().len(), 1);
    assert!(report["weak"].as_array().unwrap().len() >= 2);
    assert!(report["score"].as_u64().unwrap() < 100);

    // 7. Export encrypted .hush, plain JSON, and plain CSV
    let out = run(
        &["export", export_enc.to_str().unwrap(), "--format", "hush"],
        &[("HUSH_EXPORT_PASSWORD", "Export!Pass#42")],
    );
    assert!(
        out.status.success(),
        "enc export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(export_enc.exists());

    let out = run(
        &[
            "export",
            export_json.to_str().unwrap(),
            "--format",
            "json",
            "--plain",
            "--yes",
        ],
        &[],
    );
    assert!(out.status.success());
    let json_text = fs::read_to_string(&export_json).unwrap();
    assert!(json_text.contains("ghp_super_secret_1234567890"));

    let out = run(
        &[
            "export",
            export_csv.to_str().unwrap(),
            "--format",
            "csv",
            "--plain",
            "--yes",
        ],
        &[],
    );
    assert!(out.status.success());
    assert!(fs::read_to_string(&export_csv).unwrap().contains("GitHub"));

    // 8. Import encrypted .hush into a brand new vault
    let mut cmd = hush_cmd();
    let out = cmd
        .args([
            "--vault",
            vault2_path.to_str().unwrap(),
            "init",
            "--non-interactive",
        ])
        .env("HUSH_CONFIG", &cfg_path)
        .env("HUSH_PASSWORD", "Second!Master#Pass")
        .output()
        .unwrap();
    assert!(out.status.success());

    let mut cmd = hush_cmd();
    let out = cmd
        .args([
            "--vault",
            vault2_path.to_str().unwrap(),
            "import",
            export_enc.to_str().unwrap(),
        ])
        .env("HUSH_CONFIG", &cfg_path)
        .env("HUSH_PASSWORD", "Second!Master#Pass")
        .env("HUSH_IMPORT_PASSWORD", "Export!Pass#42")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("3 added"));

    // Verify custom secret field survived encrypted roundtrip
    let mut cmd = hush_cmd();
    let out = cmd
        .args([
            "--vault",
            vault2_path.to_str().unwrap(),
            "get",
            "GitHub",
            "--field",
            "api_token",
            "--show",
        ])
        .env("HUSH_CONFIG", &cfg_path)
        .env("HUSH_PASSWORD", "Second!Master#Pass")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ghp_super_secret_1234567890"
    );

    // 9. Wrong password must fail cleanly
    let mut cmd = hush_cmd();
    let out = cmd
        .args(["list"])
        .env("HUSH_CONFIG", &cfg_path)
        .env("HUSH_VAULT", &vault_path)
        .env("HUSH_PASSWORD", "wrong-password")
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 10. Edit & remove
    let out = run(&["edit", "GitLab", "--gen", "--favorite", "true"], &[]);
    assert!(out.status.success());
    let out = run(&["rm", "GitLab", "--yes"], &[]);
    assert!(out.status.success());
    let out = run(&["list", "--json"], &[]);
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 2);

    // 11. Config set & show
    let out = run(&["config", "set", "clipboard_ttl_secs", "25"], &[]);
    assert!(out.status.success());
    let out = run(&["config", "show"], &[]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("clipboard_ttl_secs = 25"));

    // 12. Generator CLI
    let out = run(&["gen", "--length", "32"], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim().len(), 32);

    let out = run(&["gen", "--passphrase", "--words", "5"], &[]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .split('-')
            .count(),
        5
    );
}

#[test]
fn import_bitwarden_csv_and_json() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let vault_path = dir.path().join("bw.hush");
    let bw_csv = dir.path().join("bw.csv");
    let bw_json = dir.path().join("bw.json");

    fs::write(
        &bw_csv,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
         work,1,login,Linear,Project tool,,0,https://linear.app,alice@acme.io,Str0ngCsv!Pass123,\n",
    )
    .unwrap();

    fs::write(
        &bw_json,
        r#"{
            "items": [
                {
                    "name": "AWS Console",
                    "favorite": true,
                    "notes": "Prod account",
                    "login": {
                        "username": "admin",
                        "password": "Json!Password#9988",
                        "uris": [{"uri": "https://console.aws.amazon.com"}]
                    },
                    "fields": [
                        {"name": "account_id", "value": "123456789012", "type": 0},
                        {"name": "mfa_recovery", "value": "REC-999-888", "type": 1}
                    ]
                }
            ]
        }"#,
    )
    .unwrap();

    let run = |args: &[&str]| {
        hush_cmd()
            .args(args)
            .env("HUSH_CONFIG", &cfg_path)
            .env("HUSH_VAULT", &vault_path)
            .env("HUSH_PASSWORD", "Master!Test#12345")
            .output()
            .unwrap()
    };

    assert!(run(&["init", "--non-interactive"]).status.success());
    assert!(run(&["import", bw_csv.to_str().unwrap()]).status.success());
    assert!(run(&["import", bw_json.to_str().unwrap()]).status.success());

    let out = run(&["get", "Linear", "--show"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "Str0ngCsv!Pass123"
    );

    let out = run(&["get", "AWS Console", "--field", "mfa_recovery", "--show"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "REC-999-888");
}

#[test]
fn tampered_vault_rejected() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let vault_path = dir.path().join("tamper.hush");

    let out = hush_cmd()
        .args(["init", "--non-interactive"])
        .env("HUSH_CONFIG", &cfg_path)
        .env("HUSH_VAULT", &vault_path)
        .env("HUSH_PASSWORD", "Tamper!Test#12345")
        .output()
        .unwrap();
    assert!(out.status.success());

    // Flip a byte inside the header (authenticated as AAD)
    let mut bytes = fs::read(&vault_path).unwrap();
    bytes[25] ^= 0xFF;
    fs::write(&vault_path, bytes).unwrap();

    let out = hush_cmd()
        .args(["list"])
        .env("HUSH_CONFIG", &cfg_path)
        .env("HUSH_VAULT", &vault_path)
        .env("HUSH_PASSWORD", "Tamper!Test#12345")
        .output()
        .unwrap();
    assert!(!out.status.success());
}
