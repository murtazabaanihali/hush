# hush — Agent Instructions

`hush` is a cross-platform, offline-first CLI and TUI password manager written in Rust. All vault data (including metadata) is stored in a single file encrypted with Argon2id + XChaCha20-Poly1305.

## Commands

Run from the repository root (`hush/`).

- Check: `cargo check --all-targets`
- Format check: `cargo fmt --check` (apply: `cargo fmt`)
- Lint: `cargo clippy --all-targets -- -D warnings`
- Test all: `cargo test`
- Focused test: `cargo test <test_name>` (e.g. `cargo test audit_flags_all_categories` or `cargo test --test cli_tests`)
- Release build: `cargo build --release` (stripped, LTO, `opt-level = "s"`)

## Project Map

- `src/main.rs` — CLI entrypoint, command handlers, and first-run dispatch (launches TUI when invoked with no subcommand).
- `src/cli.rs` — `clap` derive definitions for all subcommands, flags, and hidden `__clipboard-clear` helper.
- `src/crypto.rs` — Argon2id v0x13 key derivation, XChaCha20-Poly1305 AEAD with AAD, SHA-256, and constant-time equality.
- `src/vault.rs` — 80-byte fixed `HUSHVLT\0` binary format (authenticated as AAD), atomic temp-file writes with `0600` Unix perms and `.bak` backup, and `VaultSession`.
- `src/model.rs` — `VaultData`, `Entry`, `CustomField`, fuzzy relevance scorer, entry lookup/ambiguity checks, and `wipe()` / `Drop` zeroization.
- `src/config.rs` — TOML config (`directories::ProjectDirs`), env overrides (`HUSH_CONFIG`, `HUSH_VAULT`), and `hush config set` validation.
- `src/clipboard.rs` — `arboard` wrapper with OS history-exclusion hints (`SetExtLinux`, `SetExtApple`, `SetExtWindows`), hash-verified clear, and detached TTL helper spawn.
- `src/generator.rs` — `OsRng` random password & 512-word passphrase generator, entropy estimator, and weak-pattern check.
- `src/audit.rs` — Offline vault health audit (empty, reused by SHA-256 hash, weak, old, secret custom-field issues) and 0–100 score.
- `src/portability.rs` — Encrypted `.hush`, plain JSON (hush + Bitwarden), and CSV (hush + Bitwarden/Chrome/Firefox) import/export and conflict merging.
- `src/setup.rs` — Interactive first-run setup wizard and hidden password prompts (`rpassword`).
- `src/tui/` — `ratatui` + `crossterm` UI (`mod.rs` state/event loop/timers, `ui.rs` rendering, `theme.rs` palette).
- `src/tests.rs` — Unit tests for crypto, vault, model, generator, audit, and portability.
- `tests/cli_tests.rs` — End-to-end CLI tests using `tempfile` and `HUSH_*` env vars.

## Working Agreements

- Create a new branch before making project changes in Git; do not commit directly to `main`.
- Keep all crypto pure Rust (no OpenSSL / native C crypto deps) and keep `arboard` with `default-features = false` so cross-platform builds stay lean.
- Never log, print, or include plaintext passwords in errors, debug output, list JSON, or audit reports.
- Wrap derived keys and password inputs in `Zeroizing<T>`; keep `VaultData::take_entries()` instead of cloning secrets out of `VaultData`.
- Keep the entire 80-byte vault header passed as AAD on encrypt/decrypt; bump `VAULT_FORMAT_VERSION` if changing wire layout.
- Test CLI changes with `HUSH_CONFIG`, `HUSH_VAULT`, and `HUSH_PASSWORD` inside a `tempdir()` so local user vaults are never touched.
- If adding JS/TS tooling later, use `bun`/`bunx` rather than `npm`/`npx`.

## Definition of Done

- Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`; report any check not run.
- Add or update tests in `src/tests.rs` or `tests/cli_tests.rs` for behavior changes.
- Update `README.md`, `SECURITY.md`, or CI workflows if CLI flags, config keys, or vault/crypto behavior change.
