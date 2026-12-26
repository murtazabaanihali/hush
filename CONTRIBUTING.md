# Contributing to hush

Thanks for helping make `hush` faster, cleaner, and safer. Created and maintained by **Murtaza Baanihali** ([dhem.io](https://dhem.io)).

## Development Setup

Requirements:
- Rust stable (`>= 1.80`)
- Standard OS build tools (no OpenSSL required — all crypto is pure Rust)

```bash
git clone https://github.com/murtazabaanihali/hush.git
cd hush
cargo test
cargo clippy --all-targets
```

## Making Changes

1. Create a feature branch before making edits (do not commit directly to `main`).
2. Keep changes focused and minimal—match existing module boundaries in `src/`.
3. Add or update tests for behavior changes (`tests/cli_tests.rs` or unit tests).
4. Run formatting, lints, and tests before opening a PR:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Security-Sensitive Areas

Please take extra care when modifying:
- `src/crypto.rs` — Argon2id / XChaCha20-Poly1305 primitives and `Zeroizing` wrappers.
- `src/vault.rs` — binary header format, AAD binding, atomic write, and permissions.
- `src/clipboard.rs` — OS history-exclusion flags and hash-verified clearing.
- `src/portability.rs` — encrypted vs. plaintext import/export boundaries.

Do **not** log, print, or include plaintext passwords in errors, debug output, or audit reports.

## Reporting Bugs & Ideas

- Open an issue with your OS, terminal, `hush --version`, and steps to reproduce.
- For **security vulnerabilities**, please follow [SECURITY.md](SECURITY.md) instead of filing a public issue.
