# hush

**Lean, fast, zero-metadata-leak terminal password manager.**

*Made by [Murtaza Baanihali](https://dhem.io) · [dhem.io](https://dhem.io)*

`hush` is a single-binary, offline-first CLI & TUI password manager that works natively on **Linux, macOS, and Windows**. Your entire vault—titles, usernames, URLs, tags, notes, custom fields, and passwords—lives inside **one encrypted file** authenticated with **Argon2id + XChaCha20-Poly1305**.

<p align="center">
  <img src="assets/vault.png" alt="hush main TUI vault view" width="900" />
</p>

## Intro Video

<p align="center">
  <a href="assets/hush-intro.mp4">
    <img src="assets/intro-poster.png" alt="Watch the hush intro video (46s)" width="900" />
  </a>
</p>

<p align="center">
  <a href="assets/hush-intro.mp4"><strong>▶ Watch the 46s intro video</strong></a> · 1080p60 with audio
</p>

## Screenshots

| Unlock Vault | Offline Health Audit | Password Generator |
| :---: | :---: | :---: |
| ![hush unlock screen](assets/unlock.png) | ![hush offline health audit](assets/audit.png) | ![hush password generator](assets/generator.png) |

---

## Why hush?

- **Zero metadata leakage** — Unlike `pass`/`gopass`/`passage`, filenames and folder structures are never exposed on disk or in Git.
- **Fast dual interface** — Launch `hush` for a snappy keyboard-driven TUI, or script any operation from the CLI (`hush get`, `hush add`, `hush audit`, etc.).
- **OS-level clipboard privacy** — Copies secrets with native history-exclusion hints on Linux (`x-kde-passwordManagerHint`), macOS (`org.nspasteboard.ConcealedType`), and Windows (`ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0`).
- **Smart auto-clear timer** — Configurable clipboard expiry (default `15s`) with a live countdown bar. Verifies a SHA-256 hash before clearing so it never wipes something new you copied. Even works after CLI/TUI exit via a detached helper.
- **First-run setup wizard** — Guides you through vault location, clipboard expiry, idle auto-lock, generator length, and master password on first launch.
- **Custom fields & notes** — Store API keys, SSH passphrases, recovery codes, URLs, and arbitrary `text` / `secret` / `url` / `note` fields.
- **100% offline health audit** — Flags empty, reused, weak, old passwords, and custom-field issues with a 0–100 vault score.
- **Portable import & export** — Password-protected encrypted `.hush` archives, plus plain JSON and CSV (including auto-detection for **Bitwarden JSON/CSV**, Chrome, and Firefox CSV exports).
- **Lean & deterministic memory wiping** — Pure-Rust cryptography (zero OpenSSL deps), `zeroize` wiping on drop/lock, and idle auto-lock.

---

## Security Model

| Layer | Implementation |
|---|---|
| Key derivation | **Argon2id** (`v0x13`), default `64 MiB`, `t=3`, `p=4`, unique 32-byte salt |
| Encryption | **XChaCha20-Poly1305** AEAD, fresh random 24-byte nonce on every save |
| Header integrity | Entire 80-byte binary header (`magic`, `version`, `cipher`, `KDF params`, `salt`, `nonce`) authenticated as AAD |
| Persistence | Atomic temp-file write → `fsync` → `chmod 0600` (Unix) → rename, optional rolling `.bak` |
| Memory handling | `Zeroizing<T>` wrappers for derived keys and password buffers; explicit wipe on lock/exit |
| Clipboard | Platform history-exclusion flags + hash-verified TTL auto-clear |

> **Note:** `hush` is zero-knowledge and offline-only. There is no recovery mechanism if you forget your master password—keep an encrypted `.hush` backup somewhere safe.

---

## Install

Prebuilt binaries are published automatically on every release via [GitHub Releases](https://github.com/murtazabaanihali/hush/releases) (no Rust required).

### One-line install (recommended)

**Linux & macOS** (auto-detects OS + CPU, verifies SHA-256, no `sudo` required):
```bash
curl -fsSL https://raw.githubusercontent.com/murtazabaanihali/hush/main/install.sh | sh
```

**Windows** (PowerShell — verifies SHA-256 and adds to `PATH`):
```powershell
irm https://raw.githubusercontent.com/murtazabaanihali/hush/main/install.ps1 | iex
```

*(Pin a specific version with `HUSH_VERSION=v1.0.0` or custom folder with `HUSH_INSTALL_DIR=/path`.)*

### Manual download

<details>
<summary>Direct archive commands per OS</summary>

#### Linux
```bash
# x86_64
curl -fsSL https://github.com/murtazabaanihali/hush/releases/latest/download/hush-x86_64-unknown-linux-gnu.tar.gz \
  | sudo tar -xz -C /usr/local/bin hush

# ARM64 (aarch64)
curl -fsSL https://github.com/murtazabaanihali/hush/releases/latest/download/hush-aarch64-unknown-linux-gnu.tar.gz \
  | sudo tar -xz -C /usr/local/bin hush
```

#### macOS
```bash
# Apple Silicon (M1–M4)
curl -fsSL https://github.com/murtazabaanihali/hush/releases/latest/download/hush-aarch64-apple-darwin.tar.gz \
  | sudo tar -xz -C /usr/local/bin hush

# Intel
curl -fsSL https://github.com/murtazabaanihali/hush/releases/latest/download/hush-x86_64-apple-darwin.tar.gz \
  | sudo tar -xz -C /usr/local/bin hush
```

#### Windows (PowerShell)
```powershell
irm https://github.com/murtazabaanihali/hush/releases/latest/download/hush-x86_64-pc-windows-msvc.zip -OutFile hush.zip
Expand-Archive hush.zip -DestinationPath "$env:USERPROFILE\.local\bin" -Force
Remove-Item hush.zip
```
</details>

### From source (any OS, requires Rust >= 1.80)

```bash
cargo install --git https://github.com/murtazabaanihali/hush
```

---

## Quick Start

Run `hush` for the first time to launch the interactive setup wizard:

```bash
hush
```

You'll be prompted for:
1. Vault file path (defaults to your OS data directory)
2. Clipboard auto-clear timeout (default `15s`, `0` = never)
3. Idle vault auto-lock timeout (default `300s`, `0` = disabled)
4. Default password generator length (default `20`)
5. Whether to keep a rolling encrypted `.bak` backup on save
6. Master password (with live strength estimate)

---

## CLI Cheat Sheet

```bash
# Setup & config
hush init                          # Run setup wizard again
hush config show                   # Show active config & file path
hush config set clipboard_ttl_secs 30
hush config set auto_lock_secs 180

# Common vault operations
hush add GitHub -u dev@example.com --url https://github.com -t dev,work \
  --field org=acme --secret-field api_token=ghp_xxx --gen --copy
hush list                          # List all entries
hush list --filter git --tag dev   # Filter by query and/or tag
hush list --favorites --json       # JSON metadata (passwords omitted)
hush search aws                    # Shorthand fuzzy search
hush get GitHub                    # Copy password (auto-clears after TTL)
hush get GitHub -u                 # Copy username
hush get GitHub --field api_token  # Copy secret custom field
hush get GitHub --show             # Print to stdout (for pipes)
hush edit GitHub --gen --note "Rotated key"
hush rm GitHub                     # Delete entry (with confirmation)

# Generator & clipboard
hush gen --length 28               # Random password
hush gen --passphrase --words 6    # Memorable diceware passphrase
hush gen --copy                    # Generate & copy with TTL
hush clear                         # Clear clipboard immediately

# Offline health audit
hush audit                         # Colored terminal report + score
hush audit --json                  # Machine-readable JSON report

# Import & export
hush export backup.hush                         # Encrypted .hush archive (default)
hush export dump.json --format json --plain     # Plain JSON (prompts warning)
hush export dump.csv --format csv --plain       # Plain CSV (prompts warning)
hush import backup.hush                         # Auto-detects encrypted/JSON/CSV
hush import bitwarden.json --on-conflict skip   # skip | overwrite | keep-both
hush import chrome.csv

# Security
hush passwd                        # Change master password & rotate salt/KDF
```

### Environment variables

| Variable | Purpose |
|---|---|
| `HUSH_VAULT` | Override vault file path (same as `--vault`) |
| `HUSH_CONFIG` | Override config file path |
| `HUSH_PASSWORD` | Master password for non-interactive CLI/CI use |
| `HUSH_ENTRY_PASSWORD` | Entry password for non-interactive `hush add` |
| `HUSH_EXPORT_PASSWORD` | Password for encrypted `hush export` |
| `HUSH_IMPORT_PASSWORD` | Password for encrypted `hush import` |

---

## TUI Shortcuts

| Key | Action |
|---|---|
| `/` | Fuzzy search filter |
| `j` / `k` / `↑` / `↓` | Navigate entries |
| `Enter` / `y` | Copy password (or selected custom field) |
| `u` / `o` | Copy username / URL |
| `1`–`9` or `J` / `K` | Copy or select custom field |
| `p` | Peek / mask password and secret fields |
| `x` | Clear clipboard immediately |
| `a` / `e` / `d` | Add / edit / delete entry |
| `f` / `F` | Toggle favorite / filter favorites |
| `g` | Password & passphrase generator |
| `A` | Offline password health audit (Enter jumps to entry) |
| `I` / `E` | Import / export modal |
| `S` | Settings modal |
| `L` | Lock vault & wipe memory |
| `?` | Help overlay |
| `q` / `Ctrl+C` | Quit (active clipboard timer hands off to helper) |

---

## Syncing Across Devices

Because your vault is a single encrypted file with zero leaked metadata, you can store it in **Syncthing**, **iCloud Drive**, **Dropbox**, **Nextcloud**, or **OneDrive** by pointing `vault_path` to that folder (or via `--vault`).

---

## Author

Created and maintained by **Murtaza Baanihali** — [dhem.io](https://dhem.io)

---

## License

[MIT](LICENSE) © [Murtaza Baanihali](https://dhem.io)
