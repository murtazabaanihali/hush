# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `hush`, **please do not open a public issue**.

Report it privately via GitHub Security Advisories (Repository → **Security** → **Report a vulnerability**). Include:
- Affected version and operating system
- Description of the issue and impact
- Minimal reproduction steps (without any real credentials)

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.

**Maintainer:** Murtaza Baanihali ([dhem.io](https://dhem.io))

## Supported Versions

Security fixes are applied to the latest minor release on the default branch.

## Cryptographic Design Summary

- **KDF:** Argon2id v0x13 (default `64 MiB`, `t=3`, `p=4`, random 32-byte salt; minimum `19 MiB` enforced)
- **Cipher:** XChaCha20-Poly1305 (random 24-byte nonce per write)
- **AAD:** Entire 80-byte vault header authenticated against tampering
- **Memory:** `zeroize` / `Zeroizing<T>` used for keys and secret buffers; explicit wipe on lock/exit
- **Clipboard:** Platform privacy hints (`x-kde-passwordManagerHint`, `org.nspasteboard.ConcealedType`, Windows `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0`) and hash-checked TTL clearing

## Known Limitations

- Process memory locking (`mlock` / `VirtualLock`) is not yet enforced; OS swap encryption is recommended.
- On Wayland, clipboard persistence and privacy-hint respect depend on the compositor and clipboard manager.
- Plaintext JSON/CSV exports are unencrypted by definition—always use encrypted `.hush` exports unless migrating data, and delete plaintext files promptly.
