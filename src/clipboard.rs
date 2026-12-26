use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use arboard::Clipboard;
use zeroize::Zeroizing;

use crate::crypto::{constant_time_eq, sha256, sha256_hex};
use crate::error::{HushError, Result};

/// Copies a sensitive value to the OS clipboard with platform-native privacy hints
/// so clipboard history managers and cloud sync skip recording it.
pub fn copy_secret(secret: &str) -> Result<[u8; 32]> {
    let mut cb = Clipboard::new().map_err(|e| HushError::Clipboard(e.to_string()))?;

    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        cb.set()
            .exclude_from_history()
            .text(secret)
            .map_err(|e| HushError::Clipboard(e.to_string()))?;
    }

    #[cfg(target_os = "macos")]
    {
        use arboard::SetExtApple;
        cb.set()
            .exclude_from_history()
            .text(secret)
            .map_err(|e| HushError::Clipboard(e.to_string()))?;
    }

    #[cfg(target_os = "windows")]
    {
        use arboard::SetExtWindows;
        cb.set()
            .exclude_from_history()
            .exclude_from_monitoring()
            .exclude_from_cloud()
            .text(secret)
            .map_err(|e| HushError::Clipboard(e.to_string()))?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        cb.set_text(secret)
            .map_err(|e| HushError::Clipboard(e.to_string()))?;
    }

    Ok(sha256(secret.as_bytes()))
}

/// Copies a non-secret value (such as a username or URL) to the OS clipboard.
pub fn copy_plain(value: &str) -> Result<()> {
    let mut cb = Clipboard::new().map_err(|e| HushError::Clipboard(e.to_string()))?;
    cb.set_text(value)
        .map_err(|e| HushError::Clipboard(e.to_string()))
}

/// Clears the clipboard unconditionally.
pub fn clear_now() -> Result<()> {
    let mut cb = Clipboard::new().map_err(|e| HushError::Clipboard(e.to_string()))?;
    let _ = cb.clear();
    let _ = cb.set_text("");
    Ok(())
}

/// Clears the clipboard ONLY if its current contents still match `expected_hash`.
/// Prevents wiping something unrelated the user copied after the secret.
/// Returns `Ok(true)` if cleared, `Ok(false)` if clipboard content had already changed.
pub fn clear_if_matches(expected_hash: &[u8; 32]) -> Result<bool> {
    let mut cb = Clipboard::new().map_err(|e| HushError::Clipboard(e.to_string()))?;
    let current = match cb.get_text() {
        Ok(text) => Zeroizing::new(text),
        Err(_) => return Ok(false),
    };
    let current_hash = sha256(current.as_bytes());
    if constant_time_eq(&current_hash, expected_hash) {
        let _ = cb.clear();
        let _ = cb.set_text("");
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Copies a secret and spawns a detached background process to clear it after `ttl_secs`
/// (if `ttl_secs > 0`). Suitable for CLI commands that exit immediately.
pub fn copy_secret_with_ttl(secret: &str, ttl_secs: u64) -> Result<()> {
    let hash = copy_secret(secret)?;
    if ttl_secs > 0 {
        let _ = spawn_clear_helper(&hash, ttl_secs);
    }
    Ok(())
}

/// Spawns a detached `hush __clipboard-clear` helper so the clipboard expires even after
/// the parent CLI or TUI process exits.
pub fn spawn_clear_helper(hash: &[u8; 32], ttl_secs: u64) -> Result<()> {
    if ttl_secs == 0 {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(HushError::Io)?;
    let hash_hex = hex::encode(hash);

    let mut cmd = Command::new(exe);
    cmd.args([
        "__clipboard-clear",
        "--hash",
        &hash_hex,
        "--ttl",
        &ttl_secs.to_string(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Start a new session so the helper survives terminal close / parent exit.
        unsafe {
            cmd.pre_exec(|| {
                // SAFETY: setsid is async-signal-safe. Ignore failure if already leader.
                extern "C" {
                    fn setsid() -> i32;
                }
                let _ = setsid();
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    cmd.spawn().map_err(HushError::Io)?;
    Ok(())
}

/// Entrypoint for the hidden `__clipboard-clear` subcommand.
pub fn run_clear_helper(hash_hex: &str, ttl_secs: u64) -> Result<()> {
    let raw = hex::decode(hash_hex)
        .map_err(|e| HushError::InvalidInput(format!("Invalid clipboard hash: {e}")))?;
    if raw.len() != 32 {
        return Err(HushError::InvalidInput(
            "Clipboard hash must be 32 bytes".into(),
        ));
    }
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&raw);

    if ttl_secs > 0 {
        thread::sleep(Duration::from_secs(ttl_secs));
    }
    let _ = clear_if_matches(&expected);
    Ok(())
}

/// Helper to compute hex hash for display/debug if needed.
#[allow(dead_code)]
pub fn secret_hash_hex(secret: &str) -> String {
    sha256_hex(secret.as_bytes())
}

/// Returns true if the current environment likely runs inside a Wayland session.
pub fn is_wayland_session() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
