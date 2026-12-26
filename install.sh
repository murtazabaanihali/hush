#!/bin/sh
# hush installer for Linux and macOS (x86_64 & aarch64)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/murtazabaanihali/hush/main/install.sh | sh
# Optional env vars:
#   HUSH_VERSION=v1.0.0        Install a specific release tag (default: latest)
#   HUSH_INSTALL_DIR=/path     Override install directory

set -eu

REPO="murtazabaanihali/hush"
BIN_NAME="hush"

log() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "Required command not found: $1"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)  target_os="unknown-linux-gnu" ;;
        Darwin) target_os="apple-darwin" ;;
        *)      err "Unsupported OS: $os (for Windows, use install.ps1 in PowerShell)" ;;
    esac

    case "$arch" in
        x86_64 | amd64)   target_arch="x86_64" ;;
        aarch64 | arm64)  target_arch="aarch64" ;;
        *)                err "Unsupported CPU architecture: $arch" ;;
    esac

    printf '%s-%s' "$target_arch" "$target_os"
}

verify_checksum() {
    archive_path="$1"
    archive_name="$2"
    sums_path="$3"

    expected="$(grep "  ${archive_name}\$" "$sums_path" | awk '{print $1}' | head -n 1)"
    if [ -z "$expected" ]; then
        expected="$(grep " ${archive_name}\$" "$sums_path" | awk '{print $1}' | head -n 1)"
    fi
    [ -n "$expected" ] || err "Could not find checksum for ${archive_name} in SHA256SUMS.txt"

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_path" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
    else
        log "warning: neither sha256sum nor shasum found; skipping checksum verification"
        return 0
    fi

    if [ "$expected" != "$actual" ]; then
        err "Checksum mismatch for ${archive_name} (expected ${expected}, got ${actual})"
    fi
    log "✓ SHA-256 verified"
}

choose_install_dir() {
    if [ -n "${HUSH_INSTALL_DIR:-}" ]; then
        printf '%s' "$HUSH_INSTALL_DIR"
        return
    fi

    if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
        printf '%s' "/usr/local/bin"
    else
        printf '%s' "${HOME}/.local/bin"
    fi
}

main() {
    need_cmd uname
    need_cmd tar
    need_cmd mktemp
    if command -v curl >/dev/null 2>&1; then
        downloader="curl"
    elif command -v wget >/dev/null 2>&1; then
        downloader="wget"
    else
        err "Neither curl nor wget found."
    fi

    target="$(detect_target)"
    archive_name="${BIN_NAME}-${target}.tar.gz"

    if [ -n "${HUSH_VERSION:-}" ]; then
        base_url="https://github.com/${REPO}/releases/download/${HUSH_VERSION}"
        log "Installing hush ${HUSH_VERSION} (${target})..."
    else
        base_url="https://github.com/${REPO}/releases/latest/download"
        log "Installing latest hush (${target})..."
    fi

    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    archive_path="${tmp_dir}/${archive_name}"
    sums_path="${tmp_dir}/SHA256SUMS.txt"

    if [ "$downloader" = "curl" ]; then
        curl -fsSL "${base_url}/${archive_name}" -o "$archive_path" \
            || err "Failed to download ${base_url}/${archive_name}"
        curl -fsSL "${base_url}/SHA256SUMS.txt" -o "$sums_path" \
            || err "Failed to download ${base_url}/SHA256SUMS.txt"
    else
        wget -qO "$archive_path" "${base_url}/${archive_name}" \
            || err "Failed to download ${base_url}/${archive_name}"
        wget -qO "$sums_path" "${base_url}/SHA256SUMS.txt" \
            || err "Failed to download ${base_url}/SHA256SUMS.txt"
    fi

    verify_checksum "$archive_path" "$archive_name" "$sums_path"

    tar -xzf "$archive_path" -C "$tmp_dir" "$BIN_NAME"
    chmod +x "${tmp_dir}/${BIN_NAME}"

    install_dir="$(choose_install_dir)"
    mkdir -p "$install_dir"
    dest="${install_dir}/${BIN_NAME}"
    mv "${tmp_dir}/${BIN_NAME}" "$dest"

    # Remove macOS Gatekeeper quarantine flag if present
    if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
        xattr -d com.apple.quarantine "$dest" >/dev/null 2>&1 || true
    fi

    log "✓ Installed hush to ${dest}"

    case ":${PATH}:" in
        *":${install_dir}:"*) ;;
        *)
            log ""
            log "Note: ${install_dir} is not on your PATH."
            log "Add it with:"
            log "  export PATH=\"${install_dir}:\$PATH\""
            ;;
    esac

    log ""
    log "Run 'hush' to launch setup!"
}

main "$@"
