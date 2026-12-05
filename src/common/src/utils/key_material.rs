//! Explicit base64-or-file cryptographic material loading.

use anyhow::Context as _;
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// Loads bytes from base64 first, then a file, or returns no configured source.
///
/// # Errors
/// Rejects invalid base64 or an unreadable file without trying a lower-priority source.
pub fn material_bytes(base64: &str, file: &str) -> anyhow::Result<Option<Vec<u8>>> {
    if !base64.trim().is_empty() {
        return STANDARD
            .decode(base64.trim())
            .context("decode configured cryptographic material")
            .map(Some);
    }
    if !file.trim().is_empty() {
        return std::fs::read(file).context("read configured cryptographic material").map(Some);
    }
    Ok(None)
}

#[cfg(test)]
#[path = "../../tests/utils/key_material.rs"]
mod tests;
