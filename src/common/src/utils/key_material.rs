//! Base64 cryptographic material supplied by the role credential environment.
use anyhow::Context as _;
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// Decodes configured bytes, or returns None for an empty optional value.
///
/// # Errors
/// Rejects invalid base64 without substituting another credential source.
pub fn material_bytes(base64: &str) -> anyhow::Result<Option<Vec<u8>>> {
    if base64.trim().is_empty() {
        return Ok(None);
    }
    STANDARD.decode(base64.trim()).context("decode configured cryptographic material").map(Some)
}

#[cfg(test)]
#[path = "../../tests/utils/key_material.rs"]
mod tests;
