use thiserror::Error;

pub mod context;
pub mod jwt;
pub mod policy_urn;
pub mod protocol;
pub mod shutdown;
pub mod sql;
pub mod tls;

pub use context::*;
pub use policy_urn::*;
pub use protocol::access_context_v1;
pub use sql::*;

pub const MAX_CANONICAL_ID_BYTES: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{field} must contain 1 to 512 canonical bytes")]
pub struct CanonicalValueError {
    pub field: &'static str,
}

/// Validates an identifier without copying or exposing it in an error/log.
///
/// # Errors
///
/// Rejects empty, whitespace-padded, control-character, or oversized values.
pub fn validate_canonical(value: &str, field: &'static str) -> Result<(), CanonicalValueError> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > MAX_CANONICAL_ID_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(CanonicalValueError { field });
    }
    Ok(())
}

/// Hashes NUL-terminated text fields and encodes the digest as unpadded base64url.
#[must_use]
pub fn sha256_base64url_parts(parts: &[&str]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest as _, Sha256};

    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

/// Generates a time-ordered canonical database identifier.
#[must_use]
pub fn new_id() -> String {
    new_uuid().to_string()
}

/// Generates a native UUID v7 for database writes.
#[must_use]
pub fn new_uuid() -> uuid::Uuid {
    uuid::Uuid::now_v7()
}

/// Parses a canonical UUID v7 without including input in errors.
///
/// # Errors
/// Rejects non-UUID and non-v7 identifiers.
pub fn parse_id(value: &str) -> Result<uuid::Uuid, CanonicalValueError> {
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|id| id.get_version_num() == 7 && id.get_variant() == uuid::Variant::RFC4122)
        .ok_or(CanonicalValueError { field: "id (UUID v7)" })
}

/// Deserializes a canonical v7 identifier at API/configuration boundaries.
///
/// # Errors
/// Rejects malformed or non-v7 UUID values.
pub fn deserialize_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    use serde::{de::Error as _, Deserialize as _};
    let value = String::deserialize(deserializer)?;
    parse_id(&value).map(|id| id.to_string()).map_err(D::Error::custom)
}

#[cfg(test)]
#[path = "../../tests/utils/mod.rs"]
mod tests;

pub mod key_material;
