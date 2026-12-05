//! Trust configuration for outbound TLS connections.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientTlsProperties {
    pub trust_ca_cert_base64: String,
    pub trust_ca_cert_file: String,
}

impl ClientTlsProperties {
    /// Loads an optional PEM CA bundle, preferring the base64 value.
    ///
    /// # Errors
    /// Rejects invalid base64 or an unreadable file.
    pub fn cert_bytes(&self) -> anyhow::Result<Option<Vec<u8>>> {
        crate::utils::key_material::material_bytes(
            &self.trust_ca_cert_base64,
            &self.trust_ca_cert_file,
        )
    }
}
