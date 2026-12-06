//! Trust configuration for outbound TLS connections.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientTlsProperties {
    pub enabled: bool,
    pub trust_ca_cert_base64: String,
}

impl Default for ClientTlsProperties {
    fn default() -> Self {
        Self { enabled: true, trust_ca_cert_base64: String::new() }
    }
}

impl ClientTlsProperties {
    /// Decodes an optional base64 PEM CA bundle.
    ///
    /// # Errors
    /// Rejects invalid base64.
    pub fn cert_bytes(&self) -> anyhow::Result<Option<Vec<u8>>> {
        if !self.enabled {
            return Ok(None);
        }
        crate::utils::key_material::material_bytes(&self.trust_ca_cert_base64)
    }
}
