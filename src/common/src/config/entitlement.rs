//! Employee access API and `AuthN` session verification configuration.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ClientTlsProperties;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntitlementProperties {
    pub enabled: bool,
    /// Deployment environment evaluated by `conditions.environment`.
    pub environment: String,
    pub tls: ClientTlsProperties,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
}

impl Default for EntitlementProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            environment: "dev".into(),
            tls: ClientTlsProperties::default(),
            request_timeout: Duration::from_secs(3),
        }
    }
}

impl EntitlementProperties {
    /// Validates enabled dependencies without loading a disabled catalog.
    ///
    /// # Errors
    /// Rejects plaintext transport and incomplete settings.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            !self.environment.trim().is_empty()
                && self.tls.enabled
                && !self.request_timeout.is_zero(),
            "authz.entitlement requires an environment, verified AuthN TLS trust and request timeout"
        );
        self.tls.cert_bytes()?;
        Ok(())
    }
}
