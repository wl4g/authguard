//! Employee access API configuration.

use crate::model::policy::PolicyRequestConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyAccessProperties {
    pub enabled: bool,
    /// Deployment environment evaluated by `conditions.environment`.
    pub environment: String,
    pub request_config: PolicyRequestConfig,
    /// `AuthN`'s canonical JWT signing public key, encoded as base64 PEM.
    pub public_key_base64: String,
}

impl Default for PolicyAccessProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            environment: "dev".into(),
            request_config: PolicyRequestConfig::default(),
            public_key_base64: String::new(),
        }
    }
}

impl PolicyAccessProperties {
    /// Validates enabled dependencies without loading a disabled catalog.
    ///
    /// # Errors
    /// Rejects an empty deployment environment when employee access is enabled.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            !self.environment.trim().is_empty(),
            "authz.policy requires an environment"
        );
        anyhow::ensure!(
            self.request_config.max_duration_seconds != Some(0),
            "maximum request duration must be positive"
        );
        Ok(())
    }
}
