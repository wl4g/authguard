//! Platform-owned resource catalog and single-decision approval configuration.

use std::{collections::BTreeSet, time::Duration};

use serde::{Deserialize, Serialize};

use super::ClientTlsProperties;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntitlementsProperties {
    pub enabled: bool,
    pub approvers: Vec<String>,
    pub urns_config_file: String,
    pub tls: ClientTlsProperties,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
}

impl Default for EntitlementsProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            approvers: Vec::new(),
            urns_config_file: "entitlements-urns.json".into(),
            tls: ClientTlsProperties::default(),
            request_timeout: Duration::from_secs(3),
        }
    }
}

impl EntitlementsProperties {
    /// Validates enabled dependencies without loading a disabled catalog.
    ///
    /// # Errors
    /// Rejects ambiguous approver IDs, plaintext transport and incomplete settings.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            !self.approvers.is_empty()
                && !self.urns_config_file.trim().is_empty()
                && self.tls.enabled
                && !self.request_timeout.is_zero(),
            "authz.entitlements requires approvers, urns_config_file and verified TLS"
        );
        let mut unique = BTreeSet::new();
        for id in &self.approvers {
            crate::utils::parse_id(id)?;
            anyhow::ensure!(unique.insert(id), "entitlement approvers must be unique");
        }
        self.tls.cert_bytes()?;
        Ok(())
    }
}
