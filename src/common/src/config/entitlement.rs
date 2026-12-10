//! Two-layer entitlement definitions and single-decision approval configuration.

use std::{collections::BTreeSet, time::Duration};

use serde::{Deserialize, Serialize};

use super::ClientTlsProperties;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntitlementProperties {
    pub enabled: bool,
    /// Deployment environment evaluated by `conditions.environment`.
    pub environment: String,
    /// System bootstrap approvers seeded by deployment. Additional approvers
    /// are managed at runtime through `/api/v1/entitlement/approvers`.
    pub bootstrap_approvers: Vec<String>,
    /// L0: platform-owned standard JSON Schema used to validate every L1 file.
    pub schema_file: String,
    /// L1: business-owned complete entitlement definitions for one service.
    pub definitions_file: String,
    pub tls: ClientTlsProperties,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
}

impl Default for EntitlementProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            environment: "dev".into(),
            bootstrap_approvers: Vec::new(),
            schema_file: "/etc/authz/schema/entitlement.v1.schema.json".into(),
            definitions_file: "/etc/authz/entitlement.yaml".into(),
            tls: ClientTlsProperties::default(),
            request_timeout: Duration::from_secs(3),
        }
    }
}

impl EntitlementProperties {
    /// Validates enabled dependencies without loading a disabled catalog.
    ///
    /// # Errors
    /// Rejects ambiguous approver IDs, plaintext transport and incomplete settings.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            !self.environment.trim().is_empty()
                && !self.bootstrap_approvers.is_empty()
                && !self.schema_file.trim().is_empty()
                && !self.definitions_file.trim().is_empty()
                && self.tls.enabled
                && !self.request_timeout.is_zero(),
            "authz.entitlement requires environment, bootstrap_approvers, schema_file, definitions_file and verified TLS"
        );
        let mut unique = BTreeSet::new();
        for id in &self.bootstrap_approvers {
            crate::utils::parse_id(id)?;
            anyhow::ensure!(unique.insert(id), "bootstrap approvers must be unique");
        }
        self.tls.cert_bytes()?;
        Ok(())
    }
}
