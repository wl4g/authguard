//! Shared one-use activation grants; no credential proofs are stored in IAM tables.

use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{cache::ICache, epoch_seconds};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationSource {
    Public,
    Invitation,
    Link,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ActivationGrant {
    pub principal_id: String,
    pub email: String,
    pub display_name: String,
    pub source: ActivationSource,
    pub expires_at: u64,
}

impl ActivationGrant {
    /// Normalizes the local email login key without treating it as a Principal ID.
    ///
    /// # Errors
    /// Rejects invalid or oversized email addresses.
    pub fn normalize_email(value: &str) -> Result<String, &'static str> {
        let email = value.trim().to_lowercase();
        if email.len() > 254 || email.parse::<email_address::EmailAddress>().is_err() {
            return Err("a valid email address is required");
        }
        Ok(email)
    }
}

#[derive(Clone)]
pub struct ActivationStore {
    cache: Arc<dyn ICache>,
    authority: String,
}

impl ActivationStore {
    #[must_use]
    pub fn new(cache: Arc<dyn ICache>, issuer: &str) -> Self {
        Self { cache, authority: format!("{:x}", Sha256::digest(issuer.as_bytes())) }
    }

    #[must_use]
    pub fn digest(code: &str) -> String {
        format!("{:x}", Sha256::digest(code.as_bytes()))
    }

    fn key(&self, digest: &str) -> String {
        format!("authguard:activation:v1:{}:{digest}", self.authority)
    }

    /// Stores a grant and returns the bearer code exactly once.
    ///
    /// # Errors
    /// Returns serialization or shared-cache errors.
    pub async fn issue(
        &self,
        mut grant: ActivationGrant,
        ttl: Duration,
    ) -> anyhow::Result<(String, u64)> {
        grant.expires_at = epoch_seconds().saturating_add(ttl.as_secs());
        let mut random = [0_u8; 32];
        rand::rng().fill_bytes(&mut random);
        let code = URL_SAFE_NO_PAD.encode(random);
        let stored = self
            .cache
            .put_if_absent(&self.key(&Self::digest(&code)), &serde_json::to_vec(&grant)?, ttl)
            .await?;
        anyhow::ensure!(stored, "activation challenge allocation failed");
        Ok((code, grant.expires_at))
    }

    /// Reads a valid grant without consuming a link during page navigation.
    ///
    /// # Errors
    /// Returns shared-cache or stored-payload errors.
    pub async fn read(&self, code: &str) -> anyhow::Result<Option<ActivationGrant>> {
        if code.len() != 43
            || !code.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Ok(None);
        }
        self.read_digest(&Self::digest(code)).await
    }

    /// Reads a digest already held in trusted enrollment state.
    ///
    /// # Errors
    /// Returns shared-cache or stored-payload errors.
    pub async fn read_digest(&self, digest: &str) -> anyhow::Result<Option<ActivationGrant>> {
        self.cache
            .get(&self.key(digest))
            .await?
            .map(|bytes| serde_json::from_slice::<ActivationGrant>(&bytes))
            .transpose()
            .map(|grant| grant.filter(|grant| grant.expires_at > epoch_seconds()))
            .map_err(Into::into)
    }

    /// Atomically consumes a challenge after its activation proof succeeds.
    ///
    /// # Errors
    /// Returns shared-cache or stored-payload errors.
    pub async fn consume(&self, digest: &str) -> anyhow::Result<Option<ActivationGrant>> {
        self.cache
            .take(&self.key(digest))
            .await?
            .map(|bytes| serde_json::from_slice::<ActivationGrant>(&bytes))
            .transpose()
            .map(|grant| grant.filter(|grant| grant.expires_at > epoch_seconds()))
            .map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "../../tests/principal/activation.rs"]
mod tests;
