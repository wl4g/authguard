//! SAML 2.0 service-provider federation configuration.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamlProviderProperties {
    pub enabled: bool,
    pub provider_id: String,
    pub tls: Option<super::ClientTlsProperties>,
    pub issuer: String,
    pub entity_id: String,
    pub metadata_url: String,
    pub metadata_file: String,
    pub callback_url: String,
    pub private_key_file: String,
    pub private_key_base64: String,
    pub certificate_file: String,
    pub certificate_base64: String,
    pub name_id_format: String,
    pub attribute_mapping: BTreeMap<String, String>,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    pub allow_insecure_http: bool,
}

impl Default for SamlProviderProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            provider_id: "corporate-saml".into(),
            tls: None,
            issuer: String::new(),
            entity_id: String::new(),
            metadata_url: String::new(),
            metadata_file: String::new(),
            callback_url: String::new(),
            private_key_file: String::new(),
            private_key_base64: String::new(),
            certificate_file: String::new(),
            certificate_base64: String::new(),
            name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
            attribute_mapping: BTreeMap::new(),
            request_timeout: Duration::from_secs(10),
            allow_insecure_http: false,
        }
    }
}

impl SamlProviderProperties {
    /// Validates a trusted `IdP` metadata source and the registered SP endpoints.
    ///
    /// # Errors
    /// Rejects ambiguous metadata, insecure transport, and incomplete signing configuration.
    pub fn validate(&self) -> Result<()> {
        let keys = !self.private_key_file.is_empty() || !self.private_key_base64.is_empty();
        let certificates = !self.certificate_file.is_empty() || !self.certificate_base64.is_empty();
        if keys != certificates {
            bail!("SAML signing requires paired private key and certificate material");
        }
        reqwest::Url::parse(&self.issuer)?;
        reqwest::Url::parse(&self.entity_id)?;
        if self.issuer.is_empty()
            || self.entity_id.is_empty()
            || self.issuer.trim() != self.issuer
            || self.entity_id.trim() != self.entity_id
            || self.metadata_url.is_empty() == self.metadata_file.is_empty()
            || self.request_timeout.is_zero()
        {
            bail!("SAML requires issuer, entity_id, one metadata source, and paired signing key/certificate files");
        }
        if !matches!(
            self.name_id_format.as_str(),
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
                | "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
                | "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        ) {
            bail!("SAML name_id_format must identify a durable subject; transient NameIDs are unsupported");
        }
        self.validate_url(&self.callback_url)?;
        if !self.metadata_url.is_empty() {
            self.validate_url(&self.metadata_url)?;
        }
        Ok(())
    }

    /// Enforces the same transport policy for metadata, ACS and `IdP` SSO endpoints.
    ///
    /// # Errors
    /// Rejects insecure HTTP unless explicitly configured for a disposable local `IdP`.
    pub fn validate_url(&self, value: &str) -> Result<()> {
        let uri = reqwest::Url::parse(value)?;
        if uri.host_str().is_none()
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.fragment().is_some()
            || !(uri.scheme() == "https" || self.allow_insecure_http && uri.scheme() == "http")
        {
            bail!("SAML endpoints require HTTPS without userinfo or fragments");
        }
        Ok(())
    }
}

impl std::fmt::Debug for SamlProviderProperties {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SamlProviderProperties")
            .field("issuer", &self.issuer)
            .field("entity_id", &self.entity_id)
            .field("callback_url", &self.callback_url)
            .field("name_id_format", &self.name_id_format)
            .finish_non_exhaustive()
    }
}
