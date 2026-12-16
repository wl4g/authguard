//! SAML 2.0 service-provider federation configuration.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Saml2ProviderProperties {
    pub id: String,
    pub enabled: bool,
    pub display_name: String,
    pub tls: Option<super::ClientTlsProperties>,
    pub entity_id: String,
    #[serde(rename = "idp_metadata_url")]
    pub metadata_url: String,
    pub metadata_base64: String,
    pub idp_issuer: String,
    pub sso_url: String,
    pub signing_certificates_base64: Vec<String>,
    pub want_authn_requests_signed: bool,
    pub metadata_valid_until: Option<chrono::DateTime<chrono::Utc>>,
    pub callback_url: String,
    pub signing: Saml2SigningProperties,
    pub name_id_format: String,
    pub attribute_mapping: BTreeMap<String, String>,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    pub allow_insecure_http: bool,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Saml2SigningProperties {
    pub secret_ref: String,
    #[serde(skip, default)]
    pub private_key_base64: String,
    pub certificate_base64: String,
}

impl Default for Saml2ProviderProperties {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: false,
            display_name: String::new(),
            tls: None,
            entity_id: String::new(),
            metadata_url: String::new(),
            metadata_base64: String::new(),
            idp_issuer: String::new(),
            sso_url: String::new(),
            signing_certificates_base64: Vec::new(),
            want_authn_requests_signed: false,
            metadata_valid_until: None,
            callback_url: String::new(),

            signing: Saml2SigningProperties::default(),
            name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
            attribute_mapping: BTreeMap::new(),
            request_timeout: Duration::from_secs(10),
            allow_insecure_http: false,
        }
    }
}

impl Saml2ProviderProperties {
    /// Validates a trusted `IdP` metadata source and the registered SP endpoints.
    ///
    /// # Errors
    /// Rejects ambiguous metadata, insecure transport, and incomplete signing configuration.
    pub fn validate(&self) -> Result<()> {
        let keys =
            !self.signing.secret_ref.is_empty() || !self.signing.private_key_base64.is_empty();
        let certificates = !self.signing.certificate_base64.is_empty();
        if keys != certificates {
            bail!("SAML signing requires paired private key and certificate material");
        }
        reqwest::Url::parse(&self.entity_id)?;
        if self.entity_id.is_empty()
            || self.entity_id.trim() != self.entity_id
            || (!self.metadata_url.is_empty() && !self.metadata_base64.is_empty())
            || (self.sso_url.is_empty()
                && self.metadata_url.is_empty()
                && self.metadata_base64.is_empty())
            || self.request_timeout.is_zero()
        {
            bail!("SAML requires entity_id, one metadata source, and paired private_key_base64/certificate_base64");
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
        if !self.sso_url.is_empty() {
            self.validate_url(&self.sso_url)?;
            if self.idp_issuer.is_empty()
                || !(1..=8).contains(&self.signing_certificates_base64.len())
            {
                bail!("explicit SAML settings require idp_issuer and 1 to 8 signing certificates");
            }
        }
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

impl std::fmt::Debug for Saml2ProviderProperties {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Saml2ProviderProperties")
            .field("entity_id", &self.entity_id)
            .field("callback_url", &self.callback_url)
            .field("name_id_format", &self.name_id_format)
            .finish_non_exhaustive()
    }
}
