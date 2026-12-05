//! Optional Principal discovery clients and SCIM provisioning.

use std::time::Duration;

use anyhow::bail;
use serde::{Deserialize, Serialize};

use super::ClientTlsProperties;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrincipalDiscoveryProperties {
    pub ldap: LdapPrincipalDiscoveryProperties,
    pub scim: ScimPrincipalDiscoveryProperties,
    pub keycloak: KeycloakPrincipalDiscoveryProperties,
    pub custom: CustomPrincipalDiscoveryProperties,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoveryAuthProperties {
    pub api_key: String,
    pub private_key_jwt: Option<PrivateKeyJwtProperties>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrivateKeyJwtProperties {
    pub token_endpoint: String,
    pub client_id: String,
    pub key_id: String,
    pub private_key_base64: String,
    pub private_key_file: String,
    pub scope: String,
    #[serde(with = "humantime_serde")]
    pub max_cache_ttl: Duration,
}

impl Default for PrivateKeyJwtProperties {
    fn default() -> Self {
        Self {
            token_endpoint: String::new(),
            client_id: String::new(),
            key_id: String::new(),
            private_key_base64: String::new(),
            private_key_file: String::new(),
            scope: String::new(),
            max_cache_ttl: Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeycloakPrincipalDiscoveryProperties {
    pub enabled: bool,
    pub discovery_id: String,
    pub base_url: String,
    pub issuer: String,
    pub realm: String,
    pub tls: Option<ClientTlsProperties>,
    pub auth: DiscoveryAuthProperties,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    #[serde(deserialize_with = "response_size")]
    pub response_max_bytes: usize,
    pub max_page_size: u32,
    pub allow_insecure_http: bool,
}

impl Default for KeycloakPrincipalDiscoveryProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            discovery_id: "corporate-keycloak".into(),
            base_url: String::new(),
            issuer: String::new(),
            realm: String::new(),
            tls: None,
            auth: DiscoveryAuthProperties::default(),
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            response_max_bytes: 1_048_576,
            max_page_size: 100,
            allow_insecure_http: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapPrincipalDiscoveryProperties {
    pub enabled: bool,
    pub discovery_id: String,
    pub url: String,
    pub issuer: String,
    pub base_dn: String,
    pub tls: Option<ClientTlsProperties>,
    pub auth: LdapBindAuthProperties,
    pub user: LdapObjectMappingProperties,
    pub group: LdapObjectMappingProperties,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    pub max_page_size: u32,
    pub allow_insecure: bool,
}

impl Default for LdapPrincipalDiscoveryProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            discovery_id: "corporate-ldap".into(),
            url: String::new(),
            issuer: String::new(),
            base_dn: String::new(),
            tls: None,
            auth: LdapBindAuthProperties::default(),
            user: LdapObjectMappingProperties::default(),
            group: LdapObjectMappingProperties::default(),
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            max_page_size: 100,
            allow_insecure: false,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapBindAuthProperties {
    pub bind_dn: String,
    pub bind_password: String,
    pub bind_password_file: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapObjectMappingProperties {
    pub search_base: String,
    pub object_filter: String,
    pub id_attribute: String,
    pub name_attribute: String,
    #[serde(default, deserialize_with = "optional_attribute")]
    pub display_name_attribute: Option<String>,
    #[serde(default, deserialize_with = "optional_attribute")]
    pub email_attribute: Option<String>,
    #[serde(default, deserialize_with = "optional_attribute")]
    pub enabled_attribute: Option<String>,
    pub search_attributes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomPrincipalDiscoveryProperties {
    pub enabled: bool,
    pub discovery_id: String,
    pub endpoint: String,
    pub issuer: String,
    pub tls: Option<ClientTlsProperties>,
    pub auth: DiscoveryAuthProperties,
    pub request_params: CustomRequestBindingProperties,
    pub response_extractor: CustomResponseMappingProperties,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    #[serde(deserialize_with = "response_size")]
    pub response_max_bytes: usize,
    pub max_page_size: u32,
    pub allow_insecure_http: bool,
}

impl Default for CustomPrincipalDiscoveryProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            discovery_id: "corporate-custom".into(),
            endpoint: String::new(),
            issuer: String::new(),
            tls: None,
            auth: DiscoveryAuthProperties::default(),
            request_params: CustomRequestBindingProperties::default(),
            response_extractor: CustomResponseMappingProperties::default(),
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            response_max_bytes: 1_048_576,
            max_page_size: 100,
            allow_insecure_http: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomRequestBindingProperties {
    pub path: String,
    pub text_param: String,
    pub offset_param: String,
    pub limit_param: String,
    pub external_id_param: String,
    pub body_template: Option<String>,
}

impl Default for CustomRequestBindingProperties {
    fn default() -> Self {
        Self {
            path: "/search".into(),
            text_param: "search".into(),
            offset_param: "offset".into(),
            limit_param: "limit".into(),
            external_id_param: "id".into(),
            body_template: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomResponseMappingProperties {
    pub array_path: String,
    pub id_attr: String,
    pub display_name_attr: String,
    pub username_attr: Option<String>,
    pub email_attr: Option<String>,
    pub enabled_attr: Option<String>,
    pub kind_attr: Option<String>,
}

impl Default for CustomResponseMappingProperties {
    fn default() -> Self {
        Self {
            array_path: String::new(),
            id_attr: "id".into(),
            display_name_attr: "displayName".into(),
            username_attr: None,
            email_attr: None,
            enabled_attr: None,
            kind_attr: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScimPrincipalDiscoveryProperties {
    pub enabled: bool,
    pub discovery_id: String,
    pub issuer: String,
    /// Empty keeps SCIM provisioning local; an endpoint also enables outbound discovery.
    pub endpoint: String,
    pub tls: Option<ClientTlsProperties>,
    pub auth: DiscoveryAuthProperties,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    #[serde(deserialize_with = "response_size")]
    pub response_max_bytes: usize,
    pub max_page_size: u32,
    pub allow_insecure_http: bool,
}

impl Default for ScimPrincipalDiscoveryProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            discovery_id: "corporate-scim".into(),
            issuer: "https://idp.example.com/scim/example-corp".into(),
            endpoint: String::new(),
            tls: None,
            auth: DiscoveryAuthProperties::default(),
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            response_max_bytes: 1_048_576,
            max_page_size: 100,
            allow_insecure_http: false,
        }
    }
}

pub(super) fn validate_principal_discovery(
    config: &PrincipalDiscoveryProperties,
) -> anyhow::Result<()> {
    if config.ldap.enabled {
        let ldap = &config.ldap;
        if ldap.discovery_id.trim().is_empty()
            || ldap.url.trim().is_empty()
            || ldap.issuer.trim().is_empty()
            || ldap.base_dn.trim().is_empty()
            || ldap.auth.bind_dn.trim().is_empty()
            || (ldap.auth.bind_password.is_empty() && ldap.auth.bind_password_file.is_empty())
        {
            bail!("LDAP discovery requires id, URL, issuer, base DN and bind credentials");
        }
        validate_limits(ldap.connect_timeout, ldap.request_timeout, ldap.max_page_size, 1)?;
        for mapping in [&ldap.user, &ldap.group] {
            if mapping.object_filter.is_empty()
                || mapping.id_attribute.is_empty()
                || mapping.name_attribute.is_empty()
                || mapping.search_attributes.is_empty()
            {
                bail!(
                    "LDAP mapping requires filter, identifier/name attributes and search attributes"
                );
            }
        }
    }
    if config.scim.enabled {
        let scim = &config.scim;
        if scim.discovery_id.is_empty() || scim.issuer.is_empty() {
            bail!("SCIM requires discovery_id and issuer");
        }
        if !scim.endpoint.is_empty() {
            validate_http(&scim.endpoint, scim.allow_insecure_http)?;
            validate_auth(&scim.auth, "")?;
            validate_limits(
                scim.connect_timeout,
                scim.request_timeout,
                scim.max_page_size,
                scim.response_max_bytes,
            )?;
        }
    }
    if config.keycloak.enabled {
        let keycloak = &config.keycloak;
        if keycloak.discovery_id.is_empty() || keycloak.realm.is_empty() {
            bail!("Keycloak discovery requires id and realm");
        }
        validate_http(&keycloak.base_url, keycloak.allow_insecure_http)?;
        validate_auth(
            &keycloak.auth,
            &format!(
                "{}/realms/{}/protocol/openid-connect/token",
                keycloak.base_url.trim_end_matches('/'),
                keycloak.realm
            ),
        )?;
        validate_limits(
            keycloak.connect_timeout,
            keycloak.request_timeout,
            keycloak.max_page_size,
            keycloak.response_max_bytes,
        )?;
    }
    if config.custom.enabled {
        let custom = &config.custom;
        if custom.discovery_id.is_empty()
            || custom.issuer.is_empty()
            || custom.request_params.path.is_empty()
            || custom.response_extractor.id_attr.is_empty()
            || custom.response_extractor.display_name_attr.is_empty()
        {
            bail!(
                "Custom discovery requires id, issuer, request path and response id/name mapping"
            );
        }
        validate_http(&custom.endpoint, custom.allow_insecure_http)?;
        validate_auth(&custom.auth, "")?;
        validate_limits(
            custom.connect_timeout,
            custom.request_timeout,
            custom.max_page_size,
            custom.response_max_bytes,
        )?;
    }
    Ok(())
}

fn validate_limits(
    connect: Duration,
    request: Duration,
    page: u32,
    bytes: usize,
) -> anyhow::Result<()> {
    if connect.is_zero() || request.is_zero() || !(1..=100).contains(&page) || bytes == 0 {
        bail!(
            "Discovery timeouts, page limits and response bounds must be positive; page size cannot exceed 100"
        );
    }
    Ok(())
}

fn validate_http(value: &str, allow_insecure: bool) -> anyhow::Result<()> {
    let url = reqwest::Url::parse(value)?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (allow_insecure && url.scheme() == "http"))
    {
        bail!("Discovery endpoint must be an HTTPS URL without credentials, query or fragment");
    }
    Ok(())
}

fn validate_auth(auth: &DiscoveryAuthProperties, default_endpoint: &str) -> anyhow::Result<()> {
    match (&auth.api_key.is_empty(), &auth.private_key_jwt) {
        (false, None) => Ok(()),
        (true, Some(jwt))
            if !jwt.client_id.is_empty()
                && !jwt.key_id.is_empty()
                && (!jwt.private_key_base64.is_empty() || !jwt.private_key_file.is_empty())
                && !jwt.max_cache_ttl.is_zero() =>
        {
            if jwt.token_endpoint.is_empty() && default_endpoint.is_empty() {
                bail!("private_key_jwt.token_endpoint is required");
            }
            Ok(())
        }
        _ => bail!("Discovery auth requires exactly one api_key or private_key_jwt"),
    }
}

fn optional_attribute<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.filter(|value| !value.is_empty()))
}

fn response_size<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Size {
        Bytes(usize),
        Text(String),
    }
    match Size::deserialize(deserializer)? {
        Size::Bytes(value) => Ok(value),
        Size::Text(value) => {
            let text = value.trim().to_ascii_lowercase();
            let boundary = text.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(text.len());
            let count = text[..boundary].parse::<usize>().map_err(serde::de::Error::custom)?;
            let unit = match text[boundary..].trim() {
                "" | "b" => 1,
                "k" | "kb" => 1000,
                "ki" | "kib" => 1024,
                "m" | "mb" => 1_000_000,
                "mi" | "mib" => 1_048_576,
                "g" | "gb" => 1_000_000_000,
                _ => return Err(serde::de::Error::custom("unsupported response byte unit")),
            };
            count
                .checked_mul(unit)
                .ok_or_else(|| serde::de::Error::custom("response byte limit overflows"))
        }
    }
}

impl std::fmt::Debug for DiscoveryAuthProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryAuthProperties")
            .field("api_key", &"<redacted>")
            .field("private_key_jwt", &self.private_key_jwt)
            .finish()
    }
}
impl std::fmt::Debug for PrivateKeyJwtProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKeyJwtProperties")
            .field("client_id", &self.client_id)
            .field("token_endpoint", &self.token_endpoint)
            .field("key_id", &self.key_id)
            .field("private_key_base64", &"<redacted>")
            .field("private_key_file", &"<redacted>")
            .field("scope", &self.scope)
            .field("max_cache_ttl", &self.max_cache_ttl)
            .finish()
    }
}
impl std::fmt::Debug for LdapBindAuthProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapBindAuthProperties")
            .field("bind_dn", &self.bind_dn)
            .field("bind_password", &"<redacted>")
            .field("bind_password_file", &"<redacted>")
            .finish()
    }
}
