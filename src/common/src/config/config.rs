//! One strongly typed product configuration shared by `AuthN` and `AuthZ`.
//!
//! Startup precedence is Spring Boot-like and uses schema-agnostic YAML traversal:
//! built-in defaults < optional base YAML < selected YAML < AUTHGUARD__... overrides.
//! Double underscores address arbitrary nested properties, for example
//! `AUTHGUARD__AUTHN__CANONICAL__TOKEN__AUDIENCE` and
//! `AUTHGUARD__STORAGE__POSTGRES__MAX_CONNECTIONS`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{bail, Context as _};
use config::{Config, File, FileFormat};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use super::constants::DEFAULT_CONFIG_YAML;
use super::constants::{CONFIG_ENV_FILE_ENV, ENV_PREFIX};
use super::discovery::{validate_principal_discovery, PrincipalDiscoveryProperties};

/// Complete product configuration shared by `AuthN` and `AuthZ`.
///
/// Fields intentionally run from utils infrastructure to product-specific
/// modules so the YAML hierarchy and Rust model have the same shape.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfigProperties {
    pub server: ServerProperties,
    pub mgmt: ManagementProperties,
    pub logging: LoggingProperties,
    pub cache: CacheProperties,
    pub storage: StorageProperties,
    #[serde(rename = "backend-apps")]
    pub backend_apps: BTreeMap<String, ApplicationProperties>,
    pub authn: AuthnProperties,
    pub authz: AuthzProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerProperties {
    pub authn: AuthnServerProperties,
    pub authz: AuthzServerProperties,
    pub tls: TlsProperties,
    #[serde(with = "humantime_serde")]
    pub shutdown_timeout: Duration,
    pub request: RequestProperties,
    pub response: ResponseProperties,
    pub performance: PerformanceProperties,
    pub deployment: DeploymentProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthnServerProperties {
    pub service_name: String,
    pub api_http_bind: SocketAddr,
    pub federation_admin_secret_ref: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthzServerProperties {
    pub service_name: String,
    pub api_http_bind: Option<SocketAddr>,
    pub ext_auth_grpc_bind: SocketAddr,
    pub scope_grpc_bind: SocketAddr,
    pub api_key: String,
}

impl Default for AuthnServerProperties {
    fn default() -> Self {
        Self {
            service_name: "authguard-authn".into(),
            api_http_bind: SocketAddr::from(([0, 0, 0, 0], 8082)),
            federation_admin_secret_ref: None,
        }
    }
}

impl Default for AuthzServerProperties {
    fn default() -> Self {
        Self {
            service_name: "authguard-authz".into(),
            api_http_bind: Some(SocketAddr::from(([0, 0, 0, 0], 9090))),
            ext_auth_grpc_bind: SocketAddr::from(([0, 0, 0, 0], 8080)),
            scope_grpc_bind: SocketAddr::from(([0, 0, 0, 0], 8081)),
            api_key: String::new(),
        }
    }
}

/// Server identity used by HTTPS and TLS-protected gRPC listeners.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsProperties {
    pub certificate_base64: String,
    pub private_key_base64: String,
}

/// Deployment topology values consumed by a running process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeploymentProperties {
    pub replica_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestProperties {
    pub max_message_bytes: usize,
    pub trusted_proxies: Vec<super::TrustedProxy>,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseProperties {
    pub max_message_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PerformanceProperties {
    pub worker_threads: usize,
    pub max_in_flight_requests: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagementProperties {
    pub enabled: bool,
    pub host: IpAddr,
    pub port: u16,
    pub context_path: String,
    pub health: HealthProperties,
    pub metrics: MetricsProperties,
    pub otel: OtelProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthProperties {
    pub liveness_path: String,
    pub readiness_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsProperties {
    pub enabled: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OtelProperties {
    pub enabled: bool,
    pub endpoint: String,
    pub protocol: String,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    pub sample_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingProperties {
    pub mode: String,
    pub level: String,
}

/// Shared cache backend selection. The stored value semantics are defined by
/// the owning feature (currently opaque `AuthZ` access contexts).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheProperties {
    pub provider: String,
    pub memory: MemoryCacheProperties,
    pub redis: RedisClusterProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MemoryCacheProperties {
    pub initial_capacity: usize,
    pub max_capacity: usize,
    #[serde(with = "humantime_serde")]
    pub ttl: Duration,
    pub eviction_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedisClusterProperties {
    pub nodes: Vec<String>,
    pub username: String,
    pub password: String,
    pub key_prefix: String,
    #[serde(with = "humantime_serde")]
    pub connection_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub response_timeout: Duration,
    pub retries: u32,
    #[serde(with = "humantime_serde")]
    pub max_retry_wait: Duration,
    #[serde(with = "humantime_serde")]
    pub min_retry_wait: Duration,
    pub read_from_replica: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageProperties {
    pub provider: String,
    pub sqlite: SqliteProperties,
    pub postgres: PostgresProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SqliteProperties {
    pub url: String,
    pub max_connections: u32,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PostgresProperties {
    pub url: String,
    pub username: String,
    pub password: String,
    pub max_connections: u32,
    pub min_connections: u32,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
    pub validate_on_acquire: bool,
}

/// Authentication protocol details only; account governance is centralized
/// under `account_linking`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthnProperties {
    pub canonical: CanonicalAuthnProperties,
    pub resign: ResignProperties,
    pub standalone: StandaloneAuthnProperties,
    pub federation: FederationAuthnProperties,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanonicalAuthnProperties {
    pub account_linking: AccountLinkingProperties,
    #[serde(with = "humantime_serde")]
    pub challenge_ttl: Duration,
    pub token: TokenProperties,
    pub http_params: super::HttpAuthenticationProperties,
}

impl Default for CanonicalAuthnProperties {
    fn default() -> Self {
        Self {
            account_linking: AccountLinkingProperties::default(),
            challenge_ttl: Duration::from_mins(5),
            token: TokenProperties::default(),
            http_params: super::HttpAuthenticationProperties::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FederationAuthnProperties {
    pub ldap: LdapAuthnProperties,
    pub oidc: FederationProtocolProperties<OidcProviderProperties>,
    pub saml2: FederationProtocolProperties<super::Saml2ProviderProperties>,
    pub oauth2: FederationProtocolProperties<OAuthProviderProperties>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FederationProtocolProperties<T> {
    pub static_providers: Vec<T>,
}

impl FederationAuthnProperties {
    #[must_use]
    pub fn static_id(&self, id: &str) -> bool {
        self.oidc.static_providers.iter().any(|provider| provider.id == id)
            || self.saml2.static_providers.iter().any(|provider| provider.id == id)
            || self.oauth2.static_providers.iter().any(|provider| provider.id == id)
    }

    #[must_use]
    pub fn static_protocol(&self, id: &str) -> Option<&'static str> {
        if self.oidc.static_providers.iter().any(|provider| provider.enabled && provider.id == id) {
            Some("oidc")
        } else if self
            .saml2
            .static_providers
            .iter()
            .any(|provider| provider.enabled && provider.id == id)
        {
            Some("saml2")
        } else if self
            .oauth2
            .static_providers
            .iter()
            .any(|provider| provider.enabled && provider.id == id)
        {
            Some("oauth2")
        } else {
            None
        }
    }
}

impl AuthnProperties {
    pub fn canonical_access_audiences(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.canonical.token.audience.as_str()).chain(
            self.standalone
                .oidc_server
                .clients
                .values()
                .map(|client| client.audience.as_str())
                .filter(|audience| !audience.is_empty()),
        )
    }

    #[must_use]
    pub fn provider_configs(&self) -> BTreeMap<String, ProviderProperties> {
        self.federation
            .oidc
            .static_providers
            .iter()
            .filter(|provider| provider.enabled)
            .map(|provider| (provider.id.clone(), ProviderProperties::Oidc(provider.clone())))
            .chain(
                self.federation
                    .saml2
                    .static_providers
                    .iter()
                    .filter(|provider| provider.enabled)
                    .map(|provider| {
                        (provider.id.clone(), ProviderProperties::Saml2(provider.clone()))
                    }),
            )
            .chain(
                self.federation
                    .oauth2
                    .static_providers
                    .iter()
                    .filter(|provider| provider.enabled)
                    .map(|provider| {
                        (provider.id.clone(), ProviderProperties::OAuth2Like(provider.clone()))
                    }),
            )
            .collect()
    }
}

/// A browser-facing application that delegates login UX to `AuthGuard`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApplicationProperties {
    /// Exact, trusted DNS hosts. Schemes, paths, and wildcards are forbidden.
    pub hosts: BTreeSet<String>,
    /// Optional policy service name if it differs from the application ID.
    pub policy_service: Option<String>,
    pub display_name: String,
    /// Optional same-origin static asset served by `AuthGuard` Web. An empty
    /// value uses the built-in `AuthGuard` mark without disabling text branding.
    pub logo: String,
    /// Optional same-origin presentation pack applied only to Hosted Login and
    /// account-security surfaces. Authentication remains protocol-independent.
    pub theme: Option<ApplicationThemeProperties>,
    pub return_uris: Vec<String>,
}

impl ApplicationProperties {
    /// Parses an original request authority, excluding forwarded headers and URL paths.
    #[must_use]
    pub fn request_host(authority: &str) -> Option<String> {
        if authority.is_empty() || authority.contains(['/', '@', '\\']) {
            return None;
        }
        let parsed = reqwest::Url::parse(&format!("https://{authority}")).ok()?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        parsed.host_str().map(str::to_ascii_lowercase)
    }
}

/// Declarative, static application theme. Rust never loads executable plugins;
/// the Web image serves this stylesheet from the trusted `/auth/assets` tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApplicationThemeProperties {
    pub id: String,
    pub stylesheet: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StandaloneAuthnProperties {
    pub password: PasswordAuthnProperties,
    pub oidc_server: super::OidcAuthnProperties,
    pub saml2_server: super::Saml2AuthnProperties,
    pub wallet: WalletAuthnProperties,
    pub webauthn: WebauthnProperties,
    pub mobile: super::MobileAuthnProperties,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordAuthnProperties {
    pub enabled: bool,
    pub min_length: usize,
    pub registration: super::RegistrationProperties,
    pub totp: TotpAuthnProperties,
}

/// User password authentication against an independently configured directory.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapAuthnProperties {
    pub tls: Option<super::ClientTlsProperties>,
    pub enabled: bool,
    pub url: String,
    pub base_dn: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub user_filter: String,
    pub group_search_base: String,
    pub group_filter: String,
    pub subject_attribute: String,
    pub display_name_attribute: String,
    pub attribute_mapping: BTreeMap<String, String>,
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
    pub start_tls: bool,
    pub allow_insecure: bool,
}

impl std::fmt::Debug for LdapAuthnProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapAuthnProperties")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Default for LdapAuthnProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            tls: None,
            url: String::new(),
            base_dn: String::new(),
            bind_dn: String::new(),
            bind_password: String::new(),
            user_filter: "(uid={login})".to_string(),
            group_search_base: String::new(),
            group_filter: String::new(),
            subject_attribute: "entryUUID".to_string(),
            display_name_attribute: "displayName".to_string(),
            attribute_mapping: BTreeMap::from([("email".into(), "mail".into())]),
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            start_tls: false,
            allow_insecure: false,
        }
    }
}

impl LdapAuthnProperties {
    #[must_use]
    pub const fn issuer(&self) -> &'static str {
        "authguard:authn:ldap"
    }

    /// Validates transport, search identity, and stable-subject configuration.
    ///
    /// # Errors
    /// Returns an error for incomplete credentials or unsafe directory settings.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if !self.group_filter.is_empty() && !self.group_filter.contains("{dn}") {
            bail!("LDAP group_filter must include the verified user DN placeholder {{dn}}");
        }
        let url = reqwest::Url::parse(&self.url).context("authn.federation.ldap.url is invalid")?;
        if url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
            || !matches!(url.scheme(), "ldap" | "ldaps")
            || (url.scheme() == "ldap" && !self.start_tls && !self.allow_insecure)
            || (url.scheme() == "ldaps" && self.start_tls)
        {
            bail!(
                "authn.federation.ldap requires LDAPS or StartTLS; plaintext requires explicit allowInsecure"
            );
        }
        if [&self.base_dn, &self.bind_dn]
            .iter()
            .any(|v| v.trim().is_empty() || v.chars().any(char::is_control))
            || (self.bind_password.is_empty())
            || self.connect_timeout.is_zero()
            || self.request_timeout.is_zero()
            || !self.user_filter.contains("{login}")
            || self.subject_attribute.is_empty()
            || [&self.subject_attribute, &self.display_name_attribute].iter().any(|v| {
                !v.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b';'))
            })
        {
            bail!("authn.federation.ldap requires issuer, DNs, one bind credential, timeouts and a {{login}} user_filter with subject_attribute");
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TotpAuthnProperties {
    pub credential_encryption_key_base64: String,

    #[serde(with = "humantime_serde")]
    pub challenge_ttl: Duration,
    pub enabled: bool,
    pub digits: u8,
    pub step_seconds: u64,
    pub skew: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebauthnProperties {
    #[serde(with = "humantime_serde")]
    pub challenge_ttl: Duration,
    pub enabled: bool,
    pub rp_id: String,
    pub rp_origin: String,
    pub rp_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WalletAuthnProperties {
    pub enabled: bool,
    pub domain: String,
    pub uri: String,
    pub statement: String,
    #[serde(with = "humantime_serde")]
    pub rpc_timeout: Duration,
    pub chains: WalletChainsProperties,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WalletChainsProperties {
    pub eip155: BTreeMap<String, EvmWalletChainProperties>,
    pub solana: BTreeSet<String>,
    pub bip122: BTreeMap<String, BitcoinWalletChainProperties>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EvmWalletChainProperties {
    /// Trusted server-side RPC used only for contract-wallet verification.
    /// EOA authentication is intentionally available without any node dependency.
    pub rpc: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BitcoinWalletChainProperties {
    pub network: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ProviderProperties {
    #[serde(rename = "saml2")]
    Saml2(super::Saml2ProviderProperties),
    #[serde(rename = "oidc")]
    Oidc(OidcProviderProperties),
    #[serde(rename = "oauth2")]
    OAuth2(OAuthProviderProperties),
    #[serde(rename = "oauth2-like")]
    OAuth2Like(OAuthProviderProperties),
    #[serde(rename = "custom")]
    Custom(CustomProviderProperties),
}

impl ProviderProperties {
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        let name = match self {
            Self::Oidc(provider) => &provider.display_name,
            Self::Saml2(provider) => &provider.display_name,
            Self::OAuth2(provider) | Self::OAuth2Like(provider) => &provider.display_name,
            Self::Custom(_) => return None,
        };
        (!name.is_empty()).then_some(name.as_str())
    }
}

/// Standard `OpenID` Connect Authorization Code federation with configured endpoints.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcProviderProperties {
    pub id: String,
    pub enabled: bool,
    pub display_name: String,
    pub pkce_enabled: bool,
    pub tls: Option<super::ClientTlsProperties>,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub client_id: String,
    pub secret_ref: String,
    #[serde(skip, default)]
    pub client_secret: String,
    pub callback_url: String,
    pub scopes: Vec<String>,
    pub userinfo: bool,
    pub token_introspection: Option<TokenIntrospectionProperties>,
    pub identity: IdentityMappingProperties,
}

/// RFC 7662 validation used when an external bearer token is translated into
/// an `AuthGuard` canonical token. It is optional for browser-only OIDC login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenIntrospectionProperties {
    pub enabled: bool,
    pub endpoint: String,
    pub accepted_audiences: Vec<String>,
}

impl Default for TokenIntrospectionProperties {
    fn default() -> Self {
        Self { enabled: true, endpoint: String::new(), accepted_audiences: Vec::new() }
    }
}

/// Configuration-backed OAuth/OAuth-like adapter. Paths are deliberately
/// limited to simple JSON field paths such as `$.data.user.id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OAuthProviderProperties {
    pub id: String,
    pub enabled: bool,
    pub display_name: String,
    pub pkce_enabled: bool,
    pub tls: Option<super::ClientTlsProperties>,
    pub client_id: String,
    pub secret_ref: String,
    #[serde(skip, default)]
    pub client_secret: String,
    pub callback_url: String,
    pub authorization: AuthorizationEndpointProperties,
    pub token: TokenEndpointProperties,
    pub identity: IdentityMappingProperties,
}

impl Default for OAuthProviderProperties {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: false,
            display_name: String::new(),
            pkce_enabled: true,
            tls: None,
            client_id: String::new(),
            secret_ref: String::new(),
            client_secret: String::new(),
            callback_url: String::new(),
            authorization: AuthorizationEndpointProperties::default(),
            token: TokenEndpointProperties::default(),
            identity: IdentityMappingProperties::default(),
        }
    }
}

/// Escape hatch for protocols that cannot be expressed by the bounded
/// configuration model. `adapter` selects a registered Provider SPI; settings
/// are adapter-owned and never visible to `AuthZ`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomProviderProperties {
    pub adapter: String,
    pub issuer: String,
    pub settings: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenProperties {
    pub issuer: String,
    pub partition: String,
    pub audience: String,
    #[serde(with = "humantime_serde")]
    pub ttl: Duration,
    pub private_key_base64: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthorizationEndpointProperties {
    pub endpoint: String,
    pub scopes: Vec<String>,
    pub query: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenEndpointProperties {
    pub endpoint: String,
    pub method: HttpMethod,
    pub client_credentials: ClientCredentialPlacement,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub body: BTreeMap<String, String>,
    pub access_token: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    #[default]
    Post,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientCredentialPlacement {
    #[default]
    Body,
    Query,
    Basic,
    None,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityMappingProperties {
    pub endpoint: Option<String>,
    pub subject: String,
    pub fallback_subject: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub trusted_claims: BTreeMap<String, String>,
}

/// Explicit account linking only: a federation identity attaches to an
/// existing canonical Principal after the authenticated user (or an
/// administrator) proves control of that identity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccountLinkingProperties {
    /// Federation providers offered as binding options on the Account and
    /// Security page: `ldap`, `oidc`, `saml2`, or `oauth2:<provider>`.
    /// Listing a provider never authorizes login by itself.
    pub support_providers: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthzProperties {
    /// Trusted system-only manifest override. Uses the shipped manifest when omitted.
    pub system_manifest: Option<String>,
    pub system_binding_manifest: Option<String>,
    pub principal_discovery: PrincipalDiscoveryProperties,
    pub policy: super::PolicyAccessProperties,
    pub scope_delivery: ScopeDeliveryProperties,
}

/// Re-signing of the short-lived JWT delivered to business microservices.
///
/// On every allowed check Authguard re-signs the verified identity as a JWT
/// carrying `authguardOrigin: true` and replaces the original identity
/// provider (`IdP`) token on the forwarded request. All attributes of the
/// client JWT are preserved — only the marker claim is added — so a
/// microservice verifying this signature proves the request passed through
/// Envoy Gateway and rejects clients that call its API directly. Authguard
/// holds the RSA private key; workloads only hold the paired public key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResignProperties {
    pub enabled: bool,
    #[serde(with = "humantime_serde")]
    pub max_ttl: Duration,
    /// Base64-encoded PKCS#8 PEM RSA private key injected by the secret provider.
    pub private_key_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeDeliveryProperties {
    pub direct_urn_limit: usize,
    pub max_direct_header_bytes: usize,
    pub direct_context_hmac_key: String,
    #[serde(with = "humantime_serde")]
    pub context_ttl: Duration,
    #[serde(with = "humantime_serde")]
    pub scope_token_ttl: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigPathSegment {
    Key(String),
    Index(usize),
}

/// Process-wide configuration facade.
///
/// Startup installs one immutable snapshot. Refresh atomically replaces the
/// snapshot; consumers obtain a cheap [`Arc`] through [`AppConfig::get`]
/// instead of threading configuration through every service and repository.
pub struct AppConfig;

static APP_CONFIG: OnceLock<RwLock<Arc<AppConfigProperties>>> = OnceLock::new();
static APP_ENV_FILE: OnceLock<PathBuf> = OnceLock::new();

impl Default for ServerProperties {
    fn default() -> Self {
        Self {
            authn: AuthnServerProperties::default(),
            authz: AuthzServerProperties::default(),
            tls: TlsProperties::default(),
            shutdown_timeout: Duration::from_secs(15),
            request: RequestProperties::default(),
            response: ResponseProperties::default(),
            performance: PerformanceProperties::default(),
            deployment: DeploymentProperties::default(),
        }
    }
}

impl Default for DeploymentProperties {
    fn default() -> Self {
        Self { replica_count: 1 }
    }
}

impl Default for RequestProperties {
    fn default() -> Self {
        Self {
            max_message_bytes: 1024 * 1024,
            trusted_proxies: Vec::new(),
            timeout: Duration::from_secs(5),
        }
    }
}

impl Default for ResponseProperties {
    fn default() -> Self {
        Self { max_message_bytes: 1024 * 1024 }
    }
}

impl Default for PerformanceProperties {
    fn default() -> Self {
        Self { worker_threads: 2, max_in_flight_requests: 4096 }
    }
}

impl Default for ManagementProperties {
    fn default() -> Self {
        Self {
            enabled: true,
            host: IpAddr::from([0, 0, 0, 0]),
            port: 9091,
            context_path: "/".to_string(),
            health: HealthProperties::default(),
            metrics: MetricsProperties::default(),
            otel: OtelProperties::default(),
        }
    }
}

impl Default for HealthProperties {
    fn default() -> Self {
        Self { liveness_path: "/healthz".to_string(), readiness_path: "/readyz".to_string() }
    }
}

impl Default for MetricsProperties {
    fn default() -> Self {
        Self { enabled: true, path: "/metrics".to_string() }
    }
}

impl Default for OtelProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://localhost:4317".to_string(),
            protocol: "grpc".to_string(),
            timeout: Duration::from_secs(5),
            sample_rate: 1.0,
        }
    }
}

impl Default for LoggingProperties {
    fn default() -> Self {
        Self { mode: "JSON".to_string(), level: "info,tower_http=info".to_string() }
    }
}

impl Default for CacheProperties {
    fn default() -> Self {
        Self {
            provider: "Memory".to_string(),
            memory: MemoryCacheProperties::default(),
            redis: RedisClusterProperties::default(),
        }
    }
}

impl Default for MemoryCacheProperties {
    fn default() -> Self {
        Self {
            initial_capacity: 32,
            max_capacity: 65_535,
            ttl: Duration::from_hours(1),
            eviction_policy: "LRU".to_string(),
        }
    }
}

impl Default for RedisClusterProperties {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            username: String::new(),
            password: String::new(),
            key_prefix: "authguard".to_string(),
            connection_timeout: Duration::from_secs(3),
            response_timeout: Duration::from_secs(6),
            retries: 8,
            max_retry_wait: Duration::from_millis(65_536),
            min_retry_wait: Duration::from_millis(1_280),
            read_from_replica: false,
        }
    }
}

impl Default for StorageProperties {
    fn default() -> Self {
        Self {
            provider: "SQLite".to_string(),
            sqlite: SqliteProperties::default(),
            postgres: PostgresProperties::default(),
        }
    }
}

impl Default for SqliteProperties {
    fn default() -> Self {
        Self {
            url: "sqlite://authguard.db?mode=rwc".to_string(),
            max_connections: 1,
            connect_timeout: Duration::from_secs(5),
        }
    }
}

impl Default for PostgresProperties {
    fn default() -> Self {
        Self {
            url: String::new(),
            username: String::new(),
            password: String::new(),
            max_connections: 20,
            min_connections: 0,
            connect_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_mins(10),
            validate_on_acquire: true,
        }
    }
}

impl Default for OidcProviderProperties {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: false,
            display_name: String::new(),
            pkce_enabled: true,
            tls: None,
            issuer: String::new(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            jwks_uri: String::new(),
            userinfo_endpoint: None,
            id_token_signing_alg_values_supported: vec!["RS256".into()],
            client_id: String::new(),
            secret_ref: String::new(),
            client_secret: String::new(),
            callback_url: String::new(),
            scopes: vec!["openid".to_string(), "profile".to_string(), "email".to_string()],
            userinfo: true,
            token_introspection: None,
            identity: IdentityMappingProperties {
                subject: "$.sub".to_string(),
                username: Some("$.preferred_username".to_string()),
                email: Some("$.email".to_string()),
                ..IdentityMappingProperties::default()
            },
        }
    }
}

impl StandaloneAuthnProperties {
    #[must_use]
    pub const fn issuer(&self) -> &'static str {
        "authguard:standalone"
    }
}

impl Default for PasswordAuthnProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            min_length: 12,
            registration: super::RegistrationProperties::default(),
            totp: TotpAuthnProperties::default(),
        }
    }
}

impl std::fmt::Debug for TotpAuthnProperties {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpAuthnProperties")
            .field("enabled", &self.enabled)
            .field("digits", &self.digits)
            .field("step_seconds", &self.step_seconds)
            .field("skew", &self.skew)
            .finish_non_exhaustive()
    }
}

impl Default for TotpAuthnProperties {
    fn default() -> Self {
        Self {
            credential_encryption_key_base64: String::new(),
            challenge_ttl: Duration::from_mins(1),
            enabled: false,
            digits: 6,
            step_seconds: 30,
            skew: 1,
        }
    }
}

impl Default for WebauthnProperties {
    fn default() -> Self {
        Self {
            challenge_ttl: Duration::from_mins(2),
            enabled: false,
            rp_id: String::new(),
            rp_origin: String::new(),
            rp_name: "AuthGuard".to_string(),
        }
    }
}

impl Default for WalletAuthnProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            domain: String::new(),
            uri: String::new(),
            statement: "Sign in to AuthGuard".to_string(),
            rpc_timeout: Duration::from_secs(5),
            chains: WalletChainsProperties::default(),
        }
    }
}

impl Default for TokenProperties {
    fn default() -> Self {
        Self {
            issuer: "authguard-authn".to_string(),
            partition: "default".to_string(),
            audience: "authguard".to_string(),
            ttl: Duration::from_mins(5),
            private_key_base64: String::new(),
        }
    }
}

impl Default for TokenEndpointProperties {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            method: HttpMethod::Post,
            client_credentials: ClientCredentialPlacement::Body,
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: BTreeMap::new(),
            access_token: "$.access_token".to_string(),
        }
    }
}

impl Default for ResignProperties {
    fn default() -> Self {
        Self { enabled: false, max_ttl: Duration::from_mins(1), private_key_base64: String::new() }
    }
}

impl Default for ScopeDeliveryProperties {
    fn default() -> Self {
        Self {
            direct_urn_limit: 32,
            max_direct_header_bytes: 8 * 1024,
            direct_context_hmac_key: String::new(),
            context_ttl: Duration::from_secs(30),
            scope_token_ttl: Duration::from_secs(30),
        }
    }
}

impl ProviderProperties {
    #[must_use]
    pub const fn oauth(&self) -> Option<&OAuthProviderProperties> {
        match self {
            Self::OAuth2(config) | Self::OAuth2Like(config) => Some(config),
            Self::Oidc(_) | Self::Saml2(_) | Self::Custom(_) => None,
        }
    }
}

impl AppConfigProperties {
    #[must_use]
    pub fn get_server(&self) -> &ServerProperties {
        &self.server
    }

    #[must_use]
    pub fn get_mgmt(&self) -> &ManagementProperties {
        &self.mgmt
    }

    #[must_use]
    pub fn get_logging(&self) -> &LoggingProperties {
        &self.logging
    }

    #[must_use]
    pub fn get_cache(&self) -> &CacheProperties {
        &self.cache
    }

    #[must_use]
    pub fn get_storage(&self) -> &StorageProperties {
        &self.storage
    }

    #[must_use]
    pub fn get_authn(&self) -> &AuthnProperties {
        &self.authn
    }

    #[must_use]
    pub fn get_authz(&self) -> &AuthzProperties {
        &self.authz
    }

    #[must_use]
    pub fn authn_api_addr(&self) -> SocketAddr {
        self.server.authn.api_http_bind
    }

    #[must_use]
    pub fn authorization_addr(&self) -> SocketAddr {
        self.server.authz.ext_auth_grpc_bind
    }

    #[must_use]
    pub fn access_context_addr(&self) -> SocketAddr {
        self.server.authz.scope_grpc_bind
    }

    #[must_use]
    pub fn mgmt_addr(&self) -> SocketAddr {
        SocketAddr::new(self.mgmt.host, self.mgmt.port)
    }

    #[must_use]
    pub fn authz_api_addr(&self) -> SocketAddr {
        self.server.authz.api_http_bind.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)))
    }
}

impl AppConfig {
    /// Selects the env file for startup and subsequent secret reference lookups.
    ///
    /// # Errors
    /// Returns an error if an env file has already been selected by the CLI.
    pub fn set_env_file(path: PathBuf) -> anyhow::Result<()> {
        APP_ENV_FILE.set(path).map_err(|_| anyhow::anyhow!("AuthGuard env file already selected"))
    }

    #[must_use]
    pub fn get() -> Arc<AppConfigProperties> {
        APP_CONFIG
            .get_or_init(|| RwLock::new(Arc::new(AppConfigProperties::default())))
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Loads the `AuthZ` view of the shared product YAML and installs it.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration or deployment constraints.
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Arc<AppConfigProperties>> {
        Self::install(AppConfigProperties::load(path)?)
    }

    /// Loads the `AuthN` view without resolving or validating `AuthZ`-only secrets.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable or invalid shared configuration.
    pub fn load_authn(path: impl AsRef<Path>) -> anyhow::Result<Arc<AppConfigProperties>> {
        Self::install(AppConfigProperties::load_for_authn(path.as_ref())?)
    }

    /// Reloads and atomically replaces the `AuthZ` configuration snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration or deployment constraints.
    pub fn refresh(path: impl AsRef<Path>) -> anyhow::Result<Arc<AppConfigProperties>> {
        Self::load(path)
    }

    fn install(config: AppConfigProperties) -> anyhow::Result<Arc<AppConfigProperties>> {
        let config = Arc::new(config);
        *APP_CONFIG
            .get_or_init(|| RwLock::new(config.clone()))
            .write()
            .map_err(|_| anyhow::anyhow!("AppConfig write lock poisoned"))? = config.clone();
        Ok(config)
    }
}

impl AppConfigProperties {
    /// Validates limits and paths before listeners or exporters are started.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error for invalid or unsafe limits.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_server(&self.server)?;
        validate_management(&self.mgmt)?;
        if self.mgmt.enabled
            && self.server.authz.api_http_bind.is_some()
            && self.mgmt_addr() == self.authz_api_addr()
        {
            bail!("server.authz.api_http_bind and mgmt must use different listener addresses");
        }
        validate_applications(&self.backend_apps)?;
        validate_scope_delivery(&self.authz.scope_delivery)?;
        validate_principal_discovery(&self.authz.principal_discovery)?;
        self.authz.policy.validate()?;
        validate_resign(&self.authn.resign)?;
        self.authn.canonical.http_params.validate()?;
        validate_storage(&self.storage)?;
        validate_cache(&self.cache)?;
        Ok(())
    }

    /// Validates deployment topology constraints that are not represented by
    /// the process-local YAML configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when a process-local storage or cache provider is used
    /// by more than one Authguard replica.
    pub fn validate_deployment(&self) -> anyhow::Result<()> {
        let replica_count = self.server.deployment.replica_count;
        if replica_count == 0 {
            bail!("server.deployment.replica_count must be positive");
        }
        if replica_count > 1 && self.storage.provider.eq_ignore_ascii_case("SQLite") {
            bail!(
                "storage.provider=SQLite supports only one Authguard replica; use PostgreSQL for multi-replica deployments"
            );
        }
        if replica_count > 1 && self.cache.provider.eq_ignore_ascii_case("memory") {
            bail!(
                "cache.provider=Memory supports only one Authguard replica; use Redis for multi-replica scope-token delivery"
            );
        }
        Ok(())
    }
}

fn validate_server(server: &ServerProperties) -> anyhow::Result<()> {
    if server.authn.service_name.trim().is_empty() || server.authz.service_name.trim().is_empty() {
        bail!("server component service_name must not be empty");
    }
    if server.authn.api_http_bind.port() == 0
        || server.authz.ext_auth_grpc_bind.port() == 0
        || server.authz.scope_grpc_bind.port() == 0
    {
        bail!("server listener ports must be non-zero");
    }
    if server.authz.ext_auth_grpc_bind == server.authz.scope_grpc_bind
        || server.authz.api_http_bind.is_some_and(|api| {
            api.port() == 0
                || api == server.authz.ext_auth_grpc_bind
                || api == server.authz.scope_grpc_bind
        })
    {
        bail!("server.authz listener bindings must be distinct");
    }
    if !(1024..=64 * 1024 * 1024).contains(&server.request.max_message_bytes) {
        bail!("server.request.max_message_bytes must be between 1 KiB and 64 MiB");
    }
    if !(1024..=64 * 1024 * 1024).contains(&server.response.max_message_bytes) {
        bail!("server.response.max_message_bytes must be between 1 KiB and 64 MiB");
    }
    if !(1..=256).contains(&server.performance.worker_threads) {
        bail!("server.performance.worker_threads must be between 1 and 256");
    }
    if server.performance.max_in_flight_requests == 0 {
        bail!("server.performance.max_in_flight_requests must be positive");
    }
    if server.request.timeout.is_zero() || server.shutdown_timeout.is_zero() {
        bail!("server timeouts must be positive");
    }
    Ok(())
}

fn validate_management(mgmt: &ManagementProperties) -> anyhow::Result<()> {
    validate_context_path("mgmt.context_path", &mgmt.context_path)?;
    validate_endpoint_path("mgmt.health.liveness_path", &mgmt.health.liveness_path)?;
    validate_endpoint_path("mgmt.health.readiness_path", &mgmt.health.readiness_path)?;
    validate_endpoint_path("mgmt.metrics.path", &mgmt.metrics.path)?;
    if !mgmt.otel.enabled {
        return Ok(());
    }
    if mgmt.otel.endpoint.trim().is_empty() {
        bail!("mgmt.otel.endpoint is required when OTel is enabled");
    }
    if mgmt.otel.protocol != "grpc" {
        bail!("mgmt.otel.protocol currently supports only grpc");
    }
    if !(0.0..=1.0).contains(&mgmt.otel.sample_rate) {
        bail!("mgmt.otel.sample_rate must be between 0 and 1");
    }
    if mgmt.otel.timeout.is_zero() {
        bail!("mgmt.otel.timeout must be positive");
    }
    Ok(())
}

fn validate_scope_delivery(delivery: &ScopeDeliveryProperties) -> anyhow::Result<()> {
    if delivery.direct_urn_limit == 0 {
        bail!("authz.scope_delivery.direct_urn_limit must be positive");
    }
    if !(1024..=64 * 1024).contains(&delivery.max_direct_header_bytes) {
        bail!("authz.scope_delivery.max_direct_header_bytes must be between 1 KiB and 64 KiB");
    }
    if delivery.context_ttl.is_zero() || delivery.scope_token_ttl.is_zero() {
        bail!("authz.scope_delivery TTLs must be positive");
    }
    Ok(())
}

fn validate_resign(resign: &ResignProperties) -> anyhow::Result<()> {
    if !resign.enabled {
        return Ok(());
    }
    if resign.max_ttl.is_zero() {
        bail!("authn.resign.max_ttl must be positive when enabled");
    }
    if resign.private_key_base64.trim().is_empty() {
        bail!("authn.resign private_key_base64 is required when enabled");
    }
    Ok(())
}

fn validate_storage(storage: &StorageProperties) -> anyhow::Result<()> {
    match storage.provider.to_ascii_lowercase().as_str() {
        "sqlite" if storage.sqlite.url.trim().is_empty() => {
            bail!("storage.sqlite.url is required for the sqlite provider");
        }
        "sqlite" if storage.sqlite.max_connections == 0 => {
            bail!("storage.sqlite.max_connections must be positive");
        }
        "sqlite" if storage.sqlite.connect_timeout.is_zero() => {
            bail!("storage.sqlite.connect_timeout must be positive");
        }
        "postgres" if storage.postgres.url.trim().is_empty() => {
            bail!("storage.postgres.url is required for the postgres provider");
        }
        "postgres" if storage.postgres.max_connections == 0 => {
            bail!("storage.postgres.max_connections must be positive");
        }
        "postgres" if storage.postgres.min_connections > storage.postgres.max_connections => {
            bail!("storage.postgres.min_connections must not exceed max_connections");
        }
        "postgres" if storage.postgres.connect_timeout.is_zero() => {
            bail!("storage.postgres.connect_timeout must be positive");
        }
        "postgres" if storage.postgres.idle_timeout.is_zero() => {
            bail!("storage.postgres.idle_timeout must be positive");
        }
        "sqlite" | "postgres" => {}
        provider => bail!("storage.provider must be SQLite or postgres, got `{provider}`"),
    }
    Ok(())
}

fn validate_cache(cache: &CacheProperties) -> anyhow::Result<()> {
    match cache.provider.to_ascii_lowercase().as_str() {
        "memory" => {}
        "redis" | "redis_cluster" => validate_redis_cache(&cache.redis)?,
        provider => bail!("cache.provider must be Memory or Redis, got `{provider}`"),
    }
    if cache.memory.initial_capacity > cache.memory.max_capacity || cache.memory.max_capacity == 0 {
        bail!("cache.memory capacity must be positive and initial_capacity <= max_capacity");
    }
    if cache.memory.ttl.is_zero() {
        bail!("cache.memory.ttl must be positive");
    }
    if !cache.memory.eviction_policy.eq_ignore_ascii_case("LRU") {
        bail!("cache.memory.eviction_policy currently supports only LRU");
    }
    Ok(())
}

fn validate_authn(authn: &AuthnProperties, cache: &CacheProperties) -> anyhow::Result<()> {
    authn.canonical.http_params.validate()?;
    if authn.standalone.password.enabled {
        let registration = &authn.standalone.password.registration;
        registration.validate()?;
        if registration.public.enabled || registration.invitation.enabled {
            anyhow::ensure!(
                authn.standalone.password.totp.enabled,
                "account activation requires password.totp.enabled"
            );
        }
        if registration.invitation.enabled {
            anyhow::ensure!(
                matches!(cache.provider.to_ascii_lowercase().as_str(), "redis" | "redis_cluster"),
                "cross-service invitations require shared Redis state"
            );
        }
    }
    validate_support_providers(&authn.canonical.account_linking, &authn.federation)?;
    validate_federation_authn(&authn.federation)?;
    for (name, ttl) in [
        ("canonical", authn.canonical.challenge_ttl),
        ("standalone.password.totp", authn.standalone.password.totp.challenge_ttl),
        ("standalone.webauthn", authn.standalone.webauthn.challenge_ttl),
    ] {
        if ttl.is_zero() || ttl > Duration::from_mins(15) {
            bail!("authn.{name}.challenge_ttl must be between 1 second and 15 minutes");
        }
    }
    if authn.standalone.password.totp.enabled
        && ((authn.standalone.password.totp.credential_encryption_key_base64.is_empty())
            || !(6..=8).contains(&authn.standalone.password.totp.digits)
            || authn.standalone.password.totp.step_seconds == 0
            || authn.standalone.password.totp.skew > 1)
    {
        bail!(
            "authn.standalone.password.totp requires an encryption key and valid RFC 6238 policy"
        );
    }
    authn.standalone.oidc_server.validate(&authn.canonical.token)?;
    authn.standalone.saml2_server.validate(&authn.canonical.token)?;
    authn.standalone.mobile.validate()?;
    if authn.canonical.challenge_ttl.is_zero()
        || authn.canonical.challenge_ttl > Duration::from_mins(15)
    {
        bail!("authn.canonical.challenge_ttl must be between 1 second and 15 minutes");
    }
    let needs_challenge_store = !authn.provider_configs().is_empty()
        || authn.standalone.wallet.enabled
        || authn.standalone.webauthn.enabled
        || authn.standalone.mobile.enabled;
    let loopback_cache = cache.provider.eq_ignore_ascii_case("memory")
        && reqwest::Url::parse(&authn.canonical.token.issuer).is_ok_and(|issuer| {
            issuer.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|address| address.is_loopback())
            })
        });
    let native_challenges = authn.standalone.oidc_server.enabled
        || authn.standalone.saml2_server.enabled
        || authn.standalone.password.totp.enabled;
    if (needs_challenge_store || native_challenges) && !loopback_cache {
        if !matches!(cache.provider.to_ascii_lowercase().as_str(), "redis" | "redis_cluster") {
            bail!("interactive AuthN flows require cache.provider=Redis for one-time challenges");
        }
        validate_redis_cache(&cache.redis)?;
    }

    validate_standalone_authn(&authn.standalone)?;
    authn.federation.ldap.validate()?;
    validate_wallet_authn(&authn.standalone.wallet)?;
    Ok(())
}

fn validate_support_providers(
    linking: &AccountLinkingProperties,
    federation: &FederationAuthnProperties,
) -> anyhow::Result<()> {
    for provider in &linking.support_providers {
        let configured = match provider.as_str() {
            "ldap" => federation.ldap.enabled,
            _ => provider.strip_prefix("oauth2:").map_or_else(
                || matches!(federation.static_protocol(provider), Some("oidc" | "saml2")),
                |id| federation.static_protocol(id) == Some("oauth2"),
            ),
        };
        anyhow::ensure!(
            configured,
            "account_linking.support_providers entry `{provider}` is not a configured federation provider"
        );
    }
    Ok(())
}

/// Validates identifiers used in federation routes and external identity keys.
#[must_use]
pub fn valid_federation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id.as_bytes()[0].is_ascii_lowercase()
        && id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !matches!(id, "ldap" | "standalone" | "wallet" | "webauthn" | "mobile")
}

/// Resolves a protocol-specific secret reference from the `AuthN` role bundle.
///
/// # Errors
/// Rejects invalid references and missing credentials.
pub fn federation_secret(protocol: &str, reference: &str) -> anyhow::Result<String> {
    if reference.is_empty() {
        return Ok(String::new());
    }
    let prefix = format!("AG_AUTHN_{}_", protocol.to_ascii_uppercase());
    anyhow::ensure!(
        reference.starts_with(&prefix)
            && reference
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
        "invalid federation secret_ref for protocol `{protocol}`"
    );
    secret_env(reference)
        .filter(|value| !value.is_empty())
        .context("federation secret_ref is unavailable")
}

fn validate_federation_authn(federation: &FederationAuthnProperties) -> anyhow::Result<()> {
    let mut ids = BTreeSet::new();
    for id in federation
        .oidc
        .static_providers
        .iter()
        .map(|p| &p.id)
        .chain(federation.saml2.static_providers.iter().map(|p| &p.id))
        .chain(federation.oauth2.static_providers.iter().map(|p| &p.id))
    {
        anyhow::ensure!(
            valid_federation_id(id) && ids.insert(id),
            "invalid or duplicate federation provider ID `{id}`"
        );
    }
    for provider in federation.oidc.static_providers.iter().filter(|p| p.enabled) {
        anyhow::ensure!(
            !provider.issuer.is_empty()
                && !provider.authorization_endpoint.is_empty()
                && !provider.token_endpoint.is_empty()
                && !provider.jwks_uri.is_empty()
                && !provider.client_id.is_empty()
                && !provider.callback_url.is_empty(),
            "OIDC federation provider `{}` requires explicit issuer, authorization_endpoint, token_endpoint, jwks_uri, client_id and callback_url",
            provider.id
        );
    }
    for provider in federation.saml2.static_providers.iter().filter(|p| p.enabled) {
        provider.validate()?;
    }
    Ok(())
}

fn validate_standalone_authn(standalone: &StandaloneAuthnProperties) -> anyhow::Result<()> {
    if standalone.password.enabled || standalone.webauthn.enabled {
        if !(8..=128).contains(&standalone.password.min_length) {
            bail!("authn.standalone.password.min_length must be between 8 and 128");
        }
        if standalone.webauthn.enabled {
            let webauthn = &standalone.webauthn;
            let origin = reqwest::Url::parse(&webauthn.rp_origin)
                .context("authn.standalone.webauthn.rp_origin must be an absolute URL")?;
            if webauthn.rp_id.trim().is_empty()
                || webauthn.rp_name.trim().is_empty()
                || origin.host_str().is_none()
            {
                bail!("authn.standalone.webauthn requires rp_id, rp_origin, and rp_name");
            }
        }
    }

    Ok(())
}

fn validate_wallet_authn(wallet: &WalletAuthnProperties) -> anyhow::Result<()> {
    if wallet.enabled {
        let uri = reqwest::Url::parse(&wallet.uri)
            .context("authn.standalone.wallet.uri must be an absolute URL")?;
        if wallet.domain.trim().is_empty()
            || uri.host_str().is_none()
            || wallet.rpc_timeout.is_zero()
        {
            bail!(
                "authn.standalone.wallet requires domain, absolute uri, and positive rpc_timeout"
            );
        }
        if uri.host_str() != Some(wallet.domain.split(':').next().unwrap_or_default()) {
            bail!("authn.standalone.wallet.domain must match authn.standalone.wallet.uri host");
        }
        if wallet.chains.eip155.is_empty()
            && wallet.chains.solana.is_empty()
            && wallet.chains.bip122.is_empty()
        {
            bail!("authn.standalone.wallet.chains must configure at least one trusted chain");
        }
        for (chain_id, chain) in &wallet.chains.eip155 {
            let canonical = chain_id == "0" || !chain_id.starts_with('0');
            if !canonical
                || chain_id.parse::<u64>().is_err()
                || chain
                    .rpc
                    .as_ref()
                    .is_some_and(|rpc| !rpc.starts_with("http://") && !rpc.starts_with("https://"))
            {
                bail!("each authn.standalone.wallet.chains.eip155 entry requires a decimal chain id and an optional server RPC URL");
            }
        }
        for reference in &wallet.chains.solana {
            validate_caip_reference(reference, "solana")?;
        }
        for (reference, chain) in &wallet.chains.bip122 {
            validate_caip_reference(reference, "bip122")?;
            if !matches!(
                chain.network.as_str(),
                "bitcoin"
                    | "bitcoin-mainnet"
                    | "testnet"
                    | "bitcoin-testnet"
                    | "signet"
                    | "bitcoin-signet"
                    | "regtest"
                    | "bitcoin-regtest"
            ) {
                bail!("Bitcoin wallet network must be a supported server-side Bitcoin network");
            }
        }
    }
    Ok(())
}

fn validate_applications(
    applications: &BTreeMap<String, ApplicationProperties>,
) -> anyhow::Result<()> {
    let mut application_hosts = BTreeSet::new();
    for (id, application) in applications {
        validate_application(id, application)?;
        for host in &application.hosts {
            if !application_hosts.insert(host) {
                bail!("backend-apps hosts must belong to exactly one application");
            }
        }
    }
    Ok(())
}

fn validate_application(id: &str, application: &ApplicationProperties) -> anyhow::Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|value| value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'-')
    {
        bail!("backend-apps keys must be lowercase application IDs");
    }
    let logo_is_valid = application.logo.is_empty()
        || (application.logo.starts_with("/auth/assets/")
            && !application.logo.contains("..")
            && !application.logo.contains(['\\', '?', '#'])
            && !application.logo.bytes().any(|value| value.is_ascii_control()));
    if application.hosts.is_empty()
        || application.display_name.trim().is_empty()
        || application.display_name.len() > 256
        || !logo_is_valid
        || application.return_uris.is_empty()
    {
        bail!("backend-apps.{id} requires hosts, display_name, an optional /auth/assets/ logo, and return_uris");
    }
    for host in &application.hosts {
        if !is_application_host(host) {
            bail!("backend-apps.{id}.hosts contains an invalid DNS host");
        }
    }
    if let Some(theme) = &application.theme {
        if theme.id.is_empty()
            || theme.id.len() > 64
            || !theme
                .id
                .bytes()
                .all(|value| value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'-')
            || !theme.stylesheet.starts_with("/auth/assets/themes/")
            || !std::path::Path::new(&theme.stylesheet)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("css"))
            || theme.stylesheet.contains("..")
            || theme.stylesheet.contains(['\\', '?', '#'])
            || theme.stylesheet.bytes().any(|value| value.is_ascii_control())
        {
            bail!(
                "backend-apps.{id}.theme requires a lowercase ID and a same-origin /auth/assets/themes/*.css stylesheet"
            );
        }
    }
    for return_uri in &application.return_uris {
        let is_wildcard = return_uri.ends_with("/**");
        if return_uri.contains('*') && !is_wildcard {
            bail!("backend-apps.{id}.return_uris supports a wildcard only as a trailing /**");
        }
        let wildcard = return_uri.strip_suffix("/**").unwrap_or(return_uri);
        let parsed = reqwest::Url::parse(wildcard)
            .with_context(|| format!("backend-apps.{id}.return_uris must contain absolute URLs"))?;
        if parsed.scheme() != "https"
            || parsed.username() != ""
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !application.hosts.contains(parsed.host_str().unwrap_or_default())
        {
            bail!("backend-apps.{id}.return_uris must be HTTPS URLs for a configured host, optionally ending in /**");
        }
    }
    Ok(())
}

fn is_application_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host == host.to_ascii_lowercase()
        && host.bytes().all(|value| {
            value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'.' || value == b'-'
        })
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
}

fn validate_caip_reference(reference: &str, namespace: &str) -> anyhow::Result<()> {
    if reference.is_empty()
        || reference.len() > 32
        || !reference
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || value == b'-' || value == b'_')
    {
        bail!(
            "authn.standalone.wallet.chains.{namespace} contains an invalid CAIP chain reference"
        );
    }
    Ok(())
}

fn validate_redis_cache(redis: &RedisClusterProperties) -> anyhow::Result<()> {
    if redis.nodes.is_empty() {
        bail!("cache.redis.nodes is required");
    }
    if redis.key_prefix.trim().is_empty() {
        bail!("cache.redis.key_prefix must not be empty");
    }
    if redis.connection_timeout.is_zero() || redis.response_timeout.is_zero() {
        bail!("cache.redis timeouts must be positive");
    }
    if redis.min_retry_wait > redis.max_retry_wait {
        bail!("cache.redis.min_retry_wait must not exceed max_retry_wait");
    }
    if redis.read_from_replica {
        bail!(
            "cache.redis.read_from_replica must be false because scope-token resolution requires read-after-write consistency"
        );
    }
    Ok(())
}

fn validate_context_path(name: &str, path: &str) -> anyhow::Result<()> {
    if !path.starts_with('/') || path.len() > 1 && path.ends_with('/') {
        bail!("{name} must start with / and must not end with /");
    }
    Ok(())
}

fn validate_endpoint_path(name: &str, path: &str) -> anyhow::Result<()> {
    if !path.starts_with('/') {
        bail!("{name} must start with /");
    }
    Ok(())
}

fn merged_yaml(file: &Path) -> anyhow::Result<serde_yaml::Value> {
    yaml_config(file, true)?
        .try_deserialize::<serde_yaml::Value>()
        .context("materialize AuthGuard YAML")
}

fn yaml_config(file: &Path, include_defaults: bool) -> anyhow::Result<Config> {
    let contents = std::fs::read_to_string(file)
        .with_context(|| format!("read AuthGuard configuration {}", file.display()))?;
    let mut document: serde_yaml::Value = serde_yaml::from_str(&contents)
        .with_context(|| format!("parse AuthGuard configuration {}", file.display()))?;
    let mut builder = Config::builder();
    if include_defaults {
        builder = builder.add_source(Config::try_from(&AppConfigProperties::default())?);
    }
    let overlay;
    let source = if let Some(base) =
        document.as_mapping_mut().and_then(|mapping| mapping.remove("extends"))
    {
        let base = base
            .as_str()
            .filter(|path| !path.trim().is_empty())
            .context("configuration extends must name a base YAML file")?;
        let parent = file.parent().unwrap_or_else(|| Path::new("."));
        builder = builder.add_source(File::from(parent.join(base)).required(true));
        overlay = serde_yaml::to_string(&document)?;
        &overlay
    } else {
        &contents
    };
    builder
        .add_source(File::from_str(source, FileFormat::Yaml))
        .build()
        .with_context(|| format!("merge AuthGuard configuration {}", file.display()))
}

fn apply_environment_overrides(root: &mut serde_yaml::Value) -> anyhow::Result<()> {
    apply_environment_entries(root, std::env::vars())
}

fn apply_environment_entries(
    root: &mut serde_yaml::Value,
    entries: impl IntoIterator<Item = (String, String)>,
) -> anyhow::Result<()> {
    for (name, raw_value) in entries.into_iter().filter(|(name, _)| name.starts_with(ENV_PREFIX)) {
        let path = parse_environment_path(&name[ENV_PREFIX.len()..])
            .with_context(|| format!("parse environment override {name}"))?;
        let value = serde_yaml::from_str::<serde_yaml::Value>(&raw_value)
            .unwrap_or(serde_yaml::Value::String(raw_value));
        set_yaml_path(root, &path, value)
            .with_context(|| format!("apply environment override {name}"))?;
    }
    Ok(())
}

fn parse_environment_path(path: &str) -> anyhow::Result<Vec<ConfigPathSegment>> {
    let mut parsed = Vec::new();
    for segment in path.split("__").filter(|segment| !segment.is_empty()) {
        if let Some(index) = segment.strip_prefix("INDEX_") {
            let index = index
                .parse::<usize>()
                .with_context(|| format!("invalid array index in `{segment}`"))?;
            parsed.push(ConfigPathSegment::Index(index));
            continue;
        }
        let mut remaining = segment;
        if !remaining.starts_with('[') {
            let key_end = remaining.find('[').unwrap_or(remaining.len());
            parsed.push(ConfigPathSegment::Key(remaining[..key_end].to_string()));
            remaining = &remaining[key_end..];
        }
        while !remaining.is_empty() {
            if !remaining.starts_with('[') {
                bail!("invalid array path segment `{segment}`");
            }
            let index_end = remaining
                .find(']')
                .with_context(|| format!("unclosed array index in `{segment}`"))?;
            let index = remaining[1..index_end]
                .parse::<usize>()
                .with_context(|| format!("invalid array index in `{segment}`"))?;
            parsed.push(ConfigPathSegment::Index(index));
            remaining = &remaining[index_end + 1..];
        }
    }
    if parsed.is_empty() {
        bail!("configuration path is empty");
    }
    Ok(parsed)
}

fn set_yaml_path(
    current: &mut serde_yaml::Value,
    path: &[ConfigPathSegment],
    value: serde_yaml::Value,
) -> anyhow::Result<()> {
    let Some((segment, remaining)) = path.split_first() else {
        *current = value;
        return Ok(());
    };
    match segment {
        ConfigPathSegment::Index(index) => {
            if !current.is_sequence() {
                *current = serde_yaml::Value::Sequence(Vec::new());
            }
            let items = current.as_sequence_mut().expect("sequence initialized above");
            while items.len() <= *index {
                items.push(serde_yaml::Value::Null);
            }
            set_yaml_path(&mut items[*index], remaining, value)
        }
        ConfigPathSegment::Key(segment) => {
            if !current.is_mapping() {
                *current = serde_yaml::Value::Mapping(serde_yaml::Mapping::default());
            }
            let mapping = current.as_mapping_mut().expect("mapping initialized above");
            let normalized = normalized_property_name(segment);
            let key = mapping
                .keys()
                .find(|key| {
                    key.as_str().is_some_and(|key| normalized_property_name(key) == normalized)
                })
                .cloned()
                .unwrap_or_else(|| serde_yaml::Value::String(segment.to_ascii_lowercase()));
            if remaining.is_empty() {
                mapping.insert(key, value);
                return Ok(());
            }
            let child = mapping.entry(key).or_insert(serde_yaml::Value::Null);
            set_yaml_path(child, remaining, value)
        }
    }
}

fn normalized_property_name(value: &str) -> String {
    value.chars().filter(char::is_ascii_alphanumeric).flat_map(char::to_lowercase).collect()
}

/// Reads an optional newline-delimited `KEY=VALUE` secret projection.
///
/// # Errors
///
/// Returns an error when the configured file cannot be read.
pub fn read_secret_env_file(path: Option<&Path>) -> anyhow::Result<HashMap<String, String>> {
    let mut values = HashMap::new();
    if let Some(path) = path {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("read AuthGuard env file {}", path.display()))?;
        for line in content.lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            values.insert(key.trim().to_string(), value.trim_end().to_string());
        }
    }
    Ok(values)
}

#[must_use]
pub fn secret_env(name: &str) -> Option<String> {
    std::env::var(name).ok().or_else(|| {
        let secret_file = projected_secret_env_file();
        read_secret_env_file(secret_file.as_deref())
            .ok()
            .and_then(|values| values.get(name).cloned())
    })
}

fn expand_authz_owned_env_refs(
    value: &mut serde_yaml::Value,
    env_values: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let mapping =
        value.as_mapping_mut().context("AuthGuard configuration root must be a YAML mapping")?;
    for (key, value) in mapping {
        if key.as_str() == Some("authn") {
            if let Some(resign) = value.get_mut("resign") {
                expand_yaml_env_refs(resign, env_values)?;
            }
        } else {
            expand_yaml_env_refs(value, env_values)?;
        }
    }
    Ok(())
}

fn expand_authn_owned_env_refs(
    value: &mut serde_yaml::Value,
    env_values: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let mapping =
        value.as_mapping_mut().context("AuthGuard configuration root must be a YAML mapping")?;
    for (key, value) in mapping {
        if key.as_str() == Some("authz") {
            continue;
        }
        if key.as_str() == Some("authn") {
            for (section, value) in
                value.as_mapping_mut().context("authn must be a YAML mapping")?
            {
                if section.as_str() != Some("resign") {
                    expand_yaml_env_refs(value, env_values)?;
                }
            }
        } else if key.as_str() == Some("server") {
            for (section, value) in
                value.as_mapping_mut().context("server must be a YAML mapping")?
            {
                if section.as_str() != Some("authz") {
                    expand_yaml_env_refs(value, env_values)?;
                }
            }
        } else {
            expand_yaml_env_refs(value, env_values)?;
        }
    }
    Ok(())
}

fn expand_yaml_env_refs(
    value: &mut serde_yaml::Value,
    env_values: &HashMap<String, String>,
) -> anyhow::Result<()> {
    match value {
        serde_yaml::Value::Mapping(values) => {
            if values.get("enabled").and_then(serde_yaml::Value::as_bool) == Some(false) {
                return Ok(());
            }
            let provider = values
                .get("provider")
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_ascii_lowercase);
            let inactive_provider = match provider.as_deref() {
                Some("sqlite") if values.contains_key("postgres") => Some("postgres"),
                Some("postgres" | "postgresql") if values.contains_key("sqlite") => Some("sqlite"),
                Some("memory") if values.contains_key("redis") => Some("redis"),
                Some("redis" | "redis_cluster") if values.contains_key("memory") => Some("memory"),
                _ => None,
            };
            let inactive_auth = if values.contains_key("api_key")
                && values.contains_key("private_key_jwt")
            {
                match values.get("type").and_then(serde_yaml::Value::as_str).unwrap_or("api_key") {
                    "api_key" => Some("private_key_jwt"),
                    "private_key_jwt" => Some("api_key"),
                    _ => bail!("auth.type must be api_key or private_key_jwt"),
                }
            } else {
                None
            };
            for (key, value) in values {
                if key.as_str() == inactive_provider || key.as_str() == inactive_auth {
                    continue;
                }
                expand_yaml_env_refs(value, env_values)?;
            }
        }
        serde_yaml::Value::Sequence(values) => {
            for value in values {
                expand_yaml_env_refs(value, env_values)?;
            }
        }
        serde_yaml::Value::String(text) if text.starts_with("${") && text.ends_with('}') => {
            let key = &text[2..text.len() - 1];
            *text =
                env_values.get(key).cloned().or_else(|| std::env::var(key).ok()).with_context(
                    || format!("configuration references missing environment {key}"),
                )?;
        }
        _ => {}
    }
    Ok(())
}

fn projected_secret_env_file() -> Option<PathBuf> {
    APP_ENV_FILE.get().cloned().or_else(|| {
        std::env::var(CONFIG_ENV_FILE_ENV)
            .ok()
            .filter(|path| !path.trim().is_empty())
            .map(PathBuf::from)
    })
}

impl AppConfigProperties {
    /// Loads defaults, the optional shared YAML, then arbitrary nested environment overrides.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable, invalid, or unresolved configuration.
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let mut value = merged_yaml(path)?;
        let secret_file = projected_secret_env_file();
        let env_values = read_secret_env_file(secret_file.as_deref())?;
        apply_environment_entries(&mut value, env_values.clone())?;
        apply_environment_overrides(&mut value)?;
        expand_authz_owned_env_refs(&mut value, &env_values)?;
        let mut config: Self =
            serde_yaml::from_value(value).context("decode AuthGuard configuration")?;
        config.resolve_system_manifest(path);
        config.validate()?;
        config.validate_deployment()?;
        Ok(config)
    }

    fn load_for_authn(path: &Path) -> anyhow::Result<Self> {
        let mut value = merged_yaml(path)?;
        let secret_file = projected_secret_env_file();
        let env_values = read_secret_env_file(secret_file.as_deref())?;
        apply_environment_entries(&mut value, env_values.clone())?;
        apply_environment_overrides(&mut value)?;
        expand_authn_owned_env_refs(&mut value, &env_values)?;
        let config: Self = serde_yaml::from_value(value)
            .with_context(|| format!("decode AuthN configuration {}", path.display()))?;
        validate_server(&config.server)?;
        validate_management(&config.mgmt)?;
        validate_storage(&config.storage)?;
        validate_applications(&config.backend_apps)?;
        validate_authn(&config.authn, &config.cache)?;
        config.validate_deployment()?;
        Ok(config)
    }

    /// Loads and validates one explicit YAML without process-environment overrides.
    ///
    /// # Errors
    ///
    /// Returns an error when the YAML cannot be read, decoded, or validated.
    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let mut config = yaml_config(path.as_ref(), false)?.try_deserialize::<Self>()?;
        config.resolve_system_manifest(path.as_ref());
        config.validate()?;
        Ok(config)
    }

    fn resolve_system_manifest(&mut self, configuration: &Path) {
        for manifest in [&mut self.authz.system_manifest, &mut self.authz.system_binding_manifest]
            .into_iter()
            .flatten()
        {
            if Path::new(manifest).is_relative() {
                let directory = configuration.parent().unwrap_or_else(|| Path::new("."));
                *manifest = directory.join(&*manifest).to_string_lossy().into_owned();
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/config/config.rs"]
mod tests;

impl ResignProperties {
    /// Decodes the base64 private signing key.
    ///
    /// # Errors
    /// Rejects invalid or missing configured signing material.
    pub fn private_key_bytes(&self) -> anyhow::Result<Vec<u8>> {
        crate::utils::key_material::material_bytes(&self.private_key_base64)?
            .context("authn.resign requires private_key_base64")
    }
}

// Literal loopback origins support local development; public issuers and redirects require TLS.
pub(super) fn secure_browser_origin(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        || url.scheme() == "http"
            && url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            })
}

impl TokenProperties {
    pub(super) fn browser_issuer(&self) -> anyhow::Result<reqwest::Url> {
        let issuer =
            reqwest::Url::parse(&self.issuer).context("canonical issuer must be an HTTPS URL")?;
        if !secure_browser_origin(&issuer)
            || issuer.host_str().is_none()
            || !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || issuer.path() != "/"
        {
            bail!(
                "canonical issuer must be an HTTPS origin without credentials, query or fragment"
            );
        }
        Ok(issuer)
    }

    /// Decodes optional base64 canonical token signing material.
    ///
    /// # Errors
    /// Rejects invalid base64.
    pub fn private_key_bytes(&self) -> anyhow::Result<Option<Vec<u8>>> {
        crate::utils::key_material::material_bytes(&self.private_key_base64)
    }
}

impl std::fmt::Debug for AuthzServerProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthzServerProperties")
            .field("service_name", &self.service_name)
            .field("api_http_bind", &self.api_http_bind)
            .field("ext_auth_grpc_bind", &self.ext_auth_grpc_bind)
            .field("scope_grpc_bind", &self.scope_grpc_bind)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for TlsProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsProperties").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for TokenProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenProperties")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for ResignProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResignProperties")
            .field("enabled", &self.enabled)
            .field("max_ttl", &self.max_ttl)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for OidcProviderProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcProviderProperties")
            .field("enabled", &self.enabled)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("callback_url", &self.callback_url)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for OAuthProviderProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthProviderProperties")
            .field("client_id", &self.client_id)
            .field("callback_url", &self.callback_url)
            .finish_non_exhaustive()
    }
}
