pub(crate) mod ldap;
pub(crate) mod oauth2;
pub(crate) mod oidc;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::OAuth2LikeCallback;
use authguard_common::model::identity::cookie_value;
use authguard_common::storage::authn::federation::{FederationProvider, FederationRepository};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use authguard_common::model::{AuthenticationResult, ExternalIdentity, PrincipalKind};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::provider::oauth2::{
    IProviderAdapter, OAuth2LikeGithubProvider, OAuth2LikeGoogleProvider, OAuth2LikeProvider,
    OAuth2LikeQqProvider, OAuth2LikeWechatProvider, OAuth2LikeWecomProvider,
    ReqwestProviderTransport,
};
use crate::{AuthnProperties, ProviderProperties};

#[derive(Clone)]
pub(crate) struct ProviderRegistration {
    pub(super) adapter: Arc<dyn IProviderAdapter>,
    pub(super) client_id: String,
    pub(super) client_secret: String,
    pub(super) callback_url: String,
    pub(super) protocol: ProviderProtocol,
    pkce_enabled: bool,
    pub(super) revision: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum ProviderProtocol {
    OAuth2,
    Oidc,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizeQuery {
    #[serde(default)]
    pub(super) return_to: String,
}

#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    pub(super) code: String,
    pub(super) state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TokenExchangeRequest {
    pub(super) subject_token: String,
    pub(super) kind: PrincipalKind,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FederationChallenge {
    pub(super) provider: String,
    #[serde(default)]
    pub(super) revision: Option<String>,
    pub(super) return_uri: String,
    pub(super) nonce: Option<String>,
    pub(super) pkce_verifier: Option<String>,
    pub(super) link_principal_id: Option<String>,
}

impl ProviderRegistration {
    pub(super) fn init(
        config: &AuthnProperties,
        protocol: ProviderProtocol,
    ) -> anyhow::Result<BTreeMap<String, ProviderRegistration>> {
        let mut providers = BTreeMap::new();
        for (provider, properties) in &config.provider_configs() {
            if matches!(properties, ProviderProperties::Custom(_)) {
                anyhow::bail!(
                    "custom provider `{provider}` requires a registered Provider SPI adapter"
                );
            }
            if !matches!(
                (protocol, properties),
                (ProviderProtocol::Oidc, ProviderProperties::Oidc(_))
                    | (
                        ProviderProtocol::OAuth2,
                        ProviderProperties::OAuth2(_) | ProviderProperties::OAuth2Like(_)
                    )
            ) {
                continue;
            }

            providers.insert(provider.clone(), Self::new(provider, properties.clone())?);
        }
        Ok(providers)
    }

    pub(crate) fn new(id: &str, properties: ProviderProperties) -> anyhow::Result<Self> {
        let oauth_adapter = matches!(&properties, ProviderProperties::OAuth2Like(_)).then_some(id);
        let (adapter, client_id, client_secret, callback_url, protocol, pkce_enabled) =
            match properties {
                ProviderProperties::Oidc(mut config) => {
                    config.client_secret =
                        authguard_common::config::federation_secret("oidc", &config.secret_ref)?;
                    let fields = (
                        config.client_id.clone(),
                        config.client_secret.clone(),
                        config.callback_url.clone(),
                        ProviderProtocol::Oidc,
                        config.pkce_enabled,
                    );
                    let adapter: Arc<dyn IProviderAdapter> =
                        Arc::new(crate::provider::oidc::OidcProvider::new(id, config)?);
                    (adapter, fields.0, fields.1, fields.2, fields.3, fields.4)
                }
                ProviderProperties::OAuth2(mut config)
                | ProviderProperties::OAuth2Like(mut config) => {
                    config.client_secret =
                        authguard_common::config::federation_secret("oauth2", &config.secret_ref)?;
                    Self::validate_oauth2(&config)?;
                    let transport = ReqwestProviderTransport::with_tls(
                        Duration::from_secs(10),
                        config.tls.as_ref(),
                    )?;
                    let fields = (
                        config.client_id.clone(),
                        config.client_secret.clone(),
                        config.callback_url.clone(),
                        config.pkce_enabled,
                    );
                    let adapter: Arc<dyn IProviderAdapter> = match oauth_adapter {
                        Some("entraid") => {
                            Arc::new(crate::provider::oauth2::OAuth2LikeEntraIdProvider::new(
                                config, transport,
                            )?)
                        }
                        Some("github") => {
                            Arc::new(OAuth2LikeGithubProvider::new(config, transport)?)
                        }
                        Some("google") => {
                            Arc::new(OAuth2LikeGoogleProvider::new(config, transport)?)
                        }
                        Some("qq") => Arc::new(OAuth2LikeQqProvider::new(config, transport)?),
                        Some("wecom") => Arc::new(OAuth2LikeWecomProvider::new(config, transport)?),
                        Some("wechat") => {
                            Arc::new(OAuth2LikeWechatProvider::new(config, transport)?)
                        }
                        _ => Arc::new(OAuth2LikeProvider::new(id, config, transport)?),
                    };
                    (adapter, fields.0, fields.1, fields.2, ProviderProtocol::OAuth2, fields.3)
                }
                _ => anyhow::bail!("invalid OAuth or OIDC provider configuration"),
            };
        Ok(Self {
            adapter,
            client_id,
            client_secret,
            callback_url,
            protocol,
            pkce_enabled,
            revision: None,
        })
    }

    pub(super) async fn lookup(
        static_providers: &BTreeMap<String, Self>,
        repository: Option<&dyn FederationRepository>,
        id: &str,
        protocol: &str,
    ) -> Result<Self, ApiError> {
        if let Some(provider) = static_providers.get(id) {
            return Ok(provider.clone());
        }
        let (provider, config) = Self::load_dynamic(repository, id, protocol).await?;
        let mut adapter = Self::new(id, config).map_err(|_| {
            ApiError::unavailable("federation provider configuration is unavailable")
        })?;
        adapter.revision = Some(provider.updated_at.to_rfc3339());
        Ok(adapter)
    }

    pub(super) fn authentication(
        mut identity: ExternalIdentity,
        protocol: ProviderProtocol,
    ) -> AuthenticationResult {
        // Authentication evidence is transient and must not remain attached to
        // the durable external-identity description.
        let method_claim = identity.claims.remove("amr");
        let assurance_claim = identity.claims.remove("acr");
        let (fallback, acr) = match protocol {
            ProviderProtocol::OAuth2 => (vec!["oauth2".to_string()], None),
            ProviderProtocol::Oidc => {
                let amr = method_claim
                    .as_ref()
                    .and_then(serde_json::Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .filter(|value| !value.is_empty() && value.len() <= 64)
                            .take(16)
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .filter(|values| !values.is_empty())
                    .unwrap_or_else(|| vec!["oidc".to_string()]);
                let acr = assurance_claim
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty() && value.len() <= 512)
                    .map(str::to_string);
                (amr, acr)
            }
        };
        AuthenticationResult::new(identity, fallback, acr, Utc::now())
    }
}

impl FederationChallenge {
    pub(super) fn cookie_name(prefix: &str, state: &str) -> String {
        let digest = format!("{:x}", Sha256::digest(state.as_bytes()));
        format!("{prefix}{}", &digest[..16])
    }
}

pub(crate) mod saml2;

impl FederationChallenge {
    pub(super) async fn issue(
        id: &str,
        provider: &ProviderRegistration,
        cache: &dyn authguard_common::cache::ICache,
        issuer: &OidcIssuer,
        return_uri: String,
        link_principal_id: Option<String>,
    ) -> Result<Response, ApiError> {
        let ttl = issuer.config.canonical.challenge_ttl;
        let state = OidcIssuer::random_id();
        let binding = OidcIssuer::random_id();
        let mut authorization = provider
            .adapter
            .authorize(&provider.client_id, &provider.callback_url, &state)
            .map_err(ApiError::from)?;
        if provider.protocol == ProviderProtocol::OAuth2
            && provider.pkce_enabled
            && authorization.pkce_verifier.is_none()
        {
            let (challenge, verifier) = openidconnect::PkceCodeChallenge::new_random_sha256();
            authorization
                .url
                .query_pairs_mut()
                .append_pair("code_challenge", challenge.as_str())
                .append_pair("code_challenge_method", "S256");
            authorization.pkce_verifier = Some(verifier.secret().clone());
        }
        let linking = link_principal_id.is_some();
        OidcIssuer::put_json(
            cache,
            "oauth",
            &format!("{state}:{binding}"),
            &Self {
                provider: id.to_string(),
                revision: provider.revision.clone(),
                return_uri,
                nonce: authorization.nonce,
                pkce_verifier: authorization.pkce_verifier,
                link_principal_id,
            },
            ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        let mut response = if linking {
            Json(serde_json::json!({"authorizationUri": authorization.url})).into_response()
        } else {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, authorization.url.as_str())],
            )
                .into_response()
        };
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            LoginResponse::cookie(
                &Self::cookie_name(&issuer.http_params().federation_cookie_prefix, &state),
                &binding,
                ttl.as_secs(),
            )?,
        );
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        Ok(response)
    }

    pub(super) async fn consume(
        cache: &dyn authguard_common::cache::ICache,
        state: &str,
        headers: &HeaderMap,
        provider: &str,
        cookie_prefix: &str,
    ) -> Result<(Self, String), ApiError> {
        if state.len() > 128 {
            return Err(ApiError::bad_request("invalid OAuth state"));
        }
        let cookie = Self::cookie_name(cookie_prefix, state);
        let binding = cookie_value(headers, &cookie)
            .ok_or_else(|| ApiError::bad_request("OAuth state is not bound to this browser"))?;
        let flow = OidcIssuer::consume_json::<Self>(cache, "oauth", &format!("{state}:{binding}"))
            .await
            .map_err(ApiError::challenge)?
            .filter(|flow| flow.provider == provider)
            .ok_or_else(|| ApiError::bad_request("invalid or expired OAuth state"))?;
        Ok((flow, cookie))
    }
}

impl ProviderRegistration {
    pub(super) async fn authenticate_code(
        &self,
        code: String,
        nonce: Option<String>,
        pkce_verifier: Option<String>,
    ) -> Result<AuthenticationResult, ApiError> {
        let identity = self
            .adapter
            .authenticate(OAuth2LikeCallback {
                authorization_code: code,
                redirect_uri: self.callback_url.clone(),
                client_id: self.client_id.clone(),
                client_secret: self.client_secret.clone(),
                nonce,
                pkce_verifier,
            })
            .await
            .map_err(ApiError::from)?;
        Ok(Self::authentication(identity, self.protocol))
    }

    pub(super) async fn authenticate_bearer(
        &self,
        token: &str,
        kind: PrincipalKind,
    ) -> Result<AuthenticationResult, ApiError> {
        let identity =
            self.adapter.authenticate_bearer(token, kind).await.map_err(ApiError::from)?;
        Ok(Self::authentication(identity, self.protocol))
    }

    /// Normalizes exact ASCII DNS names. Internationalized domains use their A-labels.
    pub(crate) fn normalize_email_domain(domain: &str) -> Option<String> {
        (domain.len() <= 253
            && domain.contains('.')
            && domain
                .rsplit('.')
                .next()
                .is_some_and(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
        .then(|| domain.to_ascii_lowercase())
    }

    fn validate_oauth2(
        config: &authguard_common::config::OAuthProviderProperties,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !config.client_id.is_empty() && !config.callback_url.is_empty(),
            "OAuth2 requires client_id and callback_url"
        );
        for endpoint in
            [&config.authorization.endpoint, &config.token.endpoint, &config.callback_url]
                .into_iter()
                .chain(config.identity.endpoint.iter())
        {
            anyhow::ensure!(Self::valid_https_url(endpoint), "OAuth2 endpoints require HTTPS");
        }
        Ok(())
    }

    pub(crate) fn valid_https_url(value: &str) -> bool {
        reqwest::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        })
    }

    pub(super) async fn load_dynamic(
        repository: Option<&dyn FederationRepository>,
        id: &str,
        protocol: &str,
    ) -> Result<(FederationProvider, ProviderProperties), ApiError> {
        let missing = || ApiError::not_found("authentication provider is not configured");
        if authguard_common::config::AppConfig::get().get_authn().federation.static_id(id) {
            return Err(missing());
        }
        let provider = repository
            .ok_or_else(missing)?
            .find(id)
            .await
            .map_err(|_| ApiError::unavailable("federation storage is unavailable"))?
            .filter(|provider| provider.enabled && provider.protocol == protocol)
            .ok_or_else(missing)?;
        let config =
            Self::decode_provider(protocol, provider.config_json.clone()).map_err(|_| {
                ApiError::unavailable("federation provider configuration is unavailable")
            })?;
        Ok((provider, config))
    }

    pub(crate) fn decode_provider(
        protocol: &str,
        value: serde_json::Value,
    ) -> anyhow::Result<ProviderProperties> {
        match protocol {
            "oidc" => Ok(ProviderProperties::Oidc(serde_json::from_value(value)?)),
            "saml2" => Ok(ProviderProperties::Saml2(serde_json::from_value(value)?)),
            "oauth2" => Ok(ProviderProperties::OAuth2(serde_json::from_value(value)?)),
            _ => anyhow::bail!("unknown federation protocol"),
        }
    }
}
