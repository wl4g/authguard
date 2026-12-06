pub(crate) mod ldap;
pub(crate) mod oauth2;
pub(crate) mod oidc;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::OAuth2LikeCallback;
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
pub(super) struct ProviderRegistration {
    pub(super) adapter: Arc<dyn IProviderAdapter>,
    pub(super) client_id: String,
    pub(super) client_secret: String,
    pub(super) callback_url: String,
    pub(super) protocol: ProviderProtocol,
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
    pub(super) return_uri: String,
    pub(super) nonce: Option<String>,
    pub(super) pkce_verifier: Option<String>,
    pub(super) link_principal_id: Option<String>,
}

impl ProviderRegistration {
    pub(super) async fn open(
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

            let server = match properties {
                ProviderProperties::Oidc(oidc) => {
                    if oidc.metadata_url.is_empty()
                        || oidc.client_id.is_empty()
                        || oidc.callback_url.is_empty()
                    {
                        anyhow::bail!(
                            "OIDC provider `{provider}` requires issuer, client_id, callback_url"
                        );
                    }
                    ProviderRegistration {
                        adapter: Arc::new(
                            crate::provider::oidc::OidcProvider::discover(provider, oidc.clone())
                                .await?,
                        ),
                        client_id: oidc.client_id.clone(),
                        client_secret: oidc.client_secret.clone(),
                        callback_url: oidc.callback_url.clone(),
                        protocol: ProviderProtocol::Oidc,
                    }
                }
                ProviderProperties::OAuth2(oauth) | ProviderProperties::OAuth2Like(oauth) => {
                    let transport = ReqwestProviderTransport::with_tls(
                        Duration::from_secs(10),
                        oauth.tls.as_ref(),
                    )?;
                    if oauth.client_id.is_empty()
                        || oauth.client_secret.is_empty()
                        || oauth.callback_url.is_empty()
                    {
                        anyhow::bail!(
                            "provider `{provider}` requires client_id, client_secret, callback_url"
                        );
                    }
                    let adapter: Arc<dyn IProviderAdapter> = match provider.as_str() {
                        "entraid" => {
                            Arc::new(crate::provider::oauth2::OAuth2LikeEntraIdProvider::new(
                                oauth.clone(),
                                transport.clone(),
                            )?)
                        }
                        "github" => Arc::new(OAuth2LikeGithubProvider::new(
                            oauth.clone(),
                            transport.clone(),
                        )?),
                        "google" => Arc::new(OAuth2LikeGoogleProvider::new(
                            oauth.clone(),
                            transport.clone(),
                        )?),
                        "qq" => {
                            Arc::new(OAuth2LikeQqProvider::new(oauth.clone(), transport.clone())?)
                        }
                        "wecom" => Arc::new(OAuth2LikeWecomProvider::new(
                            oauth.clone(),
                            transport.clone(),
                        )?),
                        "wechat" => Arc::new(OAuth2LikeWechatProvider::new(
                            oauth.clone(),
                            transport.clone(),
                        )?),
                        _ => Arc::new(OAuth2LikeProvider::new(
                            provider.clone(),
                            oauth.clone(),
                            transport.clone(),
                        )?),
                    };
                    ProviderRegistration {
                        adapter,
                        client_id: oauth.client_id.clone(),
                        client_secret: oauth.client_secret.clone(),
                        callback_url: oauth.callback_url.clone(),
                        protocol: ProviderProtocol::OAuth2,
                    }
                }
                _ => unreachable!("protocol filtered before registration"),
            };
            providers.insert(provider.clone(), server);
        }
        Ok(providers)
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
    pub(super) fn cookie_name(state: &str) -> String {
        let digest = format!("{:x}", Sha256::digest(state.as_bytes()));
        format!("authguard_federation_{}", &digest[..16])
    }
}

pub(crate) mod saml2;

impl FederationChallenge {
    pub(super) async fn issue(
        id: &str,
        provider: &ProviderRegistration,
        cache: &dyn authguard_common::cache::ICache,
        ttl: Duration,
        return_uri: String,
        link_principal_id: Option<String>,
    ) -> Result<Response, ApiError> {
        let state = OidcIssuer::random_id();
        let binding = OidcIssuer::random_id();
        let authorization = provider
            .adapter
            .authorize(&provider.client_id, &provider.callback_url, &state)
            .map_err(ApiError::from)?;
        OidcIssuer::put_json(
            cache,
            "oauth",
            &format!("{state}:{binding}"),
            &Self {
                provider: id.to_string(),
                return_uri,
                nonce: authorization.nonce,
                pkce_verifier: authorization.pkce_verifier,
                link_principal_id,
            },
            ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        let mut response =
            Json(serde_json::json!({"authorizationUri": authorization.url})).into_response();
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            LoginResponse::cookie(&Self::cookie_name(&state), &binding, ttl.as_secs())?,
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
    ) -> Result<(Self, String), ApiError> {
        if state.len() > 128 {
            return Err(ApiError::bad_request("invalid OAuth state"));
        }
        let cookie = Self::cookie_name(state);
        let binding = headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| OidcIssuer::cookie_value(value, &cookie))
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
}
