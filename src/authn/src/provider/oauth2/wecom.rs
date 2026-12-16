use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::Value;
use tracing::Instrument as _;

use crate::config::{HttpMethod, OAuthProviderProperties};
use crate::model::ExternalIdentity;
use crate::provider::normalization::IdentityNormalizer;
use crate::provider::oauth2::{
    IProviderAdapter, IdentityLookupRequest, OAuth2LikeCallback, ProviderTransport,
    TokenExchangeRequest,
};
use crate::provider::ProviderError;

/// `WeCom` obtains an application token, then exchanges the browser code for identity.
pub struct OAuth2LikeWecomProvider<T> {
    config: OAuthProviderProperties,
    transport: T,
}

impl<T> OAuth2LikeWecomProvider<T> {
    /// Creates the configured enterprise application adapter.
    ///
    /// # Errors
    /// Rejects missing identity endpoints, Agent IDs or non-GET token requests.
    pub fn new(config: OAuthProviderProperties, transport: T) -> Result<Self, ProviderError> {
        IdentityNormalizer::validate_provider("wecom", &config)?;
        if config.identity.endpoint.is_none()
            || config.token.method != HttpMethod::Get
            || config.authorization.query.get("agentid").is_none_or(String::is_empty)
        {
            return Err(ProviderError::InvalidConfiguration(
                "WeCom requires agentid, an identity endpoint and GET application-token requests",
            ));
        }
        Ok(Self { config, transport })
    }

    fn check_response(response: &Value) -> Result<(), ProviderError> {
        if response.get("errcode").is_some_and(|code| code.as_i64() != Some(0)) {
            tracing::warn!(
                event = "authguard.authn.provider.failed",
                provider = "wecom",
                error_category = "provider_rejected",
                "WeCom rejected the authentication exchange"
            );
            return Err(ProviderError::InvalidIdentityToken);
        }
        Ok(())
    }
}

#[async_trait]
impl<T: ProviderTransport> IProviderAdapter for OAuth2LikeWecomProvider<T> {
    fn provider_id(&self) -> &'static str {
        "wecom"
    }

    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        let mut url = reqwest::Url::parse(&self.config.authorization.endpoint)
            .map_err(|_| ProviderError::InvalidConfiguration("invalid WeCom authorization URL"))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("appid", client_id);
            query.append_pair("redirect_uri", redirect_uri);
            query.append_pair("response_type", "code");
            query.append_pair("scope", &self.config.authorization.scopes.join(" "));
            query.append_pair("state", state);
            for (name, value) in &self.config.authorization.query {
                query.append_pair(name, value);
            }
        }
        url.set_fragment(Some("wechat_redirect"));
        Ok(url)
    }

    async fn authenticate(
        &self,
        callback: OAuth2LikeCallback,
    ) -> Result<ExternalIdentity, ProviderError> {
        let span = tracing::info_span!(
            "authn.provider.authenticate",
            otel.kind = "client",
            authguard.provider = "wecom",
            authguard.provider.type = "oauth2-like",
            authguard.provider.identity_lookup = true,
        );
        async {
            let token = self
                .transport
                .exchange_token(TokenExchangeRequest {
                    endpoint: self.config.token.endpoint.clone(),
                    method: HttpMethod::Get,
                    headers: BTreeMap::from([("accept".into(), "application/json".into())]),
                    query: BTreeMap::from([
                        ("corpid".into(), callback.client_id),
                        ("corpsecret".into(), callback.client_secret),
                    ]),
                    body: BTreeMap::new(),
                })
                .await?;
            Self::check_response(&token)?;
            let access_token =
                IdentityNormalizer::string_at(&token, &self.config.token.access_token)
                    .filter(|token| !token.is_empty())
                    .ok_or(ProviderError::MissingAccessToken)?;
            let mut endpoint =
                reqwest::Url::parse(self.config.identity.endpoint.as_deref().ok_or(
                    ProviderError::InvalidConfiguration("WeCom requires an identity endpoint"),
                )?)
                .map_err(|_| ProviderError::InvalidConfiguration("invalid WeCom identity URL"))?;
            endpoint.query_pairs_mut().append_pair("code", &callback.authorization_code);
            if let Some(verifier) = &callback.pkce_verifier {
                endpoint.query_pairs_mut().append_pair("code_verifier", verifier);
            }
            let identity = self
                .transport
                .lookup_identity(IdentityLookupRequest {
                    endpoint: endpoint.into(),
                    access_token,
                    access_token_query: Some("access_token".into()),
                })
                .await?;
            Self::check_response(&identity)?;
            IdentityNormalizer::normalize_oauth_identity(
                "wecom",
                &self.config.identity,
                &token,
                Some(&identity),
            )
        }
        .instrument(span)
        .await
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/oauth2/wecom.rs"]
mod tests;
