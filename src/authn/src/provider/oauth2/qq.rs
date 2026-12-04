use crate::provider::oauth2::{
    IProviderAdapter, OAuth2LikeCallback, OAuth2LikeProvider, ProviderTransport,
};
use crate::provider::ProviderError;
use crate::{config::OAuthProviderProperties, model::ExternalIdentity};
use async_trait::async_trait;

const QQ_ACCESS_TOKEN: &str = "access_token";

pub struct OAuth2LikeQqProvider<T>(OAuth2LikeProvider<T>);

impl<T> OAuth2LikeQqProvider<T> {
    /// Creates the QQ adapter.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider configuration is invalid.
    pub fn new(config: OAuthProviderProperties, transport: T) -> Result<Self, ProviderError> {
        OAuth2LikeProvider::new("qq", config, transport).map(Self)
    }
}

#[async_trait]
impl<T: ProviderTransport> IProviderAdapter for OAuth2LikeQqProvider<T> {
    fn provider_id(&self) -> &str {
        self.0.provider_id()
    }

    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        self.0.authorization_url_with_parameters(client_id, redirect_uri, state, "client_id", ",")
    }

    async fn authenticate(
        &self,
        callback: OAuth2LikeCallback,
    ) -> Result<ExternalIdentity, ProviderError> {
        self.0
            .authenticate_with_parameters(
                callback,
                "client_id",
                "client_secret",
                Some(QQ_ACCESS_TOKEN),
            )
            .await
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/oauth2/qq.rs"]
mod tests;
