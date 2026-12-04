use crate::provider::oauth2::{
    IProviderAdapter, OAuthLikeCallback, OAuthLikeProvider, ProviderTransport,
};
use crate::provider::ProviderError;
use crate::{config::OAuthProviderProperties, model::ExternalIdentity};
use async_trait::async_trait;

const QQ_ACCESS_TOKEN: &str = "access_token";

pub struct QqOauth2Provider<T>(OAuthLikeProvider<T>);

impl<T> QqOauth2Provider<T> {
    /// Creates the QQ adapter.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider configuration is invalid.
    pub fn new(config: OAuthProviderProperties, transport: T) -> Result<Self, ProviderError> {
        OAuthLikeProvider::new("qq", config, transport).map(Self)
    }
}

#[async_trait]
impl<T: ProviderTransport> IProviderAdapter for QqOauth2Provider<T> {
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
        callback: OAuthLikeCallback,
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
