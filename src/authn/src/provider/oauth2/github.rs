use crate::provider::oauth2::{
    IProviderAdapter, OAuthLikeCallback, OAuthLikeProvider, ProviderTransport,
};
use crate::provider::ProviderError;
use crate::{config::OAuthProviderProperties, model::ExternalIdentity};
use async_trait::async_trait;

pub struct GithubOauth2Provider<T>(OAuthLikeProvider<T>);

impl<T> GithubOauth2Provider<T> {
    /// Creates the GitHub adapter.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider configuration is invalid.
    pub fn new(config: OAuthProviderProperties, transport: T) -> Result<Self, ProviderError> {
        OAuthLikeProvider::new("github", config, transport).map(Self)
    }
}

#[async_trait]
impl<T: ProviderTransport> IProviderAdapter for GithubOauth2Provider<T> {
    fn provider_id(&self) -> &str {
        self.0.provider_id()
    }

    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        self.0.authorization_url(client_id, redirect_uri, state)
    }

    async fn authenticate(
        &self,
        callback: OAuthLikeCallback,
    ) -> Result<ExternalIdentity, ProviderError> {
        self.0.authenticate(callback).await
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/oauth2/github.rs"]
mod tests;
