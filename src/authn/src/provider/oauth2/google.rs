use crate::provider::oauth2::{
    IProviderAdapter, OAuth2LikeCallback, OAuth2LikeProvider, ProviderTransport,
};
use crate::provider::ProviderError;
use crate::{config::OAuthProviderProperties, model::ExternalIdentity};
use async_trait::async_trait;

pub struct OAuth2LikeGoogleProvider<T>(OAuth2LikeProvider<T>);

impl<T> OAuth2LikeGoogleProvider<T> {
    /// Creates the Google adapter.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider configuration is invalid.
    pub fn new(config: OAuthProviderProperties, transport: T) -> Result<Self, ProviderError> {
        OAuth2LikeProvider::new("google", config, transport).map(Self)
    }
}

#[async_trait]
impl<T: ProviderTransport> IProviderAdapter for OAuth2LikeGoogleProvider<T> {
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
        callback: OAuth2LikeCallback,
    ) -> Result<ExternalIdentity, ProviderError> {
        self.0.authenticate(callback).await
    }
}
