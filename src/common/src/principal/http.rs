//! Shared transport and bearer credentials for management-plane HTTP discovery.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, Response};
use serde::de::DeserializeOwned;

use super::{BearerTokenProvider, PrincipalDiscoveryError};
use crate::config::ClientTlsProperties;

pub struct StaticBearerToken(pub String);

#[async_trait]
impl BearerTokenProvider for StaticBearerToken {
    async fn bearer_token(&self) -> Result<String, PrincipalDiscoveryError> {
        Ok(self.0.clone())
    }
}

/// Builds a bounded HTTPS client, retaining system trust when a private CA is added.
///
/// # Errors
/// Rejects invalid CA data, timeouts or TLS configuration.
pub fn discovery_client(
    tls: Option<&ClientTlsProperties>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client, PrincipalDiscoveryError> {
    let mut client = Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("authguard/", env!("CARGO_PKG_VERSION")));
    client = crate::utils::tls::client_trust(client, tls)
        .map_err(|_| invalid("invalid discovery TLS CA"))?;
    client.build().map_err(|_| invalid("cannot configure discovery HTTP client"))
}

/// Reads one JSON response without accepting an unbounded provider payload.
///
/// # Errors
/// Rejects oversized, truncated or malformed responses.
pub async fn response_json<T: DeserializeOwned>(
    provider_id: &str,
    mut response: Response,
    max_bytes: usize,
) -> Result<T, PrincipalDiscoveryError> {
    let error = |message: &str| PrincipalDiscoveryError::InvalidResponse {
        provider_id: provider_id.into(),
        message: message.into(),
    };
    if response.content_length().is_some_and(|length| length > max_bytes as u64) {
        return Err(error("response exceeds response_max_bytes"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| error("cannot read response"))? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(error("response exceeds response_max_bytes"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| error("response is not valid JSON"))
}

fn invalid(message: &str) -> PrincipalDiscoveryError {
    PrincipalDiscoveryError::InvalidConfiguration(message.into())
}
