pub(crate) mod ldap;
pub(crate) mod mobile;
mod normalization;
pub mod oauth2;
pub mod oidc;
pub(crate) mod password;
pub(crate) mod principal;
pub(crate) mod saml2;
#[cfg(feature = "web3")]
pub(crate) mod wallet;
pub(crate) mod webauthn;

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProviderError {
    #[error("{0}")]
    InvalidCredentials(&'static str),
    #[error("{0}")]
    Unavailable(&'static str),
    #[error("invalid provider configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[error("provider token response does not contain an access token")]
    MissingAccessToken,
    #[error("provider identity response does not contain a stable subject")]
    MissingSubject,
    #[error("provider ID token validation failed")]
    InvalidIdentityToken,
    #[error("provider does not support this authentication flow")]
    UnsupportedFlow,
    #[error("provider transport failed: {0}")]
    Transport(String),
    #[error("provider rejected the request with HTTP {0}")]
    ProviderRejected(u16),
}

impl ProviderError {
    #[must_use]
    pub const fn category(&self) -> &'static str {
        match self {
            Self::InvalidCredentials(_) => "invalid_credentials",
            Self::Unavailable(_) => "unavailable",
            Self::InvalidConfiguration(_) => "invalid_configuration",
            Self::MissingAccessToken => "missing_access_token",
            Self::MissingSubject => "missing_subject",
            Self::InvalidIdentityToken => "invalid_identity_token",
            Self::UnsupportedFlow => "unsupported_flow",
            Self::Transport(_) => "transport",
            Self::ProviderRejected(_) => "provider_rejected",
        }
    }
}
