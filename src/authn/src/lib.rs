//! Authentication and external-identity normalization for Authguard.
//!
//! This crate owns provider protocol differences and account linking. Its
//! output is a canonical [`AuthenticatedPrincipalContext`]; authorization
//! consumers never receive provider tokens or provider-specific identifiers.

pub mod handler;
pub mod provider;
pub mod router;
pub mod server;

pub use authguard_common::config;
pub use authguard_common::model;
pub use authguard_common::storage;

pub use config::{
    AccountLinkingProperties, ApplicationProperties, AuthnProperties, BitcoinWalletChainProperties,
    EvmWalletChainProperties, LdapAuthnProperties, LinkingStrategy, OidcProviderProperties,
    ProviderProperties, StandaloneAuthnProperties, TokenProperties, WalletAuthnProperties,
    WalletChainsProperties, WebauthnProperties,
};
pub use model::{
    AuthenticatedPrincipalContext, AuthenticationResult, ExternalIdentity, ExternalIdentityKey,
    IamPrincipalInfo, PrincipalKind, PrincipalStatus,
};

pub use provider::oauth2::{
    GithubOauth2Provider, GoogleOauth2Provider, IProviderAdapter, OAuthLikeCallback,
    OAuthLikeProvider, ProviderTransport, QqOauth2Provider, ReqwestProviderTransport,
    WechatOauth2Provider,
};
pub use provider::oidc::OidcProvider;
pub use provider::ProviderError;
pub use storage::{
    CredentialRepository, CredentialRepositoryError, IdentityBindingRepository,
    IdentityRepositoryError,
};
