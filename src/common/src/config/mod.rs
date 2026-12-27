//! Single strongly typed product configuration shared by both services.

#[allow(clippy::module_inception)]
mod config;
pub mod constants;
mod discovery;
mod http_authentication;
mod mobile;
mod oidc;
mod policy_access;
mod registration;
mod request;
mod saml2;
mod tls;

pub use config::*;
pub use constants::*;
pub use discovery::*;
pub use http_authentication::{
    HttpAuthenticationProperties, DEFAULT_ACCESS_COOKIE, DEFAULT_API_REALM,
};
pub use mobile::MobileAuthnProperties;
pub use oidc::*;
pub use policy_access::PolicyAccessProperties;
pub use registration::*;
pub use request::TrustedProxy;

pub use saml2::{
    Saml2AuthnProperties, Saml2ClientProperties, Saml2ProviderProperties,
    Saml2ServerSigningProperties, Saml2SigningProperties,
};
pub use tls::ClientTlsProperties;
