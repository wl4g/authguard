//! Single strongly typed product configuration shared by both services.

#[allow(clippy::module_inception)]
mod config;
pub mod constants;
mod discovery;
mod oidc;
mod saml;
mod tls;

pub use config::*;
pub use constants::*;
pub use discovery::*;
pub use oidc::*;

pub use saml::SamlProviderProperties;
pub use tls::ClientTlsProperties;
