//! Single strongly typed product configuration shared by both services.

#[allow(clippy::module_inception)]
mod config;
pub mod constants;
mod oidc;
mod saml;

pub use config::*;
pub use constants::*;
pub use oidc::*;

pub use saml::SamlProviderProperties;
