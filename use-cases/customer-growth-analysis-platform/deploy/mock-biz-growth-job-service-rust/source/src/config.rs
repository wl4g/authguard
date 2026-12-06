use std::env;

use authguard_sdk_rust::sdk::authz::{AuthguardAuthzClient, HttpHeaderAccessFilter};

#[derive(Debug, Clone)]
pub struct AppProperties {
    pub database_url: String,
    pub port: u16,
}

impl AppProperties {
    /// Loads the small business-service runtime configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when required environment values are absent or malformed.
    pub fn load() -> anyhow::Result<Self> {
        let database_url = required_env("DATABASE_URL")?;
        let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string()).parse::<u16>()?;
        Ok(Self { database_url, port })
    }
}

/// Builds the SDK access-context chain used at the HTTP boundary.
///
/// # Errors
///
/// Returns an error when a configured resolver is invalid.
pub fn access_filter() -> anyhow::Result<HttpHeaderAccessFilter> {
    Ok(AuthguardAuthzClient::from_env()?
        .for_application("growth-job-service-rust")?
        .for_http_filter())
}

fn required_env(name: &str) -> anyhow::Result<String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))
}
