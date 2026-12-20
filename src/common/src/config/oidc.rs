//! Downstream OIDC clients, independent of upstream identity providers.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{bail, Context as _};
use serde::{Deserialize, Serialize};

use super::TokenProperties;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcAuthnProperties {
    pub enabled: bool,
    #[serde(rename = "authorization_code_ttl", with = "humantime_serde")]
    pub code_ttl: Duration,
    #[serde(rename = "session_ttl", with = "humantime_serde")]
    pub session_ttl: Duration,
    pub clients: BTreeMap<String, OidcClientProperties>,
}

impl Default for OidcAuthnProperties {
    fn default() -> Self {
        Self {
            enabled: false,
            code_ttl: Duration::from_secs(60),
            session_ttl: Duration::from_secs(3600),
            clients: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcClientProperties {
    pub jwks: serde_json::Value,
    #[serde(rename = "grant_types")]
    pub grants: BTreeSet<OidcGrantType>,
    #[serde(rename = "token_endpoint_auth_method")]
    pub auth_method: OidcClientAuthMethod,
    #[serde(rename = "redirect_uris")]
    pub redirect_uris: BTreeSet<String>,
    #[serde(rename = "principal_id")]
    pub principal_id: String,
    pub audience: String,
    #[serde(rename = "token_ttl", with = "humantime_serde")]
    pub token_ttl: Duration,
    pub scopes: BTreeSet<String>,
    pub claims: BTreeMap<String, String>,
    #[serde(rename = "browser_session")]
    pub browser_session: bool,
}

impl Default for OidcClientProperties {
    fn default() -> Self {
        Self {
            jwks: serde_json::json!({"keys": []}),
            grants: BTreeSet::new(),
            auth_method: OidcClientAuthMethod::None,
            redirect_uris: BTreeSet::new(),
            principal_id: String::new(),
            audience: String::new(),
            token_ttl: Duration::from_secs(600),
            scopes: BTreeSet::new(),
            claims: BTreeMap::new(),
            browser_session: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OidcGrantType {
    #[serde(rename = "authorization_code")]
    AuthorizationCode,
    #[serde(rename = "client_credentials")]
    ClientCredentials,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OidcClientAuthMethod {
    #[default]
    #[serde(rename = "none")]
    None,
    #[serde(rename = "private_key_jwt")]
    PrivateKeyJwt,
}

impl OidcAuthnProperties {
    /// Checks the supported protocol profile before listeners start.
    ///
    /// # Errors
    /// Rejects ambiguous grants, unsafe redirects and invalid credential policies.
    pub fn validate(&self, token: &TokenProperties) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let issuer = validate_issuer(token)?;
        self.validate_lifetimes()?;
        if token.ttl.is_zero() {
            bail!("authn.canonical.token.ttl must be positive");
        }
        let mut workloads = BTreeSet::new();
        for (id, client) in &self.clients {
            crate::utils::validate_canonical(id, "OIDC client_id")?;
            if id.len() > 256
                || client.grants.len() != 1
                || client.token_ttl.as_secs() == 0
                || client.token_ttl > Duration::from_secs(3600)
            {
                bail!("OIDC client registration or token lifetime is invalid");
            }
            if client.grants.contains(&OidcGrantType::ClientCredentials)
                && (client.auth_method != OidcClientAuthMethod::PrivateKeyJwt
                    || client.principal_id.is_empty()
                    || !workloads.insert(crate::utils::parse_id(&client.principal_id)?))
            {
                bail!("Each workload client requires confidential authentication and its own registered Principal");
            }
            if client.auth_method == OidcClientAuthMethod::PrivateKeyJwt {
                let keys = client
                    .jwks
                    .get("keys")
                    .and_then(serde_json::Value::as_array)
                    .filter(|keys| !keys.is_empty() && keys.len() <= 8)
                    .ok_or_else(|| {
                        anyhow::anyhow!("private_key_jwt requires 1 to 8 registered public JWKs")
                    })?;
                let mut ids = BTreeSet::new();
                for key in keys {
                    let kid = key
                        .get("kid")
                        .and_then(serde_json::Value::as_str)
                        .filter(|id| !id.is_empty() && id.len() <= 128)
                        .ok_or_else(|| anyhow::anyhow!("client JWK requires kid"))?;
                    if !ids.insert(kid)
                        || ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
                            .iter()
                            .any(|name| key.get(*name).is_some())
                    {
                        bail!("client JWKs must have distinct IDs and contain only public keys");
                    }
                    crate::utils::jwt::client_assertion::validate_public_jwk(key)?;
                }
            }
            if client.grants.contains(&OidcGrantType::AuthorizationCode)
                && client.redirect_uris.is_empty()
            {
                bail!("Authorization-code clients require exact redirect URIs");
            }
            for redirect in &client.redirect_uris {
                let url = reqwest::Url::parse(redirect).context("invalid OIDC redirect URI")?;
                if !secure_origin(&url)
                    || url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.fragment().is_some()
                    || redirect.contains('*')
                {
                    bail!("OIDC redirect URIs must be exact HTTPS URLs");
                }
                if client.browser_session
                    && (url.origin() != issuer.origin()
                        || url.path() != "/auth/oidc/callback"
                        || url.query().is_some())
                {
                    bail!("Browser-session clients must use the issuer /auth/oidc/callback route");
                }
            }
            if client.browser_session && !client.grants.contains(&OidcGrantType::AuthorizationCode)
            {
                bail!("Only authorization-code clients can create browser sessions");
            }
            if client.browser_session && !client.scopes.contains("openid") {
                bail!("Browser-session clients require the openid scope");
            }
            for scope in &client.scopes {
                if !matches!(scope.as_str(), "openid" | "profile" | "api") {
                    bail!("OIDC scopes support openid/profile identity claims and api access; business permissions remain in AuthZ policy");
                }
                if scope != "api" && client.grants.contains(&OidcGrantType::ClientCredentials) {
                    bail!("Workload credentials cannot request end-user scopes");
                }
            }
            for (name, value) in &client.claims {
                if !matches!(name.as_str(), "tenant_id" | "env" | "component")
                    || value.is_empty()
                    || value.len() > 512
                {
                    bail!("OIDC workload context accepts only bounded tenant_id/env/component bindings");
                }
            }
        }
        Ok(())
    }

    fn validate_lifetimes(&self) -> anyhow::Result<()> {
        if self.code_ttl.as_secs() == 0
            || self.code_ttl > Duration::from_secs(300)
            || self.session_ttl.as_secs() == 0
            || self.session_ttl > Duration::from_hours(24)
        {
            bail!("OIDC code/session lifetimes are outside the supported bounds");
        }
        Ok(())
    }
}

fn validate_issuer(token: &TokenProperties) -> anyhow::Result<reqwest::Url> {
    let issuer = reqwest::Url::parse(&token.issuer).context("OIDC issuer must be an HTTPS URL")?;
    if !secure_origin(&issuer)
        || issuer.host_str().is_none()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
        || issuer.query().is_some()
        || issuer.fragment().is_some()
        || issuer.path() != "/"
    {
        bail!("OIDC issuer must be an HTTPS origin without credentials, query or fragment");
    }
    Ok(issuer)
}

#[cfg(test)]
#[path = "../../tests/config/oidc.rs"]
mod tests;

// Literal loopback origins support local development; public issuers and redirects require TLS.
fn secure_origin(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        || url.scheme() == "http"
            && url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            })
}
