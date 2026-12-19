//! Unified `AuthGuard` JWT issuer and verifier.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::provider::ProviderError;
use anyhow::Context as _;
use authguard_common::cache::ICache;
use authguard_common::config::{AuthnProperties, OidcClientAuthMethod, OidcClientProperties};
use authguard_common::config::{PRINCIPAL_GROUPS_CLAIM, PRINCIPAL_ID_CLAIM, PRINCIPAL_KIND_CLAIM};
use authguard_common::model::{AuthenticatedPrincipalContext, AuthenticationResult};
use authguard_common::utils::jwt::{
    load_signing_key, public_key_jwk_components, public_key_pem, verify, JwtSigningKey,
};
use authguard_common::utils::validate_canonical;
use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::RngCore as _;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};
use thiserror::Error;

#[derive(Clone)]
pub struct OidcIssuer {
    pub(crate) config: AuthnProperties,
    signing_key: Option<JwtSigningKey>,
    public_key: Option<String>,
    key_id: String,
    federated_providers: std::collections::BTreeSet<String>,
}

pub(crate) struct TokenProfile<'a> {
    pub client_id: &'a str,
    pub audience: &'a str,
    pub ttl: std::time::Duration,
    pub scope: &'a str,
    pub token_use: &'a str,
    pub not_after: Option<u64>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct TokenSession {
    #[serde(default)]
    pub federated: bool,
    pub principal: AuthenticatedPrincipalContext,
    pub auth_time: u64,
    pub expires_at: u64,
    pub scope: String,
    pub session_id: String,
}

#[derive(Clone, Copy, Debug, Error)]
pub enum TokenError {
    #[error("canonical token signing is unavailable")]
    SigningUnavailable,
    #[error("canonical token is invalid")]
    InvalidToken,
}

impl OidcIssuer {
    pub(crate) fn session(
        &self,
        authentication: &AuthenticationResult,
        mut principal: AuthenticatedPrincipalContext,
    ) -> Result<TokenSession, TokenError> {
        Self::project_authorization_context(&mut principal, authentication);
        let now = Self::epoch_seconds();
        let expires_at = authentication
            .valid_until
            .map(|deadline| u64::try_from(deadline.timestamp()))
            .transpose()
            .map_err(|_| TokenError::InvalidToken)?
            .unwrap_or(u64::MAX)
            .min(now.saturating_add(self.session_ttl().as_secs()));
        if expires_at <= now {
            return Err(TokenError::InvalidToken);
        }
        Ok(TokenSession {
            federated: self.is_federated(authentication),
            principal,
            auth_time: u64::try_from(authentication.authenticated_at.timestamp())
                .map_err(|_| TokenError::SigningUnavailable)?,
            expires_at,
            scope: String::new(),
            session_id: String::new(),
        })
    }
    pub(crate) fn authenticate_token(&self, headers: &HeaderMap) -> Result<String, TokenError> {
        let session = self.bearer_session(headers)?;
        if session.principal.kind != authguard_common::model::PrincipalKind::User {
            return Err(TokenError::InvalidToken);
        }
        Ok(session.principal.principal_id)
    }
    pub(crate) fn authenticate_user(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedPrincipalContext, TokenError> {
        if !headers.contains_key(axum::http::header::AUTHORIZATION) {
            return self.authenticate_cookie(headers);
        }
        let principal = self.bearer_session(headers)?.principal;
        if principal.kind != authguard_common::model::PrincipalKind::User {
            return Err(TokenError::InvalidToken);
        }
        Ok(principal)
    }
    pub(crate) fn authenticate_request_principal(
        &self,
        headers: &HeaderMap,
    ) -> Result<String, TokenError> {
        if headers.contains_key(axum::http::header::AUTHORIZATION) {
            self.authenticate_token(headers)
        } else {
            self.authenticate_cookie(headers).map(|principal| principal.principal_id)
        }
    }

    /// Builds the sole token issuer from `AuthN` configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing or invalid signing key.
    pub fn from_config(config: &AuthnProperties) -> anyhow::Result<Self> {
        let key = config
            .canonical
            .token
            .private_key_bytes()?
            .map(String::from_utf8)
            .transpose()
            .context("canonical private key must be UTF-8 PEM")?
            .unwrap_or_default();
        let authn_enabled = !config.provider_configs().is_empty()
            || config.standalone.oidc_server.enabled
            || config.standalone.password.enabled
            || config.federation.ldap.enabled
            || config.standalone.wallet.enabled;
        if key.is_empty() && authn_enabled {
            anyhow::bail!(
                "authn.canonical.token private_key_base64 is required when AuthN is enabled"
            );
        }
        let signing_key = (!key.is_empty()).then(|| load_signing_key(&key)).transpose()?;
        let public_key = signing_key.as_ref().map(public_key_pem).transpose()?;
        let key_id = signing_key
            .as_ref()
            .map(|key| {
                let (n, e) = public_key_jwk_components(key);
                let jwk = format!(
                    "{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}",
                    URL_SAFE_NO_PAD.encode(e),
                    URL_SAFE_NO_PAD.encode(n)
                );
                URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes()))
            })
            .unwrap_or_default();
        Ok(Self {
            config: config.clone(),
            signing_key,
            public_key,
            key_id,
            federated_providers: config.provider_configs().keys().cloned().collect(),
        })
    }

    /// Issues the common `AuthGuard` JWT for any authentication protocol.
    ///
    /// # Errors
    ///
    /// Returns an error when signing is unavailable or serialization fails.
    #[cfg(test)]
    pub fn issue(
        &self,
        principal: &AuthenticatedPrincipalContext,
        authentication: &AuthenticationResult,
    ) -> Result<String, TokenError> {
        let auth_time = u64::try_from(authentication.authenticated_at.timestamp())
            .map_err(|_| TokenError::SigningUnavailable)?;
        let mut principal = principal.clone();
        principal.amr.clone_from(&authentication.amr);
        principal.acr.clone_from(&authentication.acr);
        if self.is_federated(authentication) {
            principal.trusted_claims.insert("authguard_session_federated".into(), "true".into());
        }
        self.issue_profile(
            &principal,
            auth_time,
            &TokenProfile {
                client_id: "",
                audience: &self.config.canonical.token.audience,
                ttl: self.config.canonical.token.ttl,
                scope: "",
                token_use: "access",
                not_after: None,
            },
        )
    }

    pub(crate) fn issue_profile(
        &self,
        principal: &AuthenticatedPrincipalContext,
        auth_time: u64,
        profile: &TokenProfile<'_>,
    ) -> Result<String, TokenError> {
        let key = self.signing_key.as_ref().ok_or(TokenError::SigningUnavailable)?;
        let now = OidcIssuer::epoch_seconds();
        let expiry =
            now.saturating_add(profile.ttl.as_secs()).min(profile.not_after.unwrap_or(u64::MAX));
        if expiry <= now {
            return Err(TokenError::InvalidToken);
        }
        let mut claims = principal
            .trusted_claims
            .iter()
            .map(|(name, value)| (name.clone(), json!(value)))
            .collect::<serde_json::Map<_, _>>();
        let mut audiences = vec![profile.audience.to_string()];
        for audience in &principal.audiences {
            if !audiences.iter().any(|value| value == audience) {
                audiences.push(audience.clone());
            }
        }
        let audience = if audiences.len() == 1 { json!(audiences[0]) } else { json!(audiences) };
        claims.extend([
            ("iss".to_string(), json!(self.config.canonical.token.issuer)),
            ("aud".to_string(), audience),
            ("sub".to_string(), json!(principal.principal_id)),
            (PRINCIPAL_ID_CLAIM.to_string(), json!(principal.principal_id)),
            (PRINCIPAL_KIND_CLAIM.to_string(), json!(principal.kind.as_str())),
            (PRINCIPAL_GROUPS_CLAIM.to_string(), json!(principal.stable_group_ids)),
            ("amr".to_string(), json!(principal.amr)),
            ("auth_time".to_string(), json!(auth_time)),
            ("iat".to_string(), json!(now)),
            ("exp".to_string(), json!(expiry)),
            ("jti".to_string(), json!(Self::random_id())),
            ("authguard_token_use".to_string(), json!(profile.token_use)),
        ]);
        if !profile.client_id.is_empty() {
            claims.insert("client_id".into(), json!(profile.client_id));
        }
        if !profile.scope.is_empty() {
            claims.insert("scope".into(), json!(profile.scope));
        }
        if !principal.scopes.is_empty() {
            claims.insert("authguard_scope".into(), json!(principal.scopes));
        }
        if !principal.partitions.is_empty() {
            claims.insert(
                "partition".into(),
                if principal.partitions.len() == 1 {
                    json!(principal.partitions[0])
                } else {
                    json!(principal.partitions)
                },
            );
        }
        if !principal.tenants.is_empty() {
            claims.insert(
                "tenant".into(),
                if principal.tenants.len() == 1 {
                    json!(principal.tenants[0])
                } else {
                    json!(principal.tenants)
                },
            );
        }
        if !principal.regions.is_empty() {
            claims.insert(
                "region".into(),
                if principal.regions.len() == 1 {
                    json!(principal.regions[0])
                } else {
                    json!(principal.regions)
                },
            );
        }
        if let Some(acr) = &principal.acr {
            claims.insert("acr".to_string(), json!(acr));
        }
        let payload = serde_json::to_vec(&Value::Object(claims))
            .map_err(|_| TokenError::SigningUnavailable)?;
        authguard_common::utils::jwt::sign_with_key_id(key, &payload, &self.key_id)
            .map_err(|_| TokenError::SigningUnavailable)
    }

    pub(crate) fn id_token(
        &self,
        session: &TokenSession,
        client_id: &str,
        nonce: Option<&str>,
        expires_at: u64,
    ) -> Result<String, TokenError> {
        let now = OidcIssuer::epoch_seconds();
        let mut claims = json!({
            "iss":self.config.canonical.token.issuer,"aud":client_id,"sub":session.principal.principal_id,
            "iat":now,"exp":expires_at,
            "auth_time":session.auth_time,"amr":session.principal.amr,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        if let Some(acr) = &session.principal.acr {
            claims["acr"] = json!(acr);
        }
        let payload = serde_json::to_vec(&claims).map_err(|_| TokenError::SigningUnavailable)?;
        authguard_common::utils::jwt::sign_with_key_id(
            self.signing_key.as_ref().ok_or(TokenError::SigningUnavailable)?,
            &payload,
            &self.key_id,
        )
        .map_err(|_| TokenError::SigningUnavailable)
    }

    pub(crate) fn sso_token(&self, session: &TokenSession) -> Result<String, TokenError> {
        let deadline = session
            .auth_time
            .saturating_add(self.config.standalone.oidc_server.session_ttl.as_secs())
            .min(session.expires_at);
        let remaining = deadline.saturating_sub(OidcIssuer::epoch_seconds());
        if remaining == 0 {
            return Err(TokenError::InvalidToken);
        }
        let mut principal = session.principal.clone();
        if session.federated {
            principal.trusted_claims.insert("authguard_session_federated".into(), "true".into());
        }
        self.issue_profile(
            &principal,
            session.auth_time,
            &TokenProfile {
                client_id: "",
                audience: &self.session_audience(),
                ttl: std::time::Duration::from_secs(remaining),
                scope: "",
                token_use: "session",
                not_after: Some(deadline),
            },
        )
    }

    fn session_audience(&self) -> String {
        format!("{}#session", self.config.canonical.token.issuer)
    }

    pub(crate) fn session_ttl(&self) -> std::time::Duration {
        self.config.standalone.oidc_server.session_ttl
    }
    pub(crate) fn oidc_properties(&self) -> &authguard_common::config::OidcAuthnProperties {
        &self.config.standalone.oidc_server
    }
    pub(crate) fn is_federated(&self, authentication: &AuthenticationResult) -> bool {
        self.federated_providers.contains(&authentication.external_identity.provider)
    }

    /// Returns the public canonical-token verification key as an RFC 7517 JWKS.
    pub fn jwks(&self) -> Result<Value, TokenError> {
        let key = self.signing_key.as_ref().ok_or(TokenError::SigningUnavailable)?;
        let (modulus, exponent) = public_key_jwk_components(key);
        Ok(json!({"keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.key_id,
            "n": URL_SAFE_NO_PAD.encode(modulus),
            "e": URL_SAFE_NO_PAD.encode(exponent),
        }]}))
    }

    /// Verifies the canonical browser cookie and returns the canonical
    /// Principal context. Cookie extraction is `AuthN` transport handling, not
    /// an authorization concern.
    pub fn authenticate_cookie(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedPrincipalContext, TokenError> {
        let token = headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| OidcIssuer::cookie_value(value, "authguard_token"))
            .ok_or(TokenError::InvalidToken)?;
        let session = self.verified_session(token, false)?;
        if session.principal.kind != authguard_common::model::PrincipalKind::User {
            return Err(TokenError::InvalidToken);
        }
        Ok(session.principal)
    }

    pub(crate) fn browser_session(&self, headers: &HeaderMap) -> Result<TokenSession, TokenError> {
        let value = headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| OidcIssuer::cookie_value(value, "authguard_sso"))
            .ok_or(TokenError::InvalidToken)?;
        let session = self.verified_session(value, true)?;
        if session.principal.kind != authguard_common::model::PrincipalKind::User {
            return Err(TokenError::InvalidToken);
        }
        Ok(session)
    }

    pub(crate) fn bearer_session(&self, headers: &HeaderMap) -> Result<TokenSession, TokenError> {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(OidcIssuer::bearer_value)
            .ok_or(TokenError::InvalidToken)?;
        self.verified_session(token, false)
    }

    fn verified_session(&self, token: &str, sso: bool) -> Result<TokenSession, TokenError> {
        let payload =
            verify(self.public_key.as_deref().ok_or(TokenError::SigningUnavailable)?, token)
                .map_err(|_| TokenError::InvalidToken)?;
        let claims: Value =
            serde_json::from_slice(&payload).map_err(|_| TokenError::InvalidToken)?;
        let claims = claims.as_object().ok_or(TokenError::InvalidToken)?;
        let principal_id = claims
            .get(PRINCIPAL_ID_CLAIM)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(TokenError::InvalidToken)?;
        if claims.get("sub").and_then(Value::as_str) != Some(principal_id)
            || claims.get("iss").and_then(Value::as_str)
                != Some(self.config.canonical.token.issuer.as_str())
            || !(if sso {
                OidcIssuer::audience_matches(claims.get("aud"), &self.session_audience())
            } else {
                OidcIssuer::audience_matches(
                    claims.get("aud"),
                    &self.config.canonical.token.audience,
                ) || self.config.standalone.oidc_server.clients.values().any(|client| {
                    !client.audience.is_empty()
                        && OidcIssuer::audience_matches(claims.get("aud"), &client.audience)
                })
            })
            || (sso && claims.get("authguard_token_use").and_then(Value::as_str) != Some("session"))
            || (!sso && claims.get("authguard_token_use").and_then(Value::as_str) != Some("access"))
            || claims
                .get("exp")
                .and_then(Value::as_u64)
                .is_none_or(|exp| exp <= OidcIssuer::epoch_seconds())
        {
            return Err(TokenError::InvalidToken);
        }
        Ok(TokenSession {
            federated: claims.get("authguard_session_federated").and_then(Value::as_str)
                == Some("true"),
            principal: AuthenticatedPrincipalContext::from_verified_jwt(token)
                .map_err(|_| TokenError::InvalidToken)?,
            auth_time: claims
                .get("auth_time")
                .and_then(Value::as_u64)
                .ok_or(TokenError::InvalidToken)?,
            expires_at: claims
                .get("exp")
                .and_then(Value::as_u64)
                .ok_or(TokenError::InvalidToken)?,
            scope: claims.get("scope").and_then(Value::as_str).unwrap_or_default().to_string(),
            session_id: claims
                .get("jti")
                .and_then(Value::as_str)
                .ok_or(TokenError::InvalidToken)?
                .to_string(),
        })
    }
}

impl OidcIssuer {
    fn bearer_value(value: &str) -> Option<&str> {
        let (scheme, token) = value.split_once(' ')?;
        (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim())
    }

    pub(crate) fn cookie_value<'a>(value: &'a str, name: &str) -> Option<&'a str> {
        value.split(';').map(str::trim).find_map(|entry| {
            entry
                .strip_prefix(name)
                .and_then(|entry| entry.strip_prefix('='))
                .filter(|token| !token.is_empty())
        })
    }

    fn audience_matches(value: Option<&Value>, expected: &str) -> bool {
        match value {
            Some(Value::String(value)) => value == expected,
            Some(Value::Array(values)) => {
                values.iter().any(|value| value.as_str() == Some(expected))
            }
            _ => false,
        }
    }

    fn epoch_seconds() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }
}

#[cfg(test)]
#[path = "../../../../tests/handler/standalone/oidc/issuer.rs"]
mod tests;

impl OidcIssuer {
    /// Projects only bounded, provider-approved context into the canonical token.
    /// Profile data and protocol material remain on the authentication side of the
    /// boundary. Account linking therefore stays unaware of claims and protocols.
    fn project_authorization_context(
        principal: &mut AuthenticatedPrincipalContext,
        authentication: &AuthenticationResult,
    ) {
        const MAX_GROUPS: usize = 128;
        const MAX_GROUP_BYTES: usize = 16 * 1_024;
        const MAX_CONTEXT_BYTES: usize = 64 * 1_024;

        let claims = &authentication.external_identity.claims;
        principal.stable_group_ids = claims
            .get(PRINCIPAL_GROUPS_CLAIM)
            .and_then(OidcIssuer::group_values)
            .filter(|groups| {
                groups.len() <= MAX_GROUPS
                    && groups.iter().map(String::len).sum::<usize>() <= MAX_GROUP_BYTES
                    && groups
                        .iter()
                        .all(|group| validate_canonical(group, "authguard_group_ids").is_ok())
            })
            .map(|mut groups| {
                groups.sort();
                groups.dedup();
                groups
            })
            .unwrap_or_default();

        let mut context = HashMap::new();
        let mut context_bytes = 0_usize;
        for (name, value) in claims {
            if OidcIssuer::is_private_or_reserved_claim(name) {
                continue;
            }
            let Some(value) = OidcIssuer::scalar_claim(value) else {
                continue;
            };
            let size = name.len().saturating_add(value.len());
            if validate_canonical(name, "trusted_claim").is_err()
                || context_bytes.saturating_add(size) > MAX_CONTEXT_BYTES
            {
                continue;
            }
            context_bytes += size;
            context.insert(name.clone(), value);
        }
        principal.trusted_claims = context;
    }

    fn group_values(value: &Value) -> Option<Vec<String>> {
        match value {
            Value::String(value) => Some(vec![value.clone()]),
            Value::Array(values) => {
                values.iter().map(|value| value.as_str().map(str::to_string)).collect()
            }
            _ => None,
        }
    }

    fn scalar_claim(value: &Value) -> Option<String> {
        match value {
            Value::String(value) => Some(value.clone()),
            Value::Bool(value) => Some(value.to_string()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        }
    }

    fn is_private_or_reserved_claim(name: &str) -> bool {
        matches!(
            name,
            "username"
                | "email"
                | "display_name"
                | "iss"
                | "sub"
                | "aud"
                | "iat"
                | "exp"
                | "nbf"
                | "jti"
                | "provider"
                | "access_token"
                | "refresh_token"
                | "authorization_code"
                | PRINCIPAL_ID_CLAIM
                | PRINCIPAL_KIND_CLAIM
                | PRINCIPAL_GROUPS_CLAIM
                | "acr"
                | "amr"
                | "authguardOrigin"
                | "client_id"
                | "scope"
                | "authguard_token_use"
                | "authguard_session_federated"
        )
    }
}

#[cfg(test)]
#[path = "../../../../tests/handler/standalone/oidc/claims.rs"]
mod claims_tests;

impl OidcIssuer {
    #[must_use]
    pub(crate) fn random_id() -> String {
        let mut bytes = [0_u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

#[derive(Deserialize)]
pub(crate) struct TokenRequest {
    #[serde(flatten)]
    pub(crate) unsupported: std::collections::BTreeMap<String, String>,
    #[serde(rename = "grant_type")]
    pub(crate) grant: String,
    pub(crate) client_id: Option<String>,
    pub(crate) code: Option<String>,
    pub(crate) redirect_uri: Option<String>,
    #[serde(rename = "code_verifier")]
    pub(crate) verifier: Option<String>,
    pub(crate) scope: Option<String>,
    #[serde(rename = "client_secret")]
    pub(crate) unsupported_secret: Option<String>,
    #[serde(rename = "client_assertion_type")]
    pub(crate) assertion_type: Option<String>,
    #[serde(rename = "client_assertion")]
    pub(crate) assertion: Option<String>,
}

impl OidcIssuer {
    pub(crate) fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.config.canonical.token.issuer.trim_end_matches('/'))
    }

    pub(crate) fn client(&self, id: &str) -> Result<&OidcClientProperties, ProviderError> {
        self.config
            .standalone
            .oidc_server
            .clients
            .get(id)
            .ok_or(ProviderError::InvalidIdentityToken)
    }

    pub(crate) fn scopes(client: &OidcClientProperties, requested: Option<&str>) -> Option<String> {
        let scopes = requested.map_or_else(
            || client.scopes.clone(),
            |value| value.split_ascii_whitespace().map(str::to_string).collect::<BTreeSet<_>>(),
        );
        scopes.is_subset(&client.scopes).then(|| scopes.into_iter().collect::<Vec<_>>().join(" "))
    }

    pub(crate) async fn authenticate_client<'a>(
        &'a self,
        cache: &dyn ICache,
        headers: &HeaderMap,
        request: &TokenRequest,
    ) -> Result<(&'a str, &'a OidcClientProperties), ProviderError> {
        if headers.contains_key(header::AUTHORIZATION) || request.unsupported_secret.is_some() {
            return Err(ProviderError::InvalidIdentityToken);
        }
        let id = request.client_id.as_deref().ok_or(ProviderError::InvalidIdentityToken)?;
        let (id, client) = self
            .config
            .standalone
            .oidc_server
            .clients
            .get_key_value(id)
            .ok_or(ProviderError::InvalidIdentityToken)?;
        match client.auth_method {
            OidcClientAuthMethod::None => {
                if request.assertion.is_some() || request.assertion_type.is_some() {
                    return Err(ProviderError::InvalidIdentityToken);
                }
            }
            OidcClientAuthMethod::PrivateKeyJwt => {
                self.verify_assertion(cache, id, client, request).await?;
            }
        }
        Ok((id, client))
    }

    async fn verify_assertion(
        &self,
        cache: &dyn ICache,
        id: &str,
        client: &OidcClientProperties,
        request: &TokenRequest,
    ) -> Result<(), ProviderError> {
        use authguard_common::utils::jwt::{public_key_from_jwk, verify_client_assertion};
        if request.assertion_type.as_deref()
            != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        {
            return Err(ProviderError::InvalidIdentityToken);
        }
        let assertion = request
            .assertion
            .as_deref()
            .filter(|value| value.len() <= 12_288)
            .ok_or(ProviderError::InvalidIdentityToken)?;
        let header: serde_json::Value = assertion
            .split('.')
            .next()
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
            .and_then(|value| serde_json::from_slice(&value).ok())
            .ok_or(ProviderError::InvalidIdentityToken)?;
        let kid = header
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .ok_or(ProviderError::InvalidIdentityToken)?;
        let key = client.jwks["keys"]
            .as_array()
            .and_then(|keys| keys.iter().find(|key| key["kid"].as_str() == Some(kid)))
            .ok_or(ProviderError::InvalidIdentityToken)?;
        let pem = public_key_from_jwk(key).map_err(|_| ProviderError::InvalidIdentityToken)?;
        let body = verify_client_assertion(&pem, assertion)
            .map_err(|_| ProviderError::InvalidIdentityToken)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| ProviderError::InvalidIdentityToken)?;
        let now = authguard_common::epoch_seconds();
        let issued = claims["iat"].as_u64().ok_or(ProviderError::InvalidIdentityToken)?;
        let expires = claims["exp"].as_u64().ok_or(ProviderError::InvalidIdentityToken)?;
        let jti = claims["jti"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 128)
            .ok_or(ProviderError::InvalidIdentityToken)?;
        let endpoint = self.endpoint("/auth/oidc/token");
        let audience = claims["aud"].as_str() == Some(endpoint.as_str())
            || claims["aud"].as_array().is_some_and(|values| {
                values.iter().any(|value| value.as_str() == Some(endpoint.as_str()))
            });
        if claims["iss"].as_str() != Some(id)
            || claims["sub"].as_str() != Some(id)
            || !audience
            || issued > now.saturating_add(5)
            || expires <= now
            || expires <= issued
            || expires - issued > 120
            || claims.get("nbf").is_some_and(|value| {
                value.as_u64().is_none_or(|value| value > now.saturating_add(5))
            })
        {
            return Err(ProviderError::InvalidIdentityToken);
        }
        let key = format!("authguard-oidc-assertion:{}", Self::digest(&[id, jti]));
        let inserted = cache
            .put_if_absent(&key, b"used", std::time::Duration::from_secs(expires - now))
            .await
            .map_err(|_| {
                ProviderError::Unavailable("authentication challenge service is unavailable")
            })?;
        if !inserted {
            return Err(ProviderError::InvalidIdentityToken);
        }
        Ok(())
    }
    fn digest(parts: &[&str]) -> String {
        let mut hash = Sha256::new();
        for part in parts {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        URL_SAFE_NO_PAD.encode(hash.finalize())
    }
}
