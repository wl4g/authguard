//! Trusted application resolution for same-origin hosted login.
//!
//! This module deliberately has no provider, identity, or token knowledge.
//! It turns a Gateway-preserved `Host` header into presentation metadata and
//! validates post-authentication browser destinations before a protocol
//! handler stores or redirects to them.

use authguard_common::config::{
    AppConfigProperties, ApplicationProperties, ApplicationThemeProperties,
};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::{extract::Request, middleware::Next, response::Response};

use crate::handler::{standalone::oidc::interaction::BrowserInteraction, ApiError};

#[derive(Debug, Clone)]
pub(crate) struct ResolvedApplication {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) logo: String,
    pub(crate) theme: Option<ApplicationThemeProperties>,
    properties: ApplicationProperties,
}

/// Resolves trusted application context for a single browser request.
///
/// Keeping host resolution and redirect validation together makes the trust
/// boundary explicit: neither providers nor callers can supply an
/// `application_id` independently of the Gateway-preserved `Host` header.
pub(crate) struct ApplicationResolver<'a> {
    config: &'a AppConfigProperties,
    headers: &'a HeaderMap,
}

impl<'a> ApplicationResolver<'a> {
    /// Presents HTTP/2's request authority through the same host contract as HTTP/1.
    pub(super) async fn normalize_authority(mut request: Request, next: Next) -> Response {
        if !request.headers().contains_key(header::HOST) {
            if let Some(authority) = request
                .uri()
                .authority()
                .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
            {
                request.headers_mut().insert(header::HOST, authority);
            }
        }
        next.run(request).await
    }

    pub(crate) fn new(config: &'a AppConfigProperties, headers: &'a HeaderMap) -> Self {
        Self { config, headers }
    }

    /// Resolves the exact trusted application for the request host.
    ///
    /// No `X-Forwarded-Host` fallback is used: Envoy Gateway must preserve the
    /// original `Host`, so a client cannot select an application's brand itself.
    pub(crate) fn resolve(&self) -> Result<Option<ResolvedApplication>, ApiError> {
        let Some(host) = self.request_host()? else {
            return Ok(None);
        };
        Ok(self.config.backend_apps.iter().find_map(|(id, application)| {
            application.hosts.contains(&host).then(|| ResolvedApplication {
                id: id.clone(),
                display_name: application.display_name.clone(),
                logo: application.logo.clone(),
                theme: application.theme.clone(),
                properties: application.clone(),
            })
        }))
    }

    /// Validates a hosted-login destination and returns a same-origin path.
    ///
    /// Absolute values are normalized to a path only after the configured host
    /// and URI allow-list match. This keeps the response redirect independent of
    /// a browser-supplied scheme or authority and prevents open redirects.
    pub(crate) fn validate_return_to(&self, return_to: &str) -> Result<String, ApiError> {
        let destination = return_to;
        if destination.is_empty() {
            return Ok(String::new());
        }
        // Each protocol checks the browser binding and consumes the continuation.
        let standalone = &self.config.authn.standalone;
        let interaction = [
            (standalone.oidc_server.enabled, "/auth/oidc/authorize?interaction_id="),
            (standalone.saml2_server.enabled, "/auth/saml2/sso?interaction_id="),
        ]
        .into_iter()
        .find_map(|(enabled, prefix)| enabled.then(|| destination.strip_prefix(prefix)).flatten());
        if let Some(interaction_id) = interaction {
            let host = self.headers.get(header::HOST).and_then(|value| value.to_str().ok());
            let issuer = reqwest::Url::parse(&self.config.authn.canonical.token.issuer).ok();
            let origin = host.zip(issuer.as_ref()).and_then(|(host, issuer)| {
                reqwest::Url::parse(&format!("{}://{host}", issuer.scheme())).ok()
            });
            if BrowserInteraction::valid_id(interaction_id)
                && origin
                    .zip(issuer)
                    .is_some_and(|(origin, issuer)| origin.origin() == issuer.origin())
            {
                return Ok(destination.to_string());
            }
            return Err(ApiError::bad_request("invalid authorization continuation"));
        }
        let host =
            self.request_host()?.ok_or_else(|| ApiError::bad_request("Host header is required"))?;
        let application = self.resolve()?;
        if application.is_none() {
            return Err(ApiError::bad_request("return_to requires a configured application host"));
        }
        let candidate = if destination.starts_with('/') {
            if destination.starts_with("//")
                || destination.contains('\\')
                || destination.bytes().any(|value| value.is_ascii_control())
            {
                return Err(ApiError::bad_request("return_to must be a same-origin path"));
            }
            reqwest::Url::parse(&format!("https://{host}{destination}"))
                .map_err(|_| ApiError::bad_request("return_to is invalid"))?
        } else {
            let application = application.as_ref().ok_or_else(|| {
                ApiError::bad_request("absolute return_to requires a configured application")
            })?;
            let parsed = reqwest::Url::parse(destination)
                .map_err(|_| ApiError::bad_request("return_to is invalid"))?;
            if parsed.scheme() != "https"
                || parsed.host_str() != Some(host.as_str())
                || parsed.username() != ""
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(ApiError::bad_request("return_to must target the current HTTPS host"));
            }
            if !Self::matches_return_uri(&application.properties, &parsed) {
                return Err(ApiError::bad_request(
                    "return_to is not configured for this application",
                ));
            }
            parsed
        };
        if application.as_ref().is_some_and(|application| {
            !Self::matches_return_uri(&application.properties, &candidate)
        }) {
            return Err(ApiError::bad_request("return_to is not configured for this application"));
        }
        let mut path = candidate.path().to_string();
        if let Some(query) = candidate.query() {
            path.push('?');
            path.push_str(query);
        }
        Ok(path)
    }

    fn request_host(&self) -> Result<Option<String>, ApiError> {
        let Some(value) = self.headers.get(header::HOST) else {
            return Ok(None);
        };
        let value = value.to_str().map_err(|_| ApiError::bad_request("Host header is invalid"))?;
        ApplicationProperties::request_host(value)
            .ok_or_else(|| ApiError::bad_request("Host header is invalid"))
            .map(Some)
    }

    fn matches_return_uri(application: &ApplicationProperties, candidate: &reqwest::Url) -> bool {
        application.return_uris.iter().any(|configured| {
            let wildcard = configured.ends_with("/**");
            let prefix = configured.strip_suffix("/**").unwrap_or(configured);
            let Ok(configured) = reqwest::Url::parse(prefix) else {
                return false;
            };
            if candidate.scheme() != configured.scheme()
                || candidate.host_str() != configured.host_str()
                || candidate.port_or_known_default() != configured.port_or_known_default()
            {
                return false;
            }
            let path = configured.path().trim_end_matches('/');
            if wildcard {
                path.is_empty()
                    || candidate.path() == path
                    || candidate.path().starts_with(&format!("{path}/"))
            } else {
                candidate.path() == configured.path()
            }
        })
    }
}

#[cfg(test)]
#[path = "../../tests/router/appresolver.rs"]
mod tests;
