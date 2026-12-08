//! Downstream OIDC authorization server and shared endpoint state.

use super::*;

pub(crate) struct OidcStandaloneHandler {
    pub(super) metrics: authguard_common::apm::AuthnMetrics,
    pub(super) capacity: tokio::sync::Semaphore,
    pub(crate) oidc: Arc<OidcIssuer>,
    pub(super) identities: Arc<dyn IdentityBindingRepository>,
    pub(super) cache: Arc<dyn ICache>,
}

impl OidcStandaloneHandler {
    pub(crate) fn init(
        server: &AuthnServer,
        metrics: authguard_common::apm::AuthnMetrics,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let config = authguard_common::config::AppConfig::get().get_authn().clone();
        if !config.standalone.oidc_server.enabled {
            return Ok(None);
        }
        config.standalone.oidc_server.validate(&config.canonical.token)?;
        Ok(Some(Arc::new(Self {
            metrics,
            capacity: tokio::sync::Semaphore::new(8),
            oidc: server.oidc.clone(),
            identities: server.principals.repository.clone(),
            cache: server.challenges.clone().ok_or_else(|| {
                anyhow::anyhow!("OIDC authorization server requires a shared challenge cache")
            })?,
        })))
    }

    pub(super) async fn active_principal(
        &self,
        principal: &AuthenticatedPrincipalContext,
        kind: PrincipalKind,
    ) -> Result<IamPrincipalInfo, OidcError> {
        let current = self
            .identities
            .find_principal(&principal.principal_id)
            .await
            .map_err(|_| OidcError::unavailable())?
            .ok_or_else(OidcError::grant)?;
        if current.kind != kind
            || principal.kind != kind
            || current.status != PrincipalStatus::Active
        {
            return Err(OidcError::grant());
        }
        Ok(current)
    }
}

impl OidcStandaloneHandler {
    pub(crate) fn cors_layer(
        config: &authguard_common::config::OidcAuthnProperties,
    ) -> tower_http::cors::CorsLayer {
        let origins = config
            .clients
            .values()
            .flat_map(|client| client.redirect_uris.iter())
            .filter_map(|uri| url::Url::parse(uri).ok())
            .map(|uri| uri.origin().ascii_serialization())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|origin| HeaderValue::from_str(&origin).ok())
            .collect::<Vec<_>>();
        tower_http::cors::CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
    }

    pub(super) fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
        headers.get(header::COOKIE)?.to_str().ok()?.split(';').find_map(|entry| {
            let (key, value) = entry.trim().split_once('=')?;
            (key == name && !value.is_empty()).then(|| value.to_string())
        })
    }

    pub(super) fn digest(parts: &[&str]) -> String {
        let mut hash = Sha256::new();
        for part in parts {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        URL_SAFE_NO_PAD.encode(hash.finalize())
    }

    pub(super) fn redirect(uri: &str, values: &[(&str, &str)]) -> Result<Response, OidcError> {
        let mut destination = url::Url::parse(uri)
            .map_err(|_| OidcError::request("Invalid registered redirect URI"))?;
        for (name, value) in values {
            destination.query_pairs_mut().append_pair(name, value);
        }
        let mut response = Redirect::to(destination.as_str()).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }
}

#[cfg(test)]
#[path = "../../../../tests/handler/standalone/oidc/oidc.rs"]
mod tests;
