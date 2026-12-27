//! Downstream SAML 2.0 Web Browser SSO.

mod issuer;
mod request;

use std::{collections::BTreeMap, future, sync::Arc};

use anyhow::Context as _;
use authguard_common::cache::ICache;
use authguard_common::model::{PrincipalKind, PrincipalStatus};
use authguard_common::storage::IdentityBindingRepository;
use authguard_common::utils::sha256_base64url_parts;
use axum::extract::{OriginalUri, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use gamlastan::core::constants::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, AUTHN_CONTEXT_UNSPECIFIED, STATUS_AUTHN_FAILED,
    STATUS_NO_AUTHN_CONTEXT, STATUS_NO_PASSIVE, STATUS_REQUEST_DENIED,
};

use crate::handler::ApiError;
use crate::server::AuthnServer;

use super::oidc::{interaction::BrowserInteraction, OidcIssuer, TokenSession};
use issuer::SamlIssuer;
use request::{SamlClient, SamlRequest};

pub(crate) const METADATA_PATH: &str = "/auth/saml2/metadata";
pub(crate) const SSO_PATH: &str = "/auth/saml2/sso";
const INTERACTION: BrowserInteraction =
    BrowserInteraction::new("authguard-saml2-interaction:v1", SSO_PATH);

pub(crate) struct Saml2StandaloneHandler {
    issuer: SamlIssuer,
    sso: Arc<OidcIssuer>,
    identities: Arc<dyn IdentityBindingRepository>,
    cache: Arc<dyn ICache>,
    clients: BTreeMap<String, SamlClient>,
    endpoint: String,
    metadata: String,
    capacity: Arc<tokio::sync::Semaphore>,
}

impl Saml2StandaloneHandler {
    pub(crate) fn init(server: &AuthnServer) -> anyhow::Result<Option<Arc<Self>>> {
        let properties = &server.oidc.config.standalone.saml2_server;
        if !properties.enabled {
            return Ok(None);
        }
        let issuer = SamlIssuer::new(&properties.entity_id, &properties.signing)?;
        let endpoint = server.oidc.endpoint(SSO_PATH);
        let metadata = issuer.metadata(&endpoint)?;
        let clients = properties
            .clients
            .values()
            .map(|client| {
                SamlClient::new(client).map(|registration| (client.entity_id.clone(), registration))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Some(Arc::new(Self {
            issuer,
            sso: server.oidc.clone(),
            identities: server.principals.repository.clone(),
            cache: server
                .challenges
                .clone()
                .context("SAML server requires a shared challenge cache")?,
            clients,
            endpoint,
            metadata,
            capacity: Arc::new(tokio::sync::Semaphore::new(8)),
        })))
    }

    pub(crate) fn metadata(State(server): State<Arc<Self>>) -> future::Ready<impl IntoResponse> {
        future::ready((
            [
                (header::CONTENT_TYPE, "application/samlmetadata+xml"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            server.metadata.clone(),
        ))
    }

    pub(crate) async fn sso(
        State(server): State<Arc<Self>>,
        OriginalUri(uri): OriginalUri,
        headers: HeaderMap,
    ) -> Result<Response, ApiError> {
        let query = uri
            .query()
            .filter(|query| query.len() <= 16_384)
            .ok_or_else(|| ApiError::bad_request("invalid SAML SSO parameters"))?;
        let session = server.sso.browser_session(&headers).ok();
        if let Some(id) = query.strip_prefix("interaction_id=") {
            let session = session
                .ok_or_else(|| ApiError::unauthorized("SAML browser session is required"))?;
            let (request, cookie) = INTERACTION
                .consume(
                    server.cache.as_ref(),
                    &headers,
                    &server.sso.http_params().interaction_cookie_prefix,
                    id,
                )
                .await
                .map_err(ApiError::challenge)?;
            let mut response = server.finish(request, Some(session)).await?;
            BrowserInteraction::clear(&mut response, &cookie)?;
            return Ok(response);
        }
        let mut request = SamlRequest::parse(&uri.to_string(), &server.endpoint, &server.clients)?;
        if request.is_passive || session.is_some() && !request.force_authn {
            return server.finish(request, session).await;
        }
        request.previous_session = session.map(|session| session.session_id);
        INTERACTION.start(&server.sso, server.cache.as_ref(), &request).await
    }

    async fn finish(
        self: &Arc<Self>,
        request: SamlRequest,
        session: Option<TokenSession>,
    ) -> Result<Response, ApiError> {
        if self.clients.get(&request.issuer).is_none_or(|client| !client.matches(&request)) {
            return Err(ApiError::bad_request("SAML client registration changed"));
        }
        let unavailable = || ApiError::unavailable("SAML issuer is unavailable");
        let result = if let Some(session) = session.filter(|session| {
            !request.force_authn
                || !request.is_passive
                    && !session.federated
                    && session.auth_time >= request.started_at
                    && request.previous_session.as_deref() != Some(&session.session_id)
        }) {
            let principal = self
                .identities
                .find_principal(&session.principal.principal_id)
                .await
                .map_err(|_| unavailable())?;
            let context =
                if !session.federated && session.principal.amr.iter().any(|amr| amr == "pwd") {
                    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT
                } else {
                    AUTHN_CONTEXT_UNSPECIFIED
                };
            if !principal.is_some_and(|principal| {
                principal.kind == PrincipalKind::User && principal.status == PrincipalStatus::Active
            }) {
                Err(STATUS_REQUEST_DENIED)
            } else if request
                .contexts
                .as_ref()
                .is_some_and(|contexts| !contexts.iter().any(|required| required == context))
            {
                Err(STATUS_NO_AUTHN_CONTEXT)
            } else {
                Ok((session, context))
            }
        } else {
            Err(if request.is_passive { STATUS_NO_PASSIVE } else { STATUS_AUTHN_FAILED })
        };

        let permit = self.capacity.clone().try_acquire_owned().map_err(|_| unavailable())?;
        let key = format!(
            "authguard-saml2-request:v1:{}",
            sha256_base64url_parts(&[&request.issuer, &request.id])
        );
        let ttl = SamlRequest::replay_ttl(self.sso.config.canonical.challenge_ttl);
        if !self.cache.put_if_absent(&key, b"used", ttl).await.map_err(|_| unavailable())? {
            return Err(ApiError::bad_request("SAML AuthnRequest was already consumed"));
        }
        let server = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match result {
                Ok((session, context)) => server.issuer.issue(
                    &request,
                    session,
                    server.sso.config.standalone.saml2_server.assertion_ttl.as_secs(),
                    context,
                ),
                Err(code) => server.issuer.deny(&request, code),
            }
        })
        .await
        .map_err(|_| unavailable())?
    }
}
