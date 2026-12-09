//! Explicit mobile-number linking through a rate-limited SMS OTP.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use authguard_common::config::AppConfig;
use authguard_common::model::{AuthenticationResult, ExternalIdentity};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::provider::mobile::MobileProvider;
use crate::provider::principal::PrincipalProvider;
use crate::server::AuthnServer;

const PROVIDER: &str = "mobile";
const ISSUER: &str = "authguard:mobile";

#[derive(Clone)]
pub(crate) struct MobileLinkHandler {
    principals: Arc<PrincipalProvider>,
    oidc: Arc<OidcIssuer>,
    provider: MobileProvider,
    client_address: authguard_common::route::client_address::ClientAddressResolver,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MobileChallengeRequest {
    phone: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MobileVerifyRequest {
    challenge_id: String,
    code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MobileChallengeResponse {
    challenge_id: String,
    expires_at: u64,
}

impl MobileLinkHandler {
    pub(crate) fn init(server: &AuthnServer) -> anyhow::Result<Option<Self>> {
        let application = AppConfig::get();
        let config = application.get_authn();
        if !config.standalone.mobile.enabled {
            return Ok(None);
        }
        let cache = server
            .challenges
            .clone()
            .ok_or_else(|| anyhow::anyhow!("mobile linking requires the challenge cache"))?;
        Ok(Some(Self {
            principals: server.principals.clone(),
            oidc: server.oidc.clone(),
            provider: MobileProvider::new(config.standalone.mobile.clone(), cache)?,
            client_address: authguard_common::route::client_address::ClientAddressResolver::new(
                &application.server.request,
            ),
        }))
    }

    pub(crate) async fn challenge(
        State(state): State<Self>,
        headers: HeaderMap,
        peer: Option<Extension<ConnectInfo<SocketAddr>>>,
        Json(request): Json<MobileChallengeRequest>,
    ) -> Result<Response, ApiError> {
        let principal_id =
            state.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        let ip = state.client_ip(peer, &headers).await?;
        let (challenge_id, expires_at) = state
            .provider
            .challenge(&principal_id, &request.phone, ip)
            .await
            .map_err(ApiError::mobile)?;
        Ok((
            [("cache-control", "no-store")],
            Json(MobileChallengeResponse { challenge_id, expires_at }),
        )
            .into_response())
    }

    pub(crate) async fn verify(
        State(state): State<Self>,
        headers: HeaderMap,
        peer: Option<Extension<ConnectInfo<SocketAddr>>>,
        Json(request): Json<MobileVerifyRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let principal_id =
            state.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        let ip = state.client_ip(peer, &headers).await?;
        let phone = state
            .provider
            .verify(&principal_id, &request.challenge_id, &request.code, ip)
            .await
            .map_err(ApiError::mobile)?;
        let identity = ExternalIdentity {
            provider: PROVIDER.into(),
            issuer: ISSUER.into(),
            subject: phone.clone(),
            claims: BTreeMap::from([("phone".into(), serde_json::json!(phone))]),
        };
        let authentication = AuthenticationResult::new(identity, ["sms"], None, Utc::now());
        let issued = state
            .principals
            .link_identity(&principal_id, &authentication)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, issued, &state.oidc, String::new())
    }

    async fn client_ip(
        &self,
        peer: Option<Extension<ConnectInfo<SocketAddr>>>,
        headers: &HeaderMap,
    ) -> Result<IpAddr, ApiError> {
        let Some(Extension(ConnectInfo(peer))) = peer else {
            return Err(ApiError::unavailable("client connection information is unavailable"));
        };
        self.client_address.client_ip(peer.ip(), headers).await.map_err(ApiError::bad_request)
    }
}
