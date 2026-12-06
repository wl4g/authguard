//! Principal-owned TOTP enrollment, shared by local and LDAP password users.

use crate::handler::standalone::oidc::{OidcIssuer, TokenSession};
use crate::handler::ApiError;
use authguard_common::model::{PrincipalKind, PrincipalStatus};
use axum::{extract::State, http::HeaderMap, Json};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct TotpEnrollment {
    principal_id: String,
    credential_id: String,
    secret: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpEnrollmentResponse {
    #[serde(rename = "challengeId")]
    challenge_id: String,
    secret: String,
    #[serde(rename = "otpauthUri")]
    uri: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TotpEnrollmentProof {
    #[serde(rename = "challengeId")]
    challenge_id: String,
    code: String,
}

impl super::PasswordStandaloneHandler {
    async fn totp_step_up(&self, headers: &HeaderMap) -> Result<TokenSession, ApiError> {
        // JSON-only POST ceremonies require a recent AS password session and the same Principal.
        let session = self.oidc.browser_session(headers).map_err(ApiError::token)?;
        let context = &session.principal;
        if session.federated
            || context.kind != PrincipalKind::User
            || !context.amr.iter().any(|amr| amr == "pwd")
            || authguard_common::epoch_seconds().saturating_sub(session.auth_time) > 300
        {
            return Err(ApiError::unauthorized("recent password authentication is required"));
        }
        let principal = self
            .principals
            .repository
            .find_principal(&context.principal_id)
            .await
            .map_err(|_| ApiError::unavailable("identity is unavailable"))?
            .ok_or_else(|| ApiError::unauthorized("invalid credentials"))?;
        if principal.kind != PrincipalKind::User || principal.status != PrincipalStatus::Active {
            return Err(ApiError::unauthorized("invalid credentials"));
        }
        let factors = self
            .credentials
            .totp_credentials(&context.principal_id)
            .await
            .map_err(ApiError::credential)?;
        if factors.len() >= 8 {
            return Err(ApiError::conflict("TOTP factor limit reached"));
        }
        if !factors.is_empty() && !context.amr.iter().any(|amr| amr == "otp") {
            return Err(ApiError::unauthorized("existing TOTP authentication is required"));
        }
        Ok(session)
    }
}

impl super::PasswordStandaloneHandler {
    pub(crate) async fn totp_challenge(
        State(state): State<super::PasswordStandaloneHandler>,
        headers: HeaderMap,
    ) -> Result<impl axum::response::IntoResponse, ApiError> {
        let session = state.totp_step_up(&headers).await?;
        let service =
            state.totp.as_deref().ok_or_else(|| ApiError::not_found("TOTP is disabled"))?;
        let id = authguard_common::utils::new_id();
        let config = authguard_common::config::AppConfig::get();
        let application =
            crate::router::appresolver::ApplicationResolver::new(&config, &headers).resolve()?;
        let issuer = application
            .as_ref()
            .map_or(config.server.authn.service_name.as_str(), |app| app.display_name.as_str());
        let (secret, uri) = service
            .generate(&session.principal.principal_id, issuer)
            .map_err(|_| ApiError::internal("TOTP enrollment failed"))?;
        let encrypted = service
            .encrypt(&secret, &id)
            .map_err(|_| ApiError::internal("TOTP enrollment failed"))?;
        let challenge_id = OidcIssuer::random_id();
        let cache_key = format!("{}\0{challenge_id}", session.principal.principal_id);
        OidcIssuer::put_json(
            state.challenge_store()?,
            "authguard-mfa-enrollment:v1",
            &cache_key,
            &TotpEnrollment {
                principal_id: session.principal.principal_id,
                credential_id: id,
                secret: encrypted,
            },
            state.challenge_ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        Ok((
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(TotpEnrollmentResponse { challenge_id, secret, uri }),
        ))
    }

    pub(crate) async fn totp_verify(
        State(state): State<super::PasswordStandaloneHandler>,
        headers: HeaderMap,
        Json(proof): Json<TotpEnrollmentProof>,
    ) -> Result<axum::http::StatusCode, ApiError> {
        let session = state.totp_step_up(&headers).await?;
        if proof.challenge_id.len() > 128 || proof.code.len() > 8 {
            return Err(ApiError::bad_request("invalid TOTP proof"));
        }
        let challenge: TotpEnrollment = OidcIssuer::consume_json(
            state.challenge_store()?,
            "authguard-mfa-enrollment:v1",
            &format!("{}\0{}", session.principal.principal_id, proof.challenge_id),
        )
        .await
        .map_err(ApiError::challenge)?
        .ok_or_else(|| ApiError::bad_request("invalid or expired TOTP enrollment"))?;
        if challenge.principal_id != session.principal.principal_id {
            return Err(ApiError::unauthorized("invalid enrollment owner"));
        }
        let service =
            state.totp.as_deref().ok_or_else(|| ApiError::not_found("TOTP is disabled"))?;
        let secret = service
            .decrypt(&challenge.secret, &challenge.credential_id)
            .map_err(|_| ApiError::internal("TOTP enrollment failed"))?;
        let counter = service
            .check(&secret, &challenge.principal_id, &proof.code)
            .map_err(|_| ApiError::unauthorized("invalid TOTP proof"))?
            .ok_or_else(|| ApiError::unauthorized("invalid TOTP proof"))?;
        state
            .credentials
            .set_totp_credential(
                &challenge.principal_id,
                &challenge.credential_id,
                &challenge.secret,
                counter,
            )
            .await
            .map_err(ApiError::credential)?;
        Ok(axum::http::StatusCode::NO_CONTENT)
    }
}
