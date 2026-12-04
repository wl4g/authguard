//! `WebAuthn` ceremony adapter. Cryptography and RP/origin validation are
//! delegated to the audited `webauthn-rs` implementation.

use authguard_common::model::{
    AuthenticationResult as DomainAuthenticationResult, CredentialKind, ExternalIdentity,
    IamCredential, PrincipalKind,
};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    CreationChallengeResponse, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse,
};

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::provider::webauthn::WebauthnProviderError;
use crate::provider::{
    password::{totp::TotpService, PasswordVerifier},
    principal::PrincipalProvider,
    webauthn::WebauthnProvider,
};
use crate::server::AuthnServer;
use authguard_common::{cache::ICache, config::AppConfig, storage::CredentialRepository};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct WebauthnStandaloneHandler {
    issuer: String,
    credentials: Arc<dyn CredentialRepository>,
    challenges: Arc<dyn ICache>,
    oidc: Arc<OidcIssuer>,
    principals: Arc<PrincipalProvider>,
    password: PasswordVerifier,
    totp: Option<Arc<TotpService>>,
    provider: WebauthnProvider,
    challenge_ttl: std::time::Duration,
}

impl WebauthnStandaloneHandler {
    pub(crate) fn open(server: &AuthnServer) -> anyhow::Result<Option<Self>> {
        let application = AppConfig::get();
        let config = application.get_authn();
        if !config.standalone.enabled || !config.standalone.webauthn.enabled {
            return Ok(None);
        }
        Ok(Some(Self {
            issuer: config.standalone.issuer.clone(),
            credentials: server.credentials.clone(),
            challenges: server
                .challenges
                .clone()
                .ok_or_else(|| anyhow::anyhow!("WebAuthn requires the challenge cache"))?,
            oidc: server.oidc.clone(),
            principals: server.principals.clone(),
            password: PasswordVerifier::new(config.standalone.password.min_length)?,
            totp: server.totp.clone(),
            provider: WebauthnProvider::new(&config.standalone.webauthn)?,
            challenge_ttl: config.challenge_ttl,
        }))
    }
}

const REGISTRATION_PURPOSE: &str = "standalone-webauthn-registration";
const AUTHENTICATION_PURPOSE: &str = "standalone-webauthn-authentication";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RegistrationChallengeRequest {
    login: String,
    password: String,
    totp: Option<String>,
    display_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RegistrationChallengeResponse {
    challenge_id: String,
    options: CreationChallengeResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RegistrationVerifyRequest {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    return_to: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AuthenticationChallengeRequest {
    login: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticationChallengeResponse {
    challenge_id: String,
    options: RequestChallengeResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AuthenticationVerifyRequest {
    challenge_id: String,
    credential: PublicKeyCredential,
    #[serde(default)]
    return_to: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationChallenge {
    principal_id: String,
    external_identity: ExternalIdentity,
    amr: Vec<String>,
    state: PasskeyRegistration,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationChallenge {
    external_identity: ExternalIdentity,
    state: PasskeyAuthentication,
}

impl WebauthnStandaloneHandler {
    pub(crate) async fn registration_challenge(
        State(handler): State<WebauthnStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<RegistrationChallengeRequest>,
    ) -> Result<Json<RegistrationChallengeResponse>, ApiError> {
        let webauthn = &handler.provider;
        let principal_id =
            handler.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        let mut authentication = handler
            .password
            .authenticate(
                handler.credentials.as_ref(),
                &handler.issuer,
                &request.login,
                request.password,
            )
            .await
            .map_err(ApiError::authentication)?;
        handler
            .principals
            .verify_totp(
                handler.totp.as_deref(),
                handler.credentials.as_ref(),
                &mut authentication,
                request.totp.as_deref(),
            )
            .await
            .map_err(ApiError::authentication)?;
        handler
            .principals
            .verify_step_up(&principal_id, &authentication, PrincipalKind::User)
            .await
            .map_err(ApiError::authentication)?;
        let identity_key = authentication
            .external_identity
            .key()
            .map_err(|_| ApiError::internal("standalone identity is invalid"))?;
        let existing = handler
            .credentials
            .list_by_identity(&identity_key, CredentialKind::Webauthn)
            .await
            .map_err(ApiError::credential)?;
        let display_name = request
            .display_name
            .or_else(|| {
                authentication
                    .external_identity
                    .claims
                    .get("display_name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "AuthGuard user".to_string());
        let (options, registration) = webauthn
            .start_registration(&identity_key, &display_name, &existing)
            .map_err(WebauthnStandaloneHandler::error)?;
        let challenge_id = OidcIssuer::random_id();
        OidcIssuer::put_json(
            handler.challenges.as_ref(),
            REGISTRATION_PURPOSE,
            &challenge_id,
            &RegistrationChallenge {
                principal_id,
                external_identity: authentication.external_identity,
                amr: authentication.amr,
                state: registration,
            },
            handler.challenge_ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        Ok(Json(RegistrationChallengeResponse { challenge_id, options }))
    }

    pub(crate) async fn registration_verify(
        State(handler): State<WebauthnStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<RegistrationVerifyRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let return_to = crate::router::appresolver::ApplicationResolver::new(
            authguard_common::config::AppConfig::get().get_authn(),
            &headers,
        )
        .validate_return_to(&request.return_to)?;
        let webauthn = &handler.provider;
        let principal_id =
            handler.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        let challenge = OidcIssuer::consume_json::<RegistrationChallenge>(
            handler.challenges.as_ref(),
            REGISTRATION_PURPOSE,
            &request.challenge_id,
        )
        .await
        .map_err(ApiError::challenge)?
        .ok_or_else(|| ApiError::bad_request("invalid or expired WebAuthn challenge"))?;
        if challenge.principal_id != principal_id {
            return Err(ApiError::unauthorized(
                "WebAuthn registration belongs to another Principal",
            ));
        }
        let (credential_key, credential_data) = webauthn
            .finish_registration(&request.credential, &challenge.state)
            .map_err(WebauthnStandaloneHandler::error)?;
        let identity = challenge
            .external_identity
            .key()
            .map_err(|_| ApiError::bad_request("invalid standalone identity"))?;
        let authentication = DomainAuthenticationResult::new(
            challenge.external_identity,
            challenge.amr.into_iter().chain(["webauthn".to_string()]),
            Some("urn:authguard:acr:webauthn:uv".to_string()),
            Utc::now(),
        );
        let issued = handler
            .principals
            .verify_step_up(&principal_id, &authentication, PrincipalKind::User)
            .await
            .map_err(ApiError::authentication)?;
        // Resolve the fresh step-up proof to the current Principal before making
        // the credential durable. A concurrent identity ownership change must not
        // leave an orphaned passkey behind.
        handler
            .credentials
            .create_credential(&IamCredential {
                id: authguard_common::utils::new_id(),
                identity,
                kind: CredentialKind::Webauthn,
                credential_key: Some(credential_key),
                secret_data: None,
                credential_data: Some(credential_data),
            })
            .await
            .map_err(ApiError::credential)?;
        LoginResponse::new(&authentication, issued, &handler.oidc, return_to)
    }

    pub(crate) async fn authentication_challenge(
        State(handler): State<WebauthnStandaloneHandler>,
        Json(request): Json<AuthenticationChallengeRequest>,
    ) -> Result<Json<AuthenticationChallengeResponse>, ApiError> {
        let webauthn = &handler.provider;
        let login =
            PasswordVerifier::normalize_login(&request.login).map_err(ApiError::authentication)?;
        let identity = handler
            .credentials
            .find_by_key(&handler.issuer, CredentialKind::Password, &login)
            .await
            .map_err(ApiError::credential)?
            .ok_or_else(|| ApiError::unauthorized("WebAuthn authentication failed"))?;
        let credentials = handler
            .credentials
            .list_by_identity(&identity.credential.identity, CredentialKind::Webauthn)
            .await
            .map_err(ApiError::credential)?;
        let (options, authentication) = webauthn
            .start_authentication(&credentials)
            .map_err(WebauthnStandaloneHandler::error)?;
        let challenge_id = OidcIssuer::random_id();
        OidcIssuer::put_json(
            handler.challenges.as_ref(),
            AUTHENTICATION_PURPOSE,
            &challenge_id,
            &AuthenticationChallenge {
                external_identity: identity.external_identity,
                state: authentication,
            },
            handler.challenge_ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        Ok(Json(AuthenticationChallengeResponse { challenge_id, options }))
    }

    pub(crate) async fn authentication_verify(
        State(handler): State<WebauthnStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<AuthenticationVerifyRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let return_to = crate::router::appresolver::ApplicationResolver::new(
            authguard_common::config::AppConfig::get().get_authn(),
            &headers,
        )
        .validate_return_to(&request.return_to)?;
        let webauthn = &handler.provider;
        let challenge = OidcIssuer::consume_json::<AuthenticationChallenge>(
            handler.challenges.as_ref(),
            AUTHENTICATION_PURPOSE,
            &request.challenge_id,
        )
        .await
        .map_err(ApiError::challenge)?
        .ok_or_else(|| ApiError::bad_request("invalid or expired WebAuthn challenge"))?;
        let identity_key = challenge
            .external_identity
            .key()
            .map_err(|_| ApiError::bad_request("invalid standalone identity"))?;
        let credentials = handler
            .credentials
            .list_by_identity(&identity_key, CredentialKind::Webauthn)
            .await
            .map_err(ApiError::credential)?;
        let (credential_id, credential_data) = webauthn
            .finish_authentication(&request.credential, &challenge.state, &credentials)
            .map_err(WebauthnStandaloneHandler::error)?;
        if let Some(data) = credential_data {
            let current_data = credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .and_then(|credential| credential.credential_data.as_ref())
                .ok_or_else(|| ApiError::unauthorized("WebAuthn authentication failed"))?;
            if !handler
                .credentials
                .compare_and_swap_credential_data(&credential_id, current_data, &data)
                .await
                .map_err(ApiError::credential)?
            {
                return Err(ApiError::unauthorized("WebAuthn authentication failed"));
            }
        }
        let authentication = DomainAuthenticationResult::new(
            challenge.external_identity,
            vec!["webauthn".to_string()],
            Some("urn:authguard:acr:webauthn:uv".to_string()),
            Utc::now(),
        );
        let issued = handler
            .principals
            .resolve_login(&authentication, PrincipalKind::User)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, issued, &handler.oidc, return_to)
    }

    fn error(error: WebauthnProviderError) -> ApiError {
        match error {
            WebauthnProviderError::InvalidCredentialData => {
                ApiError::internal("WebAuthn credential data is invalid")
            }
            WebauthnProviderError::UserVerificationRequired => {
                ApiError::unauthorized("WebAuthn user verification is required")
            }
            WebauthnProviderError::Ceremony | WebauthnProviderError::CredentialNotMatched => {
                ApiError::unauthorized("WebAuthn authentication failed")
            }
        }
    }
}
