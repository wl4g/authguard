//! Standalone password and RFC 6238 TOTP protocol implementation.

use crate::handler::standalone::oidc::OidcIssuer;
use crate::provider::principal::PrincipalProvider;
pub(crate) mod totp;

use std::collections::BTreeMap;
use std::sync::Arc;

use authguard_common::cache::ICache;
use authguard_common::model::{
    AuthenticationResult, CredentialKind, ExternalIdentity, IamCredential, PrincipalKind,
};
use authguard_common::storage::CredentialRepository;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use serde::Deserialize;

use crate::handler::{ApiError, LoginResponse};
use crate::provider::password::PasswordVerifier;
use crate::server::AuthnServer;
use crate::StandaloneAuthnProperties;

#[derive(Clone)]
pub(crate) struct PasswordStandaloneHandler {
    pub(crate) config: StandaloneAuthnProperties,
    pub(super) credentials: Arc<dyn CredentialRepository>,
    challenges: Option<Arc<dyn ICache>>,
    pub(super) oidc: Arc<OidcIssuer>,
    pub(super) principals: Arc<PrincipalProvider>,
    password: Option<PasswordVerifier>,
    pub(crate) totp: Option<Arc<crate::provider::password::totp::TotpService>>,
    pub(super) challenge_ttl: std::time::Duration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RegistrationRequest {
    login: String,
    password: String,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LoginRequest {
    pub(super) login: String,
    pub(super) password: String,
    pub(crate) totp: Option<String>,
    #[serde(default)]
    pub(super) return_to: String,
}

impl PasswordStandaloneHandler {
    pub(crate) fn open(server: &AuthnServer) -> anyhow::Result<Option<Self>> {
        let application = authguard_common::config::AppConfig::get();
        let authn = application.get_authn();
        let config = authn.standalone.clone();
        if !config.password.enabled && !authn.standalone.password.totp.enabled {
            return Ok(None);
        }
        let challenges = server.challenges.clone();
        Ok(Some(Self {
            password: config
                .password
                .enabled
                .then(|| PasswordVerifier::new(config.password.min_length))
                .transpose()?,
            totp: server.totp.clone(),
            config,
            credentials: server.credentials.clone(),
            challenges,
            oidc: server.oidc.clone(),
            principals: server.principals.clone(),
            challenge_ttl: authn.standalone.password.totp.challenge_ttl,
        }))
    }

    pub(super) fn challenge_store(&self) -> Result<&dyn ICache, ApiError> {
        self.challenges
            .as_deref()
            .ok_or_else(|| ApiError::not_found("interactive standalone authentication is disabled"))
    }
}

impl PasswordStandaloneHandler {
    pub(crate) async fn register(
        State(state): State<PasswordStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<RegistrationRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let login =
            PasswordVerifier::normalize_login(&request.login).map_err(ApiError::authentication)?;
        if !state
            .password
            .as_ref()
            .ok_or_else(|| ApiError::not_found("standalone authentication is disabled"))?
            .validate_new(&request.password)
        {
            return Err(ApiError::bad_request("password does not meet the configured policy"));
        }
        if request.display_name.trim().is_empty() || request.display_name.len() > 256 {
            return Err(ApiError::bad_request("displayName is required"));
        }
        if state
            .credentials
            .find_by_key(&state.config.issuer, CredentialKind::Password, &login)
            .await
            .map_err(ApiError::credential)?
            .is_some()
        {
            return Err(ApiError::conflict("credential identifier is already registered"));
        }
        let subject = authguard_common::utils::new_id();
        let identity = ExternalIdentity {
            provider: "standalone".to_string(),
            issuer: state.config.issuer.clone(),
            subject,
            claims: BTreeMap::from([(
                "display_name".to_string(),
                serde_json::Value::String(request.display_name.trim().to_string()),
            )]),
        };
        let password_hash = state
            .password
            .as_ref()
            .ok_or_else(|| ApiError::not_found("standalone authentication is disabled"))?
            .hash(request.password)
            .await
            .map_err(|error| {
                tracing::error!(%error, "Argon2id password hashing failed");
                ApiError::internal("password credential could not be created")
            })?;
        let authentication =
            AuthenticationResult::new(identity.clone(), vec!["pwd".to_string()], None, Utc::now());
        let identity_key =
            identity.key().map_err(|_| ApiError::internal("standalone identity is invalid"))?;
        let issued = if headers.contains_key(axum::http::header::AUTHORIZATION) {
            let principal_id = state.oidc.authenticate_token(&headers).map_err(ApiError::token)?;
            state.principals.link_identity(&principal_id, &authentication).await
        } else {
            state.principals.resolve_login(&authentication, PrincipalKind::User).await
        }
        .map_err(ApiError::authentication)?;
        if let Err(error) = state
            .credentials
            .create_credential(&IamCredential {
                id: authguard_common::utils::new_id(),
                identity: identity_key.clone(),
                kind: CredentialKind::Password,
                credential_key: Some(login),
                secret_data: Some(password_hash),
                credential_data: None,
            })
            .await
        {
            if let Err(rollback) = state
                .principals
                .rollback_identity_binding(&issued.principal_id, &identity_key)
                .await
            {
                tracing::error!(%rollback, "failed to roll back incomplete standalone registration");
                return Err(ApiError::internal("standalone registration rollback failed"));
            }
            return Err(ApiError::credential(error));
        }
        LoginResponse::new(&authentication, issued, &state.oidc, String::new())
    }

    pub(crate) async fn verify(
        State(state): State<PasswordStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<LoginRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let return_to = crate::router::appresolver::ApplicationResolver::new(
            authguard_common::config::AppConfig::get().get_authn(),
            &headers,
        )
        .validate_return_to(&request.return_to)?;
        let mut authentication = state
            .password
            .as_ref()
            .ok_or_else(|| ApiError::not_found("standalone authentication is disabled"))?
            .authenticate(
                state.credentials.as_ref(),
                &state.config.issuer,
                &request.login,
                request.password,
            )
            .await
            .map_err(ApiError::authentication)?;
        state
            .principals
            .verify_totp(
                state.totp.as_deref(),
                state.credentials.as_ref(),
                &mut authentication,
                request.totp.as_deref(),
            )
            .await
            .map_err(ApiError::authentication)?;
        let issued = state
            .principals
            .resolve_login(&authentication, PrincipalKind::User)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, issued, &state.oidc, return_to)
    }
}
