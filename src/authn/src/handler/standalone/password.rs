//! Standalone password and RFC 6238 TOTP protocol implementation.

use crate::handler::standalone::oidc::OidcIssuer;
use crate::provider::principal::PrincipalProvider;
pub(crate) mod registration;
pub(crate) mod totp;

use std::sync::Arc;

use authguard_common::cache::ICache;
use authguard_common::model::PrincipalKind;
use authguard_common::storage::CredentialRepository;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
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
    client_address: authguard_common::route::client_address::ClientAddressResolver,
    pub(crate) totp: Option<Arc<crate::provider::password::totp::TotpService>>,
    pub(super) challenge_ttl: std::time::Duration,
    pub(super) registration:
        Option<Arc<crate::provider::password::registration::RegistrationProvider>>,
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
        let link_mail = authn
            .canonical
            .account_linking
            .allow_link
            .values()
            .any(|providers| providers.contains("standalone"));
        let policy = &config.password.registration;
        let registration = if config.password.enabled
            && (policy.public.enabled || policy.invitation.enabled || link_mail)
        {
            Some(Arc::new(crate::provider::password::registration::RegistrationProvider::new(
                policy,
                challenges
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("registration requires a challenge cache"))?,
                policy.public.enabled || link_mail,
            )?))
        } else {
            None
        };
        Ok(Some(Self {
            password: config
                .password
                .enabled
                .then(|| PasswordVerifier::new(config.password.min_length))
                .transpose()?,
            client_address: authguard_common::route::client_address::ClientAddressResolver::new(
                &application.server.request,
            ),
            totp: server.totp.clone(),
            config,
            credentials: server.credentials.clone(),
            challenges,
            oidc: server.oidc.clone(),
            principals: server.principals.clone(),
            challenge_ttl: authn.standalone.password.totp.challenge_ttl,
            registration,
        }))
    }

    pub(super) fn challenge_store(&self) -> Result<&dyn ICache, ApiError> {
        self.challenges
            .as_deref()
            .ok_or_else(|| ApiError::not_found("interactive standalone authentication is disabled"))
    }
}

impl PasswordStandaloneHandler {
    pub(crate) async fn verify(
        State(state): State<PasswordStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<LoginRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let return_to = crate::router::appresolver::ApplicationResolver::new(
            &authguard_common::config::AppConfig::get(),
            &headers,
        )
        .validate_return_to(&request.return_to)?;
        let mut authentication = state
            .password
            .as_ref()
            .ok_or_else(|| ApiError::not_found("standalone authentication is disabled"))?
            .authenticate(
                state.credentials.as_ref(),
                state.config.issuer(),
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
