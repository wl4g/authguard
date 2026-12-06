//! Email/invitation activation completes only after verified password and TOTP setup.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use authguard_common::{
    config::AppConfig,
    model::{
        AuthenticationResult, CredentialKind, ExternalIdentity, IamPrincipalInfo, PrincipalKind,
        PrincipalStatus,
    },
    principal::activation::{ActivationGrant, ActivationSource, ActivationStore},
    storage::{AccountActivation, TotpActivation},
};
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};

use super::PasswordStandaloneHandler;
use crate::{
    handler::{ApiError, LoginResponse},
    provider::{password::registration::RegistrationProvider, principal::PrincipalProvider},
    router::appresolver::ApplicationResolver,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RegistrationStart {
    email: String,
    #[serde(default)]
    turnstile_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ActivationCode {
    code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ActivationSetup {
    code: String,
    password: String,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ActivationProof {
    challenge_id: String,
    totp: String,
}

#[derive(Serialize, Deserialize)]
struct PendingActivation {
    grant_digest: String,
    display_name: String,
    identity_subject: String,
    password_id: String,
    password_hash: String,
    totp: Option<PendingFactor>,
}

#[derive(Serialize, Deserialize)]
struct PendingFactor {
    id: String,
    encrypted_secret: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActivationInfo {
    email: String,
    expires_at: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActivationChallenge {
    email: String,
    challenge_id: String,
    expires_at: u64,
    existing_totp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
}

impl PasswordStandaloneHandler {
    fn registration_security(&self) -> Result<&RegistrationProvider, ApiError> {
        self.registration
            .as_deref()
            .ok_or_else(|| ApiError::not_found("account registration is disabled"))
    }

    fn ensure_activation_mode(&self, grant: &ActivationGrant) -> Result<(), ApiError> {
        let policy = &self.config.password.registration;
        let enabled = match grant.source {
            ActivationSource::Public => policy.public.enabled,
            ActivationSource::Invitation => policy.invitation.enabled,
            ActivationSource::Link => self.registration.is_some(),
        };
        if !enabled {
            return Err(ApiError::not_found("account activation mode is disabled"));
        }
        Ok(())
    }

    fn activation_store(&self) -> Result<ActivationStore, ApiError> {
        Ok(ActivationStore::new(
            self.challenges
                .clone()
                .ok_or_else(|| ApiError::unavailable("activation storage is unavailable"))?,
            &AppConfig::get().authn.canonical.token.issuer,
        ))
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

    fn activation_json(value: impl Serialize) -> Response {
        ([("cache-control", "no-store")], Json(value)).into_response()
    }

    pub(crate) async fn register(
        State(state): State<Self>,
        headers: HeaderMap,
        peer: Option<Extension<ConnectInfo<SocketAddr>>>,
        Json(input): Json<RegistrationStart>,
    ) -> Result<Response, ApiError> {
        let registration = state.registration_security()?;
        if !registration.config.public.enabled {
            return Err(ApiError::not_found("public registration is disabled"));
        }
        let email =
            ActivationGrant::normalize_email(&input.email).map_err(ApiError::bad_request)?;
        let ip = state.client_ip(peer, &headers).await?;
        registration.check_rate("email", &email, ip).await.map_err(ApiError::registration)?;
        let config = AppConfig::get();
        let mut hosts = config
            .applications
            .values()
            .flat_map(|app| app.hosts.iter().cloned())
            .collect::<Vec<_>>();
        if let Some(host) = reqwest::Url::parse(&config.authn.canonical.token.issuer)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
        {
            hosts.push(host);
        }
        registration
            .verify_bot(&input.turnstile_token, ip, &hosts)
            .await
            .map_err(ApiError::registration)?;
        state
            .email_activation(email, ActivationSource::Public, authguard_common::utils::new_id())
            .await?;
        Ok((StatusCode::ACCEPTED, Json(serde_json::json!({"message":"If registration is available, check your email to continue."}))).into_response())
    }

    pub(crate) async fn link_password(
        State(state): State<Self>,
        headers: HeaderMap,
        peer: Option<Extension<ConnectInfo<SocketAddr>>>,
        Json(input): Json<RegistrationStart>,
    ) -> Result<Response, ApiError> {
        let principal_id =
            state.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        state
            .principals
            .ensure_link_allowed(&principal_id, "standalone")
            .await
            .map_err(ApiError::authentication)?;
        let email =
            ActivationGrant::normalize_email(&input.email).map_err(ApiError::bad_request)?;
        state
            .registration_security()?
            .check_rate("email", &email, state.client_ip(peer, &headers).await?)
            .await
            .map_err(ApiError::registration)?;
        state.email_activation(email, ActivationSource::Link, principal_id).await?;
        Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"message":"Check your email to continue."})),
        )
            .into_response())
    }

    async fn email_activation(
        &self,
        email: String,
        source: ActivationSource,
        principal_id: String,
    ) -> Result<(), ApiError> {
        if self
            .credentials
            .find_by_key(self.config.issuer(), CredentialKind::Password, &email)
            .await
            .map_err(ApiError::credential)?
            .is_some()
        {
            return Ok(());
        }
        let store = self.activation_store()?;
        let grant = ActivationGrant {
            principal_id,
            email: email.clone(),
            display_name: String::new(),
            source,
            expires_at: 0,
        };
        let (code, _) = store
            .issue(grant, self.config.password.registration.challenge_ttl)
            .await
            .map_err(|_| ApiError::unavailable("activation storage is unavailable"))?;
        let issuer = &AppConfig::get().authn.canonical.token.issuer;
        let mut link = reqwest::Url::parse(issuer)
            .map_err(|_| ApiError::unavailable("public issuer URL is unavailable"))?;
        link.set_path("/auth/activate");
        link.set_query(None);
        link.set_fragment(Some(&format!("code={code}")));
        if let Err(error) =
            self.registration_security()?.send_activation(&email, link.as_str()).await
        {
            let _ = store.consume(&ActivationStore::digest(&code)).await;
            return Err(ApiError::registration(error));
        }
        Ok(())
    }

    pub(crate) async fn activation_info(
        State(state): State<Self>,
        Json(input): Json<ActivationCode>,
    ) -> Result<Response, ApiError> {
        let grant = state
            .activation_store()?
            .read(&input.code)
            .await
            .map_err(|_| ApiError::unavailable("activation storage is unavailable"))?
            .ok_or_else(|| ApiError::bad_request("invalid or expired activation code"))?;
        state.ensure_activation_mode(&grant)?;
        Ok(Self::activation_json(ActivationInfo {
            email: grant.email,
            expires_at: grant.expires_at,
        }))
    }

    pub(crate) async fn activation_challenge(
        State(state): State<Self>,
        headers: HeaderMap,
        peer: Option<Extension<ConnectInfo<SocketAddr>>>,
        Json(input): Json<ActivationSetup>,
    ) -> Result<Response, ApiError> {
        let grant = state
            .activation_store()?
            .read(&input.code)
            .await
            .map_err(|_| ApiError::unavailable("activation storage is unavailable"))?
            .ok_or_else(|| ApiError::bad_request("invalid or expired activation code"))?;
        state.ensure_activation_mode(&grant)?;
        state
            .registration_security()?
            .check_rate("enrollment", &grant.email, state.client_ip(peer, &headers).await?)
            .await
            .map_err(ApiError::registration)?;
        let password = state
            .password
            .as_ref()
            .ok_or_else(|| ApiError::not_found("password authentication is disabled"))?;
        if !password.validate_new(&input.password)
            || input.display_name.trim().is_empty()
            || input.display_name.len() > 256
        {
            return Err(ApiError::bad_request("a valid password and displayName are required"));
        }
        if grant.source != ActivationSource::Public {
            state.activation_owner(&grant.principal_id).await?;
        }
        let factors = state
            .credentials
            .totp_credentials(&grant.principal_id)
            .await
            .map_err(ApiError::credential)?;
        let totp = state
            .totp
            .as_ref()
            .ok_or_else(|| ApiError::unavailable("account activation requires TOTP"))?;
        let (pending_factor, secret, uri) = if factors.is_empty() {
            let brand = ApplicationResolver::new(&AppConfig::get(), &headers).resolve()?;
            let (secret, uri) = totp
                .generate(
                    &grant.email,
                    brand.as_ref().map_or("AuthGuard", |brand| brand.display_name.as_str()),
                )
                .map_err(|_| ApiError::unavailable("TOTP enrollment is unavailable"))?;
            let id = authguard_common::utils::new_id();
            let encrypted_secret = totp
                .encrypt(&secret, &id)
                .map_err(|_| ApiError::internal("TOTP enrollment failed"))?;
            (Some(PendingFactor { id, encrypted_secret }), Some(secret), Some(uri))
        } else {
            (None, None, None)
        };
        let hash = password
            .hash(input.password)
            .await
            .map_err(|_| ApiError::unavailable("password hashing is unavailable"))?;
        let pending = PendingActivation {
            grant_digest: ActivationStore::digest(&input.code),
            display_name: input.display_name.trim().into(),
            identity_subject: authguard_common::utils::new_id(),
            password_id: authguard_common::utils::new_id(),
            password_hash: hash,
            totp: pending_factor,
        };
        let ttl = state.challenge_ttl.min(Duration::from_secs(
            grant.expires_at.saturating_sub(authguard_common::epoch_seconds()),
        ));
        if ttl.is_zero() {
            return Err(ApiError::bad_request("invalid or expired activation code"));
        }
        let challenge_id = crate::handler::standalone::oidc::OidcIssuer::random_id();
        crate::handler::standalone::oidc::OidcIssuer::put_json(
            state.challenge_store()?,
            "authguard-registration-enrollment:v1",
            &challenge_id,
            &pending,
            ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        Ok(Self::activation_json(ActivationChallenge {
            email: grant.email,
            challenge_id,
            expires_at: authguard_common::epoch_seconds().saturating_add(ttl.as_secs()),
            existing_totp: pending.totp.is_none(),
            secret,
            uri,
        }))
    }

    async fn activation_owner(&self, id: &str) -> Result<IamPrincipalInfo, ApiError> {
        let principal = self
            .principals
            .repository
            .find_principal(id)
            .await
            .map_err(|_| ApiError::unavailable("identity storage is unavailable"))?
            .ok_or_else(|| ApiError::unauthorized("activation owner is unavailable"))?;
        if principal.kind != PrincipalKind::User || principal.status != PrincipalStatus::Active {
            return Err(ApiError::unauthorized("activation owner is unavailable"));
        }
        Ok(principal)
    }

    async fn verify_activation_totp(
        &self,
        grant: &ActivationGrant,
        factor: Option<PendingFactor>,
        proof: &str,
    ) -> Result<(Option<TotpActivation>, Option<String>), ApiError> {
        let service =
            self.totp.as_deref().ok_or_else(|| ApiError::unavailable("TOTP is unavailable"))?;
        let result = if let Some(factor) = factor {
            let secret = service
                .decrypt(&factor.encrypted_secret, &factor.id)
                .map_err(|_| ApiError::unavailable("MFA credential is unavailable"))?;
            let counter = service
                .check(&secret, &grant.principal_id, proof)
                .map_err(|_| ApiError::unauthorized("invalid TOTP proof"))?
                .ok_or_else(|| ApiError::unauthorized("invalid TOTP proof"))?;
            (
                Some(TotpActivation {
                    id: factor.id,
                    encrypted_secret: factor.encrypted_secret,
                    counter,
                }),
                None,
            )
        } else {
            let principal = self.activation_owner(&grant.principal_id).await?;
            let factor = PrincipalProvider::verify_totp_for(
                Some(service),
                self.credentials.as_ref(),
                &principal,
                Some(proof),
            )
            .await
            .map_err(ApiError::authentication)?
            .ok_or_else(|| ApiError::unauthorized("TOTP is required"))?;
            (None, Some(factor))
        };
        Ok(result)
    }

    pub(crate) async fn activation_verify(
        State(state): State<Self>,
        Json(input): Json<ActivationProof>,
    ) -> Result<LoginResponse, ApiError> {
        if input.challenge_id.len() > 128 || !(6..=8).contains(&input.totp.len()) {
            return Err(ApiError::bad_request("invalid enrollment proof"));
        }
        let pending: PendingActivation =
            crate::handler::standalone::oidc::OidcIssuer::consume_json(
                state.challenge_store()?,
                "authguard-registration-enrollment:v1",
                &input.challenge_id,
            )
            .await
            .map_err(ApiError::challenge)?
            .ok_or_else(|| ApiError::bad_request("invalid or expired enrollment"))?;
        let store = state.activation_store()?;
        let grant = store
            .read_digest(&pending.grant_digest)
            .await
            .map_err(|_| ApiError::unavailable("activation storage is unavailable"))?
            .ok_or_else(|| ApiError::bad_request("invalid or expired activation code"))?;
        state.ensure_activation_mode(&grant)?;
        let (totp, verified_totp_id) =
            state.verify_activation_totp(&grant, pending.totp, &input.totp).await?;
        if grant.source == ActivationSource::Link {
            state
                .principals
                .ensure_link_allowed(&grant.principal_id, "standalone")
                .await
                .map_err(ApiError::authentication)?;
        }
        store
            .consume(&pending.grant_digest)
            .await
            .map_err(|_| ApiError::unavailable("activation storage is unavailable"))?
            .ok_or_else(|| ApiError::bad_request("invalid or expired activation code"))?;
        state.ensure_activation_mode(&grant)?;
        let identity = ExternalIdentity {
            provider: "standalone".into(),
            issuer: state.config.issuer().into(),
            subject: pending.identity_subject,
            claims: BTreeMap::from([
                ("email".into(), serde_json::json!(grant.email)),
                ("email_verified".into(), serde_json::json!(true)),
                ("display_name".into(), serde_json::json!(pending.display_name)),
            ]),
        }
        .with_binding_profile();
        state
            .credentials
            .activate_account(&AccountActivation {
                principal_id: grant.principal_id,
                create_principal: grant.source == ActivationSource::Public,
                display_name: pending.display_name,
                identity: identity.clone(),
                password_id: pending.password_id,
                email: grant.email,
                password_hash: pending.password_hash,
                totp,
                verified_totp_id,
            })
            .await
            .map_err(ApiError::credential)?;
        let authentication = AuthenticationResult::new(
            identity,
            ["pwd", "otp"],
            Some("urn:authguard:acr:mfa".into()),
            chrono::Utc::now(),
        );
        let principal = state
            .principals
            .resolve_bound(&authentication, PrincipalKind::User)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, principal, &state.oidc, String::new())
    }
}
