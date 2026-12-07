//! JIT Principal resolution and protocol-independent external-identity linking.

use std::collections::BTreeMap;

use authguard_common::storage::{IdentityBindingRepository, IdentityRepositoryError};
use thiserror::Error;

use crate::config::{AccountLinkingProperties, LinkingStrategy};
use crate::model::{
    AuthenticatedPrincipalContext, AuthenticationResult, ExternalIdentity, IamPrincipalInfo,
    IdentityModelError, PrincipalKind, PrincipalStatus,
};

/// Resolves normalized identities to one stable Authguard Principal.
pub struct PrincipalProvider {
    policy: AccountLinkingProperties,
    pub(crate) repository: std::sync::Arc<dyn IdentityBindingRepository>,
}

impl PrincipalProvider {
    #[must_use]
    pub fn new(
        policy: AccountLinkingProperties,
        repository: std::sync::Arc<dyn IdentityBindingRepository>,
    ) -> Self {
        Self { policy, repository }
    }

    /// Resolves login. Explicit mode creates only from an authoritative
    /// provider; an unbound secondary login must first authenticate through an
    /// authoritative provider and use [`Self::link_identity`].
    ///
    /// # Errors
    ///
    /// Fails for invalid identities, disabled Principals, unbound secondary
    /// identities, uniqueness conflicts, or repository failures.
    pub async fn resolve_login(
        &self,
        authentication: &AuthenticationResult,
        kind: PrincipalKind,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        let identity = &authentication.external_identity;
        let started = std::time::Instant::now();
        tracing::info!(
            event = "authguard.authn.account_linking.started",
            provider = %identity.provider,
            strategy = ?self.policy.strategy,
            "account-linking resolution started"
        );
        let key = identity.key()?;
        let authoritative = self.policy.authoritative_providers.contains(&identity.provider);
        let binding_identity =
            if authoritative { identity.clone().with_binding_profile() } else { identity.clone() };
        let (principal, outcome) = if let Some(principal) =
            self.repository.find_principal_by_identity(&key).await?
        {
            (principal, "existing_binding")
        } else if self.policy.strategy == LinkingStrategy::FirstLogin
            && authoritative
            && kind == PrincipalKind::User
            && identity.provider != "standalone"
        {
            let attribute = &self.policy.auto_binding_attribute;
            let value = identity.binding_value(attribute).ok_or(
                AuthenticationError::InvalidCredentials(
                    "binding attribute is missing or unverified",
                ),
            )?;
            let candidates =
                self.repository.find_principals_by_attribute(attribute, &value).await?;
            match candidates.as_slice() {
                [] => {
                    let principal = Self::new_principal(identity, kind);
                    (
                        self.repository
                            .create_principal_and_bind(&principal, &binding_identity)
                            .await?,
                        "created",
                    )
                }
                [principal] => {
                    let context = Self::context(principal.clone(), authentication)?;
                    if context.kind != kind {
                        return Err(AuthenticationError::PrincipalKindMismatch);
                    }
                    (
                        self.repository.bind_identity(&principal.id, &binding_identity).await?,
                        "attribute_binding",
                    )
                }
                _ => {
                    return Err(AuthenticationError::InvalidCredentials(
                        "identity binding is ambiguous",
                    ))
                }
            }
        } else if authoritative {
            let principal = PrincipalProvider::new_principal(identity, kind);
            (
                self.repository.create_principal_and_bind(&principal, &binding_identity).await?,
                "created",
            )
        } else {
            tracing::warn!(
                event = "authguard.authn.account_linking.rejected",
                provider = %identity.provider,
                reason = "authoritative_login_required",
                duration_seconds = started.elapsed().as_secs_f64(),
                "unbound secondary identity rejected"
            );
            return Err(AuthenticationError::AuthoritativeLoginRequired {
                provider: identity.provider.clone(),
            });
        };
        let context = Self::context(principal, authentication)?;
        if context.kind != kind {
            return Err(AuthenticationError::PrincipalKindMismatch);
        }
        tracing::info!(
            event = "authguard.authn.account_linking.succeeded",
            provider = %identity.provider,
            principal_id = %context.principal_id,
            outcome,
            duration_seconds = started.elapsed().as_secs_f64(),
            "external identity resolved to canonical Principal"
        );
        Ok(context)
    }

    /// Bearer exchange can use only a trusted, pre-materialized identity binding.
    ///
    /// # Errors
    /// Rejects unbound subjects and disabled Principals rather than trusting a caller's kind.
    pub async fn resolve_bound(
        &self,
        authentication: &AuthenticationResult,
        kind: PrincipalKind,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        let identity = &authentication.external_identity;
        let started = std::time::Instant::now();
        let principal =
            self.repository.find_principal_by_identity(&identity.key()?).await?.ok_or_else(
                || AuthenticationError::AuthoritativeLoginRequired {
                    provider: identity.provider.clone(),
                },
            )?;
        let context = Self::context(principal, authentication)?;
        if context.kind != kind {
            return Err(AuthenticationError::PrincipalKindMismatch);
        }
        tracing::info!(
            event = "authguard.authn.account_linking.succeeded",
            provider = %identity.provider,
            principal_id = %context.principal_id,
            outcome = "existing_binding",
            duration_seconds = started.elapsed().as_secs_f64(),
            "external identity resolved to canonical Principal"
        );
        Ok(context)
    }

    pub(crate) async fn ensure_link_allowed(
        &self,
        authenticated_principal_id: &str,
        provider: &str,
    ) -> Result<(), AuthenticationError> {
        let started = std::time::Instant::now();
        let mut permitted = false;
        for (authoritative, secondary) in &self.policy.allow_link {
            if secondary.contains(provider)
                && self
                    .repository
                    .principal_has_provider(authenticated_principal_id, authoritative)
                    .await?
            {
                permitted = true;
                break;
            }
        }
        if !permitted {
            tracing::warn!(
                event = "authguard.authn.account_link.rejected",
                provider = provider,
                principal_id = authenticated_principal_id,
                reason = "link_not_allowed",
                duration_seconds = started.elapsed().as_secs_f64(),
                "explicit account link rejected"
            );
            return Err(AuthenticationError::LinkNotAllowed { provider: provider.to_owned() });
        }
        Ok(())
    }

    /// Explicitly binds a newly authenticated external identity to the
    /// already authenticated canonical Principal.
    ///
    /// # Errors
    ///
    /// Rejects policy-disallowed links and globally conflicting bindings.
    pub async fn link_identity(
        &self,
        authenticated_principal_id: &str,
        authentication: &AuthenticationResult,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        let identity = &authentication.external_identity;
        let started = std::time::Instant::now();
        tracing::info!(
            event = "authguard.authn.account_link.started",
            provider = %identity.provider,
            principal_id = authenticated_principal_id,
            "explicit account link started"
        );
        let _ = identity.key()?;
        self.ensure_link_allowed(authenticated_principal_id, &identity.provider).await?;
        let principal = self.repository.bind_identity(authenticated_principal_id, identity).await?;
        let context = Self::context(principal, authentication)?;
        tracing::info!(
            event = "authguard.authn.account_link.succeeded",
            provider = %identity.provider,
            principal_id = %context.principal_id,
            duration_seconds = started.elapsed().as_secs_f64(),
            "external identity linked"
        );
        Ok(context)
    }

    fn context(
        principal: IamPrincipalInfo,
        authentication: &AuthenticationResult,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        if principal.status != PrincipalStatus::Active {
            return Err(AuthenticationError::PrincipalDisabled(principal.id));
        }
        Ok(AuthenticatedPrincipalContext {
            principal_id: principal.id,
            kind: principal.kind,
            stable_group_ids: Vec::new(),
            // Authentication-side claims (email, wallet metadata, IdP data)
            // never cross the Principal/AuthZ boundary.
            trusted_claims: std::collections::HashMap::new(),
            acr: authentication.acr.clone(),
            amr: authentication.amr.clone(),
        })
    }

    /// Resolves directory-assigned group subjects to already managed Group Principals.
    ///
    /// # Errors
    /// Returns identity storage failures; unknown groups grant no permissions.
    pub(crate) async fn resolve_groups(
        &self,
        provider: &str,
        issuer: &str,
        subjects: &[String],
    ) -> Result<Vec<String>, AuthenticationError> {
        let mut ids = Vec::new();
        for subject in subjects {
            let identity = authguard_common::model::ExternalIdentityKey {
                provider: provider.into(),
                issuer: issuer.into(),
                subject: format!("group:{subject}"),
            };
            if let Some(principal) = self.repository.find_principal_by_identity(&identity).await? {
                if principal.kind == PrincipalKind::Group
                    && principal.status == PrincipalStatus::Active
                {
                    ids.push(principal.id);
                }
            }
        }
        ids.sort();
        ids.dedup();
        Ok(ids)
    }
}

impl PrincipalProvider {
    fn new_principal(identity: &ExternalIdentity, kind: PrincipalKind) -> IamPrincipalInfo {
        let display_name = ["display_name", "username", "email"]
            .iter()
            .find_map(|name| identity.claims.get(*name).and_then(serde_json::Value::as_str))
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(&identity.subject)
            .to_string();
        IamPrincipalInfo {
            id: authguard_common::utils::new_id(),
            kind,
            display_name,
            status: PrincipalStatus::Active,
            authorization_state: BTreeMap::default(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthenticationError {
    #[error("{0}")]
    InvalidRequest(&'static str),
    #[error("{0}")]
    InvalidCredentials(&'static str),
    #[error("{0}")]
    Unavailable(&'static str),
    #[error(transparent)]
    Credential(#[from] authguard_common::storage::CredentialRepositoryError),
    #[error("step-up identity does not belong to the authenticated Principal")]
    StepUpPrincipalMismatch,
    #[error("authenticated identity has a different registered Principal kind")]
    PrincipalKindMismatch,
    #[error(transparent)]
    InvalidIdentity(#[from] IdentityModelError),
    #[error("unbound provider `{provider}` requires authoritative login before linking")]
    AuthoritativeLoginRequired { provider: String },
    #[error("linking provider `{provider}` is not allowed for this Principal")]
    LinkNotAllowed { provider: String },
    #[error("Principal `{0}` is disabled")]
    PrincipalDisabled(String),
    #[error("external identity is already bound to another Principal")]
    IdentityAlreadyBound,
    #[error("account-linking repository failed: {0}")]
    Repository(String),
}

impl From<IdentityRepositoryError> for AuthenticationError {
    fn from(error: IdentityRepositoryError) -> Self {
        match error {
            IdentityRepositoryError::IdentityAlreadyBound => Self::IdentityAlreadyBound,
            IdentityRepositoryError::Backend(message) => Self::Repository(message),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/provider/principal.rs"]
mod tests;

impl PrincipalProvider {
    pub(crate) async fn verify_step_up(
        &self,
        principal_id: &str,
        authentication: &AuthenticationResult,
        kind: PrincipalKind,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        let principal = self.resolve_login(authentication, kind).await?;
        if principal.principal_id != principal_id {
            return Err(AuthenticationError::StepUpPrincipalMismatch);
        }
        Ok(principal)
    }
}

impl PrincipalProvider {
    pub(crate) async fn verify_totp(
        &self,
        service: Option<&crate::provider::password::totp::TotpService>,
        credentials: &dyn authguard_common::storage::CredentialRepository,
        authentication: &mut AuthenticationResult,
        code: Option<&str>,
    ) -> Result<(), AuthenticationError> {
        if !authentication.amr.iter().any(|method| method == "pwd") {
            return Ok(());
        }
        let key = authentication
            .external_identity
            .key()
            .map_err(|_| AuthenticationError::InvalidCredentials("invalid credentials"))?;
        let Some(principal) = self
            .repository
            .find_principal_by_identity(&key)
            .await
            .map_err(|_| AuthenticationError::Unavailable("identity is unavailable"))?
        else {
            return Ok(());
        };
        if Self::verify_totp_for(service, credentials, &principal, code).await?.is_some() {
            authentication.amr.push("otp".into());
            authentication.acr = Some("urn:authguard:acr:mfa".into());
        }
        Ok(())
    }

    pub(crate) async fn verify_totp_for(
        service: Option<&crate::provider::password::totp::TotpService>,
        credentials: &dyn authguard_common::storage::CredentialRepository,
        principal: &IamPrincipalInfo,
        code: Option<&str>,
    ) -> Result<Option<String>, AuthenticationError> {
        if principal.kind != PrincipalKind::User || principal.status != PrincipalStatus::Active {
            return Err(AuthenticationError::InvalidCredentials("invalid credentials"));
        }
        let factors = credentials
            .totp_credentials(&principal.id)
            .await
            .map_err(AuthenticationError::Credential)?;
        if factors.is_empty() {
            return Ok(None);
        }
        let code = code.ok_or(AuthenticationError::InvalidCredentials("TOTP is required"))?;
        if !(6..=8).contains(&code.len()) || !code.bytes().all(|value| value.is_ascii_digit()) {
            return Err(AuthenticationError::InvalidCredentials("invalid credentials"));
        }
        for factor in factors {
            let service =
                service.ok_or(AuthenticationError::Unavailable("TOTP verifier is unavailable"))?;
            let secret = service
                .decrypt(&factor.secret_data, &factor.id)
                .map_err(|_| AuthenticationError::Unavailable("MFA credential is unavailable"))?;
            let Some(counter) = service
                .check(&secret, &principal.id, code)
                .map_err(|_| AuthenticationError::InvalidCredentials("invalid credentials"))?
            else {
                continue;
            };
            if credentials
                .advance_totp_counter(&factor.id, counter)
                .await
                .map_err(AuthenticationError::Credential)?
            {
                return Ok(Some(factor.id));
            }
        }
        Err(AuthenticationError::InvalidCredentials("invalid credentials"))
    }
}

#[cfg(test)]
#[path = "../../tests/provider/principal/totp.rs"]
mod totp_tests;
