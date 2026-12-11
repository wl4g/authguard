//! Canonical Principal resolution and protocol-independent external-identity linking.

use std::collections::BTreeMap;

use authguard_common::storage::{
    EntitlementRepository, IdentityBindingRepository, IdentityRepositoryError,
};
use thiserror::Error;

use crate::config::AccountLinkingProperties;
use crate::model::{
    AuthenticatedPrincipalContext, AuthenticationResult, ExternalIdentity, IamPrincipalInfo,
    IdentityModelError, PrincipalKind, PrincipalStatus,
};

/// Resolves normalized identities to one stable Authguard Principal.
pub struct PrincipalProvider {
    policy: AccountLinkingProperties,
    pub(crate) repository: std::sync::Arc<dyn IdentityBindingRepository>,
    entitlements: Option<std::sync::Arc<dyn EntitlementRepository>>,
}

impl PrincipalProvider {
    #[must_use]
    pub fn new(
        policy: AccountLinkingProperties,
        repository: std::sync::Arc<dyn IdentityBindingRepository>,
    ) -> Self {
        Self { policy, repository, entitlements: None }
    }

    #[must_use]
    pub fn with_entitlements(
        mut self,
        entitlements: std::sync::Arc<dyn EntitlementRepository>,
    ) -> Self {
        self.entitlements = Some(entitlements);
        self
    }

    /// Resolves a login through an existing `(provider, issuer, subject)`
    /// binding; an unbound USER identity is provisioned as a new independent
    /// local Principal. Email is never used to correlate or merge accounts.
    ///
    /// # Errors
    ///
    /// Fails for invalid identities, disabled Principals, kind mismatches, or
    /// repository failures.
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
            "identity resolution started"
        );
        let key = identity.key()?;
        let (principal, outcome) = if let Some(principal) =
            self.repository.find_principal_by_identity(&key).await?
        {
            (principal, "existing_binding")
        } else if kind == PrincipalKind::User {
            let principal = Self::new_principal(identity, kind);
            match self.repository.create_principal_and_bind(&principal, identity).await {
                Ok(principal) => {
                    tracing::info!(
                        event = "authguard.audit.principal_provisioned",
                        provider = %identity.provider,
                        issuer = %identity.issuer,
                        subject = %identity.subject,
                        principal_id = %principal.id,
                        "first login provisioned an independent local Principal"
                    );
                    (principal, "created")
                }
                // A concurrent first login already claimed this identity key.
                Err(IdentityRepositoryError::IdentityAlreadyBound) => (
                    self.repository.find_principal_by_identity(&key).await?.ok_or_else(|| {
                        AuthenticationError::LinkingRequired { provider: identity.provider.clone() }
                    })?,
                    "existing_binding",
                ),
                Err(error) => return Err(error.into()),
            }
        } else {
            return Err(AuthenticationError::LinkingRequired {
                provider: identity.provider.clone(),
            });
        };
        let mut context = Self::context(principal, authentication)?;
        self.enrich(&mut context).await?;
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
    /// Rejects unlinked subjects and disabled Principals rather than trusting a caller's kind.
    pub async fn resolve_bound(
        &self,
        authentication: &AuthenticationResult,
        kind: PrincipalKind,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        let identity = &authentication.external_identity;
        let started = std::time::Instant::now();
        let context = self.linked_principal(identity, authentication, kind).await?;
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

    async fn linked_principal(
        &self,
        identity: &ExternalIdentity,
        authentication: &AuthenticationResult,
        kind: PrincipalKind,
    ) -> Result<AuthenticatedPrincipalContext, AuthenticationError> {
        let principal =
            self.repository.find_principal_by_identity(&identity.key()?).await?.ok_or_else(
                || AuthenticationError::LinkingRequired { provider: identity.provider.clone() },
            )?;
        let mut context = Self::context(principal, authentication)?;
        self.enrich(&mut context).await?;
        if context.kind != kind {
            return Err(AuthenticationError::PrincipalKindMismatch);
        }
        Ok(context)
    }

    /// Rejects explicit links for providers not offered on the Account and
    /// Security page.
    pub(crate) fn ensure_link_allowed(&self, provider: &str) -> Result<(), AuthenticationError> {
        if self.policy.support_providers.contains(provider) {
            return Ok(());
        }
        tracing::warn!(
            event = "authguard.authn.account_link.rejected",
            provider,
            reason = "provider_not_supported",
            "explicit account link rejected"
        );
        Err(AuthenticationError::LinkNotAllowed { provider: provider.to_owned() })
    }

    /// Explicitly binds a newly authenticated external identity to the
    /// authenticated canonical Principal. Repeating the same proof is
    /// idempotent; an identity already owned by an unclaimed JIT account is
    /// merged into the authenticated Principal, while a locally claimed
    /// account is never taken over.
    ///
    /// # Errors
    ///
    /// Rejects claimed conflicting bindings and repository failures.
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
            issuer = %identity.issuer,
            subject = %identity.subject,
            principal_id = authenticated_principal_id,
            "explicit account link started"
        );
        let key = identity.key()?;
        let (principal, outcome) = match self.repository.find_principal_by_identity(&key).await? {
            Some(existing) if existing.id == authenticated_principal_id => (existing, "idempotent"),
            Some(existing)
                if !self.repository.principal_has_provider(&existing.id, "standalone").await? =>
            {
                (
                    self.repository
                        .transfer_identity(&existing.id, authenticated_principal_id, identity)
                        .await?,
                    "merged",
                )
            }
            Some(_) => return Err(AuthenticationError::IdentityAlreadyBound),
            None => (
                self.repository.bind_identity(authenticated_principal_id, identity).await?,
                "linked",
            ),
        };
        let context = Self::context(principal, authentication)?;
        tracing::info!(
            event = "authguard.authn.account_link.succeeded",
            provider = %identity.provider,
            issuer = %identity.issuer,
            subject = %identity.subject,
            principal_id = %context.principal_id,
            outcome,
            duration_seconds = started.elapsed().as_secs_f64(),
            "external identity linked"
        );
        tracing::info!(
            event = "authguard.audit.account_link",
            actor = "user",
            provider = %identity.provider,
            issuer = %identity.issuer,
            subject = %identity.subject,
            principal_id = %context.principal_id,
            outcome,
            "explicit account binding audited"
        );
        Ok(context)
    }

    async fn enrich(
        &self,
        context: &mut AuthenticatedPrincipalContext,
    ) -> Result<(), AuthenticationError> {
        let Some(repository) = &self.entitlements else {
            return Ok(());
        };
        let access =
            repository.access_for_principal(&context.principal_id).await.map_err(|_| {
                AuthenticationError::Unavailable("entitlement access is temporarily unavailable")
            })?;
        context.audiences = access.iter().map(|item| item.service.clone()).collect();
        context.audiences.sort();
        context.audiences.dedup();
        context.partitions = access.iter().map(|item| item.partition.clone()).collect();
        context.partitions.sort();
        context.partitions.dedup();
        context.tenants = access.iter().map(|item| item.tenant.clone()).collect();
        context.tenants.sort();
        context.tenants.dedup();
        context.regions = access.iter().map(|item| item.region.clone()).collect();
        context.regions.sort();
        context.regions.dedup();
        context.scopes = access.iter().map(|item| item.scope.clone()).collect();
        context.scopes.sort();
        context.scopes.dedup();
        Ok(())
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
            audiences: Vec::new(),
            partitions: Vec::new(),
            tenants: Vec::new(),
            regions: Vec::new(),
            scopes: Vec::new(),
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
    #[error("identity from provider `{provider}` is not linked to a Principal")]
    LinkingRequired { provider: String },
    #[error("provider `{provider}` is not offered for account linking")]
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
