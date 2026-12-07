//! URN catalog initialization and data grants, separate from functional roles.
use std::{collections::BTreeMap, str::FromStr as _, sync::Arc};

use authguard_common::{
    config::EntitlementsProperties,
    model::{
        AuthorizationScope, EntitlementCatalog, EntitlementGrant, EntitlementRequest,
        EntitlementRequestStatus, EntitlementUrn, PrincipalKind, PrincipalStatus, ResourceUrn,
        UrnPattern,
    },
    storage::{EntitlementConflict, EntitlementRepository, PrincipalRepository},
};

#[derive(Clone)]
pub struct Entitlements {
    pub config: EntitlementsProperties,
    pub catalog: Arc<EntitlementCatalog>,
    pub repository: Arc<dyn EntitlementRepository>,
    pub principals: Arc<dyn PrincipalRepository>,
}

#[derive(Debug, thiserror::Error)]
pub enum EntitlementError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("entitlement not found")]
    NotFound,
    #[error("entitlement operation is not permitted")]
    Forbidden,
    #[error("entitlement state changed")]
    Conflict,
    #[error("entitlement storage is unavailable")]
    Unavailable,
}

impl Entitlements {
    /// Loads one complete JSON definition and idempotently updates its URNs.
    ///
    /// # Errors
    /// Rejects invalid files before publishing any catalog changes.
    pub async fn open(
        config: &EntitlementsProperties,
        repository: Arc<dyn EntitlementRepository>,
        principals: Arc<dyn PrincipalRepository>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        if !config.enabled {
            return Ok(None);
        }
        config.validate()?;
        let bytes = std::fs::read(&config.urns_config_file)?;
        anyhow::ensure!(bytes.len() <= 1_048_576, "entitlement catalog exceeds 1 MiB");
        let incoming: EntitlementCatalog = serde_json::from_slice(&bytes)?;
        incoming.validate()?;
        let mut merged = repository
            .catalog()
            .await?
            .into_iter()
            .map(|node| (node.urn.clone(), node))
            .collect::<BTreeMap<_, _>>();
        for node in incoming.urns {
            merged.insert(node.urn.clone(), node);
        }
        let catalog = EntitlementCatalog { version: 1, urns: merged.into_values().collect() };
        catalog.validate()?;
        repository.upsert_catalog(&catalog.urns).await?;
        Ok(Some(Arc::new(Self {
            config: config.clone(),
            catalog: Arc::new(catalog),
            repository,
            principals,
        })))
    }

    #[must_use]
    pub fn approver(&self, principal_id: &str) -> bool {
        self.config.approvers.iter().any(|id| id == principal_id)
    }

    fn node(&self, urn: &str, requestable: bool) -> Result<&EntitlementUrn, EntitlementError> {
        self.catalog
            .urns
            .iter()
            .find(|node| {
                node.urn == urn && (!requestable || node.requestable) && self.catalog.enabled(urn)
            })
            .ok_or(EntitlementError::Invalid("resource is not available in the URN catalog"))
    }

    /// # Errors
    /// Rejects missing, disabled or non-user Principals and storage failures.
    pub async fn require_user(
        &self,
        id: &str,
    ) -> Result<authguard_common::model::IamPrincipalInfo, EntitlementError> {
        self.principals
            .get(id)
            .await
            .map_err(|_| EntitlementError::Unavailable)?
            .filter(|principal| {
                principal.kind == PrincipalKind::User && principal.status == PrincipalStatus::Active
            })
            .ok_or(EntitlementError::Forbidden)
    }

    /// # Errors
    /// Rejects invalid/unavailable resources, duplicate pending requests and storage failures.
    pub async fn request(
        &self,
        principal_id: &str,
        urn: &str,
        reason: &str,
    ) -> Result<EntitlementRequest, EntitlementError> {
        self.node(urn, true)?;
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(EntitlementError::Invalid("a reason of at most 1024 bytes is required"));
        }
        let pattern = UrnPattern::from_str(urn)
            .map_err(|_| EntitlementError::Invalid("invalid resource URN"))?;
        for grant in self.active_grants(principal_id).await? {
            if UrnPattern::from_str(&grant.resource_urn)
                .map_err(|_| EntitlementError::Unavailable)?
                .contains_pattern(&pattern)
            {
                return Err(EntitlementError::Conflict);
            }
        }
        let request = EntitlementRequest {
            id: authguard_common::utils::new_id(),
            principal_id: principal_id.into(),
            resource_urn: urn.into(),
            reason: reason.trim().into(),
            status: EntitlementRequestStatus::Pending,
            reviewer_id: None,
            review_note: String::new(),
            created_at: now(),
            decided_at: None,
        };
        if !self.repository.create_request(&request).await.map_err(Self::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(event="authguard.entitlements.requested",request_id=%request.id,principal_id,resource_urn=urn,"resource entitlement requested");
        Ok(request)
    }

    /// # Errors
    /// Rejects unauthorized reviewers, self-approval, stale decisions and storage failures.
    pub async fn decide(
        &self,
        actor: &str,
        id: &str,
        approved: bool,
        note: &str,
    ) -> Result<EntitlementRequest, EntitlementError> {
        if !self.approver(actor) {
            return Err(EntitlementError::Forbidden);
        }
        if note.len() > 1024 || (!approved && note.trim().is_empty()) {
            return Err(EntitlementError::Invalid(
                "a rejection reason of at most 1024 bytes is required",
            ));
        }
        let request = self
            .repository
            .request(id)
            .await
            .map_err(Self::storage)?
            .ok_or(EntitlementError::NotFound)?;
        if request.principal_id == actor {
            return Err(EntitlementError::Forbidden);
        }
        if approved {
            self.require_user(&request.principal_id).await?;
            self.node(&request.resource_urn, true)?;
        }
        let result = self
            .repository
            .decide(
                id,
                actor,
                if approved {
                    EntitlementRequestStatus::Approved
                } else {
                    EntitlementRequestStatus::Rejected
                },
                note.trim(),
                now(),
            )
            .await
            .map_err(Self::storage)?
            .ok_or(EntitlementError::NotFound)?;
        tracing::info!(
            event = "authguard.entitlements.decided",
            request_id = id,
            reviewer_id = actor,
            approved,
            "resource entitlement decided"
        );
        Ok(result)
    }

    /// # Errors
    /// Rejects unauthorized actors, invalid recipients/resources and duplicate grants.
    pub async fn grant(
        &self,
        actor: &str,
        principal_id: &str,
        urn: &str,
    ) -> Result<EntitlementGrant, EntitlementError> {
        if !self.approver(actor) {
            return Err(EntitlementError::Forbidden);
        }
        let recipient = self.require_user(principal_id).await?;
        if recipient.id == actor {
            return Err(EntitlementError::Forbidden);
        }
        self.node(urn, false)?;
        let grant = EntitlementGrant {
            id: authguard_common::utils::new_id(),
            principal_id: recipient.id,
            resource_urn: urn.into(),
            granted_by: actor.into(),
            created_at: now(),
            revoked_by: None,
            revoked_at: None,
        };
        if !self.repository.grant(&grant).await.map_err(Self::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(event="authguard.entitlements.granted",grant_id=%grant.id,principal_id,reviewer_id=actor,resource_urn=urn,"resource entitlement granted");
        Ok(grant)
    }

    /// # Errors
    /// Returns a storage error rather than reusing stale resource permissions.
    pub async fn active_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<EntitlementGrant>, EntitlementError> {
        let grants = self.repository.grants(Some(principal_id)).await.map_err(Self::storage)?;
        Ok(grants.into_iter().filter(|grant| self.catalog.enabled(&grant.resource_urn)).collect())
    }

    /// Narrows a functional role's scope; an entitlement never adds an action.
    ///
    /// # Errors
    /// Rejects unavailable storage or malformed persisted URNs.
    pub async fn scope(
        &self,
        principal_id: &str,
        resource: &ResourceUrn,
        scope: &mut AuthorizationScope,
    ) -> Result<(), EntitlementError> {
        let governed =
            self.catalog.urns.iter().filter(|node| node.parent_urn.is_none()).any(|node| {
                UrnPattern::from_str(&node.urn).is_ok_and(|pattern| pattern.matches(resource))
            });
        if !governed {
            return Ok(());
        }
        let grants = self.repository.grants(Some(principal_id)).await.map_err(Self::storage)?;
        let mut allowed = Vec::new();
        for binding in &scope.allow_resource_urns {
            let binding =
                UrnPattern::from_str(binding).map_err(|_| EntitlementError::Unavailable)?;
            for grant in &grants {
                if self.catalog.enabled(&grant.resource_urn) {
                    let granted = UrnPattern::from_str(&grant.resource_urn)
                        .map_err(|_| EntitlementError::Unavailable)?;
                    if let Some(intersection) = binding.intersection(&granted) {
                        allowed.push(intersection.to_string());
                    }
                }
            }
        }
        allowed.sort();
        allowed.dedup();
        scope.allow_resource_urns = allowed;
        Ok(())
    }

    #[must_use]
    pub fn storage(error: anyhow::Error) -> EntitlementError {
        match error.downcast::<EntitlementConflict>() {
            Ok(_) => EntitlementError::Conflict,
            Err(error) => {
                tracing::error!(event="authguard.entitlements.storage_failed",%error,"entitlement storage operation failed");
                EntitlementError::Unavailable
            }
        }
    }
}

fn now() -> i64 {
    i64::try_from(authguard_common::epoch_seconds()).expect("current Unix time fits an i64")
}
