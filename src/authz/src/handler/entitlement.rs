//! L0-validated entitlement records, five-gate evaluation and data grants.
use std::{collections::BTreeMap, sync::Arc};

use authguard_common::{
    cache::IAuthorizationCache,
    config::EntitlementProperties,
    model::{
        EntitlementAccessRecord, EntitlementApprover, EntitlementDefinitions, EntitlementGrant,
        EntitlementMatch, EntitlementMatchError, EntitlementRecord, EntitlementRequest,
        EntitlementRequestContext, EntitlementRequestStatus, PrincipalKind, PrincipalStatus,
    },
    storage::{EntitlementConflict, EntitlementRepository, PrincipalRepository},
};

#[derive(Clone)]
pub struct Entitlement {
    pub config: EntitlementProperties,
    pub definitions: Arc<EntitlementDefinitions>,
    pub repository: Arc<dyn EntitlementRepository>,
    pub principals: Arc<dyn PrincipalRepository>,
    pub cache: Arc<dyn IAuthorizationCache>,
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

impl Entitlement {
    /// Loads the L0 standard JSON Schema, validates the L1 registration with it,
    /// then publishes the records. No record bypasses L0 validation.
    ///
    /// # Errors
    /// Rejects invalid schema/record files with a concrete instance path.
    pub async fn init(
        config: &EntitlementProperties,
        repository: Arc<dyn EntitlementRepository>,
        principals: Arc<dyn PrincipalRepository>,
        cache: Arc<dyn IAuthorizationCache>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        if !config.enabled {
            return Ok(None);
        }
        config.validate()?;
        let schema_bytes = std::fs::read(&config.schema_file)?;
        anyhow::ensure!(schema_bytes.len() <= 1_048_576, "entitlement L0 schema exceeds 1 MiB");
        let schema: serde_json::Value = serde_json::from_slice(&schema_bytes)?;
        let validator = jsonschema::validator_for(&schema)
            .map_err(|error| anyhow::anyhow!("invalid entitlement L0 schema: {error}"))?;
        let bytes = std::fs::read(&config.definitions_file)?;
        anyhow::ensure!(bytes.len() <= 1_048_576, "entitlement L1 records exceed 1 MiB");
        let instance: serde_json::Value = serde_yaml::from_slice(&bytes)?;
        if let Some(error) = validator.iter_errors(&instance).next() {
            anyhow::bail!(
                "entitlement L1 registration rejected at {}: {error}",
                error.instance_path
            );
        }
        let definitions: EntitlementDefinitions = serde_json::from_value(instance)?;
        definitions.validate()?;
        repository.upsert_records(&definitions.service, &definitions.entitlement).await?;
        Ok(Some(Arc::new(Self {
            config: config.clone(),
            definitions: Arc::new(definitions),
            repository,
            principals,
            cache,
        })))
    }

    /// Evaluates the gateway five gates for one verified request.
    ///
    /// # Errors
    /// Denies the request when a covering record exists but no gate matches.
    pub fn authorize(
        &self,
        context: &EntitlementRequestContext<'_>,
    ) -> Result<Option<EntitlementMatch>, EntitlementMatchError> {
        self.definitions.match_request(context)
    }

    /// Returns records granted to the principal for the request's data scope.
    #[must_use]
    pub fn access_for(
        &self,
        context: &EntitlementRequestContext<'_>,
    ) -> Vec<EntitlementAccessRecord> {
        self.definitions.access_for(context)
    }

    #[must_use]
    pub fn record(&self, scope: &str) -> Option<&EntitlementRecord> {
        self.definitions.record(scope)
    }

    /// A Principal is an approver when it is a bootstrap approver or was added
    /// through the runtime approver API.
    ///
    /// # Errors
    /// Returns a storage error rather than granting on a failed lookup.
    pub async fn is_approver(&self, principal_id: &str) -> Result<bool, EntitlementError> {
        if self.config.bootstrap_approvers.iter().any(|id| id == principal_id) {
            return Ok(true);
        }
        self.repository.is_approver(principal_id).await.map_err(Self::storage)
    }

    /// Lists bootstrap and runtime approvers in stable order.
    ///
    /// # Errors
    /// Returns a storage error when runtime approvers cannot be read.
    pub async fn approvers(&self) -> Result<Vec<(EntitlementApprover, bool)>, EntitlementError> {
        let mut listed = Vec::new();
        for id in &self.config.bootstrap_approvers {
            listed.push((
                EntitlementApprover {
                    principal_id: id.clone(),
                    granted_by: String::new(),
                    created_at: 0,
                },
                true,
            ));
        }
        listed.extend(
            self.repository
                .approvers()
                .await
                .map_err(Self::storage)?
                .into_iter()
                .map(|approver| (approver, false)),
        );
        Ok(listed)
    }

    /// Adds one active USER Principal as a runtime approver.
    ///
    /// # Errors
    /// Rejects unauthorized actors, non-user targets and duplicates.
    pub async fn add_approver(
        &self,
        actor: &str,
        principal_id: &str,
    ) -> Result<EntitlementApprover, EntitlementError> {
        if !self.is_approver(actor).await? {
            return Err(EntitlementError::Forbidden);
        }
        let target = self.require_user(principal_id).await?;
        if self.is_approver(&target.id).await? {
            return Err(EntitlementError::Conflict);
        }
        let approver = EntitlementApprover {
            principal_id: target.id,
            granted_by: actor.into(),
            created_at: now(),
        };
        if !self.repository.add_approver(&approver).await.map_err(Self::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(
            event = "authguard.audit.entitlement_approver_added",
            actor,
            principal_id = %approver.principal_id,
            "entitlement approver added"
        );
        Ok(approver)
    }

    /// Removes a runtime approver; bootstrap approvers are immutable.
    ///
    /// # Errors
    /// Rejects unauthorized actors, bootstrap removal and missing approvers.
    pub async fn remove_approver(
        &self,
        actor: &str,
        principal_id: &str,
    ) -> Result<(), EntitlementError> {
        if !self.is_approver(actor).await? {
            return Err(EntitlementError::Forbidden);
        }
        if self.config.bootstrap_approvers.iter().any(|id| id == principal_id) {
            return Err(EntitlementError::Invalid(
                "bootstrap approvers cannot be removed at runtime",
            ));
        }
        if !self.repository.remove_approver(principal_id).await.map_err(Self::storage)? {
            return Err(EntitlementError::NotFound);
        }
        tracing::info!(
            event = "authguard.audit.entitlement_approver_removed",
            actor,
            principal_id,
            "entitlement approver removed"
        );
        Ok(())
    }

    fn definition(&self, scope: &str) -> Result<&EntitlementRecord, EntitlementError> {
        self.definitions
            .record(scope)
            .ok_or(EntitlementError::Invalid("scope is not a registered entitlement record"))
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
    /// Rejects unknown scopes, duplicate active grants and storage failures.
    pub async fn request(
        &self,
        principal_id: &str,
        scope: &str,
        reason: &str,
    ) -> Result<EntitlementRequest, EntitlementError> {
        self.definition(scope)?;
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(EntitlementError::Invalid("a reason of at most 1024 bytes is required"));
        }
        for grant in self.active_grants(principal_id).await? {
            if grant.scope == scope {
                return Err(EntitlementError::Conflict);
            }
        }
        let request = EntitlementRequest {
            id: authguard_common::utils::new_id(),
            principal_id: principal_id.into(),
            scope: scope.into(),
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
        tracing::info!(event="authguard.entitlement.requested",request_id=%request.id,principal_id,scope,"resource entitlement requested");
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
        if !self.is_approver(actor).await? {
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
            self.definition(&request.scope)?;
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
        if approved {
            self.refresh_access_sets(&result.principal_id).await;
        }
        tracing::info!(
            event = "authguard.entitlement.decided",
            request_id = id,
            reviewer_id = actor,
            approved,
            "resource entitlement decided"
        );
        Ok(result)
    }

    /// # Errors
    /// Rejects unauthorized actors, invalid recipients/scopes and duplicate grants.
    pub async fn grant(
        &self,
        actor: &str,
        principal_id: &str,
        scope: &str,
    ) -> Result<EntitlementGrant, EntitlementError> {
        if !self.is_approver(actor).await? {
            return Err(EntitlementError::Forbidden);
        }
        let recipient = self.require_user(principal_id).await?;
        if recipient.id == actor {
            return Err(EntitlementError::Forbidden);
        }
        self.definition(scope)?;
        let grant = EntitlementGrant {
            id: authguard_common::utils::new_id(),
            principal_id: recipient.id,
            scope: scope.into(),
            granted_by: actor.into(),
            created_at: now(),
            revoked_by: None,
            revoked_at: None,
        };
        if !self.repository.grant(&grant).await.map_err(Self::storage)? {
            return Err(EntitlementError::Conflict);
        }
        self.refresh_access_sets(&grant.principal_id).await;
        tracing::info!(event="authguard.entitlement.granted",grant_id=%grant.id,principal_id,reviewer_id=actor,scope,"resource entitlement granted");
        Ok(grant)
    }

    /// # Errors
    /// Returns a storage error rather than reusing stale resource permissions.
    pub async fn active_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<EntitlementGrant>, EntitlementError> {
        let grants = self.repository.grants(Some(principal_id)).await.map_err(Self::storage)?;
        Ok(grants
            .into_iter()
            .filter(|grant| self.definitions.record(&grant.scope).is_some())
            .collect())
    }

    #[must_use]
    pub fn storage(error: anyhow::Error) -> EntitlementError {
        match error.downcast::<EntitlementConflict>() {
            Ok(_) => EntitlementError::Conflict,
            Err(error) => {
                tracing::error!(event="authguard.entitlement.storage_failed",%error,"entitlement storage operation failed");
                EntitlementError::Unavailable
            }
        }
    }

    /// Token claims derived from active grants.
    ///
    /// # Errors
    /// Returns a storage error when grants cannot be read.
    pub async fn access_for_principal(
        &self,
        principal_id: &str,
    ) -> Result<Vec<authguard_common::model::EntitlementAccess>, EntitlementError> {
        self.repository.access_for_principal(principal_id).await.map_err(Self::storage)
    }

    /// Rebuilds the principal's service/partition/tenant/region access sets.
    pub async fn refresh_access_sets(&self, principal_id: &str) {
        let Ok(access) = self.repository.access_for_principal(principal_id).await else {
            return;
        };
        let unique = |values: Vec<&str>| {
            let mut values = values.into_iter().map(str::to_string).collect::<Vec<_>>();
            values.sort();
            values.dedup();
            values
        };
        let services = unique(access.iter().map(|item| item.service.as_str()).collect());
        let partitions = unique(access.iter().map(|item| item.partition.as_str()).collect());
        let tenants = unique(access.iter().map(|item| item.tenant.as_str()).collect());
        let regions = unique(access.iter().map(|item| item.region.as_str()).collect());
        let prefix = format!("entitlement:access:{principal_id}");
        for (suffix, values) in [
            ("service", services),
            ("partition", partitions),
            ("tenant", tenants),
            ("region", regions),
        ] {
            if let Err(error) = self
                .cache
                .replace_set(
                    &format!("{prefix}:{suffix}"),
                    &values,
                    std::time::Duration::from_secs(600),
                )
                .await
            {
                tracing::warn!(event="authguard.entitlement.access_set_failed", principal_id, %error, "entitlement access-set refresh failed");
            }
        }
    }
}

fn now() -> i64 {
    i64::try_from(authguard_common::epoch_seconds()).expect("current Unix time fits an i64")
}

#[allow(dead_code)]
fn condition_names(_: &BTreeMap<String, serde_json::Value>) {}
