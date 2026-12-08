//! L0-validated entitlement definitions and data grants, separate from functional roles.
use std::{collections::BTreeMap, str::FromStr as _, sync::Arc};

use authguard_common::{
    config::EntitlementsProperties,
    model::{
        AuthorizationScope, EntitlementApprover, EntitlementConditionType, EntitlementDefinition,
        EntitlementDefinitions, EntitlementGrant, EntitlementRequest, EntitlementRequestStatus,
        PrincipalKind, PrincipalStatus, ResourceUrn, UrnPattern,
    },
    storage::{EntitlementConflict, EntitlementRepository, PrincipalRepository},
};

#[derive(Clone)]
pub struct Entitlements {
    pub config: EntitlementsProperties,
    pub definitions: Arc<EntitlementDefinitions>,
    pub condition_types: Arc<BTreeMap<String, EntitlementConditionType>>,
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
    /// Loads the L0 standard JSON Schema, validates the L1 registration with it,
    /// then publishes the definitions. No definition bypasses L0 validation.
    ///
    /// # Errors
    /// Rejects invalid schema/definition files with a concrete instance path.
    pub async fn init(
        config: &EntitlementsProperties,
        repository: Arc<dyn EntitlementRepository>,
        principals: Arc<dyn PrincipalRepository>,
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
        let condition_types = Self::condition_types(&schema)?;
        let bytes = std::fs::read(&config.definitions_file)?;
        anyhow::ensure!(bytes.len() <= 1_048_576, "entitlement L1 definitions exceed 1 MiB");
        let instance: serde_json::Value = serde_json::from_slice(&bytes)?;
        if let Some(error) = validator.iter_errors(&instance).next() {
            anyhow::bail!(
                "entitlement L1 registration rejected at {}: {error}",
                error.instance_path
            );
        }
        let definitions: EntitlementDefinitions = serde_json::from_value(instance)?;
        definitions.validate()?;
        repository.upsert_definitions(&definitions.service, &definitions.entitlements).await?;
        Ok(Some(Arc::new(Self {
            config: config.clone(),
            definitions: Arc::new(definitions),
            condition_types: Arc::new(condition_types),
            repository,
            principals,
        })))
    }

    fn condition_types(
        schema: &serde_json::Value,
    ) -> anyhow::Result<BTreeMap<String, EntitlementConditionType>> {
        let empty = serde_json::Map::new();
        let properties = schema
            .pointer("/properties/entitlements/items/properties/conditions/properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or(&empty);
        let mut types = BTreeMap::new();
        for (name, spec) in properties {
            let kind = if spec.get("enum").is_some() {
                EntitlementConditionType::Equality
            } else if spec.get("type").and_then(serde_json::Value::as_str) == Some("array")
                && spec.pointer("/items/format").and_then(serde_json::Value::as_str) == Some("cidr")
            {
                EntitlementConditionType::CidrList
            } else if spec.get("type").and_then(serde_json::Value::as_str) == Some("object")
                && spec.pointer("/properties/start").is_some()
                && spec.pointer("/properties/end").is_some()
            {
                EntitlementConditionType::TimeWindow
            } else {
                anyhow::bail!("L0 condition `{name}` has no supported runtime type");
            };
            types.insert(name.clone(), kind);
        }
        Ok(types)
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

    fn definition(&self, urn: &str) -> Result<&EntitlementDefinition, EntitlementError> {
        self.definitions
            .definition(urn)
            .ok_or(EntitlementError::Invalid("resource is not registered by an L1 definition"))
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
        self.definition(urn)?;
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
            self.definition(&request.resource_urn)?;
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
        if !self.is_approver(actor).await? {
            return Err(EntitlementError::Forbidden);
        }
        let recipient = self.require_user(principal_id).await?;
        if recipient.id == actor {
            return Err(EntitlementError::Forbidden);
        }
        self.definition(urn)?;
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
        Ok(grants
            .into_iter()
            .filter(|grant| self.definitions.definition(&grant.resource_urn).is_some())
            .collect())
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
        if !self.definitions.governs(resource) {
            return Ok(());
        }
        let grants = self.repository.grants(Some(principal_id)).await.map_err(Self::storage)?;
        let mut allowed = Vec::new();
        for binding in &scope.allow_resource_urns {
            let binding =
                UrnPattern::from_str(binding).map_err(|_| EntitlementError::Unavailable)?;
            for grant in &grants {
                if self.definitions.definition(&grant.resource_urn).is_some() {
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
