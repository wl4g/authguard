//! Resource policy decisions and employee access requests.
use std::sync::Arc;

use authguard_common::{
    config::EntitlementProperties,
    model::{
        policy::PolicyDefinition, AuthorizationScope, BindingRestriction, Effect,
        EntitlementAccessRecord, EntitlementApprover, EntitlementGrant, EntitlementRequest,
        EntitlementRequestContext, EntitlementRequestStatus, ExternalIdentityKey,
        IamPrincipalIdentityInfo, IamPrincipalInfo, PathPattern, PrincipalKind, PrincipalStatus,
        ResourceUrn, UrnPattern,
    },
    storage::{
        EntitlementApprovalRequired, EntitlementConflict, EntitlementRepository,
        EntitlementRestrictionInvalid, PrincipalIdentityConflict, PrincipalRepository,
    },
};

#[derive(Clone)]
pub struct Entitlement {
    pub config: EntitlementProperties,
    pub repository: Arc<dyn EntitlementRepository>,
    pub principals: Arc<dyn PrincipalRepository>,
}

pub struct PolicySelector<'a> {
    pub project: Option<&'a str>,
    pub service: Option<&'a str>,
    pub scope: &'a str,
    pub role_id: Option<&'a str>,
}

#[derive(Default)]
pub struct ApprovalTarget {
    pub policy_id: Option<String>,
    pub role_id: Option<String>,
    pub resource_urn: Option<String>,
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
    /// Assembles the employee request service.
    ///
    /// # Errors
    /// Rejects invalid employee session settings.
    pub fn init(
        config: &EntitlementProperties,
        repository: Arc<dyn EntitlementRepository>,
        principals: Arc<dyn PrincipalRepository>,
    ) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        Ok(Arc::new(Self { config: config.clone(), repository, principals }))
    }

    /// Returns current definitions for the employee API.
    ///
    /// # Errors
    /// Reports storage failure.
    pub async fn catalog(
        &self,
    ) -> Result<Vec<authguard_common::model::policy::PolicyDefinition>, EntitlementError> {
        self.repository.policies(None).await.map_err(Self::storage)
    }

    /// Selects a registered operation using the gateway's resolved service boundary.
    ///
    /// # Errors
    /// Rejects a registered operation without a valid binding or verifiable conditions.
    pub async fn authorize_policy(
        &self,
        resource: &ResourceUrn,
        context: &EntitlementRequestContext<'_>,
        principals: &[String],
    ) -> Result<Option<(String, AuthorizationScope, u64)>, EntitlementError> {
        let access = self
            .repository
            .policy_access(
                &resource.service,
                &resource.project,
                principals,
                context.now.timestamp_millis(),
            )
            .await
            .map_err(Self::storage)?;
        let selected = select_operation(access, resource, &context.method)?;
        let Some((operation, _)) = selected.first() else { return Ok(None) };
        let operation_route = operation.route().map_err(Self::storage)?;
        let collection_marker = (operation_route.pattern.path.len() == resource.path.len() + 1)
            .then(|| operation_route.collection_marker(operation.method.as_deref()))
            .flatten();
        let mut allowed = Vec::new();
        let mut denied = Vec::new();
        for (policy, bound) in &selected {
            if policy.scope != operation.scope
                || policy.urn != operation.urn
                || policy.method != operation.method
            {
                return Err(EntitlementError::Forbidden);
            }
            let Some(binding) = bound.as_ref().filter(|_| policy.active) else { continue };
            let collection = collection_marker.is_some_and(|marker| {
                policy
                    .resource_mapping
                    .as_ref()
                    .is_some_and(|mapping| mapping.field_map.contains_key(marker))
            });
            let Some((effective, effect)) = evaluate_binding(
                policy,
                &operation_route.pattern,
                binding,
                resource,
                collection,
                context,
            )?
            else {
                continue;
            };
            if effect == Effect::Deny {
                if !collection || effective.matches(resource) {
                    return Err(EntitlementError::Forbidden);
                }
                denied.push(effective);
            } else {
                allowed.push((effective, policy, collection));
            }
        }
        let mut records = Vec::new();
        let mut revision = 0;
        for (effective, policy, collection) in allowed {
            // Signed row scopes express allowed alternatives. Drop a partially
            // denied alternative when the remainder cannot be represented safely.
            if denied.iter().any(|deny| deny.intersection(&effective).is_some()) {
                continue;
            }
            revision = revision.max(u64::from(policy.version));
            let record = EntitlementAccessRecord {
                urn: if policy.resource_mapping.is_some() && !collection {
                    resource.to_string()
                } else {
                    effective.to_string()
                },
                scope: policy.scope.clone(),
                method: policy.method.clone(),
                resource_filter: policy.resource_mapping.clone(),
            };
            if !records.contains(&record) {
                records.push(record);
            }
        }
        if records.is_empty() {
            return Err(EntitlementError::Forbidden);
        }
        let scope = AuthorizationScope {
            allow_resource_urns: records.iter().map(|record| record.urn.clone()).collect(),
            deny_resource_urns: Vec::new(),
            entitlement: records,
        };
        Ok(Some((operation.scope.clone(), scope, revision)))
    }

    /// # Errors
    /// Reports storage failure when checking active project delegations.
    pub async fn is_approver(&self, principal_id: &str) -> Result<bool, EntitlementError> {
        self.repository.is_approver(principal_id).await.map_err(Self::storage)
    }

    /// Lists active delegations for the administration API.
    ///
    /// # Errors
    /// Reports storage failure.
    pub async fn approvers(&self) -> Result<Vec<EntitlementApprover>, EntitlementError> {
        self.repository.approvers(None).await.map_err(Self::storage)
    }

    /// Resolves the audit principal associated with the administration API credential.
    ///
    /// # Errors
    /// Rejects disabled or invalid audit principals and reports storage failure.
    pub async fn management_principal(&self) -> Result<IamPrincipalInfo, EntitlementError> {
        management_principal(self.principals.as_ref()).await
    }

    /// # Errors
    /// Rejects invalid targets, expired delegations and duplicates.
    pub async fn add_approver(
        &self,
        principal_id: &str,
        project: &str,
        expires_at: Option<i64>,
        target: ApprovalTarget,
    ) -> Result<EntitlementApprover, EntitlementError> {
        let created_at = now();
        if expires_at.is_some_and(|until| until <= created_at) {
            return Err(EntitlementError::Invalid("approval delegation must expire in the future"));
        }
        if target.policy_id.is_some() && target.role_id.is_some() {
            return Err(EntitlementError::Invalid("delegation needs at most one target"));
        }
        if let Some(urn) = &target.resource_urn {
            let resource: UrnPattern =
                urn.parse().map_err(|_| EntitlementError::Invalid("invalid delegated resource"))?;
            if matches!(resource.partition, authguard_common::model::SegmentPattern::Any)
                || matches!(resource.service, authguard_common::model::SegmentPattern::Any)
                || matches!(resource.region, authguard_common::model::SegmentPattern::Any)
                || resource.project
                    != authguard_common::model::SegmentPattern::Exact(project.to_owned())
            {
                return Err(EntitlementError::Invalid(
                    "delegated resource must use a concrete project boundary",
                ));
            }
        }
        let principal = self.require_user(principal_id).await?;
        let actor = self.management_principal().await?;
        let approver = EntitlementApprover {
            id: authguard_common::utils::new_id(),
            principal_id: principal.id,
            project: project.into(),
            policy_id: target.policy_id,
            role_id: target.role_id,
            resource_urn: target.resource_urn,
            granted_by: actor.id,
            created_at,
            expires_at,
        };
        if !self.repository.add_approver(&approver).await.map_err(Self::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(
            event = "authguard.audit.entitlement_approver_added",
            approver_id = %approver.id,
            principal_id = %approver.principal_id,
            project,
            actor = %approver.granted_by,
            "entitlement approver added"
        );
        Ok(approver)
    }

    /// # Errors
    /// Reports missing delegations and storage failure.
    pub async fn remove_approver(
        &self,
        principal_id: &str,
        project: &str,
        delegation_id: Option<&str>,
    ) -> Result<(), EntitlementError> {
        let actor = self.management_principal().await?;
        if !self
            .repository
            .remove_approver(principal_id, project, delegation_id, &actor.id, now())
            .await
            .map_err(Self::storage)?
        {
            return Err(EntitlementError::NotFound);
        }
        tracing::info!(
            event = "authguard.audit.entitlement_approver_removed",
            actor = %actor.id,
            principal_id,
            project,
            "entitlement approver removed"
        );
        Ok(())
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
        selector: PolicySelector<'_>,
        reason: &str,
        duration_seconds: Option<u32>,
        restriction: BindingRestriction,
    ) -> Result<EntitlementRequest, EntitlementError> {
        self.require_user(principal_id).await?;
        if selector.role_id.is_some() != selector.scope.is_empty() {
            return Err(EntitlementError::Invalid("request must select a role or a policy scope"));
        }
        if duration_seconds == Some(0) {
            return Err(EntitlementError::Invalid("request duration must be positive"));
        }
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(EntitlementError::Invalid("a reason of at most 1024 bytes is required"));
        }
        let request = EntitlementRequest {
            id: authguard_common::utils::new_id(),
            principal_id: principal_id.into(),
            project: selector.project.map(str::to_owned),
            service: selector.service.map(str::to_owned),
            role_id: selector.role_id.map(str::to_owned),
            policy_id: None,
            policy_urn: None,
            scope: selector.scope.into(),
            reason: reason.trim().into(),
            duration_seconds,
            restriction,
            status: EntitlementRequestStatus::Pending,
            reviewer_id: None,
            review_note: String::new(),
            created_at: now(),
            decided_at: None,
        };
        if !self.repository.create_request(&request).await.map_err(Self::storage)? {
            return Err(EntitlementError::Invalid(
                "policy is unavailable for this project or request duration",
            ));
        }
        tracing::info!(event="authguard.entitlement.requested",request_id=%request.id,principal_id,scope=selector.scope,"resource entitlement requested");
        self.repository
            .request(&request.id)
            .await
            .map_err(Self::storage)?
            .ok_or(EntitlementError::Unavailable)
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
        principal_id: &str,
        selector: PolicySelector<'_>,
        restriction: BindingRestriction,
        expires_at: Option<i64>,
    ) -> Result<EntitlementGrant, EntitlementError> {
        let created_at = now();
        if expires_at.is_some_and(|expires| expires <= created_at) {
            return Err(EntitlementError::Invalid("binding expiration must be in the future"));
        }
        let recipient = self
            .principals
            .get(principal_id)
            .await
            .map_err(Self::storage)?
            .filter(|principal| principal.status == PrincipalStatus::Active)
            .ok_or(EntitlementError::Forbidden)?;
        let actor = self.management_principal().await?;
        let grant = EntitlementGrant {
            id: authguard_common::utils::new_id(),
            principal_id: recipient.id,
            project: selector.project.map(str::to_owned),
            service: selector.service.map(str::to_owned),
            role_id: None,
            scope: selector.scope.into(),
            granted_by: actor.id,
            created_at,
            expires_at,
            restriction,
            revoked_by: None,
            revoked_at: None,
        };
        if !self.repository.grant(&grant).await.map_err(Self::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(event="authguard.entitlement.granted",grant_id=%grant.id,principal_id,actor=%grant.granted_by,scope=selector.scope,"resource entitlement granted");
        Ok(grant)
    }

    /// # Errors
    /// Returns a storage error rather than reusing stale resource permissions.
    pub async fn active_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<EntitlementGrant>, EntitlementError> {
        self.repository.grants(Some(principal_id)).await.map_err(Self::storage)
    }

    #[must_use]
    pub fn storage(error: anyhow::Error) -> EntitlementError {
        if error.is::<EntitlementRestrictionInvalid>() {
            return EntitlementError::Invalid(
                "binding restrictions must narrow the policy resource",
            );
        }
        if error.is::<EntitlementApprovalRequired>() {
            return EntitlementError::Forbidden;
        }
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
}

fn select_operation(
    access: Vec<(PolicyDefinition, Option<BindingRestriction>)>,
    resource: &ResourceUrn,
    method: &str,
) -> Result<Vec<(PolicyDefinition, Option<BindingRestriction>)>, EntitlementError> {
    let mut match_rank = None;
    let mut selected = Vec::new();
    for (policy, binding) in access {
        let route = policy.route().map_err(Entitlement::storage)?;
        if !route.pattern.matches(resource) {
            continue;
        }
        if let Some(expected) = &policy.method {
            if method.is_empty() {
                return Err(EntitlementError::Forbidden);
            }
            if expected != method {
                continue;
            }
        }
        let rank = route.pattern.route_rank(policy.method.is_some());
        if match_rank.is_some_and(|current| current > rank) {
            continue;
        }
        if match_rank != Some(rank) {
            match_rank = Some(rank);
            selected.clear();
        }
        selected.push((policy, binding));
    }
    Ok(selected)
}

fn evaluate_binding(
    policy: &PolicyDefinition,
    route: &UrnPattern,
    binding: &BindingRestriction,
    resource: &ResourceUrn,
    collection: bool,
    context: &EntitlementRequestContext<'_>,
) -> Result<Option<(UrnPattern, Effect)>, EntitlementError> {
    let mut effective = match binding.resource_urn.as_ref() {
        Some(urn) => {
            let restriction = urn.parse().map_err(|_| EntitlementError::Forbidden)?;
            let Some(intersection) = route.intersection(&restriction) else { return Ok(None) };
            intersection
        }
        None => route.clone(),
    };
    if collection {
        let requested =
            format!("{resource}/**").parse().map_err(|_| EntitlementError::Forbidden)?;
        let Some(intersection) = effective.intersection(&requested) else { return Ok(None) };
        effective = intersection;
    }
    let row = collection
        && effective.path.get(resource.path.len()..).is_some_and(|suffix| {
            matches!(
                suffix,
                [PathPattern::Exact(_) | PathPattern::Any]
                    | [PathPattern::Exact(_) | PathPattern::Any, PathPattern::GlobStar]
            )
        });
    if (!row && !effective.matches(resource))
        || !binding
            .conditions
            .evaluate_verified(context)
            .map_err(|_| EntitlementError::Forbidden)?
    {
        return Ok(None);
    }
    let mut matched = None;
    for statement in &policy.statements {
        if statement
            .conditions
            .evaluate_verified(context)
            .map_err(|_| EntitlementError::Forbidden)?
        {
            if statement.effect == Effect::Deny {
                return Ok(Some((effective, Effect::Deny)));
            }
            matched = Some(Effect::Allow);
        }
    }
    Ok(matched.map(|effect| (effective, effect)))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub(super) async fn management_principal(
    repository: &dyn PrincipalRepository,
) -> Result<IamPrincipalInfo, EntitlementError> {
    let key = ExternalIdentityKey {
        provider: "authguard:management".into(),
        issuer: "urn:authguard:local".into(),
        subject: "management-api".into(),
    };
    if let Some(principal) =
        repository.find_by_identity(&key).await.map_err(Entitlement::storage)?
    {
        return require_management_principal(principal);
    }
    let principal = IamPrincipalInfo {
        id: authguard_common::utils::new_id(),
        kind: PrincipalKind::Workload,
        display_name: "AuthGuard management API".into(),
        status: PrincipalStatus::Active,
        authorization_state: std::collections::BTreeMap::new(),
    };
    let link = IamPrincipalIdentityInfo {
        principal_id: principal.id.clone(),
        provider: key.provider.clone(),
        issuer: key.issuer.clone(),
        subject: key.subject.clone(),
        claims: serde_json::json!({}),
    };
    match repository.upsert_with_identity(&principal, &link).await {
        Ok(principal) => require_management_principal(principal),
        Err(error) if error.is::<PrincipalIdentityConflict>() => {
            let winner = repository
                .find_by_identity(&key)
                .await
                .map_err(Entitlement::storage)?
                .ok_or(EntitlementError::Unavailable)?;
            require_management_principal(winner)
        }
        Err(error) => Err(Entitlement::storage(error)),
    }
}

fn require_management_principal(
    principal: IamPrincipalInfo,
) -> Result<IamPrincipalInfo, EntitlementError> {
    if principal.kind != PrincipalKind::Workload || principal.status != PrincipalStatus::Active {
        return Err(EntitlementError::Forbidden);
    }
    Ok(principal)
}
