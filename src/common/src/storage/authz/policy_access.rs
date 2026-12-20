//! Persistent resource definitions, requests and independently revocable grants.

use crate::model::policy::{BindingManifest, PolicyManifest, PolicyRequestConfig};
use async_trait::async_trait;

use crate::model::{
    BindingRestriction, GrantedPolicy, PolicyApprover, PolicyBinding, PolicyBindingRequest,
    PolicyBindingRequestStatus, PolicyConditions,
};

#[derive(Debug, thiserror::Error)]
#[error("policy_access state changed or the resource is unavailable")]
pub struct PolicyConflict;

#[derive(Debug, thiserror::Error)]
#[error("active approval delegation is required")]
pub struct PolicyApprovalRequired;

#[derive(Debug, thiserror::Error)]
#[error("binding restrictions must narrow the policy resource")]
pub struct PolicyRestrictionInvalid;

pub(super) fn operation_error(error: sqlx::Error) -> anyhow::Error {
    if error.as_database_error().is_some_and(sqlx::error::DatabaseError::is_unique_violation) {
        PolicyConflict.into()
    } else {
        error.into()
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredPolicy {
    pub urn: String,
    pub method: Option<String>,
    pub version: i32,
    pub description: String,
    pub status: String,
    #[sqlx(json)]
    pub statements: Vec<crate::model::policy::PolicyStatement>,
    #[sqlx(json, rename = "policy_conditions")]
    pub conditions: PolicyConditions,
    pub resource_filter: serde_json::Value,
}

pub(super) const APPROVED_BINDING: &str = "(g.request_id IS NULL OR EXISTS (
          SELECT 1 FROM iam_authz_binding_request r
          WHERE r.id = g.request_id AND r.status = 'APPROVED'
            AND r.decided_at = g.granted_at AND g.valid_from = g.granted_at
            AND r.policy_id IS NOT DISTINCT FROM g.policy_id AND r.role_id IS NOT DISTINCT FROM g.role_id
            AND r.resource_urn IS NOT DISTINCT FROM g.resource_urn AND r.conditions = g.conditions
            AND ((r.duration_seconds IS NULL AND g.expires_at IS NULL)
              OR (r.duration_seconds IS NOT NULL AND g.expires_at IS NOT NULL
                  AND g.expires_at = g.granted_at + r.duration_seconds * 1000))
      ))";

#[derive(sqlx::FromRow)]
pub(super) struct StoredPolicyVersion {
    pub urn: String,
    pub scope: String,
    pub method: Option<String>,
    pub status: String,
    pub version: i32,
    pub description: String,
    #[sqlx(json)]
    pub statements: Vec<crate::model::policy::PolicyStatement>,
    #[sqlx(json, rename = "policy_conditions")]
    pub conditions: PolicyConditions,
    pub resource_filter: serde_json::Value,
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredPolicyAccess {
    #[sqlx(flatten)]
    pub policy: StoredPolicyVersion,
    pub resource_urn: Option<String>,
    #[sqlx(json(nullable))]
    pub conditions: Option<PolicyConditions>,
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredPublishedPolicy {
    pub id: uuid::Uuid,
    #[sqlx(flatten)]
    pub definition: StoredPolicyVersion,
}

impl TryFrom<StoredPolicyVersion> for crate::model::policy::PolicyDefinition {
    type Error = anyhow::Error;

    fn try_from(row: StoredPolicyVersion) -> Result<Self, Self::Error> {
        let resource_filter =
            if row.resource_filter.as_object().is_some_and(serde_json::Map::is_empty) {
                None
            } else {
                Some(serde_json::from_value(row.resource_filter)?)
            };
        Ok(Self {
            urn: row.urn,
            scope: row.scope,
            method: row.method,
            active: row.status == "ACTIVE",
            version: u32::try_from(row.version)?,
            description: row.description,
            statements: row.statements,
            conditions: row.conditions,
            resource_filter,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum CatalogSource {
    System,
    Business,
}

macro_rules! reconcile_catalog {
    ($tx:expr, $manifest:expr, $source:expr) => {{
        let manifest = $manifest;
        manifest.validate()?;
        let system = matches!($source, CatalogSource::System);
        if system {
            manifest.validate_system()?;
            let active_system_scopes: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT p.scope FROM iam_authz_policy p
                 WHERE p.service = 'authguard' AND p.status = 'ACTIVE'",
            )
            .fetch_all(&mut *$tx)
            .await?;
            anyhow::ensure!(
                active_system_scopes.iter().all(|scope| manifest.policies.iter().any(|p| &p.scope == scope)),
                "system manifest removed an active scope"
            );
        }
        let mut definitions: Vec<_> = manifest.policies.iter().collect();
        definitions.sort_by_key(|policy| policy.version);
        for policy in definitions {
            let route = policy.route()?;
            anyhow::ensure!(system || route.service != "authguard", "the AuthGuard service is reserved");
            let now = chrono::Utc::now().timestamp_millis();
            let version = i32::try_from(policy.version)?;
            let previous = sqlx::query_as::<_, StoredPolicy>(
                "SELECT urn, method, version, description, status, statements, conditions AS policy_conditions, resource_filter
                 FROM iam_authz_policy WHERE service = $1 AND scope = $2
                 ORDER BY CASE WHEN version = $3 THEN 0 ELSE 1 END, version DESC LIMIT 1",
            )
            .bind(route.service)
            .bind(&policy.scope)
            .bind(version)
            .fetch_optional(&mut *$tx)
            .await?;
            let latest: Option<i32> = sqlx::query_scalar(
                "SELECT MAX(version) FROM iam_authz_policy WHERE service = $1 AND scope = $2",
            )
            .bind(route.service)
            .bind(&policy.scope)
            .fetch_one(&mut *$tx)
            .await?;
            let mapping = policy.resource_filter.as_ref().map(serde_json::to_value).transpose()?
                .unwrap_or_else(|| serde_json::json!({}));
            let status = if policy.active { "ACTIVE" } else { "DISABLED" };
            if let Some(previous) = previous {
                anyhow::ensure!(
                    previous.urn == policy.urn && previous.method == policy.method,
                    "scope {} changes its route",
                    policy.scope
                );
                anyhow::ensure!(
                    latest.is_none_or(|latest| latest <= version) ||
                        (!system && previous.version == version),
                    "stale version of scope {}", policy.scope
                );
                if previous.version == version {
                    anyhow::ensure!(
                        previous.description == policy.description
                            && previous.statements == policy.statements
                            && previous.conditions == policy.conditions
                            && previous.resource_filter == mapping,
                        "scope {} has different content at version {version}",
                        policy.scope
                    );
                    if previous.status != status {
                        anyhow::ensure!(!policy.active, "a disabled revision cannot be reactivated");
                        sqlx::query(
                            "UPDATE iam_authz_policy SET status = $1, updated_at = $2
                             WHERE service = $3 AND scope = $4 AND version = $5",
                        )
                        .bind(status).bind(now).bind(route.service)
                        .bind(&policy.scope).bind(version).execute(&mut *$tx).await?;
                    }
                    continue;
                }
            }
            sqlx::query(
                "INSERT INTO iam_authz_policy
                 (id, service, scope, urn, method, version, description, status,
                  statements, conditions, resource_filter, created_at, updated_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
            )
            .bind(crate::utils::new_uuid()).bind(route.service).bind(&policy.scope)
            .bind(&policy.urn).bind(&policy.method).bind(version).bind(&policy.description).bind(status)
            .bind(serde_json::to_value(&policy.statements)?)
            .bind(serde_json::to_value(&policy.conditions)?).bind(mapping).bind(now)
            .execute(&mut *$tx).await?;
        }
        let stored = sqlx::query_as::<_, StoredPolicyVersion>(
            "SELECT urn, scope, method, status, version, description, statements, conditions AS policy_conditions, resource_filter
             FROM iam_authz_policy",
        )
        .fetch_all(&mut *$tx).await?;
        PolicyManifest {
            policies: stored.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
        }.validate_catalog()?;
    }};
}

pub(super) use reconcile_catalog;

macro_rules! import_binding_records {
    ($tx:expr, $service:expr, $manifest:expr, $actor:expr) => {{
        let actor = crate::utils::parse_id($actor)?;
        let now = chrono::Utc::now().timestamp_millis();
        for binding in &$manifest.bindings {
            binding.conditions.validate()?;
            let policy: uuid::Uuid = sqlx::query_scalar(
                "SELECT id FROM iam_authz_policy WHERE service = $1 AND scope = $2
                 AND status = 'ACTIVE' AND version = (
                    SELECT MAX(version) FROM iam_authz_policy WHERE service = $1 AND scope = $2
                 )",
            )
            .bind($service)
            .bind(&binding.policy)
            .fetch_optional(&mut *$tx)
            .await?
            .ok_or_else(|| anyhow::anyhow!("unknown or disabled policy {}", binding.policy))?;
            for member in &binding.members {
                let (kind, name) = member
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("invalid binding member"))?;
                let candidates: Vec<uuid::Uuid> = if kind == "group" {
                    sqlx::query_scalar(
                        "SELECT p.id FROM iam_group g JOIN iam_principal p ON p.id = g.id
                         WHERE g.name = $1 AND p.kind = 'GROUP' AND p.status = 'ACTIVE'",
                    )
                    .bind(name)
                    .fetch_all(&mut *$tx)
                    .await?
                } else {
                    let (provider, principal_kind) = match kind {
                        "account" => ("workload", "WORKLOAD"),
                        "user" => ("standalone", "USER"),
                        _ => anyhow::bail!("unsupported binding member type"),
                    };
                    sqlx::query_scalar(
                        "SELECT DISTINCT p.id FROM iam_authn_principal_link i
                         JOIN iam_principal p ON p.id = i.principal_id
                         WHERE i.subject = $1 AND i.provider = $2
                           AND p.kind = $3 AND p.status = 'ACTIVE'",
                    )
                    .bind(name)
                    .bind(provider)
                    .bind(principal_kind)
                    .fetch_all(&mut *$tx)
                    .await?
                };
                let [principal] = candidates.as_slice() else {
                    anyhow::bail!(
                        "binding member must resolve to exactly one active principal: {member}"
                    );
                };
                sqlx::query(
                    "INSERT INTO iam_authz_binding
                       (id, principal_id, policy_id, conditions, granted_by, granted_at, valid_from)
                     SELECT $1, $2, $3, $4, $5, $6, $6
                     WHERE NOT EXISTS (
                       SELECT 1 FROM iam_authz_binding
                       WHERE principal_id = $2 AND policy_id = $3 AND conditions = $4
                         AND resource_urn IS NULL AND expires_at IS NULL AND revoked_at IS NULL
                     ) ON CONFLICT DO NOTHING",
                )
                .bind(crate::utils::new_uuid())
                .bind(principal)
                .bind(policy)
                .bind(serde_json::to_value(&binding.conditions)?)
                .bind(actor)
                .bind(now)
                .execute(&mut *$tx)
                .await?;
            }
        }
    }};
}

pub(super) use import_binding_records;

#[async_trait]
pub trait PolicyAccessRepository: Send + Sync {
    async fn reconcile_system(&self, manifest: &PolicyManifest) -> anyhow::Result<()>;
    async fn import_business(&self, manifest: &PolicyManifest) -> anyhow::Result<()>;
    async fn import_bindings(
        &self,
        service: &str,
        manifest: &BindingManifest,
        granted_by: &str,
    ) -> anyhow::Result<()>;
    async fn policies(
        &self,
        service: Option<&str>,
    ) -> anyhow::Result<Vec<crate::model::policy::PolicyDefinition>>;
    async fn requestable_roles(&self) -> anyhow::Result<Vec<crate::model::role::PublishedRole>>;
    async fn policy_access(
        &self,
        service: &str,
        principal_ids: &[String],
        now: i64,
    ) -> anyhow::Result<Vec<(crate::model::policy::PolicyDefinition, Option<BindingRestriction>)>>;
    async fn access_for_principal(&self, principal_id: &str) -> anyhow::Result<Vec<GrantedPolicy>>;
    async fn request(&self, id: &str) -> anyhow::Result<Option<PolicyBindingRequest>>;
    async fn requests(
        &self,
        principal_id: Option<&str>,
        reviewer_id: Option<&str>,
        pending_only: bool,
        before_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<PolicyBindingRequest>>;
    async fn create_request(
        &self,
        request: &PolicyBindingRequest,
        rules: &PolicyRequestConfig,
    ) -> anyhow::Result<bool>;
    async fn decide(
        &self,
        id: &str,
        reviewer_id: &str,
        status: PolicyBindingRequestStatus,
        note: &str,
        now: i64,
        rules: &PolicyRequestConfig,
    ) -> anyhow::Result<Option<PolicyBindingRequest>>;
    async fn cancel(&self, id: &str, principal_id: &str, now: i64) -> anyhow::Result<bool>;
    async fn grants(&self, principal_id: Option<&str>) -> anyhow::Result<Vec<PolicyBinding>>;
    async fn grant(&self, grant: &PolicyBinding) -> anyhow::Result<bool>;
    async fn revoke(&self, id: &str, actor_id: &str, now: i64) -> anyhow::Result<bool>;
    async fn approvers(&self, principal_id: Option<&str>) -> anyhow::Result<Vec<PolicyApprover>>;
    async fn is_approver(&self, principal_id: &str) -> anyhow::Result<bool>;
    async fn add_approver(&self, approver: &PolicyApprover) -> anyhow::Result<bool>;
    async fn remove_approver(
        &self,
        principal_id: &str,
        delegation_id: Option<&str>,
        revoked_by: &str,
        now: i64,
    ) -> anyhow::Result<bool>;
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredRequest {
    pub(super) policy_id: Option<uuid::Uuid>,
    pub(super) role_id: Option<uuid::Uuid>,
    id: uuid::Uuid,
    principal_id: uuid::Uuid,
    service: Option<String>,
    policy_urn: Option<String>,
    scope: String,
    reason: String,
    duration_seconds: Option<i64>,
    resource_urn: Option<String>,
    #[sqlx(json)]
    conditions: PolicyConditions,
    #[sqlx(try_from = "String")]
    status: PolicyBindingRequestStatus,
    reviewer_id: Option<uuid::Uuid>,
    review_note: String,
    created_at: i64,
    decided_at: Option<i64>,
}

impl TryFrom<StoredRequest> for PolicyBindingRequest {
    type Error = anyhow::Error;

    fn try_from(value: StoredRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            service: value.service,
            role_id: value.role_id.map(|id| id.to_string()),
            policy_id: value.policy_id.map(|id| id.to_string()),
            policy_urn: value.policy_urn,
            scope: value.scope,
            reason: value.reason,
            duration_seconds: value.duration_seconds.map(u32::try_from).transpose()?,
            restriction: BindingRestriction {
                resource_urn: value.resource_urn,
                conditions: value.conditions,
            },
            status: value.status,
            reviewer_id: value.reviewer_id.map(|id| id.to_string()),
            review_note: value.review_note,
            created_at: value.created_at,
            decided_at: value.decided_at,
        })
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredGrant {
    id: uuid::Uuid,
    principal_id: uuid::Uuid,
    service: Option<String>,
    role_id: Option<uuid::Uuid>,
    scope: String,
    granted_by: uuid::Uuid,
    created_at: i64,
    expires_at: Option<i64>,
    resource_urn: Option<String>,
    #[sqlx(json)]
    conditions: PolicyConditions,
    revoked_by: Option<uuid::Uuid>,
    revoked_at: Option<i64>,
}

impl From<StoredGrant> for PolicyBinding {
    fn from(value: StoredGrant) -> Self {
        Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            service: value.service,
            role_id: value.role_id.map(|id| id.to_string()),
            scope: value.scope,
            granted_by: value.granted_by.to_string(),
            created_at: value.created_at,
            expires_at: value.expires_at,
            restriction: BindingRestriction {
                resource_urn: value.resource_urn,
                conditions: value.conditions,
            },
            revoked_by: value.revoked_by.map(|id| id.to_string()),
            revoked_at: value.revoked_at,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredApprover {
    id: uuid::Uuid,
    principal_id: uuid::Uuid,
    policy_id: Option<uuid::Uuid>,
    role_id: Option<uuid::Uuid>,
    resource_urn: Option<String>,
    granted_by: uuid::Uuid,
    created_at: i64,
    expires_at: Option<i64>,
}

impl From<StoredApprover> for PolicyApprover {
    fn from(value: StoredApprover) -> Self {
        Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            policy_id: value.policy_id.map(|id| id.to_string()),
            role_id: value.role_id.map(|id| id.to_string()),
            resource_urn: value.resource_urn,
            granted_by: value.granted_by.to_string(),
            created_at: value.created_at,
            expires_at: value.expires_at,
        }
    }
}
