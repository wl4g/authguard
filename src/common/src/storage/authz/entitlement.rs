//! Persistent resource definitions, requests and independently revocable grants.

use crate::model::policy::{
    PolicyManifest, PolicyRequestConfig, ProjectBoundary, ProjectDefinition,
};
use async_trait::async_trait;

use crate::model::{
    BindingRestriction, EntitlementAccess, EntitlementApprover, EntitlementConditions,
    EntitlementGrant, EntitlementRequest, EntitlementRequestStatus,
};

#[derive(Debug, thiserror::Error)]
#[error("entitlement state changed or the resource is unavailable")]
pub struct EntitlementConflict;

#[derive(Debug, thiserror::Error)]
#[error("active project approval delegation is required")]
pub struct EntitlementApprovalRequired;

#[derive(Debug, thiserror::Error)]
#[error("binding restrictions must narrow the policy resource")]
pub struct EntitlementRestrictionInvalid;

pub(super) fn operation_error(error: sqlx::Error) -> anyhow::Error {
    if error.as_database_error().is_some_and(sqlx::error::DatabaseError::is_unique_violation) {
        EntitlementConflict.into()
    } else {
        error.into()
    }
}

pub(super) fn policy_targets_project(urn: &str, project: &str) -> bool {
    urn.split(':').nth(5) == Some(project)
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
    pub resource_mapping: serde_json::Value,
}

// The latest active revision is selectable only when the requested scope has one owner.
#[derive(serde::Deserialize)]
pub(super) struct ProjectRequestGovernance {
    #[serde(default)]
    pub request_config: PolicyRequestConfig,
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
    pub resource_mapping: serde_json::Value,
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredPolicyAccess {
    #[sqlx(flatten)]
    pub policy: StoredPolicyVersion,
    pub resource_urn: Option<String>,
    #[sqlx(json(nullable))]
    pub conditions: Option<EntitlementConditions>,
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
        let resource_mapping =
            if row.resource_mapping.as_object().is_some_and(serde_json::Map::is_empty) {
                None
            } else {
                Some(serde_json::from_value(row.resource_mapping)?)
            };
        Ok(Self {
            urn: row.urn,
            scope: row.scope,
            method: row.method,
            active: row.status == "ACTIVE",
            version: u32::try_from(row.version)?,
            description: row.description,
            statements: row.statements,
            resource_mapping,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum CatalogSource {
    System,
    Business,
}

#[derive(serde::Deserialize)]
pub(super) struct ProjectBoundaryRegistry {
    pub policy_boundaries: Vec<ProjectBoundary>,
}

macro_rules! reconcile_catalog {
    ($tx:expr, $manifest:expr, $source:expr) => {{
        let manifest = $manifest;
        manifest.validate()?;
        let system = matches!($source, CatalogSource::System);
        if system {
            manifest.validate_system()?;
            let active_system_scopes: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT p.scope FROM iam_authz_policy p JOIN iam_project j ON j.id = p.project_id
                 WHERE p.service = 'authguard' AND j.name = 'system' AND p.status = 'ACTIVE'",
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
            if system {
                sqlx::query(
                    "INSERT INTO iam_project (id, name, display_name, created_at, updated_at)
                     VALUES ($1, $2, $2, $3, $3) ON CONFLICT (name) DO NOTHING",
                )
                .bind(crate::utils::new_uuid())
                .bind(route.project)
                .bind(now)
                .execute(&mut *$tx)
                .await?;
            }
            let (project, attributes): (uuid::Uuid, serde_json::Value) = sqlx::query_as(
                "SELECT id, attributes FROM iam_project WHERE name = $1 AND status = 'ACTIVE'",
            )
            .bind(route.project)
            .fetch_optional(&mut *$tx)
            .await?
            .ok_or_else(|| anyhow::anyhow!("unknown or disabled project {}", route.project))?;
            if !system {
                let registry: ProjectBoundaryRegistry = serde_json::from_value(attributes)
                    .map_err(|_| anyhow::anyhow!("project {} has no registered service boundaries", route.project))?;
                anyhow::ensure!(
                    registry.policy_boundaries.iter().any(|boundary| boundary.covers(&route)),
                    "policy scope {} is outside the project's registered service boundaries",
                    policy.scope
                );
            }
            let version = i32::try_from(policy.version)?;
            let previous = sqlx::query_as::<_, StoredPolicy>(
                "SELECT urn, method, version, description, status, statements, resource_mapping
                 FROM iam_authz_policy WHERE project_id = $1 AND service = $2 AND scope = $3
                 ORDER BY CASE WHEN version = $4 THEN 0 ELSE 1 END, version DESC LIMIT 1",
            )
            .bind(project)
            .bind(route.service)
            .bind(&policy.scope)
            .bind(version)
            .fetch_optional(&mut *$tx)
            .await?;
            let latest: Option<i32> = sqlx::query_scalar(
                "SELECT MAX(version) FROM iam_authz_policy WHERE project_id = $1 AND service = $2 AND scope = $3",
            )
            .bind(project)
            .bind(route.service)
            .bind(&policy.scope)
            .fetch_one(&mut *$tx)
            .await?;
            let mapping = policy.resource_mapping.as_ref().map(serde_json::to_value).transpose()?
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
                            && previous.resource_mapping == mapping,
                        "scope {} has different content at version {version}",
                        policy.scope
                    );
                    if previous.status != status {
                        anyhow::ensure!(!policy.active, "a disabled revision cannot be reactivated");
                        sqlx::query(
                            "UPDATE iam_authz_policy SET status = $1, updated_at = $2
                             WHERE project_id = $3 AND service = $4 AND scope = $5 AND version = $6",
                        )
                        .bind(status).bind(now).bind(project).bind(route.service)
                        .bind(&policy.scope).bind(version).execute(&mut *$tx).await?;
                    }
                    continue;
                }
            }
            sqlx::query(
                "INSERT INTO iam_authz_policy
                 (id, project_id, service, scope, urn, method, version, description, status,
                  statements, resource_mapping, created_at, updated_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
            )
            .bind(crate::utils::new_uuid()).bind(project).bind(route.service).bind(&policy.scope)
            .bind(&policy.urn).bind(&policy.method).bind(version).bind(&policy.description).bind(status)
            .bind(serde_json::to_value(&policy.statements)?).bind(mapping).bind(now)
            .execute(&mut *$tx).await?;
        }
        let stored = sqlx::query_as::<_, StoredPolicyVersion>(
            "SELECT urn, scope, method, status, version, description, statements, resource_mapping
             FROM iam_authz_policy",
        )
        .fetch_all(&mut *$tx).await?;
        PolicyManifest {
            policies: stored.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
        }.validate_catalog()?;
    }};
}

macro_rules! register_project {
    ($tx:expr, $key:expr, $definition:expr) => {{
        let definition = $definition;
        definition.validate($key)?;
        let now = chrono::Utc::now().timestamp_millis();
        let mut boundaries = definition.boundaries.clone();
        for boundary in &mut boundaries {
            boundary.hosts.sort();
        }
        boundaries.sort();
        let hosts: std::collections::BTreeSet<_> = boundaries.iter()
            .flat_map(|boundary| &boundary.hosts).collect();
        if !hosts.is_empty() {
            let existing: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT attributes FROM iam_project WHERE name <> $1 AND name <> 'system'",
            )
            .bind($key)
            .fetch_all(&mut *$tx)
            .await?;
            for attributes in existing {
                let registry: ProjectBoundaryRegistry = serde_json::from_value(attributes)?;
                anyhow::ensure!(
                    registry.policy_boundaries.iter().flat_map(|boundary| &boundary.hosts)
                        .all(|host| !hosts.contains(host)),
                    "project host belongs to an existing project"
                );
            }
        }
        let attributes = serde_json::json!({
            "policy_boundaries": boundaries,
            "request_config": definition.request_config,
        });
        let stored: Option<serde_json::Value> = sqlx::query_scalar(
            "INSERT INTO iam_project (id, name, display_name, attributes, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $5)
             ON CONFLICT (name) DO UPDATE SET display_name = EXCLUDED.display_name,
                attributes = EXCLUDED.attributes, updated_at = EXCLUDED.updated_at
             WHERE iam_project.status = 'ACTIVE'
                AND (iam_project.attributes -> 'policy_boundaries') = (EXCLUDED.attributes -> 'policy_boundaries')
             RETURNING attributes",
        )
        .bind(crate::utils::new_uuid())
        .bind($key)
        .bind(&definition.display_name)
        .bind(attributes)
        .bind(now)
        .fetch_optional(&mut *$tx)
        .await?;
        anyhow::ensure!(stored.is_some(), "existing project boundaries are immutable");
        Ok::<(), anyhow::Error>(())
    }};
}

pub(super) use reconcile_catalog;
pub(super) use register_project;

#[async_trait]
pub trait EntitlementRepository: Send + Sync {
    async fn reconcile_system(&self, manifest: &PolicyManifest) -> anyhow::Result<()>;
    async fn import_business(&self, manifest: &PolicyManifest) -> anyhow::Result<()>;
    async fn register_business_project(
        &self,
        key: &str,
        project: &ProjectDefinition,
    ) -> anyhow::Result<()>;
    async fn policies(
        &self,
        service: Option<&str>,
    ) -> anyhow::Result<Vec<crate::model::policy::PolicyDefinition>>;
    async fn project_requests(
        &self,
    ) -> anyhow::Result<std::collections::BTreeMap<String, PolicyRequestConfig>>;
    async fn requestable_roles(&self) -> anyhow::Result<Vec<crate::model::role::PublishedRole>>;
    async fn project_boundary(
        &self,
        host: &str,
    ) -> anyhow::Result<Option<(String, ProjectBoundary)>>;
    async fn policy_access(
        &self,
        service: &str,
        project: &str,
        principal_ids: &[String],
        now: i64,
    ) -> anyhow::Result<Vec<(crate::model::policy::PolicyDefinition, Option<BindingRestriction>)>>;
    async fn access_for_principal(
        &self,
        principal_id: &str,
    ) -> anyhow::Result<Vec<EntitlementAccess>>;
    async fn request(&self, id: &str) -> anyhow::Result<Option<EntitlementRequest>>;
    async fn requests(
        &self,
        principal_id: Option<&str>,
        reviewer_id: Option<&str>,
        pending_only: bool,
        before_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<EntitlementRequest>>;
    async fn create_request(&self, request: &EntitlementRequest) -> anyhow::Result<bool>;
    async fn decide(
        &self,
        id: &str,
        reviewer_id: &str,
        status: EntitlementRequestStatus,
        note: &str,
        now: i64,
    ) -> anyhow::Result<Option<EntitlementRequest>>;
    async fn cancel(&self, id: &str, principal_id: &str, now: i64) -> anyhow::Result<bool>;
    async fn grants(&self, principal_id: Option<&str>) -> anyhow::Result<Vec<EntitlementGrant>>;
    async fn grant(&self, grant: &EntitlementGrant) -> anyhow::Result<bool>;
    async fn revoke(&self, id: &str, actor_id: &str, now: i64) -> anyhow::Result<bool>;
    async fn approvers(
        &self,
        principal_id: Option<&str>,
    ) -> anyhow::Result<Vec<EntitlementApprover>>;
    async fn is_approver(&self, principal_id: &str) -> anyhow::Result<bool>;
    async fn add_approver(&self, approver: &EntitlementApprover) -> anyhow::Result<bool>;
    async fn remove_approver(
        &self,
        principal_id: &str,
        project: &str,
        delegation_id: Option<&str>,
        revoked_by: &str,
        now: i64,
    ) -> anyhow::Result<bool>;
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredRequest {
    pub(super) policy_id: Option<uuid::Uuid>,
    pub(super) role_id: Option<uuid::Uuid>,
    pub(super) project_id: uuid::Uuid,
    id: uuid::Uuid,
    principal_id: uuid::Uuid,
    project: String,
    service: Option<String>,
    policy_urn: Option<String>,
    scope: String,
    reason: String,
    duration_seconds: Option<i64>,
    resource_urn: Option<String>,
    #[sqlx(json)]
    conditions: EntitlementConditions,
    #[sqlx(try_from = "String")]
    status: EntitlementRequestStatus,
    reviewer_id: Option<uuid::Uuid>,
    review_note: String,
    created_at: i64,
    decided_at: Option<i64>,
}

impl TryFrom<StoredRequest> for EntitlementRequest {
    type Error = anyhow::Error;

    fn try_from(value: StoredRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            project: Some(value.project),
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
    project: String,
    service: Option<String>,
    role_id: Option<uuid::Uuid>,
    scope: String,
    granted_by: uuid::Uuid,
    created_at: i64,
    expires_at: Option<i64>,
    resource_urn: Option<String>,
    #[sqlx(json)]
    conditions: EntitlementConditions,
    revoked_by: Option<uuid::Uuid>,
    revoked_at: Option<i64>,
}

impl From<StoredGrant> for EntitlementGrant {
    fn from(value: StoredGrant) -> Self {
        Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            project: Some(value.project),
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
    project: String,
    policy_id: Option<uuid::Uuid>,
    role_id: Option<uuid::Uuid>,
    resource_urn: Option<String>,
    granted_by: uuid::Uuid,
    created_at: i64,
    expires_at: Option<i64>,
}

impl From<StoredApprover> for EntitlementApprover {
    fn from(value: StoredApprover) -> Self {
        Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            project: value.project,
            policy_id: value.policy_id.map(|id| id.to_string()),
            role_id: value.role_id.map(|id| id.to_string()),
            resource_urn: value.resource_urn,
            granted_by: value.granted_by.to_string(),
            created_at: value.created_at,
            expires_at: value.expires_at,
        }
    }
}
