//! Immutable role publication shared by both SQL repositories.

use crate::model::policy::PolicyRequestConfig;
use crate::model::role::{PublishedRole, PublishedRoleBinding, RoleDefinition, RoleGrantInput};
use crate::model::{BindingRestriction, EntitlementConditions};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub(super) struct StoredRoleVersion {
    pub id: Uuid,
    pub project: Option<String>,
    pub name: String,
    pub version: i32,
    pub status: String,
    pub description: String,
    #[sqlx(json)]
    pub request_config: PolicyRequestConfig,
}

impl StoredRoleVersion {
    pub(super) fn into_role(self, policy_ids: Vec<Uuid>) -> anyhow::Result<PublishedRole> {
        Ok(PublishedRole {
            id: self.id.to_string(),
            definition: RoleDefinition {
                project: self.project,
                name: self.name,
                version: u32::try_from(self.version)?,
                active: self.status == "ACTIVE",
                description: self.description,
                policy_ids: policy_ids.into_iter().map(|id| id.to_string()).collect(),
                request_config: self.request_config,
            },
        })
    }
}

pub(super) const ROLE_POLICIES: &str = "SELECT policy_id FROM iam_authz_role_policy
     WHERE role_id = $1 ORDER BY policy_id";

#[derive(sqlx::FromRow)]
pub(super) struct StoredRoleBinding {
    id: Uuid,
    principal_id: Uuid,
    project: String,
    role_id: Uuid,
    resource_urn: Option<String>,
    #[sqlx(json)]
    conditions: EntitlementConditions,
    valid_from: i64,
    expires_at: Option<i64>,
    granted_by: Uuid,
    granted_at: i64,
}

impl From<StoredRoleBinding> for PublishedRoleBinding {
    fn from(row: StoredRoleBinding) -> Self {
        Self {
            id: row.id.to_string(),
            grant: RoleGrantInput {
                principal_id: row.principal_id.to_string(),
                project: row.project,
                role_id: row.role_id.to_string(),
                resource_urn: row.resource_urn,
                conditions: row.conditions,
                valid_from: Some(row.valid_from),
                expires_at: row.expires_at,
            },
            granted_by: row.granted_by.to_string(),
            granted_at: row.granted_at,
        }
    }
}

pub(super) const ROLE_BINDINGS: &str = "SELECT g.id, g.principal_id, j.name AS project, g.role_id,
    g.resource_urn, g.conditions, g.valid_from, g.expires_at, g.granted_by, g.granted_at
    FROM iam_authz_binding g JOIN iam_project j ON j.id = g.project_id
    WHERE g.role_id IS NOT NULL AND g.revoked_at IS NULL ORDER BY g.id";

pub(super) fn binding_restriction(input: &RoleGrantInput) -> BindingRestriction {
    BindingRestriction {
        resource_urn: input.resource_urn.clone(),
        conditions: input.conditions.clone(),
    }
}

macro_rules! publish_role_version {
    ($tx:expr, $role:expr) => {{
        let definition = $role;
        anyhow::ensure!(
            !definition.name.is_empty()
                && definition.name.trim() == definition.name
                && definition.name.len() <= 128,
            "role name must contain up to 128 canonical bytes"
        );
        let version = i32::try_from(definition.version)?;
        anyhow::ensure!(version > 0, "role version must be positive");
        anyhow::ensure!(
            definition.request_config.max_duration_seconds != Some(0),
            "maximum role request duration must be positive"
        );
        anyhow::ensure!((1..=512).contains(&definition.policy_ids.len()), "role requires policy versions");
        let mut policy_ids: Vec<_> = definition.policy_ids.iter()
            .map(|id| crate::utils::parse_id(id)).collect::<Result<_, _>>()?;
        policy_ids.sort_unstable();
        anyhow::ensure!(!policy_ids.windows(2).any(|ids| ids[0] == ids[1]), "duplicate role policy");

        let project_id: Option<Uuid> = match definition.project.as_deref() {
            Some(project) => Some(sqlx::query_scalar(
                "SELECT id FROM iam_project WHERE name = $1 AND status = 'ACTIVE' AND name <> 'system'",
            ).bind(project).fetch_optional(&mut *$tx).await?
                .ok_or_else(|| anyhow::anyhow!("unknown or disabled role project"))?),
            None => None,
        };
        let current = sqlx::query_as::<_, StoredRoleVersion>(
            "SELECT r.id, j.name AS project, r.name, r.version, r.status, r.description, r.request_config
             FROM iam_authz_role r LEFT JOIN iam_project j ON j.id = r.project_id
             WHERE r.name = $1 AND r.project_id IS NOT DISTINCT FROM $2 AND r.version = $3
",
        )
        .bind(&definition.name).bind(project_id).bind(version).fetch_optional(&mut *$tx).await?;
        let now = chrono::Utc::now().timestamp_millis();
        let role_id = if let Some(row) = current {
            let saved: Vec<Uuid> = sqlx::query_scalar(ROLE_POLICIES).bind(row.id)
                .fetch_all(&mut *$tx).await?;
            anyhow::ensure!(
                policy_ids == saved && definition.description == row.description
                    && definition.request_config == row.request_config,
                "role content is immutable at the same version"
            );
            anyhow::ensure!(
                !definition.active || row.status == "ACTIVE",
                "a disabled role cannot be reactivated"
            );
            if !definition.active && row.status == "ACTIVE" {
                sqlx::query("UPDATE iam_authz_role SET status = 'DISABLED', updated_at = $2 WHERE id = $1")
                    .bind(row.id).bind(now).execute(&mut *$tx).await?;
            }
            row.id
        } else {
            let latest: Option<i32> = sqlx::query_scalar(
                "SELECT MAX(version) FROM iam_authz_role WHERE name = $1 AND project_id IS NOT DISTINCT FROM $2",
            )
            .bind(&definition.name).bind(project_id).fetch_one(&mut *$tx).await?;
            anyhow::ensure!(latest.is_none_or(|last| last < version), "stale role version");
            let id = crate::utils::new_uuid();
            sqlx::query(
                "INSERT INTO iam_authz_role (id, project_id, name, version, description, status, request_config, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
            )
            .bind(id).bind(project_id).bind(&definition.name).bind(version).bind(&definition.description)
            .bind(if definition.active { "ACTIVE" } else { "DISABLED" })
            .bind(serde_json::to_value(&definition.request_config)?).bind(now)
            .execute(&mut *$tx).await?;
            for policy_id in &policy_ids {
                let inserted = sqlx::query(
                    "INSERT INTO iam_authz_role_policy (role_id, policy_id)
                     SELECT $1, id FROM iam_authz_policy
                     WHERE id = $2 AND status = 'ACTIVE' AND service <> 'authguard'
                       AND (project_id IS NULL OR project_id = $3)",
                )
                .bind(id).bind(policy_id).bind(project_id).execute(&mut *$tx).await?;
                anyhow::ensure!(inserted.rows_affected() == 1, "role policy is unavailable in the role's project");
            }
            id
        };
        let mut result = definition.clone();
        result.policy_ids = policy_ids.iter().map(Uuid::to_string).collect();
        PublishedRole { id: role_id.to_string(), definition: result }
    }};
}

macro_rules! read_published_roles {
    ($tx:expr) => {{
        let rows = sqlx::query_as::<_, StoredRoleVersion>(
            "SELECT r.id, j.name AS project, r.name, r.version, r.status, r.description, r.request_config
             FROM iam_authz_role r LEFT JOIN iam_project j ON j.id = r.project_id
             ORDER BY r.name, r.version DESC, r.id",
        )
        .fetch_all(&mut *$tx).await?;
        let mut roles = Vec::with_capacity(rows.len());
        for row in rows {
            let policies = sqlx::query_scalar(ROLE_POLICIES).bind(row.id).fetch_all(&mut *$tx).await?;
            roles.push(row.into_role(policies)?);
        }
        roles
    }};
}

macro_rules! insert_role_binding {
    ($tx:expr, $binding:expr) => {{
        let binding = $binding;
        let grant = &binding.grant;
        let role_id = crate::utils::parse_id(&grant.role_id)?;
        let principal = crate::utils::parse_id(&grant.principal_id)?;
        let valid_from = grant.valid_from.unwrap_or(binding.granted_at);
        anyhow::ensure!(
            grant.expires_at.is_none_or(|deadline| deadline > valid_from && deadline > binding.granted_at),
            "role binding expiration must follow its start time"
        );
        let candidates: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT j.id, p.urn FROM iam_project j JOIN iam_authz_role r
                 ON r.id = $1 AND (r.project_id IS NULL OR r.project_id = j.id)
             JOIN iam_authz_role_policy rp ON rp.role_id = r.id
             JOIN iam_authz_policy p ON p.id = rp.policy_id
             WHERE j.name = $2 AND j.status = 'ACTIVE' AND r.status = 'ACTIVE' AND p.status = 'ACTIVE'
               AND (p.project_id IS NULL OR p.project_id = j.id)",
        )
        .bind(role_id).bind(&grant.project).fetch_all(&mut *$tx).await?;
        let restriction = binding_restriction(grant);
        let project = candidates.iter()
            .find(|(_, urn)| {
                $crate::storage::authz::entitlement::policy_targets_project(urn, &grant.project)
                    && restriction.validate(urn).is_ok()
            })
            .map(|(project, _)| project)
            .ok_or_else(|| anyhow::anyhow!("role or resource is unavailable in the binding project"))?;
        let result = sqlx::query(
            "INSERT INTO iam_authz_binding
                (id, principal_id, project_id, role_id, resource_urn, conditions,
                 granted_by, granted_at, valid_from, expires_at)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
             WHERE EXISTS (SELECT 1 FROM iam_principal WHERE id = $2 AND status = 'ACTIVE')
                AND NOT EXISTS (
                   SELECT 1 FROM iam_authz_binding
                   WHERE principal_id = $2 AND project_id = $3 AND role_id = $4
                     AND resource_urn IS NOT DISTINCT FROM $5 AND conditions = $6
                     AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $8)
                )",
        )
        .bind(crate::utils::parse_id(&binding.id)?).bind(principal).bind(project).bind(role_id)
        .bind(&grant.resource_urn).bind(serde_json::to_value(&grant.conditions)?)
        .bind(crate::utils::parse_id(&binding.granted_by)?).bind(binding.granted_at)
        .bind(valid_from).bind(grant.expires_at).execute(&mut *$tx).await?;
        result.rows_affected() == 1
    }};
}

pub(super) use insert_role_binding;
pub(super) use publish_role_version;
pub(super) use read_published_roles;
