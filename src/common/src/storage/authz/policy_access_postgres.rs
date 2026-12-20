//! PostgreSQL policy persistence and transactional binding decisions.
use std::str::FromStr as _;

use super::policy_access::{
    import_binding_records, operation_error, reconcile_catalog, CatalogSource, StoredApprover,
    StoredGrant, StoredPolicy, StoredPolicyAccess, StoredPolicyVersion, StoredRequest,
    APPROVED_BINDING,
};
use super::{
    AuthzPostgresRepository, PolicyAccessRepository, PolicyApprovalRequired, PolicyConflict,
    PolicyRestrictionInvalid,
};
use crate::model::policy::{
    BindingManifest, PolicyDefinition, PolicyManifest, PolicyRequestConfig,
};
use crate::model::{
    BindingRestriction, GrantedPolicy, PolicyApprover, PolicyBinding, PolicyBindingRequest,
    PolicyBindingRequestStatus, SegmentPattern, UrnPattern,
};
use crate::utils::parse_id;
use async_trait::async_trait;

const POLICY_CATALOG_LOCK: i64 = 0x4155_5448_504f_4c59;

#[async_trait]
impl PolicyAccessRepository for AuthzPostgresRepository {
    async fn reconcile_system(&self, manifest: &PolicyManifest) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(POLICY_CATALOG_LOCK)
            .execute(&mut *tx)
            .await?;
        reconcile_catalog!(tx, manifest, CatalogSource::System);
        tx.commit().await?;
        Ok(())
    }

    async fn import_business(&self, manifest: &PolicyManifest) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(POLICY_CATALOG_LOCK)
            .execute(&mut *tx)
            .await?;
        reconcile_catalog!(tx, manifest, CatalogSource::Business);
        tx.commit().await?;
        Ok(())
    }

    async fn import_bindings(
        &self,
        service: &str,
        manifest: &BindingManifest,
        granted_by: &str,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(POLICY_CATALOG_LOCK)
            .execute(&mut *tx)
            .await?;
        import_binding_records!(tx, service, manifest, granted_by);
        tx.commit().await?;
        Ok(())
    }

    async fn policies(
        &self,
        service: Option<&str>,
    ) -> anyhow::Result<Vec<crate::model::policy::PolicyDefinition>> {
        sqlx::query_as::<_, StoredPolicyVersion>(
            "SELECT p.urn, p.scope, p.method, p.status, p.version, p.description,
                    p.statements, p.conditions AS policy_conditions, p.resource_filter
             FROM iam_authz_policy p
             WHERE ($1 IS NULL OR p.service = $1)
               AND p.version = (SELECT MAX(v.version) FROM iam_authz_policy v
                 WHERE v.service = p.service AND v.scope = p.scope)
             ORDER BY p.service, p.scope",
        )
        .bind(service)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
    }

    async fn requestable_roles(&self) -> anyhow::Result<Vec<crate::model::role::PublishedRole>> {
        Ok(super::PolicyRepository::published_roles(self)
            .await?
            .into_iter()
            .filter(|role| {
                role.definition.active
                    && (role.definition.request_config.allow_permanent
                        || role.definition.request_config.max_duration_seconds.is_some())
            })
            .collect())
    }

    async fn policy_access(
        &self,
        service: &str,
        principal_ids: &[String],
        now: i64,
    ) -> anyhow::Result<Vec<(PolicyDefinition, Option<BindingRestriction>)>> {
        let principal_ids =
            principal_ids.iter().map(|id| parse_id(id)).collect::<Result<Vec<_>, _>>()?;
        let query = format!(
            "SELECT p.urn, p.scope, p.method, p.status, p.version, p.description, p.statements, p.conditions AS policy_conditions, p.resource_filter,
                    g.resource_urn, g.conditions
             FROM iam_authz_policy p
             LEFT JOIN iam_authz_binding g ON (g.policy_id = p.id OR EXISTS (
                    SELECT 1 FROM iam_authz_role_policy rp JOIN iam_authz_role r ON r.id = rp.role_id
                    WHERE rp.policy_id = p.id AND r.id = g.role_id AND r.status = 'ACTIVE'
                ))
                AND g.principal_id = ANY($2) AND g.revoked_at IS NULL
                AND g.valid_from <= $3 AND (g.expires_at IS NULL OR g.expires_at > $3)
                AND EXISTS (SELECT 1 FROM iam_principal b WHERE b.id = g.principal_id AND b.status = 'ACTIVE')
                AND {APPROVED_BINDING}
             WHERE p.service = $1",
        );
        sqlx::query_as::<_, StoredPolicyAccess>(&query)
            .bind(service)
            .bind(&principal_ids)
            .bind(now)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|row| {
                let restriction = row.conditions.map(|conditions| BindingRestriction {
                    resource_urn: row.resource_urn,
                    conditions,
                });
                Ok((row.policy.try_into()?, restriction))
            })
            .collect()
    }

    async fn access_for_principal(&self, principal_id: &str) -> anyhow::Result<Vec<GrantedPolicy>> {
        let query = format!(
            "SELECT d.scope, d.urn, g.conditions FROM iam_authz_binding g
             JOIN iam_authz_policy d ON d.id = g.policy_id
             JOIN iam_principal b ON b.id = g.principal_id
             WHERE g.principal_id = $1 AND g.revoked_at IS NULL
               AND g.valid_from <= $2 AND (g.expires_at IS NULL OR g.expires_at > $2)
               AND d.status = 'ACTIVE' AND b.status = 'ACTIVE'
               AND {APPROVED_BINDING} ORDER BY d.scope",
        );
        sqlx::query_as::<_, StoredAccess>(&query)
            .bind(parse_id(principal_id)?)
            .bind(chrono::Utc::now().timestamp_millis())
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(StoredAccess::try_into)
            .collect()
    }

    async fn request(&self, id: &str) -> anyhow::Result<Option<PolicyBindingRequest>> {
        sqlx::query_as::<_, StoredRequest>(
            "SELECT r.id, r.policy_id, r.role_id, r.principal_id,
                    p.service, COALESCE(p.scope, target.name) AS scope, p.urn AS policy_urn,
                    r.reason, r.duration_seconds, r.resource_urn, r.conditions, r.status, r.reviewer_id, r.review_note, r.created_at, r.decided_at
             FROM iam_authz_binding_request r LEFT JOIN iam_authz_policy p ON p.id = r.policy_id
             LEFT JOIN iam_authz_role target ON target.id = r.role_id
             WHERE r.id = $1",
        )
        .bind(parse_id(id)?)
        .fetch_optional(&self.pool)
        .await?
        .map(TryInto::try_into).transpose()
    }

    async fn requests(
        &self,
        principal_id: Option<&str>,
        reviewer_id: Option<&str>,
        pending_only: bool,
        before_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<PolicyBindingRequest>> {
        sqlx::query_as::<_, StoredRequest>(
            "SELECT r.id, r.policy_id, r.role_id, r.principal_id,
                    p.service, COALESCE(p.scope, target.name) AS scope, p.urn AS policy_urn,
                    r.reason, r.duration_seconds, r.resource_urn, r.conditions, r.status, r.reviewer_id, r.review_note, r.created_at, r.decided_at
             FROM iam_authz_binding_request r LEFT JOIN iam_authz_policy p ON p.id = r.policy_id
             LEFT JOIN iam_authz_role target ON target.id = r.role_id
             WHERE ($1 IS NULL OR r.principal_id = $1)
               AND (NOT $2 OR r.status = 'PENDING') AND ($3 IS NULL OR r.id < $3)
               AND ($5 IS NULL OR EXISTS (
                   SELECT 1 FROM iam_authz_approver a WHERE a.principal_id = $5
                     AND a.revoked_at IS NULL AND a.valid_from <= $6
                     AND (a.policy_id IS NULL OR a.policy_id = r.policy_id)
                     AND (a.role_id IS NULL OR a.role_id = r.role_id)
                     AND (a.expires_at IS NULL OR a.expires_at > $6)
               ))
             ORDER BY r.id DESC LIMIT $4",
        )
        .bind(principal_id.map(parse_id).transpose()?)
        .bind(pending_only)
        .bind(before_id.map(parse_id).transpose()?)
        .bind(i64::from(limit))
        .bind(reviewer_id.map(parse_id).transpose()?)
        .bind(chrono::Utc::now().timestamp_millis())
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
    }

    async fn create_request(
        &self,
        request: &PolicyBindingRequest,
        rules: &PolicyRequestConfig,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let (policy_id, role_id) = if let Some(role) = &request.role_id {
            let role_id = parse_id(role)?;
            let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
                "SELECT p.urn, r.request_config FROM iam_authz_role r
                 JOIN iam_authz_role_policy rp ON rp.role_id = r.id
                 JOIN iam_authz_policy p ON p.id = rp.policy_id
                 WHERE r.id = $1 AND r.status = 'ACTIVE' AND p.status = 'ACTIVE'
                   AND p.service <> 'authguard'",
            )
            .bind(role_id)
            .fetch_all(&mut *tx)
            .await?;
            let Some((_, configuration)) =
                rows.iter().find(|(urn, _)| request.restriction.validate(urn).is_ok())
            else {
                return Ok(false);
            };
            let role_rules: PolicyRequestConfig = serde_json::from_value(configuration.clone())?;
            if !role_rules.allows(request.duration_seconds) {
                return Ok(false);
            }
            (None, Some(role_id))
        } else {
            if !rules.allows(request.duration_seconds) {
                return Ok(false);
            }
            let candidates: Vec<(uuid::Uuid, String)> = sqlx::query_as(
                "SELECT p.id, p.urn FROM iam_authz_policy p
                 WHERE p.scope = $1 AND p.service <> 'authguard' AND p.status = 'ACTIVE'
                   AND EXISTS (SELECT 1 FROM jsonb_array_elements(p.statements) statement(value) WHERE statement.value->>'effect' = 'ALLOW')
                   AND ($2 IS NULL OR p.service = $2)
                   AND p.version = (SELECT MAX(v.version) FROM iam_authz_policy v
                       WHERE v.service = p.service AND v.scope = p.scope) FOR SHARE OF p",
            ).bind(&request.scope).bind(&request.service).fetch_all(&mut *tx).await?;
            let [(policy_id, urn)] = candidates.as_slice() else { return Ok(false) };
            request.restriction.validate(urn).map_err(|_| PolicyRestrictionInvalid)?;
            (Some(*policy_id), None)
        };
        let result = sqlx::query(
            "INSERT INTO iam_authz_binding_request
                (id, principal_id, requested_by, policy_id, reason, duration_seconds, status, created_at, resource_urn, conditions, role_id)
             SELECT $1, $2, $2, $3, $4, $5, 'PENDING', $6, $7, $8, $9
             WHERE EXISTS (SELECT 1 FROM iam_principal WHERE id = $2 AND status = 'ACTIVE')
               AND NOT EXISTS (SELECT 1 FROM iam_authz_binding g
                  WHERE g.principal_id = $2 AND g.policy_id IS NOT DISTINCT FROM $3
                    AND g.role_id IS NOT DISTINCT FROM $9 AND g.revoked_at IS NULL
                    AND (g.expires_at IS NULL OR g.expires_at > $6)
                    AND g.resource_urn IS NOT DISTINCT FROM $7 AND g.conditions = $8)",
        )
        .bind(parse_id(&request.id)?)
        .bind(parse_id(&request.principal_id)?)
        .bind(policy_id)
        .bind(&request.reason)
        .bind(request.duration_seconds.map(i64::from))
        .bind(request.created_at)
        .bind(&request.restriction.resource_urn)
        .bind(serde_json::to_value(&request.restriction.conditions)?)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(operation_error)?;
        tx.commit().await?;
        Ok(result.rows_affected() == 1)
    }

    #[allow(clippy::too_many_lines)] // Keep validation, locking and the decision in one transaction.
    async fn decide(
        &self,
        id: &str,
        reviewer_id: &str,
        status: PolicyBindingRequestStatus,
        note: &str,
        now: i64,
        rules: &PolicyRequestConfig,
    ) -> anyhow::Result<Option<PolicyBindingRequest>> {
        anyhow::ensure!(
            matches!(
                status,
                PolicyBindingRequestStatus::Approved | PolicyBindingRequestStatus::Rejected
            ),
            PolicyConflict
        );
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(POLICY_CATALOG_LOCK)
            .execute(&mut *tx)
            .await?;
        let current = sqlx::query_as::<_, StoredRequest>(
            "SELECT r.id, r.policy_id, r.role_id, r.principal_id,
                    p.service, COALESCE(p.scope, target.name) AS scope, p.urn AS policy_urn,
                    r.reason, r.duration_seconds, r.resource_urn, r.conditions, r.status, r.reviewer_id, r.review_note, r.created_at, r.decided_at
             FROM iam_authz_binding_request r LEFT JOIN iam_authz_policy p ON p.id = r.policy_id
             LEFT JOIN iam_authz_role target ON target.id = r.role_id
             WHERE r.id = $1 FOR UPDATE OF r",
        )
        .bind(parse_id(id)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(current) = current else {
            return Ok(None);
        };
        let policy_id = current.policy_id;
        let role_id = current.role_id;
        let mut current = PolicyBindingRequest::try_from(current)?;
        anyhow::ensure!(
            current.status == PolicyBindingRequestStatus::Pending
                && current.principal_id != reviewer_id
                && now >= current.created_at,
            PolicyConflict
        );
        let beneficiary = parse_id(&current.principal_id)?;
        let reviewer = parse_id(reviewer_id)?;
        let configuration: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT COALESCE(r.request_config, '{}')
             FROM iam_principal b JOIN iam_principal reviewer ON reviewer.id = $3
             LEFT JOIN iam_authz_policy p ON p.id = $1
             LEFT JOIN iam_authz_role r ON r.id = $5
             WHERE b.id = $2 AND reviewer.status = 'ACTIVE'
               AND ($4 = 'REJECTED' OR (b.status = 'ACTIVE'
                 AND (p.status = 'ACTIVE' OR r.status = 'ACTIVE'))) FOR SHARE OF b, reviewer",
        )
        .bind(policy_id)
        .bind(beneficiary)
        .bind(reviewer)
        .bind(status.as_str())
        .bind(role_id)
        .fetch_optional(&mut *tx)
        .await?;
        let role_rules: PolicyRequestConfig =
            serde_json::from_value(configuration.ok_or(PolicyConflict)?)?;
        let governance = if role_id.is_some() { &role_rules } else { rules };
        if status == PolicyBindingRequestStatus::Approved {
            anyhow::ensure!(governance.allows(current.duration_seconds), PolicyConflict);
        }
        let delegations: Vec<(uuid::Uuid, Option<String>)> = sqlx::query_as(
            "SELECT a.id, a.resource_urn FROM iam_authz_approver a
             WHERE a.principal_id = $1
               AND a.revoked_at IS NULL AND a.valid_from <= $2
               AND (a.expires_at IS NULL OR a.expires_at > $2)
               AND (a.policy_id IS NULL OR a.policy_id = $3)
               AND (a.role_id IS NULL OR a.role_id = $4)
             ORDER BY a.id FOR SHARE OF a",
        )
        .bind(reviewer)
        .bind(now)
        .bind(policy_id)
        .bind(role_id)
        .fetch_all(&mut *tx)
        .await?;
        let effective_urn =
            current.restriction.resource_urn.as_deref().or(current.policy_urn.as_deref());
        let approver_id = delegations
            .into_iter()
            .find(|(_, resource)| {
                resource.as_deref().is_none_or(|ceiling| {
                    effective_urn.is_some_and(|urn| {
                        crate::model::policy_access::covers_resource(ceiling, urn)
                    })
                })
            })
            .map(|(id, _)| id)
            .ok_or(PolicyApprovalRequired)?;
        let request_id = parse_id(id)?;
        sqlx::query(
            "UPDATE iam_authz_binding_request SET status=$1, reviewer_id=$2, review_note=$3, decided_at=$4, approver_id=$6
             WHERE id=$5",
        )
        .bind(status.as_str())
        .bind(reviewer)
        .bind(note)
        .bind(now)
        .bind(request_id)
        .bind(approver_id)
        .execute(&mut *tx)
        .await?;
        if status == PolicyBindingRequestStatus::Approved {
            let expires_at =
                current.duration_seconds.map(|seconds| now + i64::from(seconds) * 1000);
            let inserted = sqlx::query(
                "INSERT INTO iam_authz_binding
                    (id, principal_id, policy_id, request_id, granted_by, granted_at, valid_from, expires_at, resource_urn, conditions, role_id)
                 SELECT $1, $2, $3, $4, $5, $6, $6, $7, $8, $9, $10
                 WHERE NOT EXISTS (SELECT 1 FROM iam_authz_binding
                   WHERE principal_id = $2 AND policy_id IS NOT DISTINCT FROM $3
                     AND role_id IS NOT DISTINCT FROM $10 AND revoked_at IS NULL
                     AND (expires_at IS NULL OR expires_at > $6)
                     AND resource_urn IS NOT DISTINCT FROM $8 AND conditions = $9)
                 ON CONFLICT DO NOTHING",
            )
            .bind(crate::utils::new_uuid())
            .bind(beneficiary)
            .bind(policy_id)
            .bind(request_id)
            .bind(reviewer)
            .bind(now)
            .bind(expires_at)
            .bind(&current.restriction.resource_urn)
            .bind(serde_json::to_value(&current.restriction.conditions)?)
            .bind(role_id)
            .execute(&mut *tx)
            .await?;
            anyhow::ensure!(inserted.rows_affected() == 1, PolicyConflict);
        }
        tx.commit().await?;
        current.status = status;
        current.reviewer_id = Some(reviewer_id.into());
        current.review_note = note.into();
        current.decided_at = Some(now);
        Ok(Some(current))
    }

    async fn cancel(&self, id: &str, principal_id: &str, now: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "UPDATE iam_authz_binding_request SET status='CANCELLED', decided_at=$1 WHERE id=$2 AND
             principal_id=$3 AND status='PENDING'",
        )
        .bind(now)
        .bind(parse_id(id)?)
        .bind(parse_id(principal_id)?)
        .execute(&self.pool)
        .await
        .map_err(operation_error)?
        .rows_affected()
            == 1)
    }

    async fn grants(&self, principal_id: Option<&str>) -> anyhow::Result<Vec<PolicyBinding>> {
        let query = format!(
            "SELECT g.id, g.principal_id, p.service, COALESCE(p.scope, r.name) AS scope,
                    g.role_id, g.granted_by, g.granted_at AS created_at, g.expires_at, g.revoked_by,
                    g.revoked_at, g.resource_urn, g.conditions
             FROM iam_authz_binding g LEFT JOIN iam_authz_policy p ON p.id = g.policy_id
             LEFT JOIN iam_authz_role r ON r.id = g.role_id
             JOIN iam_principal b ON b.id = g.principal_id
             WHERE g.revoked_at IS NULL
               AND ($1 IS NULL OR (g.principal_id = $1 AND (p.status = 'ACTIVE' OR r.status = 'ACTIVE')
                                   AND b.status = 'ACTIVE'))
               AND g.valid_from <= $2 AND (g.expires_at IS NULL OR g.expires_at > $2)
               AND {APPROVED_BINDING}
             ORDER BY g.id DESC",
        );
        Ok(sqlx::query_as::<_, StoredGrant>(&query)
            .bind(principal_id.map(parse_id).transpose()?)
            .bind(chrono::Utc::now().timestamp_millis())
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn grant(&self, grant: &PolicyBinding) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let principal = parse_id(&grant.principal_id)?;
        let candidates: Vec<(uuid::Uuid, String)> = sqlx::query_as(
            "SELECT p.id, p.urn FROM iam_authz_policy p
             JOIN iam_principal b ON b.id = $1 AND b.status = 'ACTIVE'
             WHERE p.scope = $2 AND p.service <> 'authguard' AND p.status = 'ACTIVE'
                AND ($3 IS NULL OR p.service = $3)
                AND p.version = (SELECT MAX(newer.version) FROM iam_authz_policy newer
                    WHERE newer.service = p.service AND newer.scope = p.scope) FOR UPDATE OF b FOR SHARE OF p",
        )
        .bind(principal)
        .bind(&grant.scope)
        .bind(&grant.service)
        .fetch_all(&mut *tx)
        .await?;
        let [(policy, urn)] = candidates.as_slice() else { return Ok(false) };
        grant.restriction.validate(urn).map_err(|_| PolicyRestrictionInvalid)?;
        let affected = sqlx::query(
            "INSERT INTO iam_authz_binding
               (id, principal_id, policy_id, granted_by, granted_at, valid_from, expires_at, resource_urn, conditions)
             SELECT $1, $2, $3, $4, $5, $5, $6, $7, $8
             WHERE NOT EXISTS (SELECT 1 FROM iam_authz_binding g WHERE g.principal_id = $2 AND g.policy_id = $3
                   AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > $5)
                   AND g.resource_urn IS NOT DISTINCT FROM $7 AND g.conditions = $8)
             ON CONFLICT DO NOTHING",
        )
        .bind(parse_id(&grant.id)?)
        .bind(principal)
        .bind(policy)
        .bind(parse_id(&grant.granted_by)?)
        .bind(grant.created_at)
        .bind(grant.expires_at)
        .bind(&grant.restriction.resource_urn)
        .bind(serde_json::to_value(&grant.restriction.conditions)?)
        .execute(&mut *tx)
        .await
        .map_err(operation_error)?
        .rows_affected();
        tx.commit().await?;
        Ok(affected == 1)
    }

    async fn revoke(&self, id: &str, actor_id: &str, now: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "UPDATE iam_authz_binding SET revoked_by=$1, revoked_at=$2 WHERE id=$3 AND revoked_at IS
             NULL",
        )
        .bind(parse_id(actor_id)?)
        .bind(now)
        .bind(parse_id(id)?)
        .execute(&self.pool)
        .await
        .map_err(operation_error)?
        .rows_affected()
            == 1)
    }

    async fn approvers(&self, principal_id: Option<&str>) -> anyhow::Result<Vec<PolicyApprover>> {
        Ok(sqlx::query_as::<_, StoredApprover>(
            "SELECT a.id, a.principal_id, a.policy_id, a.role_id, a.resource_urn, a.granted_by, a.granted_at AS created_at, a.expires_at
             FROM iam_authz_approver a
             JOIN iam_principal p ON p.id = a.principal_id
             WHERE ($1 IS NULL OR a.principal_id = $1) AND a.revoked_at IS NULL
               AND a.valid_from <= $2 AND (a.expires_at IS NULL OR a.expires_at > $2)
               AND p.status = 'ACTIVE'
             ORDER BY a.id",
        )
        .bind(principal_id.map(parse_id).transpose()?)
        .bind(chrono::Utc::now().timestamp_millis())
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
    }

    async fn is_approver(&self, principal_id: &str) -> anyhow::Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (
              SELECT 1 FROM iam_authz_approver a
              JOIN iam_principal p ON p.id = a.principal_id
              WHERE a.principal_id = $1 AND a.revoked_at IS NULL AND a.valid_from <= $2
                AND (a.expires_at IS NULL OR a.expires_at > $2)
                AND p.status = 'ACTIVE'
            )",
        )
        .bind(parse_id(principal_id)?)
        .bind(chrono::Utc::now().timestamp_millis())
        .fetch_one(&self.pool)
        .await
        .map_err(Into::into)
    }

    async fn add_approver(&self, approver: &PolicyApprover) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "INSERT INTO iam_authz_approver
               (id, principal_id, granted_by, granted_at, valid_from, expires_at, policy_id, resource_urn, role_id)
             SELECT $1, p.id, $3, $4, $4, $5, $6, $7, $8 FROM iam_principal p
             WHERE p.id = $2 AND p.kind = 'USER' AND p.status = 'ACTIVE'
                AND ($6 IS NULL OR EXISTS (
                    SELECT 1 FROM iam_authz_policy d WHERE d.id = $6 AND d.service <> 'authguard' AND d.status = 'ACTIVE'
                ))
                AND ($8 IS NULL OR EXISTS (
                    SELECT 1 FROM iam_authz_role r WHERE r.id = $8 AND r.status = 'ACTIVE'
                  ))
             ON CONFLICT DO NOTHING",
        )
        .bind(parse_id(&approver.id)?)
        .bind(parse_id(&approver.principal_id)?)
        .bind(parse_id(&approver.granted_by)?)
        .bind(approver.created_at)
        .bind(approver.expires_at)
        .bind(approver.policy_id.as_deref().map(parse_id).transpose()?)
        .bind(&approver.resource_urn)
        .bind(approver.role_id.as_deref().map(parse_id).transpose()?)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    async fn remove_approver(
        &self,
        principal_id: &str,
        delegation_id: Option<&str>,
        revoked_by: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "WITH candidates AS (
                SELECT a.id FROM iam_authz_approver a
                WHERE a.principal_id = $1 AND a.revoked_at IS NULL AND ($4 IS NULL OR a.id = $4)
             )
             UPDATE iam_authz_approver SET revoked_by = $2, revoked_at = $3
             WHERE id IN (SELECT id FROM candidates) AND revoked_at IS NULL
                AND (SELECT COUNT(*) FROM candidates) = 1",
        )
        .bind(parse_id(principal_id)?)
        .bind(parse_id(revoked_by)?)
        .bind(now)
        .bind(delegation_id.map(parse_id).transpose()?)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }
}

fn segment_value(segment: &SegmentPattern) -> String {
    match segment {
        SegmentPattern::Exact(value) => value.clone(),
        SegmentPattern::Any => "*".to_string(),
    }
}

#[derive(sqlx::FromRow)]
struct StoredAccess {
    scope: String,
    urn: String,
    #[sqlx(json)]
    conditions: crate::model::PolicyConditions,
}

impl TryFrom<StoredAccess> for GrantedPolicy {
    type Error = anyhow::Error;

    fn try_from(value: StoredAccess) -> Result<Self, Self::Error> {
        let urn = UrnPattern::from_str(&value.urn)?;
        Ok(Self {
            scope: value.scope,
            partition: segment_value(&urn.partition),
            service: segment_value(&urn.service),
            conditions: value.conditions,
        })
    }
}
