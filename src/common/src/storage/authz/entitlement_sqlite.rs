//! Sqlite entitlement persistence; decisions and grants commit together.
use std::str::FromStr as _;

use super::entitlement::{operation_error, StoredApprover, StoredGrant, StoredRequest};
use super::{AuthzSqliteRepository, EntitlementConflict, EntitlementRepository};
use crate::model::{
    EntitlementAccess, EntitlementApprover, EntitlementGrant, EntitlementRecord,
    EntitlementRequest, EntitlementRequestStatus, SegmentPattern, UrnPattern,
};
use crate::utils::parse_id;
use async_trait::async_trait;

#[async_trait]
impl EntitlementRepository for AuthzSqliteRepository {
    async fn upsert_records(
        &self,
        service: &str,
        records: &[EntitlementRecord],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM iam_entitlement_definition WHERE service=?1")
            .bind(service)
            .execute(&mut *tx)
            .await?;
        for record in records {
            let urn = UrnPattern::from_str(&record.urn)?;
            sqlx::query(
                "INSERT INTO iam_entitlement_definition \
                 (id, urn, partition, region, service, tenant, scope, method, conditions, resource_filter) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .bind(crate::utils::new_uuid())
            .bind(&record.urn)
            .bind(segment_value(&urn.partition))
            .bind(segment_value(&urn.region))
            .bind(service)
            .bind(segment_value(&urn.tenant))
            .bind(&record.scope)
            .bind(&record.method)
            .bind(serde_json::to_string(&record.conditions)?)
            .bind(record.resource_filter.as_ref().map(serde_json::to_string).transpose()?)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn access_for_principal(
        &self,
        principal_id: &str,
    ) -> anyhow::Result<Vec<EntitlementAccess>> {
        Ok(sqlx::query_as::<_, StoredAccess>(
            "SELECT d.scope, d.partition, d.region, d.service, d.tenant \
             FROM iam_entitlement_grant g JOIN iam_entitlement_definition d ON d.scope=g.scope \
             WHERE g.principal_id=?1 AND g.revoked_at IS NULL ORDER BY d.scope",
        )
        .bind(parse_id(principal_id)?)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
    }

    async fn request(&self, id: &str) -> anyhow::Result<Option<EntitlementRequest>> {
        Ok(sqlx::query_as::<_, StoredRequest>(
            "SELECT id, principal_id, scope, reason, status, reviewer_id, review_note, created_at,
             decided_at FROM iam_entitlement_request WHERE id=?1",
        )
        .bind(parse_id(id)?)
        .fetch_optional(&self.pool)
        .await?
        .map(Into::into))
    }

    async fn requests(
        &self,
        principal_id: Option<&str>,
        pending_only: bool,
        before_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<EntitlementRequest>> {
        Ok(sqlx::query_as::<_, StoredRequest>(
            "SELECT id, principal_id, scope, reason, status, reviewer_id, review_note, created_at,
             decided_at FROM iam_entitlement_request WHERE (?1 IS NULL OR principal_id=?1)
             AND (NOT ?2 OR status='PENDING') AND (?3 IS NULL OR id<?3) ORDER BY id DESC
             LIMIT ?4",
        )
        .bind(principal_id.map(parse_id).transpose()?)
        .bind(pending_only)
        .bind(before_id.map(parse_id).transpose()?)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
    }

    async fn create_request(&self, request: &EntitlementRequest) -> anyhow::Result<bool> {
        let r = sqlx::query(
            "INSERT INTO iam_entitlement_request (id, principal_id, scope, reason, status,
             created_at) SELECT ?1, ?2, ?3, ?4, 'PENDING', ?5 FROM iam_entitlement_definition d
             WHERE d.scope=?3 AND NOT EXISTS (SELECT 1 FROM
             iam_entitlement_grant g WHERE g.principal_id=?2 AND g.scope=?3 AND
             g.revoked_at IS NULL)",
        )
        .bind(parse_id(&request.id)?)
        .bind(parse_id(&request.principal_id)?)
        .bind(&request.scope)
        .bind(&request.reason)
        .bind(request.created_at)
        .execute(&self.pool)
        .await
        .map_err(operation_error)?;
        Ok(r.rows_affected() == 1)
    }

    async fn decide(
        &self,
        id: &str,
        reviewer_id: &str,
        status: EntitlementRequestStatus,
        note: &str,
        now: i64,
    ) -> anyhow::Result<Option<EntitlementRequest>> {
        anyhow::ensure!(
            matches!(
                status,
                EntitlementRequestStatus::Approved | EntitlementRequestStatus::Rejected
            ),
            EntitlementConflict
        );
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current = sqlx::query_as::<_, StoredRequest>(
            "SELECT id, principal_id, scope, reason, status, reviewer_id, review_note, created_at,
             decided_at FROM iam_entitlement_request WHERE id=?1",
        )
        .bind(parse_id(id)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(current) = current else {
            return Ok(None);
        };
        let mut current: EntitlementRequest = current.into();
        anyhow::ensure!(
            current.status == EntitlementRequestStatus::Pending
                && current.principal_id != reviewer_id,
            EntitlementConflict
        );
        if status == EntitlementRequestStatus::Approved {
            let defined: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM iam_entitlement_definition WHERE scope=?1)",
            )
            .bind(&current.scope)
            .fetch_one(&mut *tx)
            .await?;
            anyhow::ensure!(defined, EntitlementConflict);
            sqlx::query(
                "INSERT INTO iam_entitlement_grant (id, principal_id, scope, granted_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
            )
            .bind(crate::utils::new_uuid())
            .bind(parse_id(&current.principal_id)?)
            .bind(&current.scope)
            .bind(parse_id(reviewer_id)?)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE iam_entitlement_request SET status=?1, reviewer_id=?2, review_note=?3, decided_at=?4
             WHERE id=?5",
        )
        .bind(status.as_str())
        .bind(parse_id(reviewer_id)?)
        .bind(note)
        .bind(now)
        .bind(parse_id(id)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        current.status = status;
        current.reviewer_id = Some(reviewer_id.into());
        current.review_note = note.into();
        current.decided_at = Some(now);
        Ok(Some(current))
    }

    async fn cancel(&self, id: &str, principal_id: &str, now: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "UPDATE iam_entitlement_request SET status='CANCELLED', decided_at=?1 WHERE id=?2 AND
             principal_id=?3 AND status='PENDING'",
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

    async fn grants(&self, principal_id: Option<&str>) -> anyhow::Result<Vec<EntitlementGrant>> {
        Ok(sqlx::query_as::<_, StoredGrant>(
            "SELECT g.id, g.principal_id, g.scope, g.granted_by, g.created_at, g.revoked_by,
             g.revoked_at FROM iam_entitlement_grant g WHERE g.revoked_at IS NULL AND (?1 IS
             NULL OR g.principal_id=?1) ORDER BY g.id DESC",
        )
        .bind(principal_id.map(parse_id).transpose()?)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
    }

    async fn grant(&self, grant: &EntitlementGrant) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "INSERT INTO iam_entitlement_grant (id, principal_id, scope, granted_by, created_at)
             SELECT ?1, ?2, ?3, ?4, ?5 FROM iam_entitlement_definition WHERE scope=?3 ON
             CONFLICT DO NOTHING",
        )
        .bind(parse_id(&grant.id)?)
        .bind(parse_id(&grant.principal_id)?)
        .bind(&grant.scope)
        .bind(parse_id(&grant.granted_by)?)
        .bind(grant.created_at)
        .execute(&self.pool)
        .await
        .map_err(operation_error)?
        .rows_affected()
            == 1)
    }

    async fn revoke(&self, id: &str, actor_id: &str, now: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "UPDATE iam_entitlement_grant SET revoked_by=?1, revoked_at=?2 WHERE id=?3 AND revoked_at IS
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

    async fn approvers(&self) -> anyhow::Result<Vec<EntitlementApprover>> {
        Ok(sqlx::query_as::<_, StoredApprover>(
            "SELECT principal_id, granted_by, created_at FROM iam_entitlement_approver \
             ORDER BY created_at, principal_id",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
    }

    async fn is_approver(&self, principal_id: &str) -> anyhow::Result<bool> {
        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM iam_entitlement_approver WHERE principal_id=?1)",
        )
        .bind(parse_id(principal_id)?)
        .fetch_one(&self.pool)
        .await?;
        Ok(exists != 0)
    }

    async fn add_approver(&self, approver: &EntitlementApprover) -> anyhow::Result<bool> {
        Ok(sqlx::query(
            "INSERT INTO iam_entitlement_approver (principal_id, granted_by, created_at) \
             VALUES (?1, ?2, ?3) ON CONFLICT (principal_id) DO NOTHING",
        )
        .bind(parse_id(&approver.principal_id)?)
        .bind(parse_id(&approver.granted_by)?)
        .bind(approver.created_at)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    async fn remove_approver(&self, principal_id: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query("DELETE FROM iam_entitlement_approver WHERE principal_id=?1")
            .bind(parse_id(principal_id)?)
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
    partition: String,
    region: String,
    service: String,
    tenant: String,
}

impl From<StoredAccess> for EntitlementAccess {
    fn from(value: StoredAccess) -> Self {
        Self {
            scope: value.scope,
            partition: value.partition,
            region: value.region,
            service: value.service,
            tenant: value.tenant,
        }
    }
}
