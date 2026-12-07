//! Sqlite entitlement persistence; decisions and grants commit together.
use super::entitlements::{operation_error, StoredGrant, StoredRequest};
use super::{AuthzSqliteRepository, EntitlementConflict, EntitlementRepository};
use crate::model::{
    EntitlementGrant, EntitlementRequest, EntitlementRequestStatus, EntitlementUrn,
};
use crate::utils::parse_id;
use async_trait::async_trait;

#[async_trait]
impl EntitlementRepository for AuthzSqliteRepository {
    async fn catalog(&self) -> anyhow::Result<Vec<EntitlementUrn>> {
        Ok(sqlx::query_as("SELECT urn, name, parent_urn, requestable, enabled FROM iam_entitlement_urn ORDER BY urn")
            .fetch_all(&self.pool).await?)
    }

    async fn upsert_catalog(&self, urns: &[EntitlementUrn]) -> anyhow::Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for node in urns {
            sqlx::query("INSERT INTO iam_entitlement_urn (urn, name, parent_urn, requestable, enabled) VALUES (?1,
             ?2, ?3, ?4, ?5) ON CONFLICT (urn) DO UPDATE SET name=excluded.name,
             parent_urn=excluded.parent_urn, requestable=excluded.requestable,
             enabled=excluded.enabled")
                .bind(&node.urn).bind(&node.name).bind(&node.parent_urn)
                .bind(node.requestable).bind(node.enabled).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn request(&self, id: &str) -> anyhow::Result<Option<EntitlementRequest>> {
        Ok(sqlx::query_as::<_, StoredRequest>("SELECT id, principal_id, resource_urn, reason, status, reviewer_id, review_note, created_at,
             decided_at FROM iam_entitlement_request WHERE id=?1")
            .bind(parse_id(id)?).fetch_optional(&self.pool).await?.map(Into::into))
    }

    async fn requests(
        &self,
        principal_id: Option<&str>,
        pending_only: bool,
        before_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<EntitlementRequest>> {
        Ok(sqlx::query_as::<_, StoredRequest>("SELECT id, principal_id, resource_urn, reason, status, reviewer_id, review_note, created_at,
             decided_at FROM iam_entitlement_request WHERE (?1 IS NULL OR principal_id=?1)
             AND (NOT ?2 OR status='PENDING') AND (?3 IS NULL OR id<?3) ORDER BY id DESC
             LIMIT ?4")
            .bind(principal_id.map(parse_id).transpose()?).bind(pending_only).bind(before_id.map(parse_id).transpose()?)
            .bind(i64::from(limit)).fetch_all(&self.pool).await?.into_iter().map(Into::into).collect())
    }

    async fn create_request(&self, request: &EntitlementRequest) -> anyhow::Result<bool> {
        let r = sqlx::query(
            "INSERT INTO iam_entitlement_request (id, principal_id, resource_urn, reason, status,
             created_at) SELECT ?1, ?2, ?3, ?4, 'PENDING', ?5 FROM iam_entitlement_urn u
             WHERE u.urn=?3 AND u.enabled AND u.requestable AND NOT EXISTS (SELECT 1 FROM
             iam_entitlement_grant g WHERE g.principal_id=?2 AND g.resource_urn=?3 AND
             g.revoked_at IS NULL)",
        )
        .bind(parse_id(&request.id)?)
        .bind(parse_id(&request.principal_id)?)
        .bind(&request.resource_urn)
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
        let current = sqlx::query_as::<_, StoredRequest>("SELECT id, principal_id, resource_urn, reason, status, reviewer_id, review_note, created_at,
             decided_at FROM iam_entitlement_request WHERE id=?1")
            .bind(parse_id(id)?).fetch_optional(&mut *tx).await?;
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
            let enabled: bool = sqlx::query_scalar(
                "SELECT enabled AND requestable FROM iam_entitlement_urn WHERE urn=?1",
            )
            .bind(&current.resource_urn)
            .fetch_one(&mut *tx)
            .await?;
            anyhow::ensure!(enabled, EntitlementConflict);
            sqlx::query("INSERT INTO iam_entitlement_grant (id, principal_id, resource_urn, granted_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING")
                .bind(crate::utils::new_uuid()).bind(parse_id(&current.principal_id)?).bind(&current.resource_urn)
                .bind(parse_id(reviewer_id)?).bind(now).execute(&mut *tx).await?;
        }
        sqlx::query("UPDATE iam_entitlement_request SET status=?1, reviewer_id=?2, review_note=?3, decided_at=?4
             WHERE id=?5")
            .bind(status.as_str()).bind(parse_id(reviewer_id)?).bind(note).bind(now).bind(parse_id(id)?).execute(&mut *tx).await?;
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
            "SELECT g.id, g.principal_id, g.resource_urn, g.granted_by, g.created_at, g.revoked_by,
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
        Ok(sqlx::query("INSERT INTO iam_entitlement_grant (id, principal_id, resource_urn, granted_by, created_at)
             SELECT ?1, ?2, ?3, ?4, ?5 FROM iam_entitlement_urn WHERE urn=?3 AND enabled ON
             CONFLICT DO NOTHING")
            .bind(parse_id(&grant.id)?).bind(parse_id(&grant.principal_id)?).bind(&grant.resource_urn)
            .bind(parse_id(&grant.granted_by)?).bind(grant.created_at).execute(&self.pool).await.map_err(operation_error)?.rows_affected()==1)
    }

    async fn revoke(&self, id: &str, actor_id: &str, now: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query("UPDATE iam_entitlement_grant SET revoked_by=?1, revoked_at=?2 WHERE id=?3 AND revoked_at IS
             NULL")
            .bind(parse_id(actor_id)?).bind(now).bind(parse_id(id)?).execute(&self.pool).await.map_err(operation_error)?.rows_affected()==1)
    }
}
