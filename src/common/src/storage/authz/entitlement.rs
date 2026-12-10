//! Persistent resource definitions, requests and independently revocable grants.

use async_trait::async_trait;

use crate::model::{
    EntitlementAccess, EntitlementApprover, EntitlementGrant, EntitlementRecord,
    EntitlementRequest, EntitlementRequestStatus,
};

#[derive(Debug, thiserror::Error)]
#[error("entitlement state changed or the resource is unavailable")]
pub struct EntitlementConflict;

pub(super) fn operation_error(error: sqlx::Error) -> anyhow::Error {
    if error.as_database_error().is_some_and(sqlx::error::DatabaseError::is_unique_violation) {
        EntitlementConflict.into()
    } else {
        error.into()
    }
}

#[async_trait]
pub trait EntitlementRepository: Send + Sync {
    async fn upsert_records(
        &self,
        service: &str,
        records: &[EntitlementRecord],
    ) -> anyhow::Result<()>;
    async fn access_for_principal(
        &self,
        principal_id: &str,
    ) -> anyhow::Result<Vec<EntitlementAccess>>;
    async fn request(&self, id: &str) -> anyhow::Result<Option<EntitlementRequest>>;
    async fn requests(
        &self,
        principal_id: Option<&str>,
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
    async fn approvers(&self) -> anyhow::Result<Vec<EntitlementApprover>>;
    async fn is_approver(&self, principal_id: &str) -> anyhow::Result<bool>;
    async fn add_approver(&self, approver: &EntitlementApprover) -> anyhow::Result<bool>;
    async fn remove_approver(&self, principal_id: &str) -> anyhow::Result<bool>;
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredRequest {
    id: uuid::Uuid,
    principal_id: uuid::Uuid,
    scope: String,
    reason: String,
    #[sqlx(try_from = "String")]
    status: EntitlementRequestStatus,
    reviewer_id: Option<uuid::Uuid>,
    review_note: String,
    created_at: i64,
    decided_at: Option<i64>,
}

impl From<StoredRequest> for EntitlementRequest {
    fn from(value: StoredRequest) -> Self {
        Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            scope: value.scope,
            reason: value.reason,
            status: value.status,
            reviewer_id: value.reviewer_id.map(|id| id.to_string()),
            review_note: value.review_note,
            created_at: value.created_at,
            decided_at: value.decided_at,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredGrant {
    id: uuid::Uuid,
    principal_id: uuid::Uuid,
    scope: String,
    granted_by: uuid::Uuid,
    created_at: i64,
    revoked_by: Option<uuid::Uuid>,
    revoked_at: Option<i64>,
}

impl From<StoredGrant> for EntitlementGrant {
    fn from(value: StoredGrant) -> Self {
        Self {
            id: value.id.to_string(),
            principal_id: value.principal_id.to_string(),
            scope: value.scope,
            granted_by: value.granted_by.to_string(),
            created_at: value.created_at,
            revoked_by: value.revoked_by.map(|id| id.to_string()),
            revoked_at: value.revoked_at,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct StoredApprover {
    principal_id: uuid::Uuid,
    granted_by: uuid::Uuid,
    created_at: i64,
}

impl From<StoredApprover> for EntitlementApprover {
    fn from(value: StoredApprover) -> Self {
        Self {
            principal_id: value.principal_id.to_string(),
            granted_by: value.granted_by.to_string(),
            created_at: value.created_at,
        }
    }
}
