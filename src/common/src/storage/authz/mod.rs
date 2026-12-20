//! `AuthZ` persistence boundary over the complete authorization aggregate.

mod policy_access;
mod policy_access_postgres;
mod policy_access_sqlite;
mod principal_postgres;
mod principal_sqlite;
mod role;
mod role_postgres;
mod role_sqlite;

use crate::model::policy::{PolicyManifest, PublishedPolicy};
use crate::model::role::{PublishedRole, PublishedRoleBinding, RoleDefinition};
use async_trait::async_trait;
use thiserror::Error;

use crate::model::{
    AuthenticatedPrincipalContext, ExternalIdentityKey, IamPrincipalIdentityInfo, IamPrincipalInfo,
    PrincipalKind, PrincipalStatus,
};

pub use policy_access::{
    PolicyAccessRepository, PolicyApprovalRequired, PolicyConflict, PolicyRestrictionInvalid,
};
pub use role_postgres::AuthzPostgresRepository;
pub use role_sqlite::AuthzSqliteRepository;

const CATALOG_REVISION: &str = "SELECT COALESCE(MAX(stamp), 0) FROM (
    SELECT MAX(updated_at) AS stamp FROM iam_authz_policy UNION ALL
    SELECT MAX(updated_at) FROM iam_authz_role UNION ALL
    SELECT MAX(COALESCE(revoked_at, granted_at)) FROM iam_authz_binding
) AS catalog";

#[async_trait]
pub trait PolicyRepository: Send + Sync {
    async fn ping(&self) -> anyhow::Result<()>;
    async fn revision(&self) -> anyhow::Result<u64>;
    async fn published_definitions(&self) -> anyhow::Result<Vec<PublishedPolicy>> {
        Ok(Vec::new())
    }
    async fn publish_role(&self, _role: &RoleDefinition) -> anyhow::Result<PublishedRole> {
        anyhow::bail!("published roles are unavailable")
    }
    async fn published_roles(&self) -> anyhow::Result<Vec<PublishedRole>> {
        Ok(Vec::new())
    }
    async fn grant_role(&self, _binding: &PublishedRoleBinding) -> anyhow::Result<bool> {
        anyhow::bail!("published role bindings are unavailable")
    }
    async fn replace_role_binding(
        &self,
        old_id: &str,
        binding: &PublishedRoleBinding,
    ) -> anyhow::Result<bool>;
    async fn published_role_bindings(&self) -> anyhow::Result<Vec<PublishedRoleBinding>> {
        Ok(Vec::new())
    }
    async fn revoke_role(&self, _id: &str, _actor: &str, _now: i64) -> anyhow::Result<bool> {
        anyhow::bail!("published role bindings are unavailable")
    }
    async fn import_policies(&self, _manifest: &PolicyManifest) -> anyhow::Result<()> {
        anyhow::bail!("policy import is unavailable")
    }
}

#[async_trait]
pub trait PrincipalRepository: Send + Sync {
    async fn upsert(&self, principal: &IamPrincipalInfo) -> anyhow::Result<IamPrincipalInfo>;
    async fn upsert_with_identity(
        &self,
        principal: &IamPrincipalInfo,
        _identity: &IamPrincipalIdentityInfo,
    ) -> anyhow::Result<IamPrincipalInfo> {
        self.upsert(principal).await
    }
    async fn get(&self, id: &str) -> anyhow::Result<Option<IamPrincipalInfo>>;
    async fn find_by_identity(
        &self,
        _identity: &ExternalIdentityKey,
    ) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(None)
    }
    async fn get_identity(
        &self,
        _principal_id: &str,
        _provider: &str,
    ) -> anyhow::Result<Option<IamPrincipalIdentityInfo>> {
        Ok(None)
    }
    async fn find_by_ids(&self, ids: &[String]) -> anyhow::Result<Vec<IamPrincipalInfo>>;
    async fn request_principals(
        &self,
        identity: &AuthenticatedPrincipalContext,
    ) -> anyhow::Result<Vec<IamPrincipalInfo>> {
        let mut ids = vec![identity.principal_id.clone()];
        ids.extend(identity.stable_group_ids.iter().cloned());
        self.find_by_ids(&ids).await
    }
    async fn list(
        &self,
        query: &str,
        after_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<IamPrincipalInfo>>;
    async fn update_status(
        &self,
        id: &str,
        status: PrincipalStatus,
    ) -> anyhow::Result<Option<IamPrincipalInfo>>;
    async fn delete(&self, id: &str) -> anyhow::Result<bool>;
}

fn membership_context(
    identity: &AuthenticatedPrincipalContext,
) -> (Option<&'static str>, Vec<&str>) {
    let kind = match identity.kind {
        PrincipalKind::User => Some("user"),
        PrincipalKind::Workload => Some("service_account"),
        PrincipalKind::Group => None,
    };
    let mut tenants: Vec<_> = identity.tenants.iter().map(String::as_str).collect();
    tenants.extend(identity.trusted_claims.get("tenant_id").map(String::as_str));
    (kind, tenants)
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("external identity is already bound to another Principal")]
pub struct PrincipalIdentityConflict;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("principal `{id}` is still referenced by IAM records")]
pub struct PrincipalReferenced {
    pub id: String,
}
