use super::role::{
    binding_restriction, insert_role_binding, publish_role_version, read_published_roles,
    StoredRoleBinding as VersionedRoleBinding, StoredRoleVersion, ROLE_BINDINGS, ROLE_POLICIES,
};
use super::PolicyRepository;
use crate::model::role::{PublishedRole, PublishedRoleBinding, RoleDefinition};
use crate::storage::PostgresRepository;
use crate::utils::parse_id;
use anyhow::Context as _;
use async_trait::async_trait;
use std::ops::Deref;
use uuid::Uuid;

#[derive(Debug)]
pub struct AuthzPostgresRepository {
    inner: PostgresRepository,
}

impl AuthzPostgresRepository {
    /// Opens the PostgreSQL-backed `AuthZ` aggregate repository.
    ///
    /// # Errors
    ///
    /// Returns an error when connection or schema initialization fails.
    pub async fn connect(config: &crate::config::PostgresProperties) -> anyhow::Result<Self> {
        Ok(Self { inner: PostgresRepository::connect(config).await? })
    }
}

impl Deref for AuthzPostgresRepository {
    type Target = PostgresRepository;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[async_trait]
impl PolicyRepository for AuthzPostgresRepository {
    async fn published_definitions(
        &self,
    ) -> anyhow::Result<Vec<crate::model::policy::PublishedPolicy>> {
        sqlx::query_as::<_, super::entitlement::StoredPublishedPolicy>(
            "SELECT id, urn, scope, method, status, version, description, statements, resource_mapping
             FROM iam_authz_policy ORDER BY service, scope, version DESC, urn",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|row| Ok(crate::model::policy::PublishedPolicy {
            id: row.id.to_string(), definition: row.definition.try_into()?,
        }))
        .collect()
    }

    async fn publish_role(&self, role: &RoleDefinition) -> anyhow::Result<PublishedRole> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(0x4155_5448_504f_4c59_i64)
            .execute(&mut *tx)
            .await?;
        let result = publish_role_version!(tx, role);
        tx.commit().await?;
        Ok(result)
    }

    async fn published_roles(&self) -> anyhow::Result<Vec<PublishedRole>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let result = read_published_roles!(tx);
        tx.commit().await?;
        Ok(result)
    }

    async fn grant_role(&self, binding: &PublishedRoleBinding) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(0x4155_5448_504f_4c59_i64)
            .execute(&mut *tx)
            .await?;
        let created = insert_role_binding!(tx, binding);
        tx.commit().await?;
        Ok(created)
    }

    async fn replace_role_binding(
        &self,
        old_id: &str,
        binding: &PublishedRoleBinding,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(0x4155_5448_504f_4c59_i64)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query(
            "UPDATE iam_authz_binding SET revoked_by = $2, revoked_at = $3
             WHERE id = $1 AND role_id IS NOT NULL AND request_id IS NULL AND revoked_at IS NULL",
        )
        .bind(parse_id(old_id)?)
        .bind(parse_id(&binding.granted_by)?)
        .bind(binding.granted_at)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        anyhow::ensure!(
            insert_role_binding!(tx, binding),
            "duplicate or inactive replacement binding"
        );
        tx.commit().await?;
        Ok(true)
    }

    async fn published_role_bindings(&self) -> anyhow::Result<Vec<PublishedRoleBinding>> {
        Ok(sqlx::query_as::<_, VersionedRoleBinding>(ROLE_BINDINGS)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn revoke_role(&self, id: &str, actor: &str, now: i64) -> anyhow::Result<bool> {
        let result = sqlx::query(
            "UPDATE iam_authz_binding SET revoked_by = $2, revoked_at = $3
             WHERE id = $1 AND role_id IS NOT NULL AND revoked_at IS NULL",
        )
        .bind(parse_id(id)?)
        .bind(parse_id(actor)?)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn import_policies(
        &self,
        manifest: &crate::model::policy::PolicyManifest,
    ) -> anyhow::Result<()> {
        super::EntitlementRepository::import_business(self, manifest).await
    }

    async fn register_project(
        &self,
        key: &str,
        project: &crate::model::policy::ProjectDefinition,
    ) -> anyhow::Result<()> {
        super::EntitlementRepository::register_business_project(self, key, project).await
    }

    async fn revision(&self) -> anyhow::Result<u64> {
        let stamp =
            sqlx::query_scalar::<_, i64>(super::CATALOG_REVISION).fetch_one(&self.pool).await?;
        Ok(u64::try_from(stamp)?)
    }

    async fn ping(&self) -> anyhow::Result<()> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .context("ping PostgreSQL authorization storage")?;
        Ok(())
    }
}
