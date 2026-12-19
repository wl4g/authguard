//! `Sqlite` principal persistence for `AuthN`.

use std::ops::Deref;

use async_trait::async_trait;

use super::{IdentityBindingRepository, IdentityRepositoryError};
use crate::model::{ExternalIdentity, ExternalIdentityKey, IamPrincipalInfo};
use crate::storage::base_sqlite::{sqlite_insert, sqlite_select};
use crate::storage::SqliteRepository;
use crate::utils::{new_uuid, parse_id};

#[derive(Debug)]
pub struct AuthnSqliteRepository {
    inner: SqliteRepository,
}

impl AuthnSqliteRepository {
    /// Opens the `SQLite`-backed `AuthN` repository.
    ///
    /// # Errors
    ///
    /// Returns an error when connection or schema initialization fails.
    pub async fn connect(config: &crate::config::SqliteProperties) -> anyhow::Result<Self> {
        Ok(Self { inner: SqliteRepository::connect(config).await? })
    }
}

impl Deref for AuthnSqliteRepository {
    type Target = SqliteRepository;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[async_trait]
impl IdentityBindingRepository for AuthnSqliteRepository {
    async fn find_principal(
        &self,
        id: &str,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        sqlite_select!(optional &self.pool, IamPrincipalInfo,
            "SELECT id, kind, display_name, status, JSON(authorization_state) AS authorization_state FROM iam_principal WHERE id = ?",
            parse_id(id)?,
        ).map_err(map_identity_error)
    }
    async fn find_principal_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        sqlite_select!(
            optional & self.pool,
            IamPrincipalInfo,
            "SELECT p.id, p.kind, p.display_name, p.status, \
                    JSON(p.authorization_state) AS authorization_state \
             FROM iam_principal p \
             JOIN iam_authn_principal_link i ON i.principal_id = p.id \
             WHERE i.provider = ? AND i.issuer = ? AND i.subject = ?",
            &identity.provider,
            &identity.issuer,
            &identity.subject,
        )
        .map_err(map_identity_error)
    }

    async fn create_principal_and_bind(
        &self,
        principal: &IamPrincipalInfo,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let claims = serde_json::to_string(&identity.claims)
            .map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let authorization_state = serde_json::to_string(&principal.authorization_state)
            .map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let mut transaction = self.pool.begin().await.map_err(map_identity_error)?;
        sqlite_insert!(
            &mut *transaction,
            "INSERT INTO iam_principal(id, kind, display_name, status, authorization_state) \
             VALUES (?, ?, ?, ?, JSON(?))",
            parse_id(&principal.id)?,
            principal.kind.as_str(),
            &principal.display_name,
            principal.status.as_str(),
            authorization_state,
        )
        .map_err(map_identity_error)?;
        sqlite_insert!(
            &mut *transaction,
            "INSERT INTO iam_authn_principal_link(\
                id, principal_id, provider, issuer, subject, claims, last_authenticated_at\
             ) VALUES (?, ?, ?, ?, ?, JSON(?), (CAST(unixepoch('subsec') * 1000 AS INTEGER)))",
            new_uuid(),
            parse_id(&principal.id)?,
            &identity.provider,
            &identity.issuer,
            &identity.subject,
            claims,
        )
        .map_err(map_identity_error)?;
        transaction.commit().await.map_err(map_identity_error)?;
        Ok(principal.clone())
    }

    async fn bind_identity(
        &self,
        principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let claims = serde_json::to_string(&identity.claims)
            .map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let mut transaction = self.pool.begin().await.map_err(map_identity_error)?;
        let principal = sqlite_select!(
            optional &mut *transaction,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, \
                    JSON(authorization_state) AS authorization_state \
             FROM iam_principal WHERE id = ?",
            parse_id(principal_id)?,
        )
        .map_err(map_identity_error)?
        .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".to_string()))?;
        sqlite_insert!(
            &mut *transaction,
            "INSERT INTO iam_authn_principal_link(\
                id, principal_id, provider, issuer, subject, claims, last_authenticated_at\
             ) VALUES (?, ?, ?, ?, ?, JSON(?), (CAST(unixepoch('subsec') * 1000 AS INTEGER)))",
            new_uuid(),
            parse_id(principal_id)?,
            &identity.provider,
            &identity.issuer,
            &identity.subject,
            claims,
        )
        .map_err(map_identity_error)?;
        transaction.commit().await.map_err(map_identity_error)?;
        Ok(principal)
    }

    async fn transfer_identity(
        &self,
        from_principal_id: &str,
        to_principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let mut transaction = self.pool.begin().await.map_err(map_identity_error)?;
        let principal = sqlite_select!(
            optional &mut *transaction,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, \
                    JSON(authorization_state) AS authorization_state \
             FROM iam_principal WHERE id = ?",
            parse_id(to_principal_id)?,
        )
        .map_err(map_identity_error)?
        .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".to_string()))?;
        let moved = sqlx::query(
            "UPDATE iam_authn_principal_link SET principal_id = ? \
             WHERE provider = ? AND issuer = ? AND subject = ? AND principal_id = ?",
        )
        .bind(parse_id(to_principal_id)?)
        .bind(&identity.provider)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(parse_id(from_principal_id)?)
        .execute(&mut *transaction)
        .await
        .map_err(map_identity_error)?;
        if moved.rows_affected() != 1 {
            return Err(IdentityRepositoryError::IdentityAlreadyBound);
        }
        sqlx::query(
            "UPDATE iam_principal SET status = 'DISABLED', updated_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER)) \
             WHERE id = ? AND NOT EXISTS (\
                SELECT 1 FROM iam_authn_principal_link WHERE principal_id = ?\
             )",
        )
        .bind(parse_id(from_principal_id)?)
        .bind(parse_id(from_principal_id)?)
        .execute(&mut *transaction)
        .await
        .map_err(map_identity_error)?;
        transaction.commit().await.map_err(map_identity_error)?;
        Ok(principal)
    }

    async fn principal_has_provider(
        &self,
        principal_id: &str,
        provider: &str,
    ) -> Result<bool, IdentityRepositoryError> {
        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(\
                SELECT 1 FROM iam_authn_principal_link \
                WHERE principal_id = ? AND provider = ?\
             )",
        )
        .bind(parse_id(principal_id)?)
        .bind(provider)
        .fetch_one(&self.pool)
        .await
        .map_err(map_identity_error)?;
        Ok(exists != 0)
    }

    async fn list_identities(
        &self,
        principal_id: &str,
    ) -> Result<Vec<crate::model::BoundIdentity>, IdentityRepositoryError> {
        sqlite_select!(
            all & self.pool,
            crate::model::BoundIdentity,
            "SELECT provider, issuer, subject FROM iam_authn_principal_link \
             WHERE principal_id = ? ORDER BY id",
            parse_id(principal_id)?,
        )
        .map_err(map_identity_error)
    }
}

fn map_identity_error(error: sqlx::Error) -> IdentityRepositoryError {
    let message = error.to_string();
    if error.into_database_error().is_some_and(|error| error.is_unique_violation()) {
        IdentityRepositoryError::IdentityAlreadyBound
    } else {
        IdentityRepositoryError::Backend(message)
    }
}
