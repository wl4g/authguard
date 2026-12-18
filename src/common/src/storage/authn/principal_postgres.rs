//! `Postgres` principal persistence for `AuthN`.

use std::ops::Deref;

use async_trait::async_trait;

use super::{IdentityBindingRepository, IdentityRepositoryError};
use crate::model::{ExternalIdentity, ExternalIdentityKey, IamPrincipalInfo};
use crate::storage::base_postgres::{postgres_insert, postgres_select};
use crate::storage::PostgresRepository;
use crate::utils::{new_uuid, parse_id};

#[derive(Debug)]
pub struct AuthnPostgresRepository {
    inner: PostgresRepository,
}

impl AuthnPostgresRepository {
    /// Opens the `PostgreSQL`-backed `AuthN` repository.
    ///
    /// # Errors
    ///
    /// Returns an error when connection or schema initialization fails.
    pub async fn connect(config: &crate::config::PostgresProperties) -> anyhow::Result<Self> {
        Ok(Self { inner: PostgresRepository::connect(config).await? })
    }
}

impl Deref for AuthnPostgresRepository {
    type Target = PostgresRepository;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[async_trait]
impl IdentityBindingRepository for AuthnPostgresRepository {
    async fn find_principal(
        &self,
        id: &str,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        postgres_select!(optional &self.pool, IamPrincipalInfo,
            "SELECT id, kind, display_name, status, authorization_state FROM iam_principal WHERE id = $1",
            parse_id(id)?,
        ).map_err(map_identity_error)
    }
    async fn find_principal_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        postgres_select!(
            optional & self.pool,
            IamPrincipalInfo,
            "SELECT p.id, p.kind, p.display_name, p.status, p.authorization_state \
             FROM iam_principal p \
             JOIN iam_authn_principal_link i ON i.principal_id = p.id \
             WHERE i.provider = $1 AND i.issuer = $2 AND i.subject = $3",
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
        let claims = serde_json::to_value(&identity.claims)
            .map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let authorization_state = serde_json::to_value(&principal.authorization_state)
            .map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let mut transaction = self.pool.begin().await.map_err(map_identity_error)?;
        postgres_insert!(
            &mut *transaction,
            "INSERT INTO iam_principal(id, kind, display_name, status, authorization_state) \
             VALUES ($1, $2, $3, $4, $5)",
            parse_id(&principal.id)?,
            principal.kind.as_str(),
            &principal.display_name,
            principal.status.as_str(),
            authorization_state,
        )
        .map_err(map_identity_error)?;
        postgres_insert!(
            &mut *transaction,
            "INSERT INTO iam_authn_principal_link(\
                id, principal_id, provider, issuer, subject, claims, last_authenticated_at\
             ) VALUES ($1, $2, $3, $4, $5, $6, (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT))",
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
        let claims = serde_json::to_value(&identity.claims)
            .map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let mut transaction = self.pool.begin().await.map_err(map_identity_error)?;
        let principal = postgres_select!(
            optional &mut *transaction,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, authorization_state \
             FROM iam_principal WHERE id = $1",
            parse_id(principal_id)?,
        )
        .map_err(map_identity_error)?
        .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".to_string()))?;
        postgres_insert!(
            &mut *transaction,
            "INSERT INTO iam_authn_principal_link(\
                id, principal_id, provider, issuer, subject, claims, last_authenticated_at\
             ) VALUES ($1, $2, $3, $4, $5, $6, (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT))",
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
        let principal = postgres_select!(
            optional &mut *transaction,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, authorization_state \
             FROM iam_principal WHERE id = $1",
            parse_id(to_principal_id)?,
        )
        .map_err(map_identity_error)?
        .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".to_string()))?;
        let moved = sqlx::query(
            "UPDATE iam_authn_principal_link SET principal_id = $1 \
             WHERE provider = $2 AND issuer = $3 AND subject = $4 AND principal_id = $5",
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
            "UPDATE iam_principal SET status = 'DISABLED', updated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             WHERE id = $1 AND NOT EXISTS (\
                SELECT 1 FROM iam_authn_principal_link WHERE principal_id = $1\
             )",
        )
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
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(\
                SELECT 1 FROM iam_authn_principal_link \
                WHERE principal_id = $1 AND provider = $2\
             )",
        )
        .bind(parse_id(principal_id)?)
        .bind(provider)
        .fetch_one(&self.pool)
        .await
        .map_err(map_identity_error)
    }

    async fn list_identities(
        &self,
        principal_id: &str,
    ) -> Result<Vec<crate::model::BoundIdentity>, IdentityRepositoryError> {
        postgres_select!(
            all & self.pool,
            crate::model::BoundIdentity,
            "SELECT provider, issuer, subject FROM iam_authn_principal_link \
             WHERE principal_id = $1 ORDER BY id",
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
