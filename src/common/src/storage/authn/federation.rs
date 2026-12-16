//! Persistence for dynamic federation registrations.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use super::{AuthnPostgresRepository, AuthnSqliteRepository};

#[derive(Clone, Serialize, sqlx::FromRow)]
pub struct FederationProvider {
    pub id: String,
    pub tenant_id: String,
    pub protocol: String,
    pub enabled: bool,
    pub email_domain: String,
    pub display_name: String,
    pub config_json: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
pub struct FederationRoute {
    pub id: String,
    pub protocol: String,
}

#[derive(Debug, Error)]
pub enum FederationRepositoryError {
    #[error("the provider ID or email domain is already registered")]
    Conflict,
    #[error("the provider changed during the operation")]
    Stale,
    #[error("federation persistence failed")]
    Backend(#[source] sqlx::Error),
}

impl From<sqlx::Error> for FederationRepositoryError {
    fn from(error: sqlx::Error) -> Self {
        if error.as_database_error().is_some_and(sqlx::error::DatabaseError::is_unique_violation) {
            Self::Conflict
        } else {
            Self::Backend(error)
        }
    }
}

#[async_trait]
pub trait FederationRepository: Send + Sync {
    async fn discover(
        &self,
        domain: &str,
    ) -> Result<Option<FederationRoute>, FederationRepositoryError>;
    async fn find(&self, id: &str)
        -> Result<Option<FederationProvider>, FederationRepositoryError>;
    async fn list(&self) -> Result<Vec<FederationProvider>, FederationRepositoryError>;
    async fn create(
        &self,
        provider: &FederationProvider,
    ) -> Result<FederationProvider, FederationRepositoryError>;
    async fn update(
        &self,
        provider: &FederationProvider,
        expected: DateTime<Utc>,
    ) -> Result<FederationProvider, FederationRepositoryError>;
    async fn delete(&self, id: &str) -> Result<bool, FederationRepositoryError>;
}

const PROVIDER_FIELDS: &str =
    "id, tenant_id, protocol, enabled, email_domain, display_name, config_json, created_at, updated_at";

// SQLx binds the same positional parameters on both supported databases.
macro_rules! impl_repository {
    ($repository:ty) => {
        #[async_trait]
        impl FederationRepository for $repository {
            async fn discover(&self, domain: &str) -> Result<Option<FederationRoute>, FederationRepositoryError> {
                Ok(sqlx::query_as("SELECT id, protocol FROM iam_federation_provider WHERE email_domain = $1 AND enabled = TRUE")
                    .bind(domain)
                    .fetch_optional(&self.pool)
                    .await?)
            }

            async fn find(&self, id: &str) -> Result<Option<FederationProvider>, FederationRepositoryError> {
                let query = format!("SELECT {PROVIDER_FIELDS} FROM iam_federation_provider WHERE id = $1");
                Ok(sqlx::query_as(&query).bind(id).fetch_optional(&self.pool).await?)
            }

            async fn list(&self) -> Result<Vec<FederationProvider>, FederationRepositoryError> {
                let query = format!("SELECT {PROVIDER_FIELDS} FROM iam_federation_provider ORDER BY id");
                Ok(sqlx::query_as(&query).fetch_all(&self.pool).await?)
            }

            async fn create(&self, provider: &FederationProvider) -> Result<FederationProvider, FederationRepositoryError> {
                let query = format!(
                    "INSERT INTO iam_federation_provider ({PROVIDER_FIELDS}) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {PROVIDER_FIELDS}"
                );
                Ok(sqlx::query_as(&query)
                    .bind(&provider.id)
                    .bind(&provider.tenant_id)
                    .bind(&provider.protocol)
                    .bind(provider.enabled)
                    .bind(&provider.email_domain)
                    .bind(&provider.display_name)
                    .bind(&provider.config_json)
                    .bind(provider.created_at)
                    .bind(provider.updated_at)
                    .fetch_one(&self.pool)
                    .await?)
            }

            async fn update(&self, provider: &FederationProvider, expected: DateTime<Utc>) -> Result<FederationProvider, FederationRepositoryError> {
                let query = format!(
                    "UPDATE iam_federation_provider SET tenant_id = $2, protocol = $3, enabled = $4, \
                     email_domain = $5, display_name = $6, config_json = $7, updated_at = $8 \
                     WHERE id = $1 AND updated_at = $9 RETURNING {PROVIDER_FIELDS}"
                );
                sqlx::query_as(&query)
                    .bind(&provider.id)
                    .bind(&provider.tenant_id)
                    .bind(&provider.protocol)
                    .bind(provider.enabled)
                    .bind(&provider.email_domain)
                    .bind(&provider.display_name)
                    .bind(&provider.config_json)
                    .bind(provider.updated_at)
                    .bind(expected)
                    .fetch_optional(&self.pool)
                    .await?
                    .ok_or(FederationRepositoryError::Stale)
            }

            async fn delete(&self, id: &str) -> Result<bool, FederationRepositoryError> {
                Ok(sqlx::query("DELETE FROM iam_federation_provider WHERE id = $1")
                    .bind(id)
                    .execute(&self.pool)
                    .await?
                    .rows_affected() == 1)
            }
        }
    };
}

impl_repository!(AuthnSqliteRepository);
impl_repository!(AuthnPostgresRepository);
