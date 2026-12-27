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
struct StoredProvider {
    id: String,
    tenant_id: String,
    protocol: String,
    enabled: bool,
    email_domain: String,
    display_name: String,
    config_json: Value,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<StoredProvider> for FederationProvider {
    type Error = sqlx::Error;

    fn try_from(row: StoredProvider) -> Result<Self, Self::Error> {
        let timestamp = |value| {
            DateTime::from_timestamp_millis(value).ok_or_else(|| {
                sqlx::Error::Decode(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid federation provider timestamp",
                    )
                    .into(),
                )
            })
        };
        Ok(Self {
            id: row.id,
            tenant_id: row.tenant_id,
            protocol: row.protocol,
            enabled: row.enabled,
            email_domain: row.email_domain,
            display_name: row.display_name,
            config_json: row.config_json,
            created_at: timestamp(row.created_at)?,
            updated_at: timestamp(row.updated_at)?,
        })
    }
}

#[derive(sqlx::FromRow)]
pub struct FederationRoute {
    pub id: String,
    pub protocol: String,
    pub display_name: String,
}

#[derive(Debug, Error)]
pub enum FederationRepositoryError {
    #[error("the provider ID, email domain, or enabled tenant SSO registration conflicts")]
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
    "name AS id, tenant_id, protocol, enabled, email_domain, display_name, config_json, created_at, updated_at";

// SQLx binds the same positional parameters on both supported databases.
macro_rules! impl_repository {
    ($repository:ty) => {
        #[async_trait]
        impl FederationRepository for $repository {
            async fn discover(&self, domain: &str) -> Result<Option<FederationRoute>, FederationRepositoryError> {
                Ok(sqlx::query_as("SELECT name AS id, protocol, display_name FROM iam_authn_federation_provider WHERE email_domain = $1 AND enabled = TRUE")
                    .bind(domain)
                    .fetch_optional(&self.pool)
                    .await?)
            }

            async fn find(&self, id: &str) -> Result<Option<FederationProvider>, FederationRepositoryError> {
                let query = format!("SELECT {PROVIDER_FIELDS} FROM iam_authn_federation_provider WHERE name = $1");
                Ok(sqlx::query_as::<_, StoredProvider>(&query)
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await?
                    .map(FederationProvider::try_from)
                    .transpose()?)
            }

            async fn list(&self) -> Result<Vec<FederationProvider>, FederationRepositoryError> {
                let query = format!("SELECT {PROVIDER_FIELDS} FROM iam_authn_federation_provider ORDER BY name");
                Ok(sqlx::query_as::<_, StoredProvider>(&query)
                    .fetch_all(&self.pool)
                    .await?
                    .into_iter()
                    .map(FederationProvider::try_from)
                    .collect::<Result<_, _>>()?)
            }

            async fn create(&self, provider: &FederationProvider) -> Result<FederationProvider, FederationRepositoryError> {
                let query = format!(
                    "INSERT INTO iam_authn_federation_provider \
                     (id, name, tenant_id, protocol, enabled, email_domain, display_name, config_json, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {PROVIDER_FIELDS}"
                );
                Ok(sqlx::query_as::<_, StoredProvider>(&query)
                    .bind(crate::utils::new_uuid())
                    .bind(&provider.id)
                    .bind(&provider.tenant_id)
                    .bind(&provider.protocol)
                    .bind(provider.enabled)
                    .bind(&provider.email_domain)
                    .bind(&provider.display_name)
                    .bind(&provider.config_json)
                    .bind(provider.created_at.timestamp_millis())
                    .bind(provider.updated_at.timestamp_millis())
                    .fetch_one(&self.pool)
                    .await?
                    .try_into()?)
            }

            async fn update(&self, provider: &FederationProvider, expected: DateTime<Utc>) -> Result<FederationProvider, FederationRepositoryError> {
                let query = format!(
                    "UPDATE iam_authn_federation_provider SET tenant_id = $2, protocol = $3, enabled = $4, \
                     email_domain = $5, display_name = $6, config_json = $7, updated_at = $8 \
                     WHERE name = $1 AND updated_at = $9 RETURNING {PROVIDER_FIELDS}"
                );
                let expected = expected.timestamp_millis();
                let revision = provider.updated_at.timestamp_millis().max(expected + 1);
                Ok(sqlx::query_as::<_, StoredProvider>(&query)
                    .bind(&provider.id)
                    .bind(&provider.tenant_id)
                    .bind(&provider.protocol)
                    .bind(provider.enabled)
                    .bind(&provider.email_domain)
                    .bind(&provider.display_name)
                    .bind(&provider.config_json)
                    .bind(revision)
                    .bind(expected)
                    .fetch_optional(&self.pool)
                    .await?
                    .ok_or(FederationRepositoryError::Stale)?
                    .try_into()?)
            }

            async fn delete(&self, id: &str) -> Result<bool, FederationRepositoryError> {
                Ok(sqlx::query("DELETE FROM iam_authn_federation_provider WHERE name = $1")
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
