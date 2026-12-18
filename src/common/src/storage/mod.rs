//! Shared persistence boundary over one canonical IAM database.
//!
//! Database connection and migration code is shared by the `AuthN` and `AuthZ` repositories.

pub mod authn;
pub mod authz;
mod base_postgres;
mod base_sqlite;
mod migration;

pub use authn::{
    AccountActivation, AuthnPostgresRepository, AuthnSqliteRepository, CredentialRepository,
    CredentialRepositoryError, IdentityBindingRepository, IdentityRepositoryError, TotpActivation,
    TotpCredential,
};
pub use authz::{
    AuthzPostgresRepository, AuthzSqliteRepository, EntitlementApprovalRequired,
    EntitlementConflict, EntitlementRepository, EntitlementRestrictionInvalid, PolicyRepository,
    PrincipalIdentityConflict, PrincipalReferenced, PrincipalRepository,
};
pub use base_postgres::PostgresRepository;
pub use base_sqlite::SqliteRepository;

/// Entity-independent database repository contract composed by AuthN/AuthZ repositories.
pub trait IAsyncRepository: Send + Sync {
    type Database: sqlx::Database;
    fn pool(&self) -> &sqlx::Pool<Self::Database>;
}
