//! Shared persistence boundary over one canonical IAM database.
//!
//! `base_sqlite` and `base_postgres` own database mechanics, shared `principal_*`
//! modules own the canonical Principal aggregate, and service submodules own
//! only their exclusive flow or authorization tables.

pub mod authn;
pub mod authz;
mod base_postgres;
mod base_sqlite;
mod principal_postgres;
mod principal_sqlite;

pub use authn::{
    AccountActivation, AuthnPostgresRepository, AuthnSqliteRepository, CredentialRepository,
    CredentialRepositoryError, IdentityBindingRepository, IdentityRepositoryError, TotpActivation,
    TotpCredential,
};
pub use authz::{
    AuthzPostgresRepository, AuthzSqliteRepository, EntitlementConflict, EntitlementRepository,
    PolicyRepository, PrincipalIdentityConflict, PrincipalReferenced, PrincipalRepository,
};
pub use base_postgres::PostgresRepository;
pub use base_sqlite::SqliteRepository;

/// Versioned `PostgreSQL` IAM schema shared by `AuthN` and `AuthZ`.
pub const POSTGRES_IAM_SCHEMA_DDL: &str =
    include_str!("../../../../migration/20260904195419/postgres/init.ddl.sql");
pub const POSTGRES_IAM_BOOTSTRAP_DML: &str =
    include_str!("../../../../migration/20260904195419/postgres/init.dml.sql");

/// Versioned `SQLite` IAM schema shared by `AuthN` and `AuthZ`.
pub const SQLITE_IAM_SCHEMA_DDL: &str =
    include_str!("../../../../migration/20260904195419/sqlite/init.ddl.sql");
pub const SQLITE_IAM_BOOTSTRAP_DML: &str =
    include_str!("../../../../migration/20260904195419/sqlite/init.dml.sql");
pub const POSTGRES_ENTITLEMENTS_SCHEMA_DDL: &str =
    include_str!("../../../../migration/20261207000000/postgres/entitlements.ddl.sql");
pub const SQLITE_ENTITLEMENTS_SCHEMA_DDL: &str =
    include_str!("../../../../migration/20261207000000/sqlite/entitlements.ddl.sql");
const IAM_SCHEMA_LOCK: i64 = 0x4155_5448_4755_4152;

/// Entity-independent database repository contract composed by AuthN/AuthZ repositories.
pub trait IAsyncRepository: Send + Sync {
    type Database: sqlx::Database;
    fn pool(&self) -> &sqlx::Pool<Self::Database>;
}
