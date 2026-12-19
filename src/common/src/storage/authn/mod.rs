//! `AuthN` persistence boundary over canonical identities and the single
//! credential table. All ceremony/challenge state lives in Redis.

mod credential;
mod credential_postgres;
mod credential_sqlite;
pub mod federation;
mod principal_postgres;
mod principal_sqlite;

pub use credential::TotpCredential;

use std::sync::Arc;

use async_trait::async_trait;
use thiserror::Error;

use crate::model::{
    CredentialIdentity, CredentialKind, ExternalIdentity, ExternalIdentityKey, IamCredential,
};
use crate::IamPrincipalInfo;

pub use principal_postgres::AuthnPostgresRepository;
pub use principal_sqlite::AuthnSqliteRepository;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityRepositoryError {
    #[error("external identity is already bound to another Principal")]
    IdentityAlreadyBound,
    #[error("identity repository failed: {0}")]
    Backend(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredentialRepositoryError {
    #[error("credential key is already registered")]
    KeyConflict,
    #[error("account activation requires an active USER Principal and unchanged credentials")]
    ActivationRejected,
    #[error("credential repository failed: {0}")]
    Backend(String),
}

pub struct AccountActivation {
    pub principal_id: String,
    pub display_name: String,
    pub create_principal: bool,
    pub identity: ExternalIdentity,
    pub password_id: String,
    pub email: String,
    pub password_hash: String,
    pub totp: Option<TotpActivation>,
    pub verified_totp_id: Option<String>,
}

pub struct TotpActivation {
    pub id: String,
    pub encrypted_secret: String,
    pub counter: u64,
}

#[async_trait]
pub trait CredentialRepository: Send + Sync {
    /// Atomically binds the primary identity and its verified password/MFA credentials.
    async fn activate_account(
        &self,
        activation: &AccountActivation,
    ) -> Result<IamPrincipalInfo, CredentialRepositoryError>;

    async fn find_by_key(
        &self,
        issuer: &str,
        kind: CredentialKind,
        credential_key: &str,
    ) -> Result<Option<CredentialIdentity>, CredentialRepositoryError>;

    async fn list_by_identity(
        &self,
        identity: &ExternalIdentityKey,
        kind: CredentialKind,
    ) -> Result<Vec<IamCredential>, CredentialRepositoryError>;

    async fn create_credential(
        &self,
        credential: &IamCredential,
    ) -> Result<(), CredentialRepositoryError>;

    async fn compare_and_swap_credential_data(
        &self,
        credential_id: &str,
        current_data: &serde_json::Value,
        credential_data: &serde_json::Value,
    ) -> Result<bool, CredentialRepositoryError>;

    async fn advance_totp_counter(
        &self,
        credential_id: &str,
        counter: u64,
    ) -> Result<bool, CredentialRepositoryError>;
    async fn totp_credentials(
        &self,
        principal_id: &str,
    ) -> Result<Vec<TotpCredential>, CredentialRepositoryError>;
    async fn set_totp_credential(
        &self,
        principal_id: &str,
        id: &str,
        secret: &str,
        counter: u64,
    ) -> Result<(), CredentialRepositoryError>;
}

#[async_trait]
pub trait IdentityBindingRepository: Send + Sync {
    async fn find_principal(
        &self,
        id: &str,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError>;
    async fn find_principal_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError>;
    async fn create_principal_and_bind(
        &self,
        principal: &IamPrincipalInfo,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError>;
    async fn bind_identity(
        &self,
        principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError>;
    /// Moves one proven identity from an unclaimed account to the target
    /// Principal and disables the source if no identities remain.
    async fn transfer_identity(
        &self,
        from_principal_id: &str,
        to_principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError>;
    async fn principal_has_provider(
        &self,
        principal_id: &str,
        provider: &str,
    ) -> Result<bool, IdentityRepositoryError>;
    /// Lists bound identities in creation order (`UUIDv7` row identifiers).
    async fn list_identities(
        &self,
        principal_id: &str,
    ) -> Result<Vec<crate::model::BoundIdentity>, IdentityRepositoryError>;
}

#[async_trait]
impl<T: IdentityBindingRepository + ?Sized> IdentityBindingRepository for Arc<T> {
    async fn find_principal(
        &self,
        id: &str,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        (**self).find_principal(id).await
    }
    async fn find_principal_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        (**self).find_principal_by_identity(identity).await
    }
    async fn create_principal_and_bind(
        &self,
        principal: &IamPrincipalInfo,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        (**self).create_principal_and_bind(principal, identity).await
    }
    async fn bind_identity(
        &self,
        principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        (**self).bind_identity(principal_id, identity).await
    }
    async fn transfer_identity(
        &self,
        from_principal_id: &str,
        to_principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        (**self).transfer_identity(from_principal_id, to_principal_id, identity).await
    }
    async fn principal_has_provider(
        &self,
        principal_id: &str,
        provider: &str,
    ) -> Result<bool, IdentityRepositoryError> {
        (**self).principal_has_provider(principal_id, provider).await
    }
    async fn list_identities(
        &self,
        principal_id: &str,
    ) -> Result<Vec<crate::model::BoundIdentity>, IdentityRepositoryError> {
        (**self).list_identities(principal_id).await
    }
}

impl From<crate::utils::CanonicalValueError> for IdentityRepositoryError {
    fn from(error: crate::utils::CanonicalValueError) -> Self {
        Self::Backend(error.to_string())
    }
}
impl From<crate::utils::CanonicalValueError> for CredentialRepositoryError {
    fn from(error: crate::utils::CanonicalValueError) -> Self {
        Self::Backend(error.to_string())
    }
}
