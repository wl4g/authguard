pub(crate) mod registration;
pub(crate) mod totp;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

const DUMMY_PASSWORD: &str = "authguard-constant-time-placeholder";

#[derive(Clone)]
pub(crate) struct PasswordVerifier {
    minimum_length: usize,
    dummy_hash: String,
}

impl PasswordVerifier {
    pub(crate) fn new(minimum_length: usize) -> anyhow::Result<Self> {
        Ok(Self { minimum_length, dummy_hash: PasswordVerifier::hash_sync(DUMMY_PASSWORD)? })
    }

    pub(crate) fn validate_new(&self, password: &str) -> bool {
        password.len() >= self.minimum_length && password.len() <= 1024
    }

    pub(crate) async fn hash(&self, password: String) -> anyhow::Result<String> {
        tokio::task::spawn_blocking(move || PasswordVerifier::hash_sync(&password)).await?
    }

    pub(crate) async fn verify(&self, password: String, encoded_hash: Option<String>) -> bool {
        let hash = encoded_hash.unwrap_or_else(|| self.dummy_hash.clone());
        tokio::task::spawn_blocking(move || PasswordVerifier::verify_sync(&password, &hash))
            .await
            .unwrap_or(false)
    }
}

impl PasswordVerifier {
    fn argon2id() -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
    }

    fn hash_sync(password: &str) -> anyhow::Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        PasswordVerifier::argon2id()
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|error| anyhow::anyhow!(error.to_string()))
    }

    fn verify_sync(password: &str, encoded_hash: &str) -> bool {
        PasswordHash::new(encoded_hash).is_ok_and(|hash| {
            PasswordVerifier::argon2id().verify_password(password.as_bytes(), &hash).is_ok()
        })
    }
}

impl PasswordVerifier {
    pub(crate) fn normalize_login(
        login: &str,
    ) -> Result<String, crate::provider::principal::AuthenticationError> {
        let login = login.trim().to_lowercase();
        if login.is_empty() || login.len() > 320 {
            return Err(crate::provider::principal::AuthenticationError::InvalidRequest(
                "login must be between 1 and 320 bytes",
            ));
        }
        Ok(login)
    }

    pub(crate) async fn authenticate(
        &self,
        credentials: &dyn authguard_common::storage::CredentialRepository,
        issuer: &str,
        login: &str,
        password: String,
    ) -> Result<
        authguard_common::model::AuthenticationResult,
        crate::provider::principal::AuthenticationError,
    > {
        use crate::provider::principal::AuthenticationError;
        let login = Self::normalize_login(login)?;
        let found = credentials
            .find_by_key(issuer, authguard_common::model::CredentialKind::Password, &login)
            .await
            .map_err(AuthenticationError::Credential)?;
        let hash = found.as_ref().and_then(|entry| entry.credential.secret_data.clone());
        if !self.verify(password, hash).await {
            return Err(AuthenticationError::InvalidCredentials("invalid credentials"));
        }
        let found = found.ok_or(AuthenticationError::InvalidCredentials("invalid credentials"))?;
        Ok(authguard_common::model::AuthenticationResult::new(
            found.external_identity,
            ["pwd"],
            None,
            chrono::Utc::now(),
        ))
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/password/password.rs"]
mod tests;
