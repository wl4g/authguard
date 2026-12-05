//! Unified entry point for authentication features.

use super::{WorkloadIdentityClient, WorkloadIdentityError};

pub struct AuthnClient {
    pub workload_identity: WorkloadIdentityClient,
}

impl AuthnClient {
    #[must_use]
    pub fn new(workload_identity: WorkloadIdentityClient) -> Self {
        Self { workload_identity }
    }

    /// Loads the configured workload identity.
    ///
    /// # Errors
    /// Returns workload identity configuration or TLS initialization failures.
    pub fn from_env() -> Result<Self, WorkloadIdentityError> {
        Ok(Self::new(WorkloadIdentityClient::from_env()?))
    }
}
