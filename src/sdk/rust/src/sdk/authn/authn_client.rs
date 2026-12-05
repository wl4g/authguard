//! Stateless factories for authentication features.

use super::workloadidentity::{
    WorkloadIdentityClient, WorkloadIdentityError, WorkloadIdentityOptions,
};

/// A factory namespace with no constructible instance or global token cache.
pub enum AuthguardAuthnClient {}

impl AuthguardAuthnClient {
    /// Loads the configured workload identity.
    ///
    /// # Errors
    /// Rejects invalid identity, endpoint or TLS configuration.
    pub fn from_env() -> Result<WorkloadIdentityClient, WorkloadIdentityError> {
        WorkloadIdentityClient::from_env()
    }

    /// Creates the environment-configured workload feature.
    ///
    /// # Errors
    /// Rejects invalid identity, endpoint or TLS configuration.
    pub fn for_workload_identity() -> Result<WorkloadIdentityClient, WorkloadIdentityError> {
        Self::from_env()
    }

    /// Creates a workload feature from explicit options.
    ///
    /// # Errors
    /// Rejects invalid identity, endpoint or TLS configuration.
    pub fn for_workload_identity_with(
        options: WorkloadIdentityOptions,
    ) -> Result<WorkloadIdentityClient, WorkloadIdentityError> {
        WorkloadIdentityClient::new(options)
    }
}
