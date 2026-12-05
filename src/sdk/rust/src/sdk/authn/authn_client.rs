//! Unified authentication entry point.

use super::workloadidentity::{
    WorkloadIdentityClient, WorkloadIdentityError, WorkloadIdentityOptions,
};
use std::sync::Arc;

pub struct AuthguardAuthnClient {
    workload_identity: Arc<WorkloadIdentityClient>,
}

impl AuthguardAuthnClient {
    /// Creates the authentication entry from explicit workload options.
    ///
    /// # Errors
    /// Rejects invalid identity, endpoint or TLS configuration.
    pub fn new(options: WorkloadIdentityOptions) -> Result<Self, WorkloadIdentityError> {
        Ok(Self { workload_identity: Arc::new(WorkloadIdentityClient::new(options)?) })
    }

    /// Loads the authentication entry and its environment-configured feature.
    ///
    /// # Errors
    /// Rejects invalid identity, endpoint or TLS configuration.
    pub fn from_env() -> Result<Self, WorkloadIdentityError> {
        Ok(Self { workload_identity: Arc::new(WorkloadIdentityClient::from_env()?) })
    }

    /// Reuses the configured workload feature and its token cache.
    #[must_use]
    pub fn for_workload_identity(&self) -> Arc<WorkloadIdentityClient> {
        self.workload_identity.clone()
    }

    /// Creates an independent workload feature from explicit options.
    ///
    /// # Errors
    /// Rejects invalid identity, endpoint or TLS configuration.
    pub fn for_workload_identity_with(
        &self,
        options: WorkloadIdentityOptions,
    ) -> Result<Arc<WorkloadIdentityClient>, WorkloadIdentityError> {
        WorkloadIdentityClient::new(options).map(Arc::new)
    }
}
