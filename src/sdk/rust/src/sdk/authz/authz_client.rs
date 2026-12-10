//! Unified authorization entry point.

use super::{
    util, AccessError, AccessFilter, CurrentScopeError, GrpcAccessContextResolver,
    HeaderAccessContextResolver, HttpHeaderAccessFilter, IAccessContextResolver, RequestAccess,
    ResourceSqlMapping, SqlScope, GRPC_TARGET_ENV,
};
use std::sync::Arc;

pub struct AuthguardAuthzClient {
    resolvers: Vec<Arc<dyn IAccessContextResolver>>,
    gateway: Option<super::filter::gateway_token::GatewayTokenVerifier>,
}

impl AuthguardAuthzClient {
    #[must_use]
    pub fn new(resolvers: Vec<Arc<dyn IAccessContextResolver>>) -> Self {
        Self { resolvers, gateway: None }
    }

    /// Loads direct-context verification and an optional gRPC scope resolver.
    ///
    /// # Errors
    /// Rejects missing HMAC credentials or invalid configured resolver transport.
    pub fn from_env() -> Result<Self, AccessError> {
        let mut resolvers: Vec<Arc<dyn IAccessContextResolver>> =
            vec![Arc::new(HeaderAccessContextResolver::from_env()?)];
        if std::env::var(GRPC_TARGET_ENV).is_ok_and(|value| !value.trim().is_empty()) {
            resolvers.push(Arc::new(GrpcAccessContextResolver::from_env()?));
        }
        Ok(Self { resolvers, gateway: None })
    }

    /// Binds token verification to the application ID declared by the business service.
    ///
    /// # Errors
    /// Rejects missing public keys or an empty application ID.
    pub fn for_application(mut self, application: &str) -> Result<Self, AccessError> {
        self.gateway =
            Some(super::filter::gateway_token::GatewayTokenVerifier::from_env(application)?);
        Ok(self)
    }

    #[must_use]
    pub fn for_http_filter(&self) -> HttpHeaderAccessFilter {
        HttpHeaderAccessFilter { access_filter: self.for_access_filter() }
    }

    #[must_use]
    pub fn for_access_filter(&self) -> AccessFilter {
        AccessFilter { resolvers: self.resolvers.clone(), gateway: self.gateway.clone() }
    }

    /// Compiles the current request's action-bound SQL scope.
    ///
    /// # Errors
    /// Rejects missing/mismatched request access or unsupported resource mappings.
    pub fn current_scope_for_action(
        action: &str,
        mapping: &ResourceSqlMapping,
    ) -> Result<SqlScope, CurrentScopeError> {
        util::current_scope_for_action(action, mapping)
    }

    /// Compiles an explicit request's action-bound SQL scope.
    ///
    /// # Errors
    /// Rejects mismatched actions or unsupported resource mappings.
    pub fn scope_for_action(
        access: &RequestAccess,
        action: &str,
        mapping: &ResourceSqlMapping,
    ) -> Result<SqlScope, CurrentScopeError> {
        util::scope_for_action(access, action, mapping)
    }

    /// Validates the action and compiles entitlement-aware SQL scope for `table`.
    ///
    /// # Errors
    /// Returns an action mismatch or SQL compilation error.
    pub fn scope_for_table(
        access: &RequestAccess,
        action: &str,
        table: &str,
        mapping: &ResourceSqlMapping,
    ) -> Result<SqlScope, CurrentScopeError> {
        util::scope_for_table(access, action, table, mapping)
    }
}
