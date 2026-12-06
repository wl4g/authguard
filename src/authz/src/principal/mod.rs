//! Optional `AuthZ` API Principal federation and materialization.

mod keycloak;
mod ldap;
mod scim;

use anyhow::Context;
use std::sync::Arc;

use crate::handler::PrincipalHandler;
pub use authguard_common::principal::*;
pub use keycloak::KeycloakPrincipalDiscovery;
pub use ldap::LdapPrincipalDiscovery;
pub use scim::{
    ScimErrorResponse, ScimGroupResource, ScimListQuery, ScimListResponse, ScimPatchRequest,
    ScimPrincipalDiscovery, ScimSearchDiscovery, ScimUserResource, ERROR_SCHEMA, LIST_SCHEMA,
};
pub(crate) use scim::{
    ScimProjectionEvent, ScimProvisioningRequest, ScimResource, ScimStoredResource,
};

pub struct PrincipalDiscoveryComponent {
    handler: PrincipalHandler,
}

impl PrincipalDiscoveryComponent {
    /// Opens enabled API federation connectors and optional SCIM
    /// projection into a ready [`PrincipalHandler`].
    ///
    /// # Errors
    ///
    /// Returns a configuration or credential error.
    pub fn new(repository: Arc<dyn crate::storage::PrincipalRepository>) -> anyhow::Result<Self> {
        let app_config = crate::config::AppConfig::get();
        let config = &app_config.get_authz().principal_discovery;
        let mut federated: Vec<Arc<dyn IPrincipalSearchDiscovery>> = Vec::new();
        if config.keycloak.enabled {
            let provider = KeycloakPrincipalDiscovery::new(&config.keycloak)
                .context("configure Keycloak Principal discovery")?;
            Self::add_search_provider(&mut federated, provider)?;
        }
        if config.ldap.enabled {
            let provider = LdapPrincipalDiscovery::new(&config.ldap)
                .context("configure LDAP Principal discovery")?;
            Self::add_search_provider(&mut federated, provider)?;
        }
        if config.custom.enabled {
            let provider = CustomPrincipalDiscovery::new(&config.custom)
                .context("configure custom Principal discovery")?;
            Self::add_search_provider(&mut federated, provider)?;
        }
        if config.scim.enabled && !config.scim.endpoint.is_empty() {
            Self::add_search_provider(&mut federated, ScimSearchDiscovery::new(&config.scim)?)?;
        }
        let scim = config
            .scim
            .enabled
            .then(|| ScimPrincipalDiscovery::new("scim", config.scim.issuer()))
            .transpose()
            .context("configure SCIM Principal discovery")?;
        let federated_provider_count = federated.len();
        let handler = PrincipalHandler::new(repository, federated, scim);
        tracing::info!(
            authguard.principal.federated_provider_count = federated_provider_count,
            authguard.principal.scim_enabled = config.scim.enabled,
            "principal pull discovery and push provisioning configured"
        );
        Ok(Self { handler })
    }

    #[must_use]
    pub fn handler(&self) -> PrincipalHandler {
        self.handler.clone()
    }

    /// Adds one search provider, rejecting duplicate protocol identifiers.
    ///
    /// Each `FED_KEYCLOAK`/`FED_LDAP`/`FED_CUSTOM` protocol may be configured
    /// at most once, because search filtering and resolution dispatch on the
    /// protocol identifier.
    fn add_search_provider<T>(
        providers: &mut Vec<Arc<dyn IPrincipalSearchDiscovery>>,
        provider: T,
    ) -> anyhow::Result<()>
    where
        T: IPrincipalDiscovery<PrincipalSearchQuery, Output = PrincipalSearchPage>,
    {
        let protocol = provider.provider();
        if providers.iter().any(|existing| existing.provider() == protocol) {
            anyhow::bail!(PrincipalDiscoveryError::InvalidConfiguration(format!(
                "search provider protocol `{protocol}` is already configured"
            )));
        }
        providers.push(Arc::new(provider));
        Ok(())
    }
}
