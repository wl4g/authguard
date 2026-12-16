//! `AuthN` process bootstrap and listener lifecycle.

use anyhow::Context as _;
use authguard_common::apm::{init_telemetry, AuthnMetrics, TelemetryConfig};
use authguard_common::config::AppConfig;
use authguard_common::utils::tls::TlsServer;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::provider::password::totp::TotpService;
use crate::provider::principal::PrincipalProvider;
use authguard_common::cache::ICache;
use authguard_common::storage::authn::federation::FederationRepository;
use authguard_common::storage::{
    CredentialRepository, EntitlementRepository, IdentityBindingRepository,
};
use std::sync::Arc;

pub struct AuthnServer {
    pub(crate) principals: Arc<PrincipalProvider>,
    pub(crate) oidc: Arc<OidcIssuer>,
    pub(crate) credentials: Arc<dyn CredentialRepository>,
    pub(crate) challenges: Option<Arc<dyn ICache>>,
    pub(crate) federation: Arc<dyn FederationRepository>,
    pub(crate) dynamic_federation: bool,
    pub(crate) federation_admin_key: Option<String>,
    pub(crate) totp: Option<Arc<TotpService>>,
}

impl AuthnServer {
    /// Starts the authentication service and waits for shutdown.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration, telemetry, storage, or listener startup.
    pub async fn run() -> anyhow::Result<()> {
        TlsServer::init_crypto();
        let config = AppConfig::get();
        let bind = config.authn_api_addr();
        let telemetry = init_telemetry(&TelemetryConfig::from_settings(
            &config.server.authn.service_name,
            config.get_logging(),
            &config.get_mgmt().otel,
        ))
        .context("configure AuthN telemetry")?;
        let metrics = AuthnMetrics::default();
        #[cfg(not(feature = "web3"))]
        if config.get_authn().standalone.wallet.enabled {
            anyhow::bail!(
                "authn.standalone.wallet.enabled=true requires the AuthN `web3` build feature"
            );
        }
        let server = Arc::new(Self::init().await?);
        let app = crate::router::AuthnRoutes::router(&server, metrics.clone()).await?;
        if config.mgmt.enabled && bind == config.mgmt_addr() {
            anyhow::bail!("AuthN API and mgmt must use different listener addresses");
        }
        let listener =
            tokio::net::TcpListener::bind(bind).await.context("bind AuthN API listener")?;
        tracing::info!(%bind, "AuthGuard AuthN API listener started");
        let result = if config.mgmt.enabled {
            let management_address = config.mgmt_addr();
            let management_listener = tokio::net::TcpListener::bind(management_address)
                .await
                .with_context(|| format!("bind AuthN management listener {management_address}"))?;
            let management = crate::router::AuthnRoutes::management(&server, metrics);
            tracing::info!(server.address = %management_address, "AuthGuard AuthN management endpoints listening");
            tokio::try_join!(
                async {
                    TlsServer::serve(listener, app, &config.server.tls, Self::shutdown_signal())
                        .await
                        .context("serve AuthN API")
                },
                async {
                    TlsServer::serve(
                        management_listener,
                        management,
                        &config.server.tls,
                        Self::shutdown_signal(),
                    )
                    .await
                    .context("serve AuthN management endpoints")
                }
            )
            .map(|_| ())
        } else {
            TlsServer::serve(listener, app, &config.server.tls, Self::shutdown_signal())
                .await
                .context("serve AuthN API")
        };
        telemetry.shutdown();
        result
    }

    async fn shutdown_signal() {
        let _ = tokio::signal::ctrl_c().await;
    }

    pub(crate) async fn open_repositories(
        storage: &authguard_common::config::StorageProperties,
    ) -> anyhow::Result<(
        Arc<dyn IdentityBindingRepository>,
        Arc<dyn CredentialRepository>,
        Arc<dyn EntitlementRepository>,
        Arc<dyn FederationRepository>,
    )> {
        Ok(match storage.provider.to_ascii_lowercase().as_str() {
            "sqlite" => {
                let repository = Arc::new(
                    authguard_common::storage::AuthnSqliteRepository::connect(&storage.sqlite)
                        .await?,
                );
                let entitlement = Arc::new(
                    authguard_common::storage::AuthzSqliteRepository::connect(&storage.sqlite)
                        .await?,
                );
                (repository.clone(), repository.clone(), entitlement, repository)
            }
            "postgres" => {
                let repository = Arc::new(
                    authguard_common::storage::AuthnPostgresRepository::connect(&storage.postgres)
                        .await?,
                );
                let entitlement = Arc::new(
                    authguard_common::storage::AuthzPostgresRepository::connect(&storage.postgres)
                        .await?,
                );
                (repository.clone(), repository.clone(), entitlement, repository)
            }
            provider => anyhow::bail!("unsupported IAM storage provider `{provider}`"),
        })
    }
}

impl AuthnServer {
    pub(crate) async fn init() -> anyhow::Result<Self> {
        let config = AppConfig::get();
        let authn = config.get_authn();
        let (identities, credentials, entitlements, federation) =
            Self::open_repositories(config.get_storage()).await?;
        let principals = Arc::new(
            PrincipalProvider::new(authn.canonical.account_linking.clone(), identities)
                .with_entitlements(entitlements),
        );
        let federation_admin_key = config.server.authn.federation_admin_secret_ref.as_ref().map(|reference| {
            anyhow::ensure!(
                reference.starts_with("AG_AUTHN_") && reference.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
                "invalid AuthN federation admin secret_ref"
            );
            authguard_common::config::secret_env(reference)
                .filter(|key| key.len() >= 32 && key.bytes().all(|byte| byte.is_ascii_graphic()))
                .context("federation admin secret_ref must provide a bearer credential of at least 32 characters")
        }).transpose()?;
        let dynamic_federation = federation_admin_key.is_some()
            || federation.list().await?.iter().any(|provider| provider.enabled);
        anyhow::ensure!(
            !dynamic_federation || authn.canonical.token.private_key_bytes()?.is_some(),
            "dynamic federation requires the canonical token signing key"
        );
        let oidc = Arc::new(OidcIssuer::from_config(authn)?);
        let required = !authn.provider_configs().is_empty()
            || dynamic_federation
            || (authn.standalone.password.enabled
                && (authn.standalone.password.registration.public.enabled
                    || authn.standalone.password.registration.invitation.enabled))
            || authn.standalone.password.totp.enabled
            || authn.standalone.oidc_server.enabled
            || authn.standalone.wallet.enabled
            || authn.standalone.webauthn.enabled
            || authn.standalone.mobile.enabled;
        let challenges =
            if required { Some(authguard_common::cache::open_cache().await?) } else { None };
        let totp = authn
            .standalone
            .password
            .totp
            .enabled
            .then(|| TotpService::from_config(authn.standalone.password.totp.clone()).map(Arc::new))
            .transpose()?;
        Ok(Self {
            principals,
            oidc,
            credentials,
            challenges,
            federation,
            dynamic_federation,
            federation_admin_key,
            totp,
        })
    }
}

#[async_trait::async_trait]
impl authguard_common::route::management::ReadinessProbe for AuthnServer {
    async fn ready(&self) -> anyhow::Result<()> {
        if let Some(challenges) = &self.challenges {
            challenges.ping().await?;
        }
        Ok(())
    }
}
