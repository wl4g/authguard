//! `AuthN` process bootstrap and listener lifecycle.

use anyhow::Context as _;
use authguard_common::apm::{init_telemetry, AuthnMetrics, TelemetryConfig};
use authguard_common::config::AppConfig;
use authguard_common::utils::tls::TlsServer;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::provider::password::totp::TotpService;
use crate::provider::principal::PrincipalProvider;
use authguard_common::cache::ICache;
use authguard_common::storage::{CredentialRepository, IdentityBindingRepository};
use std::sync::Arc;

pub struct AuthnServer {
    pub(crate) principals: Arc<PrincipalProvider>,
    pub(crate) oidc: Arc<OidcIssuer>,
    pub(crate) credentials: Arc<dyn CredentialRepository>,
    pub(crate) challenges: Option<Arc<dyn ICache>>,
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
        let server = Arc::new(Self::open().await?);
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
    ) -> anyhow::Result<(Arc<dyn IdentityBindingRepository>, Arc<dyn CredentialRepository>)> {
        Ok(match storage.provider.to_ascii_lowercase().as_str() {
            "sqlite" => {
                let repository = Arc::new(
                    authguard_common::storage::AuthnSqliteRepository::connect(&storage.sqlite)
                        .await?,
                );
                (repository.clone(), repository)
            }
            "postgres" => {
                let repository = Arc::new(
                    authguard_common::storage::AuthnPostgresRepository::connect(&storage.postgres)
                        .await?,
                );
                (repository.clone(), repository)
            }
            provider => anyhow::bail!("unsupported IAM storage provider `{provider}`"),
        })
    }
}

impl AuthnServer {
    pub(crate) async fn open() -> anyhow::Result<Self> {
        let config = AppConfig::get();
        let authn = config.get_authn();
        let (identities, credentials) = Self::open_repositories(config.get_storage()).await?;
        let principals =
            Arc::new(PrincipalProvider::new(authn.canonical.account_linking.clone(), identities));
        let oidc = Arc::new(OidcIssuer::from_config(authn)?);
        let required = !authn.provider_configs().is_empty()
            || (authn.standalone.password.enabled
                && (authn.standalone.password.registration.public.enabled
                    || authn.standalone.password.registration.invitation.enabled
                    || authn
                        .canonical
                        .account_linking
                        .allow_link
                        .values()
                        .any(|providers| providers.contains("standalone"))))
            || authn.standalone.password.totp.enabled
            || authn.standalone.oidc.enabled
            || authn.standalone.wallet.enabled
            || authn.standalone.webauthn.enabled;
        let challenges =
            if required { Some(authguard_common::cache::open_cache().await?) } else { None };
        let totp = authn
            .standalone
            .password
            .totp
            .enabled
            .then(|| TotpService::from_config(authn.standalone.password.totp.clone()).map(Arc::new))
            .transpose()?;
        Ok(Self { principals, oidc, credentials, challenges, totp })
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
