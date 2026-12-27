use std::sync::Arc;

use anyhow::Context as _;
use axum::http::StatusCode;
use axum::{middleware, Router};
use tonic::transport::Server;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use tower_http::timeout::TimeoutLayer;

use crate::cache::{self, IAuthorizationCache};
use crate::config::{AppConfig, AppConfigProperties};
use crate::handler::authorization::ResignSigner;
use crate::handler::policy_access::PolicyAccess;
use crate::handler::{DefaultAuthorizationHandler, PolicyHandler, PrincipalHandler};
use crate::model::AccessContextSigner;
use crate::principal::PrincipalDiscoveryComponent;
use crate::router::{ApiRoutes, EnvoyAuthzRoutes, HttpMetrics};
use crate::storage;
use authguard_common::apm::metrics::AuthzMetrics;
use authguard_common::apm::propagate_http_trace_context;
use authguard_common::apm::{init_telemetry, TelemetryConfig};
use authguard_common::route::management::{self, ManagementState, ReadinessProbe};
use authguard_common::utils::jwt as resign;
use authguard_common::utils::shutdown::ServerSupervisor;
use authguard_common::utils::tls::TlsServer;

pub struct AuthzServer {
    policy: PolicyHandler,
    principals: PrincipalHandler,
    authorization: DefaultAuthorizationHandler,
    cache: Arc<dyn IAuthorizationCache>,
    metrics: AuthzMetrics,
    employee_apis: Option<Router>,
}

#[derive(Clone)]
struct AuthzReadiness {
    cache: Arc<dyn IAuthorizationCache>,
    policy: PolicyHandler,
}

impl AuthzServer {
    /// Opens runtime dependencies and serves the data and management planes.
    ///
    /// # Errors
    ///
    /// Returns an error when telemetry, storage, cache, listener binding, or serving fails.
    pub async fn run() -> anyhow::Result<()> {
        TlsServer::init_crypto();
        let config = AppConfig::get();
        let telemetry = init_telemetry(&TelemetryConfig::from_settings(
            &config.server.authz.service_name,
            config.get_logging(),
            &config.get_mgmt().otel,
        ))
        .context("configure APM telemetry")?;
        let metrics = AuthzMetrics::default();
        tracing::info!(
            service.name = %config.server.authz.service_name,
            authguard.storage.provider = %config.storage.provider,
            authguard.cache.provider = %config.cache.provider,
            authguard.management.enabled = config.mgmt.enabled,
            "starting Authguard runtime"
        );
        let runtime = Self::init(metrics).await?;
        if config.server.authz.api_http_bind.is_some() && config.server.authz.api_key.is_empty() {
            tracing::warn!(
                "AuthGuard API requests are disabled because server.authz.api_key is empty"
            );
        }

        let mut supervisor = ServerSupervisor::new(config.server.shutdown_timeout);
        Self::spawn_authorization_plane(&mut supervisor, runtime.authorization.clone())?;
        Self::spawn_access_context_plane(&mut supervisor, runtime.authorization)?;
        Self::spawn_api_plane(
            &mut supervisor,
            runtime.policy.clone(),
            runtime.principals,
            runtime.metrics.clone(),
            runtime.employee_apis,
        )
        .await?;
        Self::spawn_management_plane(
            &mut supervisor,
            runtime.policy,
            runtime.cache,
            runtime.metrics,
        )
        .await?;

        let result = supervisor.run().await;
        match &result {
            Ok(()) => tracing::info!("Authguard runtime stopped gracefully"),
            Err(error) => tracing::error!(%error, "Authguard runtime stopped with an error"),
        }
        telemetry.shutdown();
        result
    }

    /// Constructs the product API router for integration tests and embedded use.
    pub fn api_router(
        policy: PolicyHandler,
        principals: PrincipalHandler,
        metrics: AuthzMetrics,
        config: &AppConfigProperties,
        employee_apis: Option<Router>,
    ) -> Router {
        let routes = ApiRoutes::new(policy, principals, Some(config.server.authz.api_key.clone()))
            .with_bearer_realm(&config.authn.canonical.http_params.api_realm)
            .with_registration(config)
            .with_employee_apis(employee_apis)
            .router();
        Self::instrument_http(routes, metrics, config)
    }

    /// Constructs the process management router. Product APIs are never
    /// merged here, so health, metrics, and profiling remain internal.
    pub fn management_router(
        policy: PolicyHandler,
        cache: Arc<dyn IAuthorizationCache>,
        metrics: AuthzMetrics,
        config: &AppConfigProperties,
    ) -> Router {
        let readiness = AuthzReadiness { cache, policy };
        let endpoints = management::endpoints(
            &config.mgmt,
            ManagementState::new(Arc::new(metrics.clone()), Arc::new(readiness)),
        );
        let routes = if config.mgmt.context_path == "/" {
            endpoints
        } else {
            Router::new().nest(&config.mgmt.context_path, endpoints)
        };
        Self::instrument_http(routes, metrics, config)
    }

    fn instrument_http(
        routes: Router,
        metrics: AuthzMetrics,
        config: &AppConfigProperties,
    ) -> Router {
        routes
            .layer(axum::extract::DefaultBodyLimit::max(config.server.request.max_message_bytes))
            .layer(ConcurrencyLimitLayer::new(config.server.performance.max_in_flight_requests))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                config.server.request.timeout,
            ))
            .layer(CatchPanicLayer::new())
            .layer(CompressionLayer::new())
            .layer(middleware::from_fn(propagate_http_trace_context))
            .layer(middleware::from_fn_with_state(HttpMetrics::new(metrics), HttpMetrics::observe))
    }

    fn spawn_authorization_plane(
        supervisor: &mut ServerSupervisor,
        authorization_handler: DefaultAuthorizationHandler,
    ) -> anyhow::Result<()> {
        let config = AppConfig::get();
        let routes = EnvoyAuthzRoutes::new(authorization_handler, config.get_server());
        let authorization = routes.authorization_service();
        let address = config.authorization_addr();
        let request_timeout = config.server.request.timeout;
        let max_in_flight = config.server.performance.max_in_flight_requests;
        let shutdown = supervisor.shutdown_signal();
        let server = Server::builder().tls_config(TlsServer::grpc(&config.server.tls)?)?;
        supervisor.spawn(async move {
            server
                .timeout(request_timeout)
                .concurrency_limit_per_connection(max_in_flight)
                .add_service(authorization)
                .serve_with_shutdown(address, shutdown.wait())
                .await
                .context("serve Envoy authorization gRPC API")
        });
        tracing::info!(server.address = %address, "Authguard Envoy authorization gRPC server listening");
        Ok(())
    }

    fn spawn_access_context_plane(
        supervisor: &mut ServerSupervisor,
        authorization_handler: DefaultAuthorizationHandler,
    ) -> anyhow::Result<()> {
        let config = AppConfig::get();
        let routes = EnvoyAuthzRoutes::new(authorization_handler, config.get_server());
        let access_context = routes.access_context_service();
        let address = config.access_context_addr();
        let request_timeout = config.server.request.timeout;
        let max_in_flight = config.server.performance.max_in_flight_requests;
        let shutdown = supervisor.shutdown_signal();
        let server = Server::builder().tls_config(TlsServer::grpc(&config.server.tls)?)?;
        supervisor.spawn(async move {
            server
                .timeout(request_timeout)
                .concurrency_limit_per_connection(max_in_flight)
                .add_service(access_context)
                .serve_with_shutdown(address, shutdown.wait())
                .await
                .context("serve workload access-context gRPC API")
        });
        tracing::info!(server.address = %address, "Authguard workload access-context gRPC server listening");
        Ok(())
    }

    async fn spawn_api_plane(
        supervisor: &mut ServerSupervisor,
        policy: PolicyHandler,
        principals: PrincipalHandler,
        metrics: AuthzMetrics,
        employee_apis: Option<Router>,
    ) -> anyhow::Result<()> {
        let config = AppConfig::get();
        if config.server.authz.api_http_bind.is_none() {
            return Ok(());
        }
        let address = config.authz_api_addr();
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("bind AuthGuard API listener {address}"))?;
        let routes = Self::api_router(policy, principals, metrics, &config, employee_apis);
        let shutdown = supervisor.shutdown_signal();
        let tls = config.server.tls.clone();
        supervisor.spawn(async move {
            TlsServer::serve(listener, routes, &tls, shutdown.wait())
                .await
                .context("serve AuthGuard API")
        });
        tracing::info!(server.address = %address, "AuthGuard API server listening");
        Ok(())
    }

    async fn spawn_management_plane(
        supervisor: &mut ServerSupervisor,
        policy: PolicyHandler,
        cache: Arc<dyn IAuthorizationCache>,
        metrics: AuthzMetrics,
    ) -> anyhow::Result<()> {
        let config = AppConfig::get();
        if !config.mgmt.enabled {
            return Ok(());
        }
        let address = config.mgmt_addr();
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("bind management listener {address}"))?;
        let routes = Self::management_router(policy, cache, metrics, &config);
        let shutdown = supervisor.shutdown_signal();
        let tls = config.server.tls.clone();
        supervisor.spawn(async move {
            TlsServer::serve(listener, routes, &tls, shutdown.wait())
                .await
                .context("serve process management endpoints")
        });
        tracing::info!(server.address = %address, "AuthGuard management endpoints listening");
        Ok(())
    }
}

#[async_trait::async_trait]
impl ReadinessProbe for AuthzReadiness {
    async fn ready(&self) -> anyhow::Result<()> {
        self.cache.ping().await?;
        self.policy.readiness().await
    }
}

impl AuthzServer {
    /// Opens the runtime dependencies from their config sub-objects.
    ///
    /// Each component package owns its own startup: storage and cache open
    /// themselves, principal discovery is assembled by
    /// [`PrincipalDiscoveryComponent`], and the policy runtime opens against
    /// the shared repositories.
    async fn init(metrics: AuthzMetrics) -> anyhow::Result<Self> {
        let config = AppConfig::get();
        let cache = cache::init().await?;
        tracing::info!(
            authguard.cache.provider = %config.cache.provider,
            "authorization scope cache is ready"
        );
        let (policy, principals, policy_access) =
            Self::open_administration(&config, &metrics).await?;
        PolicyHandler::reconcile_system_manifest(
            config.authz.system_manifest.as_deref(),
            policy_access.repository.as_ref(),
        )
        .await?;
        if let Some(path) = config.authz.system_binding_manifest.as_deref() {
            policy.import_system_bindings(path).await?;
        }
        let employee_apis = config
            .authz
            .policy
            .enabled
            .then(|| crate::router::PolicyAccessRoutes::router(policy_access, &config))
            .transpose()?;
        metrics.set_policy_revision(policy.revision().await?);
        tracing::info!("authorization policy runtime is ready");
        let resign = Self::open_resign_signer(
            &config.authn.resign,
            &config.authn.canonical.token.audience,
            &config.backend_apps,
        )?;
        let authorization = DefaultAuthorizationHandler::new(
            policy.clone(),
            principals.clone(),
            cache.clone(),
            metrics.clone(),
            config.authz.scope_delivery.clone(),
            AccessContextSigner::new(&config.authz.scope_delivery.direct_context_hmac_key)
                .context("configure direct access-context signing key")?,
            resign,
        )
        .with_backend_apps(&config.backend_apps)
        .with_http_authentication(config.authn.canonical.http_params.clone());
        Ok(Self { policy, principals, authorization, cache, metrics, employee_apis })
    }

    /// Opens the in-process console router with the `AuthZ` role's storage credentials.
    ///
    /// # Errors
    /// Returns an error when the administration repositories cannot be opened.
    pub async fn console_router(config: &AppConfigProperties) -> anyhow::Result<Router> {
        let (policy, principals, _) =
            Self::open_administration(config, &AuthzMetrics::default()).await?;
        Ok(ApiRoutes::local_administration(policy, principals))
    }

    async fn open_administration(
        config: &AppConfigProperties,
        metrics: &AuthzMetrics,
    ) -> anyhow::Result<(PolicyHandler, PrincipalHandler, Arc<PolicyAccess>)> {
        let (policy_repository, principal_repository, access_repository): (
            Arc<dyn storage::PolicyRepository>,
            Arc<dyn storage::PrincipalRepository>,
            Arc<dyn storage::PolicyAccessRepository>,
        ) = match config.storage.provider.to_ascii_lowercase().as_str() {
            "sqlite" => {
                let repository = Arc::new(
                    storage::AuthzSqliteRepository::connect(&config.storage.sqlite).await?,
                );
                (repository.clone(), repository.clone(), repository)
            }
            "postgres" => {
                let repository = Arc::new(
                    storage::AuthzPostgresRepository::connect(&config.storage.postgres).await?,
                );
                (repository.clone(), repository.clone(), repository)
            }
            provider => anyhow::bail!("unsupported IAM storage provider `{provider}`"),
        };
        tracing::info!(
            authguard.storage.provider = %config.storage.provider,
            "authorization storage is ready"
        );
        let principals = PrincipalDiscoveryComponent::new(principal_repository.clone())?.handler();
        let policy_access = PolicyAccess::init(
            &config.authz.policy,
            access_repository,
            principal_repository.clone(),
        )?;
        let policy = PolicyHandler::init(policy_repository, principal_repository, metrics.clone())
            .await?
            .with_policy_access(policy_access.clone());
        Ok((policy, principals, policy_access))
    }

    /// Opens the RS256 resign-JWT signing key from its base64 key.
    ///
    /// Disabled configuration yields `None` and the original identity token is
    /// simply stripped. The private key never leaves this process; business
    /// workloads only hold the paired public key.
    fn open_resign_signer(
        config: &crate::config::ResignProperties,
        gateway_audience: &str,
        applications: &std::collections::BTreeMap<
            String,
            authguard_common::config::ApplicationProperties,
        >,
    ) -> anyhow::Result<Option<ResignSigner>> {
        if !config.enabled {
            return Ok(None);
        }
        let private_key_pem =
            config.private_key_bytes().context("load authn.resign signing key")?;
        let private_key_pem = std::str::from_utf8(&private_key_pem)
            .context("authn.resign signing key is not UTF-8 PKCS#8 PEM")?;
        resign::load_signing_key(private_key_pem)
            .context("configure resign JWT RSA signing key")
            .map(|key| {
                Some(ResignSigner::new(
                    key,
                    config.max_ttl,
                    gateway_audience.to_string(),
                    applications,
                ))
            })
    }
}
