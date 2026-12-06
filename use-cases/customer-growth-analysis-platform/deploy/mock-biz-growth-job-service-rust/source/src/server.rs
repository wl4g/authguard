use std::{net::SocketAddr, time::Duration};

use axum_server::tls_rustls::RustlsConfig;
use sqlx::any::AnyPoolOptions;

use crate::{
    config::{access_filter, AppProperties},
    controller::{http, CustomerGrowthJobController},
    job::CustomerGrowthAnalysisJob,
    notification::NotificationClient,
    repository::CustomerGrowthJobRepository,
    service::CustomerGrowthJobService,
};

/// Starts the Axum business microservice.
///
/// # Errors
///
/// Returns an error when configuration, database initialization, or serving fails.
pub async fn run() -> anyhow::Result<()> {
    let properties = AppProperties::load()?;
    sqlx::any::install_default_drivers();
    let pool = AnyPoolOptions::new()
        .max_connections(16)
        .min_connections(1)
        .connect(&properties.database_url)
        .await?;
    let repository = CustomerGrowthJobRepository::new(pool);
    repository.ping().await?;
    let controller =
        CustomerGrowthJobController::new(CustomerGrowthJobService::new(repository.clone()));
    let app = http::routes(
        controller,
        repository,
        access_filter()?,
        CustomerGrowthAnalysisJob::new(NotificationClient::from_env()?),
    );
    let tls = RustlsConfig::from_pem_file(
        std::env::var("TLS_CERTIFICATE_FILE")?,
        std::env::var("TLS_PRIVATE_KEY_FILE")?,
    )
    .await?;
    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    axum_server::bind_rustls(SocketAddr::from(([0, 0, 0, 0], properties.port)), tls)
        .handle(handle)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}
