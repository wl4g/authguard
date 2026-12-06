#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let telemetry = authguard_customer_growth_job_rust_service::telemetry::init()?;
    let result = authguard_customer_growth_job_rust_service::server::run().await;
    if let Some(provider) = telemetry {
        let _ = provider.shutdown();
    }
    result
}
