//! Business-owned structured logging and W3C/OTLP instrumentation.

use std::{env, time::Duration};

use axum::{extract::Request, middleware::Next, response::Response};
use opentelemetry::{global, trace::TracerProvider as _, KeyValue};
use opentelemetry_otlp::{WithExportConfig, WithTonicConfig};
use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::SdkTracerProvider, Resource};
use tracing::Instrument as _;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Installs JSON logging and optional verified-TLS OTLP export.
///
/// # Errors
/// Returns exporter, TLS configuration or subscriber installation errors.
pub fn init() -> anyhow::Result<Option<SdkTracerProvider>> {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let provider = env::var("AUTHGUARD_OTEL_GRPC_ENDPOINT")
        .ok()
        .map(|endpoint| -> anyhow::Result<_> {
            anyhow::ensure!(endpoint.starts_with("https://"), "OTLP export requires HTTPS");
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint)
                .with_timeout(Duration::from_secs(5))
                .with_tls_config(tonic::transport::ClientTlsConfig::new().with_native_roots())
                .build()?;
            let resource = Resource::builder()
                .with_service_name(
                    env::var("OTEL_SERVICE_NAME")
                        .unwrap_or_else(|_| "e2e-authguard-rust-sqlx".into()),
                )
                .with_attributes([
                    KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
                    KeyValue::new("deployment.environment.name", "e2e"),
                ])
                .build();
            Ok(SdkTracerProvider::builder()
                .with_resource(resource)
                .with_batch_exporter(exporter)
                .build())
        })
        .transpose()?;
    let layer = provider.as_ref().map(|provider| {
        tracing_opentelemetry::layer().with_tracer(provider.tracer("customer-growth"))
    });
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,authguard_sdk_rust=debug")),
        )
        .with(layer)
        .with(tracing_subscriber::fmt::layer().json())
        .try_init()?;
    Ok(provider)
}

/// Propagates W3C parent context without logging credentials or query values.
pub async fn propagate_http_trace_context(request: Request, next: Next) -> Response {
    let parent = global::get_text_map_propagator(|propagator| {
        propagator.extract(&opentelemetry_http::HeaderExtractor(request.headers()))
    });
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 128 && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .unwrap_or("");
    let span = tracing::info_span!(
        "http.server.request", otel.kind = "server",
        http.request.method = %request.method(), http.request.id = %request_id,
        url.path = %request.uri().path(), http.response.status_code = tracing::field::Empty,
    );
    let _ = span.set_parent(parent);
    let response = next.run(request).instrument(span.clone()).await;
    span.record("http.response.status_code", response.status().as_u16());
    response
}
