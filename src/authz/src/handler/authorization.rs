//! Envoy `ext_authz` request authorization and access-context delivery.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use envoy_types::ext_authz::v3::pb::{
    Authorization, CheckRequest, CheckResponse, HeaderAppendAction, HttpStatusCode,
};
use envoy_types::ext_authz::v3::{
    CheckResponseExt as _, DeniedHttpResponseBuilder, OkHttpResponseBuilder,
};
use opentelemetry::global;
use opentelemetry::propagation::{Extractor, TextMapPropagator};
use opentelemetry::Context;
use opentelemetry_http::HeaderExtractor;
use rand::RngCore as _;
use serde_json::json;
use tonic::metadata::MetadataMap;
use tonic::{Request, Response, Status};
use tracing::Instrument as _;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

use super::{PolicyHandler, PrincipalHandler, PrincipalHandlerError};
use crate::cache::IAuthorizationCache;
use crate::config::{ScopeDeliveryProperties, CANONICAL_TOKEN_HEADER};
use crate::model::access_context_v1::access_context_service_server::AccessContextService;
use crate::model::AuthorizationScope;
use crate::model::{
    epoch_seconds, AccessContext, AccessContextInput, AccessContextSigner, ACCESS_CONTEXT_HEADER,
    SCOPE_TOKEN_HEADER,
};
use authguard_common::apm::metrics::AuthzMetrics;
use authguard_common::config::HttpAuthenticationProperties;
use authguard_common::model::identity::gateway_token_with_cookie;
use authguard_common::utils::jwt as resign;
use authguard_common::ResourceUrn;
use authguard_common::{AuthenticatedPrincipalContext, IdentityError};

const RESOLVE_SCOPE_ROUTE: &str = "authguard.access.v1.AccessContextService/ResolveScope";
const SCOPE_TOKEN_PREFIX: &str = "ags_";
const SCOPE_TOKEN_BYTES: usize = 32;
const MAX_REQUEST_ID_BYTES: usize = 128;
const LEGACY_ACCESS_HEADERS: [&str; 3] =
    ["x-authguard-subject-id", "x-authguard-action", "x-authguard-resource-urn"];
const UNTRUSTED_IDENTITY_HEADERS: [&str; 5] = [
    "x-authguard-id-token",
    "x-authguard-issuer",
    "x-authguard-external-id",
    "x-authguard-groups",
    "x-authguard-claim-tenant-id",
];

/// Contract required by the authorization transport routes.
pub trait IAuthorizationHandler:
    Authorization + AccessContextService + Clone + Send + Sync + 'static
{
}

#[derive(Clone)]
pub struct DefaultAuthorizationHandler {
    policy: PolicyHandler,
    principals: PrincipalHandler,
    cache: Arc<dyn IAuthorizationCache>,
    metrics: AuthzMetrics,
    scope_delivery: ScopeDeliveryProperties,
    direct_context_signer: AccessContextSigner,
    http_params: HttpAuthenticationProperties,
    /// Re-signs the JWT for the business microservice when enabled; `None`
    /// strips the original token header without replacement.
    resign: Option<ResignSigner>,
    services: std::collections::HashMap<String, String>,
}

#[derive(Clone)]
pub struct ResignSigner {
    key: resign::JwtSigningKey,
    max_ttl: std::time::Duration,
    gateway_audience: String,
    applications: std::collections::HashMap<String, String>,
}

impl ResignSigner {
    #[must_use]
    pub fn new(
        key: resign::JwtSigningKey,
        max_ttl: std::time::Duration,
        gateway_audience: String,
        applications: &std::collections::BTreeMap<
            String,
            authguard_common::config::ApplicationProperties,
        >,
    ) -> Self {
        let applications = applications
            .iter()
            .flat_map(|(id, app)| app.hosts.iter().map(move |host| (host.clone(), id.clone())))
            .collect();
        Self { key, max_ttl, gateway_audience, applications }
    }

    fn application_audience(&self, authority: &str) -> Option<&str> {
        let host = authguard_common::config::ApplicationProperties::request_host(authority)?;
        self.applications.get(&host).map(String::as_str)
    }
}

impl DefaultAuthorizationHandler {
    #[must_use]
    // The handler's startup wiring is one cohesive dependency set; a builder
    // or parameter struct would only relocate the same fields.
    pub fn new(
        policy: PolicyHandler,
        principals: PrincipalHandler,
        cache: Arc<dyn IAuthorizationCache>,
        metrics: AuthzMetrics,
        scope_delivery: ScopeDeliveryProperties,
        direct_context_signer: AccessContextSigner,
        resign: Option<ResignSigner>,
    ) -> Self {
        let services = resign
            .as_ref()
            .map_or_else(std::collections::HashMap::new, |signer| signer.applications.clone());
        Self {
            policy,
            principals,
            cache,
            metrics,
            scope_delivery,
            direct_context_signer,
            http_params: HttpAuthenticationProperties::default(),
            resign,
            services,
        }
    }

    #[must_use]
    pub fn with_http_authentication(mut self, http_params: HttpAuthenticationProperties) -> Self {
        self.http_params = http_params;
        self
    }

    #[must_use]
    pub fn with_backend_apps(
        mut self,
        applications: &std::collections::BTreeMap<
            String,
            authguard_common::config::ApplicationProperties,
        >,
    ) -> Self {
        self.services = applications
            .iter()
            .flat_map(|(id, app)| {
                let service = app.policy_service.as_ref().unwrap_or(id);
                app.hosts.iter().map(move |host| (host.clone(), service.clone()))
            })
            .collect();
        self
    }
}

fn log_ext_authz_started() {
    tracing::info!(
        event = "authguard.authz.ext_authz.started",
        rpc.service = "envoy.service.auth.v3.Authorization",
        rpc.method = "Check",
        "Envoy ext_authz authorization request received"
    );
}

#[tonic::async_trait]
impl Authorization for DefaultAuthorizationHandler {
    async fn check(
        &self,
        request: Request<CheckRequest>,
    ) -> Result<Response<CheckResponse>, Status> {
        let started = Instant::now();
        log_ext_authz_started();
        let grpc_trace_context = GrpcTraceContext::from_metadata(request.metadata());
        let input = match WorkloadRequest::try_from(request.into_inner()) {
            Ok(input) => input,
            Err(message) => {
                let response = self.denied(
                    started,
                    HttpStatusCode::BadRequest,
                    "invalid request",
                    "invalid_request",
                    message,
                );
                tracing::info!(
                    event = "authguard.authz.ext_authz.completed",
                    http.request.id = "",
                    authguard.policy_revision = 0,
                    authguard.decision = "deny",
                    rpc.grpc.status_code = response.status.as_ref().map_or(0, |status| status.code),
                    duration_seconds = started.elapsed().as_secs_f64(),
                    "Envoy ext_authz authorization check completed"
                );
                return Ok(Response::new(response));
            }
        };
        let request_id = input.request_id().unwrap_or("").to_string();
        let (parent, parent_source) = global::get_text_map_propagator(|propagator| {
            Self::extract_parent_context(propagator, grpc_trace_context.as_ref(), &input.headers)
        });
        let span = tracing::info_span!(
            "envoy.ext_authz.check",
            otel.kind = "server",
            rpc.system = "grpc",
            rpc.service = "envoy.service.auth.v3.Authorization",
            rpc.method = "Check",
            authguard.trace.parent_source = parent_source,
            http.request.method = %input.method,
            http.request.id = %input.request_id().unwrap_or(""),
            url.path = %input.path,
            authguard.decision = tracing::field::Empty,
            authguard.decision.reason = tracing::field::Empty,
            authguard.identity.kind = tracing::field::Empty,
            authguard.principal.id = tracing::field::Empty,
            authguard.principal.group_count = tracing::field::Empty,
            authguard.route.id = tracing::field::Empty,
            authguard.action = tracing::field::Empty,
            authguard.resource.service = tracing::field::Empty,
            authguard.policy.revision = tracing::field::Empty,
            authguard.role_binding.id = tracing::field::Empty,
            authguard.scope.allow_count = tracing::field::Empty,
            authguard.scope.deny_count = tracing::field::Empty,
        );
        let _ = span.set_parent(parent);
        let response = async {
            let (response, policy_revision) = match self.evaluate_request(&input).await {
                Ok(evaluation) => {
                    let revision = evaluation.policy_revision;
                    (self.allowed(started, evaluation).await, revision)
                }
                Err(failure) => (
                    self.denied(
                        started,
                        failure.status,
                        failure.metric_reason,
                        failure.code,
                        failure.message,
                    ),
                    0,
                ),
            };
            let allowed = response.status.as_ref().is_some_and(|status| status.code == 0);
            let decision = if allowed { "allow" } else { "deny" };
            tracing::Span::current().record("authguard.decision", decision);
            tracing::info!(
                event = "authguard.authz.ext_authz.completed",
                http.request.id = %request_id,
                authguard.policy_revision = policy_revision,
                authguard.decision = decision,
                rpc.grpc.status_code = response.status.as_ref().map_or(0, |status| status.code),
                duration_seconds = started.elapsed().as_secs_f64(),
                "Envoy ext_authz authorization check completed"
            );
            response
        }
        .instrument(span.clone())
        .await;
        Ok(Response::new(response))
    }
}

impl DefaultAuthorizationHandler {
    fn extract_parent_context(
        propagator: &dyn TextMapPropagator,
        grpc_trace_context: Option<&GrpcTraceContext>,
        http_headers: &HeaderMap,
    ) -> (Context, &'static str) {
        grpc_trace_context.map_or_else(
            || (propagator.extract(&HeaderExtractor(http_headers)), "http_attributes"),
            |metadata| (propagator.extract(metadata), "grpc_metadata"),
        )
    }

    async fn allowed(&self, started: Instant, evaluation: RequestEvaluation) -> CheckResponse {
        let RequestEvaluation {
            principal_id,
            route,
            authorization_scope: scoped,
            policy_revision,
            identity,
            source_expires_at_epoch_seconds,
            backend_audience,
            forwarded_cookie,
        } = evaluation;
        let allow_urn_count = scoped.allow_resource_urns.len();
        let deny_urn_count = scoped.deny_resource_urns.len();
        let urn_count = allow_urn_count + deny_urn_count;
        let now = epoch_seconds();
        let resign_token = match self.resign_token(
            &identity,
            &principal_id,
            source_expires_at_epoch_seconds,
            backend_audience.as_deref(),
        ) {
            Ok(token) => token,
            Err(failure) => {
                return self.denied(
                    started,
                    failure.status,
                    failure.metric_reason,
                    failure.code,
                    failure.message,
                );
            }
        };
        let direct_context = AccessContext::new(
            AccessContextInput {
                principal_id,
                action: route.action.clone(),
                resource_urn: route.resource_urn.to_string(),
                allow_resource_urns: scoped.allow_resource_urns,
                deny_resource_urns: scoped.deny_resource_urns,
                policies: scoped.policies,
                policy_revision,
            },
            now,
            self.scope_delivery.context_ttl,
        );
        let delivery = match self.prepare_delivery(direct_context, urn_count, now).await {
            Ok(delivery) => delivery,
            Err(failure) => {
                return self.denied(
                    started,
                    failure.status,
                    failure.metric_reason,
                    failure.code,
                    failure.message,
                );
            }
        };
        let seconds = started.elapsed().as_secs_f64();
        self.metrics.record_authorization(true, "matched policy binding", seconds);
        self.metrics.record_envoy_check(200, seconds);
        let ok = Self::allowed_http_response(
            &delivery,
            resign_token.as_deref(),
            forwarded_cookie.as_deref(),
        );
        self.metrics.record_scope_delivery(delivery.name());
        tracing::debug!(
            authguard.decision = "allow",
            authguard.route_id = %route.action,
            authguard.action = %route.action,
            authguard.resource_service = %route.resource_urn.service,
            authguard.policy_revision = policy_revision,
            authguard.scope_delivery = delivery.name(),
            authguard.scope_allow_count = allow_urn_count,
            authguard.scope_deny_count = deny_urn_count,
            "authorization request allowed"
        );
        let mut response = CheckResponse::with_status(Status::ok("request authorized"));
        response.set_http_response(ok);
        response
    }

    async fn prepare_delivery(
        &self,
        direct_context: AccessContext,
        urn_count: usize,
        now: u64,
    ) -> Result<AccessDelivery, CheckFailure> {
        let encoded_payload = direct_context.encode().map_err(|error| {
            tracing::error!(%error, "failed to encode access context");
            CheckFailure::context_encoding()
        })?;
        let direct_encoded =
            self.direct_context_signer.sign_encoded(&encoded_payload).map_err(|error| {
                tracing::error!(%error, "failed to sign direct access context");
                CheckFailure::context_encoding()
            })?;
        if urn_count <= self.scope_delivery.direct_urn_limit
            && direct_encoded.len() <= self.scope_delivery.max_direct_header_bytes
        {
            tracing::debug!(
                authguard.scope.delivery = "direct",
                authguard.scope.urn_count = urn_count,
                authguard.scope.encoded_bytes = direct_encoded.len(),
                "prepared signed direct access context"
            );
            return Ok(AccessDelivery::Direct(direct_encoded));
        }

        let token_context = AccessContext::new(
            AccessContextInput {
                principal_id: direct_context.principal_id,
                action: direct_context.action,
                resource_urn: direct_context.resource_urn,
                allow_resource_urns: direct_context.allow_resource_urns,
                deny_resource_urns: direct_context.deny_resource_urns,
                policies: direct_context.policies,
                policy_revision: direct_context.policy_revision,
            },
            now,
            self.scope_delivery.scope_token_ttl,
        );
        let encoded = token_context.encode().map_err(|error| {
            tracing::error!(%error, "failed to encode token-backed access context");
            CheckFailure::context_encoding()
        })?;
        let token = Self::new_scope_token();
        self.cache
            .store_scope(&token, &encoded, self.scope_delivery.scope_token_ttl)
            .await
            .map_err(|error| {
                tracing::error!(%error, "failed to store token-backed access context");
                CheckFailure::scope_cache_unavailable()
            })?;
        tracing::debug!(
            authguard.scope.delivery = "token",
            authguard.scope.urn_count = urn_count,
            authguard.scope.encoded_bytes = encoded.len(),
            authguard.scope.ttl_seconds = self.scope_delivery.scope_token_ttl.as_secs(),
            "stored token-backed access context"
        );
        Ok(AccessDelivery::Token(token))
    }

    fn allowed_http_response(
        delivery: &AccessDelivery,
        resign_token: Option<&str>,
        forwarded_cookie: Option<&str>,
    ) -> OkHttpResponseBuilder {
        let overwrite = Some(HeaderAppendAction::OverwriteIfExistsOrAdd);
        let mut response = OkHttpResponseBuilder::new();
        if let Some(cookie) = forwarded_cookie {
            if cookie.is_empty() {
                response.remove_header("cookie");
            } else {
                response.add_header("cookie", cookie, overwrite, false);
            }
        }
        // Never place the same header in both `headers` and `headers_to_remove`.
        // Envoy's ext_authz contract does not define that combination as a
        // replacement operation consistently across versions. When re-signing
        // is enabled, OverwriteIfExistsOrAdd atomically replaces the untrusted
        // IdP token; otherwise the original credential is stripped.
        if resign_token.is_none() {
            response.remove_header("authorization");
        }
        for header in LEGACY_ACCESS_HEADERS {
            response.remove_header(header);
        }
        for header in UNTRUSTED_IDENTITY_HEADERS {
            response.remove_header(header);
        }
        if resign_token.is_none() {
            response.remove_header(CANONICAL_TOKEN_HEADER);
        }
        match delivery {
            AccessDelivery::Direct(encoded) => {
                // The trusted value overwrites any client-supplied context;
                // only the alternate delivery header must be removed.
                response.remove_header(SCOPE_TOKEN_HEADER);
                response.add_header(ACCESS_CONTEXT_HEADER, encoded, overwrite, false);
            }
            AccessDelivery::Token(token) => {
                response.remove_header(ACCESS_CONTEXT_HEADER);
                response.add_header(SCOPE_TOKEN_HEADER, token, overwrite, false);
            }
        }
        if let Some(token) = resign_token {
            // The re-signed JWT replaces the original IdP token so the
            // upstream microservice receives only Authguard-issued identity
            // (authguardOrigin: true) plus the access context.
            response.add_header("authorization", format!("Bearer {token}"), overwrite, false);
        }
        response
    }

    fn denied(
        &self,
        started: Instant,
        status: HttpStatusCode,
        metric_reason: &str,
        code: &str,
        message: &str,
    ) -> CheckResponse {
        let seconds = started.elapsed().as_secs_f64();
        self.metrics.record_authorization(false, metric_reason, seconds);
        self.metrics.record_envoy_check(status as u16, seconds);
        let grpc_status = match status {
            HttpStatusCode::Unauthorized => Status::unauthenticated(message),
            HttpStatusCode::BadRequest => Status::invalid_argument(message),
            HttpStatusCode::InternalServerError => Status::internal(message),
            _ => Status::permission_denied(message),
        };
        let mut denied = DeniedHttpResponseBuilder::new();
        denied
            .set_http_status(status)
            .add_header("content-type", "application/json", None, false)
            .set_body(json!({ "code": code, "message": message }).to_string());
        if status == HttpStatusCode::Unauthorized {
            denied.add_header(
                "www-authenticate",
                format!("Bearer realm=\"{}\"", self.http_params.bearer_realm),
                None,
                false,
            );
        }
        tracing::debug!(
            authguard.decision = "deny",
            authguard.reason = code,
            "authorization request denied"
        );
        let mut response = CheckResponse::with_status(grpc_status);
        response.set_http_response(denied);
        response
    }
}

/// Trace propagation fields copied from the trusted Envoy-to-Authguard gRPC transport.
///
/// Only W3C trace context is retained. Other gRPC metadata can contain credentials and must not be
/// copied into telemetry or logs.
struct GrpcTraceContext {
    traceparent: Option<String>,
    tracestate: Option<String>,
}

impl GrpcTraceContext {
    fn from_metadata(metadata: &MetadataMap) -> Option<Self> {
        metadata.contains_key("traceparent").then(|| Self {
            traceparent: metadata
                .get("traceparent")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            tracestate: metadata
                .get("tracestate")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        })
    }
}

impl Extractor for GrpcTraceContext {
    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "traceparent" => self.traceparent.as_deref(),
            "tracestate" => self.tracestate.as_deref(),
            _ => None,
        }
    }

    fn keys(&self) -> Vec<&str> {
        let mut keys = Vec::with_capacity(2);
        if self.traceparent.is_some() {
            keys.push("traceparent");
        }
        if self.tracestate.is_some() {
            keys.push("tracestate");
        }
        keys
    }
}

struct WorkloadRequest {
    method: String,
    host: String,
    path: String,
    query: Option<String>,
    headers: HeaderMap,
    source_ip: Option<IpAddr>,
    secure_transport: Option<bool>,
}

impl TryFrom<CheckRequest> for WorkloadRequest {
    type Error = &'static str;

    fn try_from(request: CheckRequest) -> Result<Self, Self::Error> {
        let attributes = request.attributes.ok_or("Envoy CheckRequest is missing attributes")?;
        let source_ip = attributes.source.as_ref().and_then(Self::peer_ip);
        let http = attributes
            .request
            .and_then(|request| request.http)
            .ok_or("Envoy CheckRequest is missing HTTP attributes")?;
        if axum::http::Method::from_bytes(http.method.as_bytes()).is_err() || http.path.is_empty() {
            return Err("Envoy CheckRequest requires a valid HTTP method and path");
        }
        let headers = Self::header_map(&http.headers)?;
        let host = if http.host.is_empty() {
            http.headers.get("host").cloned().unwrap_or_default()
        } else {
            http.host
        };
        let (path, query) = match http.path.split_once('?') {
            Some((path, query)) => (path.to_string(), Some(query.to_string())),
            None => (http.path, None),
        };
        let secure_transport = match http.scheme.as_str() {
            "https" => Some(true),
            "http" => Some(false),
            _ => None,
        };
        Ok(Self { method: http.method, host, path, query, headers, source_ip, secure_transport })
    }
}

impl WorkloadRequest {
    fn business_cookies(&self, http: &HttpAuthenticationProperties) -> Option<String> {
        self.headers.get("cookie").map(|header| {
            header
                .to_str()
                .unwrap_or_default()
                .split(';')
                .map(str::trim)
                .filter(|pair| {
                    pair.split_once('=')
                        .is_some_and(|(name, _)| !http.is_authentication_cookie(name.trim()))
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
    }

    fn request_id(&self) -> Option<&str> {
        self.headers.get("x-request-id").and_then(|value| value.to_str().ok()).filter(|value| {
            !value.is_empty()
                && value.len() <= MAX_REQUEST_ID_BYTES
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
    }

    fn peer_ip(
        peer: &envoy_types::pb::envoy::service::auth::v3::attribute_context::Peer,
    ) -> Option<IpAddr> {
        use envoy_types::pb::envoy::config::core::v3::address::Address;

        match peer.address.as_ref()?.address.as_ref()? {
            Address::SocketAddress(socket) => socket.address.parse().ok(),
            Address::Pipe(_) | Address::EnvoyInternalAddress(_) => None,
        }
    }

    fn header_map(headers: &HashMap<String, String>) -> Result<HeaderMap, &'static str> {
        let mut result = HeaderMap::with_capacity(headers.len());
        for (name, value) in headers {
            if matches!(name.as_str(), ":authority" | ":method" | ":path" | ":scheme") {
                continue;
            }
            let name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid HTTP header name")?;
            let value = HeaderValue::from_str(value).map_err(|_| "invalid HTTP header value")?;
            result.append(name, value);
        }
        Ok(result)
    }
}

struct MatchedPolicy {
    action: String,
    resource_urn: ResourceUrn,
}

struct RequestEvaluation {
    principal_id: String,
    route: MatchedPolicy,
    authorization_scope: AuthorizationScope,
    policy_revision: u64,
    identity: AuthenticatedPrincipalContext,
    source_expires_at_epoch_seconds: Option<u64>,
    backend_audience: Option<String>,
    forwarded_cookie: Option<String>,
}

enum AccessDelivery {
    Direct(String),
    Token(String),
}

impl AccessDelivery {
    const fn name(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Token(_) => "token",
        }
    }
}

struct CheckFailure {
    status: HttpStatusCode,
    metric_reason: &'static str,
    code: &'static str,
    message: &'static str,
}

impl CheckFailure {
    fn policy_denied() -> Self {
        Self {
            status: HttpStatusCode::Forbidden,
            metric_reason: "policy denied",
            code: "policy_denied",
            message: "no effective policy binding permits the request",
        }
    }

    const fn invalid_backend_audience() -> Self {
        Self {
            status: HttpStatusCode::Forbidden,
            metric_reason: "invalid backend audience",
            code: "invalid_backend_audience",
            message: "token is not valid for the selected backend",
        }
    }
    const fn context_encoding() -> Self {
        Self {
            status: HttpStatusCode::InternalServerError,
            metric_reason: "invalid request",
            code: "context_encoding_failed",
            message: "failed to create trusted access context",
        }
    }

    const fn scope_cache_unavailable() -> Self {
        Self {
            status: HttpStatusCode::ServiceUnavailable,
            metric_reason: "scope cache unavailable",
            code: "scope_cache_unavailable",
            message: "authorization scope is temporarily unavailable",
        }
    }

    const fn invalid_identity_expiry() -> Self {
        Self {
            status: HttpStatusCode::Unauthorized,
            metric_reason: "invalid identity",
            code: "invalid_identity_expiry",
            message: "trusted identity token expiry is missing or expired",
        }
    }

    const fn resign_unavailable() -> Self {
        Self {
            status: HttpStatusCode::ServiceUnavailable,
            metric_reason: "resign unavailable",
            code: "resign_unavailable",
            message: "trusted upstream identity could not be issued",
        }
    }

    fn principal(error: &PrincipalHandlerError) -> Self {
        tracing::warn!(%error, "principal resolution failed closed");
        match error {
            PrincipalHandlerError::Disabled(_) | PrincipalHandlerError::KindMismatch(_) => Self {
                status: HttpStatusCode::Forbidden,
                metric_reason: "principal disabled",
                code: "principal_disabled",
                message: "the authenticated principal is disabled",
            },
            PrincipalHandlerError::NotFound(_) | PrincipalHandlerError::ProviderUnavailable => {
                Self {
                    status: HttpStatusCode::Unauthorized,
                    metric_reason: "unknown principal",
                    code: "unknown_principal",
                    message: "the authenticated principal is not registered",
                }
            }
            PrincipalHandlerError::Referenced(_)
            | PrincipalHandlerError::IdentityConflict
            | PrincipalHandlerError::Discovery(_)
            | PrincipalHandlerError::Storage(_) => Self {
                status: HttpStatusCode::ServiceUnavailable,
                metric_reason: "principal resolution unavailable",
                code: "principal_resolution_unavailable",
                message: "principal resolution is temporarily unavailable",
            },
        }
    }
}

impl DefaultAuthorizationHandler {
    fn request_identity(
        &self,
        request: &WorkloadRequest,
    ) -> Result<AuthenticatedPrincipalContext, CheckFailure> {
        let identity = match AuthenticatedPrincipalContext::from_gateway_headers_with_cookie(
            &request.headers,
            &self.http_params.access_cookie,
        ) {
            Ok(identity) => identity,
            Err(IdentityError::Missing) => {
                return Err(CheckFailure {
                    status: HttpStatusCode::Unauthorized,
                    metric_reason: "missing identity",
                    code: "missing_identity",
                    message: "trusted identity token is required",
                });
            }
            Err(error) => {
                tracing::warn!(error = %error, "rejected malformed trusted identity token");
                return Err(CheckFailure {
                    status: HttpStatusCode::Unauthorized,
                    metric_reason: "invalid identity",
                    code: "invalid_identity",
                    message: "trusted identity token is invalid",
                });
            }
        };
        let span = tracing::Span::current();
        span.record("authguard.identity.kind", identity.kind.as_str());
        tracing::debug!(
            authguard.principal_id = %identity.principal_id,
            authguard.identity.kind = identity.kind.as_str(),
            authguard.identity.group_claim_count = identity.stable_group_ids.len(),
            authguard.identity.scalar_claim_count = identity.trusted_claims.len(),
            "parsed gateway-verified canonical IamPrincipalInfo context"
        );
        Ok(identity)
    }

    fn source_token_expiry(
        &self,
        request: &WorkloadRequest,
        backend_audience: Option<&str>,
    ) -> Result<Option<u64>, CheckFailure> {
        let Some(signer) = &self.resign else {
            return Ok(None);
        };
        let token = gateway_token_with_cookie(&request.headers, &self.http_params.access_cookie)
            .ok_or_else(CheckFailure::invalid_identity_expiry)?;
        let claims = token
            .split('.')
            .nth(1)
            .and_then(|encoded| {
                URL_SAFE_NO_PAD.decode(encoded).or_else(|_| URL_SAFE.decode(encoded)).ok()
            })
            .and_then(|payload| serde_json::from_slice::<serde_json::Value>(&payload).ok())
            .ok_or_else(CheckFailure::invalid_identity_expiry)?;
        let target = backend_audience.ok_or_else(CheckFailure::invalid_backend_audience)?;
        let allowed = |audience: &str| audience == signer.gateway_audience || audience == target;
        let valid = match claims.get("aud") {
            Some(serde_json::Value::String(value)) => allowed(value),
            Some(serde_json::Value::Array(values)) => {
                values.iter().any(|v| v.as_str().is_some_and(allowed))
            }
            _ => false,
        };
        if !valid {
            return Err(CheckFailure::invalid_backend_audience());
        }
        let expires_at = claims
            .get("exp")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(CheckFailure::invalid_identity_expiry)?;
        Ok(Some(expires_at))
    }

    fn request_audience(
        &self,
        request: &WorkloadRequest,
        project_service: Option<&str>,
    ) -> Result<Option<String>, CheckFailure> {
        self.resign
            .as_ref()
            .map(|signer| {
                signer
                    .application_audience(&request.host)
                    .or(project_service)
                    .map(str::to_string)
                    .ok_or_else(CheckFailure::invalid_backend_audience)
            })
            .transpose()
    }

    async fn authorize_http(
        &self,
        request: &WorkloadRequest,
        service: &str,
        principals: &[String],
        identity: &AuthenticatedPrincipalContext,
    ) -> Result<(MatchedPolicy, AuthorizationScope, u64), CheckFailure> {
        let policies = self.policy.policy_access().ok_or_else(CheckFailure::policy_denied)?;
        let [partition] = identity.partitions.as_slice() else {
            return Err(CheckFailure::policy_denied());
        };
        let path = request.path.strip_prefix('/').ok_or_else(CheckFailure::policy_denied)?;
        let context = authguard_common::model::PolicyRequestContext {
            method: request.method.clone(),
            query: request.query.clone(),
            headers: &request.headers,
            http_context_verified: true,
            subject: Some(identity),
            source_ip: request.source_ip,
            secure_transport: request.secure_transport,
            environment: policies.config.environment.clone(),
            now: chrono::Utc::now(),
        };
        let (action, resource_urn, scope, revision) = policies
            .authorize_http(partition, service, path, &context, principals)
            .await
            .map_err(|_| CheckFailure::policy_denied())?
            .ok_or(CheckFailure {
                status: HttpStatusCode::Forbidden,
                metric_reason: "route not mapped",
                code: "route_not_mapped",
                message: "request route has no authorization mapping",
            })?;
        Ok((MatchedPolicy { action, resource_urn }, scope, revision))
    }

    async fn evaluate_request(
        &self,
        request: &WorkloadRequest,
    ) -> Result<RequestEvaluation, CheckFailure> {
        let identity = self.request_identity(request)?;
        let host = authguard_common::config::ApplicationProperties::request_host(&request.host)
            .ok_or_else(CheckFailure::policy_denied)?;
        let service = self.services.get(&host).ok_or_else(CheckFailure::policy_denied)?;
        let backend_audience = self.request_audience(request, Some(service))?;
        let source_expires_at_epoch_seconds =
            self.source_token_expiry(request, backend_audience.as_deref())?;
        let span = tracing::Span::current();
        let resolved = self
            .principals
            .resolve_request(&identity)
            .await
            .map_err(|error| CheckFailure::principal(&error))?;
        span.record("authguard.principal.id", resolved.principal_id.as_str());
        span.record("authguard.principal.group_count", resolved.group_principal_ids.len());
        tracing::debug!(
            authguard.principal_id = %resolved.principal_id,
            authguard.principal_group_count = resolved.group_principal_ids.len(),
            "resolved request identity to authorization principals"
        );
        let mut principals = resolved.group_principal_ids.clone();
        principals.push(resolved.principal_id.clone());
        let (route, authorization_scope, policy_revision) =
            self.authorize_http(request, service, &principals, &identity).await?;
        span.record("authguard.policy.revision", policy_revision);
        span.record("authguard.route.id", route.action.as_str());
        span.record("authguard.resource.service", route.resource_urn.service.as_str());
        span.record("authguard.action", route.action.as_str());
        span.record("authguard.decision", "allow");
        span.record("authguard.decision.reason", "matched policy binding");
        span.record("authguard.scope.allow_count", authorization_scope.allow_resource_urns.len());
        span.record("authguard.scope.deny_count", authorization_scope.deny_resource_urns.len());
        Ok(RequestEvaluation {
            principal_id: resolved.principal_id,
            route,
            authorization_scope,
            policy_revision,
            identity,
            source_expires_at_epoch_seconds,
            backend_audience,
            forwarded_cookie: request.business_cookies(&self.http_params),
        })
    }

    /// Re-signs the JWT for the upstream business microservice.
    ///
    /// The token carries `authguardOrigin: true`, the verified identity, and
    /// the materialized principal id. It is signed with Authguard's RSA
    /// private key (RS256), so the microservice verifies it with the paired
    /// public key without calling back into Authguard.
    fn resign_token(
        &self,
        identity: &AuthenticatedPrincipalContext,
        principal_id: &str,
        source_expires_at_epoch_seconds: Option<u64>,
        backend_audience: Option<&str>,
    ) -> Result<Option<String>, CheckFailure> {
        let Some(resign) = self.resign.as_ref() else {
            return Ok(None);
        };
        let now = epoch_seconds();
        let source_remaining = source_expires_at_epoch_seconds
            .and_then(|expires| expires.checked_sub(now))
            .filter(|remaining| *remaining > 0)
            .ok_or_else(CheckFailure::invalid_identity_expiry)?;
        let ttl = resign.max_ttl.min(std::time::Duration::from_secs(source_remaining));
        let audience = backend_audience.ok_or_else(CheckFailure::invalid_backend_audience)?;
        let claims = Self::resign_token_claims(identity, principal_id, audience, now, ttl);
        let payload = serde_json::to_vec(&claims)
            .map_err(|error| tracing::error!(%error, "failed to encode resign JWT claims"))
            .map_err(|()| CheckFailure::resign_unavailable())?;
        let token = resign::sign(&resign.key, &payload)
            .map_err(|error| tracing::error!(%error, "failed to sign resign JWT"))
            .map_err(|()| CheckFailure::resign_unavailable())?;
        tracing::debug!(
            authguard.principal_id = principal_id,
            authguard.resign_token.ttl_seconds = ttl.as_secs(),
            "re-signed JWT for the business microservice"
        );
        Ok(Some(token))
    }

    /// Assembles the resign JWT claims shared between the runtime and tests.
    #[must_use]
    pub(crate) fn resign_token_claims(
        identity: &AuthenticatedPrincipalContext,
        principal_id: &str,
        audience: &str,
        now_epoch_seconds: u64,
        ttl: std::time::Duration,
    ) -> serde_json::Value {
        let mut claims = identity
            .trusted_claims
            .iter()
            .map(|(name, value)| (name.clone(), json!(value)))
            .collect::<serde_json::Map<_, _>>();
        claims.insert("iss".to_string(), json!("authguard-authz"));
        claims.insert("aud".to_string(), json!(audience));
        claims.insert("sub".to_string(), json!(principal_id));
        claims.insert("principal_id".to_string(), json!(principal_id));
        claims.insert("principal_kind".to_string(), json!(identity.kind.as_str()));
        claims.insert("authguard_group_ids".to_string(), json!(identity.stable_group_ids));
        if let Some(acr) = &identity.acr {
            claims.insert("acr".to_string(), json!(acr));
        }
        claims.insert("amr".to_string(), json!(identity.amr));
        // Marker claim: this JWT was re-signed by Authguard, never the IdP.
        claims.insert("authguardOrigin".to_string(), json!(true));
        claims.insert("iat".to_string(), json!(now_epoch_seconds));
        claims.insert("exp".to_string(), json!(now_epoch_seconds.saturating_add(ttl.as_secs())));
        serde_json::Value::Object(claims)
    }

    fn new_scope_token() -> String {
        let mut bytes = [0_u8; SCOPE_TOKEN_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        format!("{SCOPE_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    fn valid_scope_token(token: &str) -> bool {
        token.len() == SCOPE_TOKEN_PREFIX.len() + 43
            && token.starts_with(SCOPE_TOKEN_PREFIX)
            && token[SCOPE_TOKEN_PREFIX.len()..]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }
}

#[tonic::async_trait]
impl AccessContextService for DefaultAuthorizationHandler {
    async fn resolve_scope(&self, request: Request<String>) -> Result<Response<String>, Status> {
        let started = Instant::now();
        tracing::info!(
            event = "authguard.authz.scope_resolution.started",
            rpc.service = "authguard.v1.AccessContextService",
            rpc.method = "ResolveScope",
            "workload authorization-scope resolution started"
        );
        let token = request.into_inner();
        if !Self::valid_scope_token(&token) {
            tracing::warn!("rejected malformed authorization scope token");
            self.metrics.record_scope_resolution("invalid", started.elapsed().as_secs_f64());
            self.metrics.record_http(RESOLVE_SCOPE_ROUTE, "gRPC", 400);
            return Err(Status::invalid_argument("invalid scope token"));
        }
        let encoded = match self.cache.load_scope(&token).await {
            Ok(Some(encoded)) => encoded,
            Ok(None) => {
                tracing::debug!("authorization scope token was not found or has expired");
                self.metrics.record_scope_resolution("miss", started.elapsed().as_secs_f64());
                self.metrics.record_http(RESOLVE_SCOPE_ROUTE, "gRPC", 401);
                return Err(Status::unauthenticated("scope token is unknown or expired"));
            }
            Err(error) => {
                tracing::error!(%error, "failed to load token-backed access context");
                self.metrics.record_scope_resolution("error", started.elapsed().as_secs_f64());
                self.metrics.record_http(RESOLVE_SCOPE_ROUTE, "gRPC", 503);
                return Err(Status::unavailable("authorization scope is temporarily unavailable"));
            }
        };
        let context = AccessContext::decode(&encoded).map_err(|error| {
            tracing::warn!(%error, "rejected invalid cached access context");
            self.metrics.record_scope_resolution("invalid", started.elapsed().as_secs_f64());
            self.metrics.record_http(RESOLVE_SCOPE_ROUTE, "gRPC", 401);
            Status::unauthenticated("scope token is unknown or expired")
        })?;
        self.metrics.record_scope_resolution("hit", started.elapsed().as_secs_f64());
        self.metrics.record_http(RESOLVE_SCOPE_ROUTE, "gRPC", 200);
        tracing::info!(
            event = "authguard.authz.scope_resolution.succeeded",
            authguard.principal_id = %context.principal_id,
            authguard.action = %context.action,
            authguard.policy_revision = context.policy_revision,
            authguard.scope_allow_count = context.allow_resource_urns.len(),
            authguard.scope_deny_count = context.deny_resource_urns.len(),
            duration_seconds = started.elapsed().as_secs_f64(),
            "authorization scope token resolved"
        );
        Ok(Response::new(encoded))
    }
}

impl IAuthorizationHandler for DefaultAuthorizationHandler {}

#[cfg(test)]
#[path = "../../tests/handler/authorization.rs"]
mod tests;
