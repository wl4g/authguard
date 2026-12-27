use axum::http::{HeaderMap, HeaderValue};
use opentelemetry::trace::TraceContextExt as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tonic::metadata::MetadataMap;

use super::{DefaultAuthorizationHandler, GrpcTraceContext};
use authguard_common::config::HttpAuthenticationProperties;
use authguard_common::AuthenticatedPrincipalContext;

const GRPC_TRACE_ID: &str = "11111111111111111111111111111111";
const HTTP_TRACE_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn prefers_trusted_grpc_trace_context_over_http_attributes() {
    let metadata = SelfTestData::grpc_metadata(&format!("00-{GRPC_TRACE_ID}-2222222222222222-01"));
    let grpc = GrpcTraceContext::from_metadata(&metadata);
    let headers = SelfTestData::http_headers(&format!("00-{HTTP_TRACE_ID}-bbbbbbbbbbbbbbbb-01"));

    let (parent, source) = DefaultAuthorizationHandler::extract_parent_context(
        &TraceContextPropagator::new(),
        grpc.as_ref(),
        &headers,
    );
    let span = parent.span();

    assert_eq!(source, "grpc_metadata");
    assert_eq!(span.span_context().trace_id().to_string(), GRPC_TRACE_ID);
    assert_eq!(span.span_context().trace_state().header(), "vendor=grpc");
}

#[test]
fn falls_back_to_envoy_http_attributes_without_grpc_traceparent() {
    let metadata = MetadataMap::new();
    let grpc = GrpcTraceContext::from_metadata(&metadata);
    let headers = SelfTestData::http_headers(&format!("00-{HTTP_TRACE_ID}-bbbbbbbbbbbbbbbb-01"));

    let (parent, source) = DefaultAuthorizationHandler::extract_parent_context(
        &TraceContextPropagator::new(),
        grpc.as_ref(),
        &headers,
    );
    let span = parent.span();

    assert_eq!(source, "http_attributes");
    assert_eq!(span.span_context().trace_id().to_string(), HTTP_TRACE_ID);
    assert_eq!(span.span_context().trace_state().header(), "vendor=http");
}

#[test]
fn malformed_grpc_traceparent_does_not_downgrade_to_http_attributes() {
    let metadata = SelfTestData::grpc_metadata("malformed");
    let grpc = GrpcTraceContext::from_metadata(&metadata);
    let headers = SelfTestData::http_headers(&format!("00-{HTTP_TRACE_ID}-bbbbbbbbbbbbbbbb-01"));

    let (parent, source) = DefaultAuthorizationHandler::extract_parent_context(
        &TraceContextPropagator::new(),
        grpc.as_ref(),
        &headers,
    );
    let span = parent.span();

    assert_eq!(source, "grpc_metadata");
    assert!(!span.span_context().is_valid());
}

#[test]
fn resign_token_claims_mark_authguard_origin_and_keep_scalar_claims() {
    let identity = AuthenticatedPrincipalContext {
        principal_id: "01a2347d-6776-71a4-b522-042cb0ca3ead".to_string(),
        kind: crate::model::PrincipalKind::User,
        stable_group_ids: vec!["01a2347d-6779-7e35-b54d-0e6806cd4fa6".to_string()],
        trusted_claims: std::collections::HashMap::from([
            ("tenant_id".to_string(), "mycompany".to_string()),
            ("mfa".to_string(), "true".to_string()),
        ]),
        acr: Some("urn:mfa".to_string()),
        amr: vec!["pwd".to_string(), "mfa".to_string()],
        audiences: Vec::new(),
        partitions: Vec::new(),
        tenants: Vec::new(),
        regions: Vec::new(),
    };
    let claims = DefaultAuthorizationHandler::resign_token_claims(
        &identity,
        "01a2347d-6776-71a4-b522-042cb0ca3ead",
        "https://growth.example.com",
        1_700_000_000,
        std::time::Duration::from_secs(30),
    );

    assert_eq!(claims["iss"], "authguard-authz");
    assert_eq!(claims["aud"], "https://growth.example.com");
    assert_eq!(claims["sub"], "01a2347d-6776-71a4-b522-042cb0ca3ead");
    assert_eq!(claims["principal_id"], "01a2347d-6776-71a4-b522-042cb0ca3ead");
    assert_eq!(claims["principal_kind"], "USER");
    assert_eq!(
        claims["authguard_group_ids"],
        serde_json::json!(["01a2347d-6779-7e35-b54d-0e6806cd4fa6"])
    );
    assert_eq!(claims["authguardOrigin"], serde_json::json!(true));
    assert_eq!(claims["iat"], serde_json::json!(1_700_000_000));
    assert_eq!(claims["exp"], serde_json::json!(1_700_000_030));
    assert_eq!(claims["tenant_id"], "mycompany", "scalar claims are preserved");
    assert_eq!(claims["mfa"], "true");
    assert!(
        claims.as_object().is_some_and(|object| object.contains_key("exp")),
        "expiry claim present"
    );
}

#[test]
fn internal_audience_uses_the_shared_application_id_without_route_metadata() {
    use authguard_common::config::ApplicationProperties;
    use std::collections::{BTreeMap, BTreeSet};
    let applications = BTreeMap::from([
        (
            "business-a".to_string(),
            ApplicationProperties {
                hosts: BTreeSet::from(["a.example.com".to_string()]),
                ..Default::default()
            },
        ),
        (
            "business-b".to_string(),
            ApplicationProperties {
                hosts: BTreeSet::from(["b.example.com".to_string()]),
                ..Default::default()
            },
        ),
    ]);
    let key =
        super::resign::load_signing_key(include_str!("../../../sdk/testdata/workload-key.pem"))
            .unwrap();
    let signer = super::ResignSigner::new(
        key,
        std::time::Duration::from_secs(30),
        "gateway".into(),
        &applications,
    );
    assert_eq!(signer.application_audience("A.example.com:8443"), Some("business-a"));
    assert_eq!(signer.application_audience("b.example.com"), Some("business-b"));
    assert_eq!(signer.application_audience("unknown.example.com"), None);
    assert_eq!(signer.application_audience("a.example.com@b.example.com"), None);
}

#[test]
fn gateway_credentials_do_not_cross_the_business_cookie_boundary() {
    let mut request = super::WorkloadRequest {
        method: "GET".into(),
        host: "app.example.com".into(),
        path: "/api".into(),
        query: None,
        headers: HeaderMap::new(),
        source_ip: None,
        secure_transport: Some(true),
    };
    let http = HttpAuthenticationProperties::default();
    assert_eq!(request.business_cookies(&http), None);
    request.headers.insert("cookie", HeaderValue::from_static("authguard_token=canonical; business_session=keep; authguard_sso=as-session; preference=dark"));
    assert_eq!(
        request.business_cookies(&http).as_deref(),
        Some("business_session=keep; preference=dark")
    );
    request.headers.insert(
        "cookie",
        HeaderValue::from_static("authguard_token=canonical; authguard_flow=one-use"),
    );
    assert_eq!(request.business_cookies(&http).as_deref(), Some(""));
    let http = HttpAuthenticationProperties {
        access_cookie: "access".into(),
        sso_cookie: "sso".into(),
        interaction_cookie_prefix: "flow_".into(),
        federation_cookie_prefix: "federation_".into(),
        ..http
    };
    request.headers.insert("cookie", HeaderValue::from_static(
        "access=canonical; sso=session; flow_ab=opaque; federation_cd=opaque; authguard_sso=old; app=keep",
    ));
    assert_eq!(request.business_cookies(&http).as_deref(), Some("app=keep"));
}

struct SelfTestData;

impl SelfTestData {
    fn grpc_metadata(traceparent: &str) -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert("traceparent", traceparent.parse().expect("valid metadata value"));
        metadata.insert("tracestate", "vendor=grpc".parse().expect("valid metadata value"));
        metadata
    }

    fn http_headers(traceparent: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", HeaderValue::from_str(traceparent).unwrap());
        headers.insert("tracestate", HeaderValue::from_static("vendor=http"));
        headers
    }
}
