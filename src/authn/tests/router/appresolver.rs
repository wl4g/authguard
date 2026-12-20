use std::collections::{BTreeMap, BTreeSet};

use authguard_common::config::{
    AppConfigProperties, ApplicationProperties, ApplicationThemeProperties,
};
use axum::http::{header, HeaderMap, HeaderValue};

use super::ApplicationResolver;

#[tokio::test]
async fn preserves_http1_host_and_resolves_http2_authority_without_forwarded_host() {
    use axum::{
        body::{to_bytes, Body},
        http::{Request, Version},
        middleware,
        routing::get,
        Router,
    };
    use tower::ServiceExt;

    let router = Router::new()
        .route(
            "/",
            get(|headers: HeaderMap| async move {
                let config = ApplicationTestData::config();
                ApplicationResolver::new(&config, &headers)
                    .resolve()
                    .unwrap()
                    .map(|app| app.id)
                    .unwrap_or_default()
            }),
        )
        .layer(middleware::from_fn(ApplicationResolver::normalize_authority));
    for (version, uri, host) in [
        (Version::HTTP_11, "/", Some("app.example.com")),
        (Version::HTTP_2, "https://app.example.com/", None),
    ] {
        let mut request = Request::builder()
            .version(version)
            .uri(uri)
            .header("x-forwarded-host", "untrusted.example.com");
        if let Some(host) = host {
            request = request.header(header::HOST, host);
        }
        let response = router.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), "example-app");
    }
}

struct ApplicationTestData;

impl ApplicationTestData {
    fn config() -> AppConfigProperties {
        AppConfigProperties {
            backend_apps: BTreeMap::from([(
                "example-app".to_string(),
                ApplicationProperties {
                    policy_service: None,
                    hosts: BTreeSet::from(["app.example.com".to_string()]),
                    display_name: "Example App".to_string(),
                    logo: "/auth/assets/themes/custom/example-app.svg".to_string(),
                    theme: Some(ApplicationThemeProperties {
                        id: "example-app".to_string(),
                        stylesheet: "/auth/assets/themes/custom/example-app.css".to_string(),
                    }),
                    return_uris: vec!["https://app.example.com/**".to_string()],
                },
            )]),
            ..AppConfigProperties::default()
        }
    }

    fn headers(host: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_str(host).expect("host"));
        headers
    }
}

#[test]
fn resolves_brand_and_normalizes_an_allowed_return_path() {
    let config = ApplicationTestData::config();
    let headers = ApplicationTestData::headers("app.example.com");
    let resolver = ApplicationResolver::new(&config, &headers);
    let application = resolver.resolve().expect("application").expect("known");
    assert_eq!(application.id, "example-app");
    assert_eq!(
        application.theme.expect("theme").stylesheet,
        "/auth/assets/themes/custom/example-app.css"
    );
    assert_eq!(
        resolver
            .validate_return_to("https://app.example.com/workflows/123?tab=run")
            .expect("allowed"),
        "/workflows/123?tab=run"
    );
}

#[test]
fn rejects_cross_origin_and_protocol_relative_returns() {
    let config = ApplicationTestData::config();
    let headers = ApplicationTestData::headers("app.example.com");
    let resolver = ApplicationResolver::new(&config, &headers);
    assert!(resolver.validate_return_to("https://attacker.example/").is_err());
    assert!(resolver.validate_return_to("//attacker.example/").is_err());
}

#[test]
fn rejects_return_target_for_an_unknown_application_host() {
    let config = ApplicationTestData::config();
    let headers = ApplicationTestData::headers("unknown.example.com");
    let resolver = ApplicationResolver::new(&config, &headers);

    assert!(resolver.validate_return_to("/workflows/123").is_err());
}

#[test]
fn interaction_continuation_requires_issuer_origin_and_bounded_id() {
    let mut config = AppConfigProperties::default();
    config.authn.standalone.oidc_server.enabled = true;
    config.authn.canonical.token.issuer = "https://login.example.com:8443".into();
    let headers = ApplicationTestData::headers("login.example.com:8443");
    let resolver = ApplicationResolver::new(&config, &headers);
    assert_eq!(
        resolver.validate_return_to("/auth/oidc/authorize?interaction_id=test-id_1").unwrap(),
        "/auth/oidc/authorize?interaction_id=test-id_1"
    );
    for invalid in [
        "/auth/oidc/authorize?interaction_id=",
        "/auth/oidc/authorize?interaction_id=test&redirect_uri=https://evil.example",
        "/auth/oidc/authorize?interaction_id=../other",
        "/auth/oidc/authorize?authguard_request=test",
    ] {
        assert!(resolver.validate_return_to(invalid).is_err());
    }
    let headers = ApplicationTestData::headers("login.example.com");
    assert!(ApplicationResolver::new(&config, &headers)
        .validate_return_to("/auth/oidc/authorize?interaction_id=test")
        .is_err());
    let headers = ApplicationTestData::headers("evil.example");
    assert!(ApplicationResolver::new(&config, &headers)
        .validate_return_to("/auth/oidc/authorize?interaction_id=test")
        .is_err());
}
