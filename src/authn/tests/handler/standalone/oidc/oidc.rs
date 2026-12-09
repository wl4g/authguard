use std::collections::{BTreeMap, BTreeSet};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use serde_json::{json, Value};
use tower::ServiceExt as _;

use super::*;
use crate::handler::standalone::oidc::OidcIssuer;
use authguard_common::config::{AuthnProperties, OidcAuthnProperties, SqliteProperties};
use authguard_common::model::{AuthenticationResult, ExternalIdentity, IamPrincipalInfo};
use authguard_common::storage::{AuthnSqliteRepository, IAsyncRepository as _};

const KEY_ID: &str = "primary";
const AUTHGUARD_REDIRECT: &str = "https://login.authguard.example/auth/oidc/callback";
const AUTHGUARD_VERIFIER: &str =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";

struct AuthguardFixture {
    server: Arc<OidcStandaloneHandler>,
    repository: Arc<AuthnSqliteRepository>,
    cookie: String,
}

impl AuthguardFixture {
    async fn new() -> Self {
        let repository = Arc::new(
            AuthnSqliteRepository::connect(&SqliteProperties {
                url: "sqlite::memory:".to_string(),
                max_connections: 1,
                ..SqliteProperties::default()
            })
            .await
            .unwrap(),
        );
        let config = Self::config();
        for (id, kind) in [
            ("01a2347d-676a-7025-9c24-2900182c541f", PrincipalKind::User),
            ("01a2347d-676c-73b6-926f-bb5bd70e9fc1", PrincipalKind::Workload),
        ] {
            repository
                .create_principal_and_bind(
                    &IamPrincipalInfo {
                        id: id.to_string(),
                        kind,
                        display_name: id.to_string(),
                        status: PrincipalStatus::Active,
                        authorization_state: BTreeMap::new(),
                    },
                    &ExternalIdentity {
                        provider: "fixture".to_string(),
                        issuer: "urn:authguard:fixture".to_string(),
                        subject: id.to_string(),
                        claims: BTreeMap::new(),
                    },
                )
                .await
                .unwrap();
        }
        let principals = crate::provider::principal::PrincipalProvider::new(
            config.canonical.account_linking.clone(),
            repository.clone(),
        );
        let oidc = Arc::new(OidcIssuer::from_config(&config).unwrap());
        let authentication = AuthenticationResult::new(
            ExternalIdentity {
                provider: "fixture".to_string(),
                issuer: "urn:authguard:fixture".to_string(),
                subject: "01a2347d-676a-7025-9c24-2900182c541f".to_string(),
                claims: BTreeMap::new(),
            },
            ["pwd", "otp"],
            Some("urn:authguard:acr:mfa".to_string()),
            Utc::now(),
        );
        let principal =
            principals.resolve_login(&authentication, PrincipalKind::User).await.unwrap();
        let session = oidc.session(&authentication, principal).unwrap();
        let cookie = format!("authguard_sso={}", oidc.sso_token(&session).unwrap());
        let server = Arc::new(OidcStandaloneHandler {
            metrics: authguard_common::apm::AuthnMetrics::default(),
            capacity: tokio::sync::Semaphore::new(8),
            oidc,
            identities: repository.clone(),
            cache: Arc::new(authguard_common::cache::MemoryAuthorizationCache::default()),
        });
        Self { server, repository, cookie }
    }

    fn config() -> AuthnProperties {
        let mut config = AuthnProperties::default();
        config.canonical.token.issuer = "https://login.authguard.example".to_string();
        config.canonical.token.private_key_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem")));
        config.standalone.oidc_server =
            OidcAuthnProperties { enabled: true, ..OidcAuthnProperties::default() };
        config.standalone.oidc_server.clients.insert(
            "biz-app".to_string(),
            OidcClientProperties {
                grants: BTreeSet::from([OidcGrantType::AuthorizationCode]),
                redirect_uris: BTreeSet::from([AUTHGUARD_REDIRECT.to_string()]),
                scopes: BTreeSet::from(["openid".to_string(), "profile".to_string()]),
                browser_session: true,
                ..OidcClientProperties::default()
            },
        );
        config.standalone.oidc_server.clients.insert(
            "browser".to_string(),
            OidcClientProperties {
                grants: BTreeSet::from([OidcGrantType::ClientCredentials]),
                auth_method: OidcClientAuthMethod::PrivateKeyJwt,
                jwks: Self::jwks(),
                principal_id: "01a2347d-676c-73b6-926f-bb5bd70e9fc1".to_string(),
                audience: "tenant-api".to_string(),
                scopes: BTreeSet::from(["api".to_string()]),
                claims: BTreeMap::from([("tenant_id".to_string(), "tenant-a".to_string())]),
                ..OidcClientProperties::default()
            },
        );
        config.standalone.oidc_server.validate(&config.canonical.token).unwrap();
        config
    }

    async fn form(&self, fields: &[(&str, &str)], basic: Option<(&str, &str)>) -> Response {
        let mut fields = fields
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect::<Vec<_>>();
        if let Some((id, kid)) = basic {
            if !fields.iter().any(|(key, _)| key == "client_assertion") {
                if !fields.iter().any(|(key, _)| key == "client_id") {
                    fields.push(("client_id".into(), id.into()));
                }
                fields.push((
                    "client_assertion_type".into(),
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                ));
                fields.push(("client_assertion".into(), Self::assertion(id, kid, json!({}))));
            }
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter())
            .finish();
        crate::router::standalone::oidc::OidcStandaloneRouter::router(self.server.clone())
            .oneshot(
                Request::post("/auth/oidc/token")
                    .header("cookie", &self.cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn jwks() -> Value {
        let key = authguard_common::utils::jwt::load_signing_key(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem"))).unwrap();
        let (n, e) = authguard_common::utils::jwt::public_key_jwk_components(&key);
        json!({"keys":[{"kty":"RSA", "kid":KEY_ID,"n":URL_SAFE_NO_PAD.encode(n),"e":URL_SAFE_NO_PAD.encode(e)}]})
    }
    fn assertion(id: &str, kid: &str, overrides: Value) -> String {
        let key = authguard_common::utils::jwt::load_signing_key(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem"))).unwrap();
        let now = authguard_common::epoch_seconds();
        let mut claims = json!({"iss":id,"sub":id,"aud":"https://login.authguard.example/auth/oidc/token", "iat":now,"exp":now+60,"jti":authguard_common::utils::new_id()});
        if let Value::Object(overrides) = overrides {
            claims.as_object_mut().unwrap().extend(overrides);
        }
        authguard_common::utils::jwt::sign_with_key_id(
            &key,
            &serde_json::to_vec(&claims).unwrap(),
            kid,
        )
        .unwrap()
    }

    async fn authorize(&self, cookie: Option<&str>) -> Response {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(AUTHGUARD_VERIFIER.as_bytes()));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", "biz-app"),
                ("response_type", "code"),
                ("redirect_uri", AUTHGUARD_REDIRECT),
                ("scope", "openid profile"),
                ("code_challenge_method", "S256"),
                ("code_challenge", challenge.as_str()),
                ("state", "authguard-state"),
                ("nonce", "authguard-nonce"),
            ])
            .finish();
        let mut request = Request::get(format!("/auth/oidc/authorize?{query}"));
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        crate::router::standalone::oidc::OidcStandaloneRouter::router(self.server.clone())
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn json(response: Response) -> Value {
        serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap()).unwrap()
    }

    fn claims(&self, token: &str) -> Value {
        let public = self.server.oidc.jwks().unwrap();
        assert!(public["keys"][0]["kid"].is_string());
        let key = authguard_common::utils::jwt::load_signing_key(
            &String::from_utf8(
                self.server.oidc.config.canonical.token.private_key_bytes().unwrap().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let pem = authguard_common::utils::jwt::public_key_pem(&key).unwrap();
        serde_json::from_slice(&authguard_common::utils::jwt::verify(&pem, token).unwrap()).unwrap()
    }
}

#[tokio::test]
async fn workload_uses_registered_subject_and_no_browser_cookie() {
    let fixture = AuthguardFixture::new().await;
    let response = fixture
        .form(
            &[
                ("grant_type", "client_credentials"),
                ("kind", "USER"),
                ("sub", "attacker"),
                ("tenant_id", "tenant-b"),
            ],
            Some(("browser", KEY_ID)),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(AuthguardFixture::json(response).await["error"], "invalid_request");
    let response =
        fixture.form(&[("grant_type", "client_credentials")], Some(("browser", KEY_ID))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let body = AuthguardFixture::json(response).await;
    assert!(body.get("id_token").is_none());
    assert!(body.get("refresh_token").is_none());
    assert!(body["expires_in"].as_u64().unwrap() <= 600);
    let claims = fixture.claims(body["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], "01a2347d-676c-73b6-926f-bb5bd70e9fc1");
    assert_eq!(claims["principal_kind"], "WORKLOAD");
    assert_eq!(claims["client_id"], "browser");
    assert_eq!(claims["aud"], "tenant-api");
    assert_eq!(claims["tenant_id"], "tenant-a");
}

#[tokio::test]
async fn rejects_wrong_authentication_grants_and_scope() {
    let fixture = AuthguardFixture::new().await;
    for basic in [None, Some(("browser", "wrong-secret")), Some(("unknown", KEY_ID))] {
        let response = fixture
            .form(&[("grant_type", "client_credentials"), ("client_id", "browser")], basic)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(AuthguardFixture::json(response).await["error"], "invalid_client");
    }
    for (grant, scope, code) in [
        ("password", "api", "unsupported_grant_type"),
        ("client_credentials", "admin", "invalid_scope"),
        ("authorization_code", "api", "unauthorized_client"),
    ] {
        let response = fixture
            .form(&[("grant_type", grant), ("scope", scope)], Some(("browser", KEY_ID)))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(AuthguardFixture::json(response).await["error"], code);
    }
}

#[tokio::test]
async fn assertion_replay_claims_keys_and_principal_status_fail_closed() {
    let fixture = AuthguardFixture::new().await;
    for overrides in [
        json!({"aud":"https://evil.example"}),
        json!({"sub":"other"}),
        json!({"iss":"other"}),
        json!({"exp":1}),
        json!({"jti":""}),
        json!({"iat":authguard_common::epoch_seconds()+30}),
        json!({"exp":authguard_common::epoch_seconds()+300}),
    ] {
        let assertion = AuthguardFixture::assertion("browser", KEY_ID, overrides);
        let fields = [
            ("grant_type", "client_credentials"),
            ("client_id", "browser"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", assertion.as_str()),
        ];
        assert_eq!(fixture.form(&fields, None).await.status(), StatusCode::UNAUTHORIZED);
    }
    let assertion = AuthguardFixture::assertion("browser", KEY_ID, json!({}));
    let fields = [
        ("grant_type", "client_credentials"),
        ("client_id", "browser"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", assertion.as_str()),
    ];
    assert_eq!(fixture.form(&fields, None).await.status(), StatusCode::OK);
    assert_eq!(fixture.form(&fields, None).await.status(), StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE iam_principal SET status = 'DISABLED' WHERE id = ?")
        .bind(authguard_common::utils::parse_id("01a2347d-676c-73b6-926f-bb5bd70e9fc1").unwrap())
        .execute(fixture.repository.pool())
        .await
        .unwrap();
    assert_eq!(
        fixture
            .form(&[("grant_type", "client_credentials")], Some(("browser", KEY_ID)))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn authorization_code_binds_client_redirect_pkce_nonce_and_is_one_use() {
    let fixture = AuthguardFixture::new().await;
    let response = fixture.authorize(Some(&fixture.cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let values = location.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(values["state"], "authguard-state");
    let code = values["code"].to_string();
    let wrong = "z".repeat(64);
    let response = fixture
        .form(
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "biz-app"),
                ("redirect_uri", AUTHGUARD_REDIRECT),
                ("code", &code),
                ("code_verifier", &wrong),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", "biz-app"),
        ("redirect_uri", AUTHGUARD_REDIRECT),
        ("code", code.as_str()),
        ("code_verifier", AUTHGUARD_VERIFIER),
    ];
    let response = fixture.form(&fields, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));
    let body = AuthguardFixture::json(response).await;
    let id = fixture.claims(body["id_token"].as_str().unwrap());
    assert_eq!(id["sub"], "01a2347d-676a-7025-9c24-2900182c541f");
    assert_eq!(id["aud"], "biz-app");
    assert_eq!(id["nonce"], "authguard-nonce");
    assert_eq!(id["amr"], json!(["pwd", "otp"]));
    let access = fixture.claims(body["access_token"].as_str().unwrap());
    assert_eq!(access["principal_kind"], "USER");
    assert_eq!(fixture.form(&fields, None).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn untrusted_redirects_do_not_redirect_and_missing_sessions_start_hosted_login() {
    let fixture = AuthguardFixture::new().await;
    let response = fixture.authorize(None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let login = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    assert_eq!(login.path(), "/auth/login");
    assert!(response.headers().contains_key(header::SET_COOKIE));
    let response = crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone()).oneshot(Request::get("/auth/oidc/authorize?client_id=biz-app&redirect_uri=https%3A%2F%2Fevil.example%2Fcallback&response_type=code").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!response.headers().contains_key(header::LOCATION));
}

#[tokio::test]
async fn code_expiry_concurrent_redemption_and_disabled_users() {
    let mut fixture = AuthguardFixture::new().await;
    Arc::get_mut(&mut Arc::get_mut(&mut fixture.server).unwrap().oidc)
        .unwrap()
        .config
        .standalone
        .oidc_server
        .code_ttl = std::time::Duration::from_secs(1);
    let response = fixture.authorize(Some(&fixture.cookie)).await;
    let location = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let code = location.query_pairs().find(|(key, _)| key == "code").unwrap().1.to_string();
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", "biz-app"),
        ("redirect_uri", AUTHGUARD_REDIRECT),
        ("code", code.as_str()),
        ("code_verifier", AUTHGUARD_VERIFIER),
    ];
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(fixture.form(&fields, None).await.status(), StatusCode::BAD_REQUEST);
    let response = fixture.authorize(Some(&fixture.cookie)).await;
    let location = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let code = location.query_pairs().find(|(key, _)| key == "code").unwrap().1.to_string();
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", "biz-app"),
        ("redirect_uri", AUTHGUARD_REDIRECT),
        ("code", code.as_str()),
        ("code_verifier", AUTHGUARD_VERIFIER),
    ];
    let (first, second) = tokio::join!(fixture.form(&fields, None), fixture.form(&fields, None));
    assert_eq!(
        [first.status(), second.status()]
            .iter()
            .filter(|&&status| status == StatusCode::OK)
            .count(),
        1
    );
    let response = fixture.authorize(Some(&fixture.cookie)).await;
    let location = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let code = location.query_pairs().find(|(key, _)| key == "code").unwrap().1.to_string();
    sqlx::query("UPDATE iam_principal SET status = 'DISABLED' WHERE id = ?")
        .bind(authguard_common::utils::parse_id("01a2347d-676a-7025-9c24-2900182c541f").unwrap())
        .execute(fixture.repository.pool())
        .await
        .unwrap();
    assert_eq!(
        fixture
            .form(
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", "biz-app"),
                    ("redirect_uri", AUTHGUARD_REDIRECT),
                    ("code", &code),
                    ("code_verifier", AUTHGUARD_VERIFIER)
                ],
                None
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn interaction_is_cookie_bound_and_one_use() {
    let fixture = AuthguardFixture::new().await;
    let response = fixture.authorize(None).await;
    let login = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let return_to = login.query_pairs().find(|(key, _)| key == "return_to").unwrap().1.to_string();
    assert!(return_to.starts_with("/auth/oidc/authorize?interaction_id="));
    let flow_cookie =
        response.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap();
    let router =
        crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone());
    let response = router
        .clone()
        .oneshot(
            Request::get(&return_to).header("cookie", &fixture.cookie).body(Body::empty()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let cookie = format!("{}; {flow_cookie}", fixture.cookie);
    let response = router
        .clone()
        .oneshot(Request::get(&return_to).header("cookie", &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers()[header::LOCATION].to_str().unwrap().starts_with(AUTHGUARD_REDIRECT));
    let response = router
        .oneshot(Request::get(&return_to).header("cookie", &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cors_is_limited_to_registered_origins_and_excludes_authorize() {
    let fixture = AuthguardFixture::new().await;
    let router =
        crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone());
    for (path, origin, allowed) in [
        ("/auth/oidc/token", "https://login.authguard.example", true),
        ("/auth/oidc/token", "https://evil.example", false),
        ("/auth/oidc/authorize", "https://login.authguard.example", false),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri(path)
                    .header("origin", origin)
                    .header("access-control-request-method", "POST")
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers().contains_key("access-control-allow-origin"), allowed);
        assert!(!response.headers().contains_key("access-control-allow-credentials"));
    }
    let response = router
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let metadata = AuthguardFixture::json(response).await;
    assert_eq!(metadata["code_challenge_methods_supported"], json!(["S256"]));
    assert!(!metadata.to_string().contains(KEY_ID));
}

#[tokio::test]
async fn session_tokens_never_cross_the_gateway_principal_boundary() {
    let fixture = AuthguardFixture::new().await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, fixture.cookie.parse().unwrap());
    let tokens = &fixture.server.oidc;
    let mut session = tokens.browser_session(&headers).unwrap();
    session.federated = true;
    let sso = tokens.sso_token(&session).unwrap();
    headers.clear();
    headers.insert(header::AUTHORIZATION, format!("Bearer {sso}").parse().unwrap());
    assert!(tokens.bearer_session(&headers).is_err());
    assert!(AuthenticatedPrincipalContext::from_gateway_headers(
        &headers,
        "authorization",
        "principal_id",
        "principal_kind",
        "authguard_group_ids"
    )
    .is_err());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(AUTHGUARD_VERIFIER.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", "biz-app"),
            ("redirect_uri", AUTHGUARD_REDIRECT),
            ("response_type", "code"),
            ("scope", "openid"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "none"),
            ("max_age", "300"),
        ])
        .finish();
    let response =
        crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone())
            .oneshot(
                Request::get(format!("/auth/oidc/authorize?{query}"))
                    .header("cookie", format!("authguard_sso={sso}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
    assert!(response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .contains("error=login_required"));
}

#[tokio::test]
async fn rejects_unsupported_authorization_features_without_issuing_codes() {
    let fixture = AuthguardFixture::new().await;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(AUTHGUARD_VERIFIER.as_bytes()));
    let base = BTreeMap::from([
        ("client_id", "biz-app"),
        ("redirect_uri", AUTHGUARD_REDIRECT),
        ("response_type", "code"),
        ("scope", "openid"),
        ("code_challenge_method", "S256"),
        ("code_challenge", challenge.as_str()),
        ("state", "state"),
    ]);
    let cases = [
        ("response_type", "token", "unsupported_response_type"),
        ("response_type", "id_token", "unsupported_response_type"),
        ("response_type", "code id_token", "unsupported_response_type"),
        ("response_mode", "form_post", "invalid_request"),
        ("request", "signed-jwt", "invalid_request"),
        ("request_uri", "urn:request:unsupported", "invalid_request"),
        ("claims", "{}", "invalid_request"),
        ("acr_values", "urn:mfa", "invalid_request"),
        ("login_hint", "user", "invalid_request"),
        ("ui_locales", "en", "invalid_request"),
        ("id_token_hint", "token", "invalid_request"),
        ("resource", "https://api.example", "invalid_request"),
        ("prompt", "consent", "invalid_request"),
        ("code_challenge_method", "plain", "invalid_request"),
    ];
    for (parameter, value, expected) in cases {
        let mut fields = base.clone();
        fields.insert(parameter, value);
        let query =
            url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
        let response =
            crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone())
                .oneshot(
                    Request::get(format!("/auth/oidc/authorize?{query}"))
                        .header("cookie", &fixture.cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{parameter}");
        let destination =
            url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let values = destination.query_pairs().collect::<BTreeMap<_, _>>();
        assert_eq!(values.get("error").map(AsRef::as_ref), Some(expected), "{parameter}");
        assert_eq!(values.get("state").map(AsRef::as_ref), Some("state"));
        assert!(!values.contains_key("code"));
    }
}

#[tokio::test]
async fn rejects_unsupported_token_parameters_grants_endpoints_and_transport() {
    let fixture = AuthguardFixture::new().await;
    for parameter in [
        "username",
        "password",
        "refresh_token",
        "audience",
        "resource",
        "requested_token_type",
        "kind",
        "sub",
        "tenant_id",
        "code",
        "redirect_uri",
        "code_verifier",
    ] {
        let response = fixture
            .form(
                &[("grant_type", "client_credentials"), (parameter, "unsupported")],
                Some(("browser", KEY_ID)),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{parameter}");
        let body = AuthguardFixture::json(response).await;
        assert_eq!(body["error"], "invalid_request");
        assert!(body.get("access_token").is_none());
    }
    for grant in [
        "refresh_token",
        "password",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ] {
        let body = AuthguardFixture::json(
            fixture.form(&[("grant_type", grant)], Some(("browser", KEY_ID))).await,
        )
        .await;
        assert_eq!(body["error"], "unsupported_grant_type");
    }
    let assertion = AuthguardFixture::assertion("browser", KEY_ID, json!({}));
    let response = fixture
        .form(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "browser"),
                ("client_assertion", &assertion),
                ("client_assertion_type", "unsupported"),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(AuthguardFixture::json(response).await["error"], "invalid_client");
    for path in [
        "/.well-known/openid-configuration?unsupported=1",
        "/auth/oidc/jwks?unsupported=1",
        "/auth/oidc/userinfo?access_token=unsupported",
    ] {
        let router =
            crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone())
                .merge(crate::router::standalone::oidc::OidcStandaloneRouter::jwks_router(
                    fixture.server.oidc.clone(),
                ));
        let response =
            router.oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    for endpoint in ["revoke", "introspect", "register", "device_authorization", "logout"] {
        let response =
            crate::router::standalone::oidc::OidcStandaloneRouter::router(fixture.server.clone())
                .oneshot(
                    Request::get(format!("/auth/oidc/{endpoint}")).body(Body::empty()).unwrap(),
                )
                .await
                .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(AuthguardFixture::json(response).await["error"], "invalid_request");
    }
}
