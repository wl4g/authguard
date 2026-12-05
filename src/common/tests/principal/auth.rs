use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

use axum::{
    extract::{Form, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};

use super::*;

const KEY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem"
));

#[derive(Clone, Default)]
struct StateData {
    requests: Arc<AtomicUsize>,
    reject: Arc<AtomicBool>,
    assertions: Arc<std::sync::Mutex<HashSet<String>>>,
    response_delay_ms: Arc<AtomicUsize>,
}

async fn token(
    State(state): State<StateData>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> axum::response::Response {
    let count = state.requests.fetch_add(1, Ordering::SeqCst) + 1;
    assert!(!form.contains_key("client_secret"));
    assert_eq!(form["grant_type"], "client_credentials");
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    let assertion = &form["client_assertion"];
    let key = jwt::load_signing_key(KEY).unwrap();
    let public = jwt::public_key_pem(&key).unwrap();
    let claims: Value =
        serde_json::from_slice(&jwt::verify_client_assertion(&public, assertion).unwrap()).unwrap();
    assert_eq!(claims["iss"], form["client_id"]);
    assert_eq!(claims["sub"], form["client_id"]);
    assert_eq!(claims["aud"], format!("http://{}/token", headers["host"].to_str().unwrap()));
    assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 60);
    assert!(state.assertions.lock().unwrap().insert(claims["jti"].as_str().unwrap().into()));
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD.decode(assertion.split('.').next().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(header["kid"], "directory-key");
    if state.reject.load(Ordering::SeqCst) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"invalid_client","detail":"MUST_NOT_LEAK"})),
        )
            .into_response();
    }
    let delay = state.response_delay_ms.load(Ordering::SeqCst);
    if delay != 0 {
        tokio::time::sleep(Duration::from_millis(delay as u64)).await;
    }
    Json(json!({"access_token":format!("token-{count}"),"token_type":"Bearer","expires_in":600}))
        .into_response()
}

async fn fixture() -> (String, StateData, tokio::task::JoinHandle<()>) {
    let state = StateData::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    let app = Router::new().route("/token", post(token)).with_state(state.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, state, task)
}

fn auth(endpoint: String) -> DiscoveryAuthProperties {
    DiscoveryAuthProperties {
        api_key: String::new(),
        private_key_jwt: Some(PrivateKeyJwtProperties {
            token_endpoint: endpoint,
            client_id: "discovery-client".into(),
            key_id: "directory-key".into(),
            private_key_base64: STANDARD.encode(KEY),
            private_key_file: "/does/not/exist".into(),
            ..Default::default()
        }),
    }
}

#[tokio::test]
async fn private_assertions_singleflight_conditional_invalidation_and_failures() {
    let (endpoint, state, task) = fixture().await;
    let auth = auth(endpoint);
    let provider = bearer_provider("directory", &auth, Client::new(), "", true).unwrap();
    let mut requests = Vec::new();
    for _ in 0..16 {
        let provider = provider.clone();
        requests.push(tokio::spawn(async move { provider.bearer_token().await.unwrap() }));
    }
    for request in requests {
        assert_eq!(request.await.unwrap(), "token-1");
    }
    assert_eq!(state.requests.load(Ordering::SeqCst), 1);
    provider.invalidate_bearer_token("token-1").await;
    assert_eq!(provider.bearer_token().await.unwrap(), "token-2");
    provider.invalidate_bearer_token("token-1").await;
    assert_eq!(provider.bearer_token().await.unwrap(), "token-2");
    assert_eq!(state.requests.load(Ordering::SeqCst), 2);
    state.reject.store(true, Ordering::SeqCst);
    provider.invalidate_bearer_token("token-2").await;
    for _ in 0..8 {
        let failure = provider.bearer_token().await.unwrap_err();
        assert!(!failure.to_string().contains("MUST_NOT_LEAK"));
    }
    assert_eq!(state.requests.load(Ordering::SeqCst), 3);
    task.abort();
}

#[tokio::test]
async fn private_token_caches_never_cross_identities() {
    let (endpoint, state, task) = fixture().await;
    let options = auth(endpoint);
    let first = bearer_provider("directory", &options, Client::new(), "", true).unwrap();
    let mut other = options;
    other.private_key_jwt.as_mut().unwrap().client_id = "other-discovery".into();
    let second = bearer_provider("directory", &other, Client::new(), "", true).unwrap();
    assert_eq!(first.bearer_token().await.unwrap(), "token-1");
    assert_eq!(second.bearer_token().await.unwrap(), "token-2");
    assert_eq!(state.requests.load(Ordering::SeqCst), 2);
    task.abort();
}

#[tokio::test]
async fn rejects_tokens_whose_usable_lifetime_elapsed_during_the_request() {
    let (endpoint, state, task) = fixture().await;
    state.response_delay_ms.store(100, Ordering::SeqCst);
    let mut options = auth(endpoint);
    options.private_key_jwt.as_mut().unwrap().max_cache_ttl = Duration::from_millis(50);
    let provider = bearer_provider("delayed", &options, Client::new(), "", true).unwrap();
    let error = provider.bearer_token().await.unwrap_err();
    assert!(matches!(error, PrincipalDiscoveryError::InvalidResponse { .. }));
    assert!(provider.bearer_token().await.is_err());
    assert_eq!(state.requests.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn expires_cache_before_using_old_tokens_and_rereads_key_files() {
    let (endpoint, state, task) = fixture().await;
    let mut options = auth(endpoint.clone());
    options.private_key_jwt.as_mut().unwrap().max_cache_ttl = Duration::from_millis(50);
    let provider = bearer_provider("expiry", &options, Client::new(), "", true).unwrap();
    assert_eq!(provider.bearer_token().await.unwrap(), "token-1");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(provider.bearer_token().await.unwrap(), "token-2");
    let file =
        std::env::temp_dir().join(format!("authguard-discovery-{}.pem", crate::utils::new_id()));
    std::fs::write(&file, KEY).unwrap();
    let mut options = auth(endpoint);
    let jwt = options.private_key_jwt.as_mut().unwrap();
    jwt.private_key_base64.clear();
    jwt.private_key_file = file.to_string_lossy().into();
    let provider = bearer_provider("rotation", &options, Client::new(), "", true).unwrap();
    assert_eq!(provider.bearer_token().await.unwrap(), "token-3");
    std::fs::write(&file, "invalid private key").unwrap();
    provider.invalidate_bearer_token("token-3").await;
    assert!(provider.bearer_token().await.is_err());
    assert_eq!(
        state.requests.load(Ordering::SeqCst),
        3,
        "invalid rotated key must fail before network I/O"
    );
    std::fs::remove_file(file).unwrap();
    task.abort();
}
