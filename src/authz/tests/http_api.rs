use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use authguard_authz::cache::{IAuthorizationCache, MemoryAuthorizationCache};
use authguard_authz::config::{AppConfigProperties, ScopeDeliveryProperties, SqliteProperties};
use authguard_authz::handler::policy_access::{PolicyAccess, PolicySelector};
use authguard_authz::handler::{DefaultAuthorizationHandler, PolicyHandler, PrincipalHandler};
use authguard_authz::model::access_context_v1::access_context_service_server::AccessContextService;
use authguard_authz::model::AccessContextSigner;
use authguard_authz::principal::ScimPrincipalDiscovery;
use authguard_authz::server::AuthzServer;
use authguard_authz::storage::{AuthzSqliteRepository, PrincipalRepository};
use authguard_authz::AuthzMetrics;
use authguard_authz::{AccessContext, IamPrincipalInfo, PrincipalKind, PrincipalStatus};
use authguard_common::model::BindingRestriction;
use authguard_common::storage::PolicyAccessRepository as _;
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request as HttpRequest, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use envoy_types::ext_authz::v3::pb::{Authorization, CheckRequest};
use envoy_types::pb::envoy::service::auth::v3::{
    attribute_context, check_response, AttributeContext,
};
use serde_json::{json, Value};
use tonic::Request;
use tower::ServiceExt as _;

const ISSUER: &str = "https://identity.example.com/realms/customer-growth";
const USER_ID: &str = "01a2347d-6777-7e14-9f56-c940028305f9";
const GROUP_ID: &str = "01a2347d-677c-738e-bf80-33d23594486a";
const CONTEXT_SIGNING_KEY: [u8; 32] = [7; 32];

struct TestRuntime {
    policy: PolicyHandler,
    principals: PrincipalHandler,
    authorization: DefaultAuthorizationHandler,
    cache: Arc<dyn IAuthorizationCache>,
    metrics: AuthzMetrics,
    repository: Arc<AuthzSqliteRepository>,
    policy_access: Arc<PolicyAccess>,
    binding: String,
}

async fn runtime(scope_delivery: ScopeDeliveryProperties) -> TestRuntime {
    let repository = Arc::new(
        AuthzSqliteRepository::connect(&SqliteProperties {
            url: "sqlite::memory:".to_string(),
            max_connections: 1,
            connect_timeout: Duration::from_secs(2),
        })
        .await
        .expect("connect SQLite"),
    );
    repository.upsert(&principal(USER_ID, "alice", PrincipalKind::User)).await.expect("user");
    repository
        .upsert(&principal(GROUP_ID, "group:growth-team", PrincipalKind::Group))
        .await
        .expect("group");
    repository
        .import_business(
            &serde_json::from_value(json!({
                "policies": [{"urn": READ_URN, "scope": READ_SCOPE, "method": "GET"}]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let policy_access = PolicyAccess::init(
        &AppConfigProperties::default().authz.policy,
        repository.clone(),
        repository.clone(),
    )
    .unwrap();
    let binding = policy_access
        .grant(GROUP_ID, selector(), BindingRestriction::default(), None)
        .await
        .unwrap()
        .id;
    let cache: Arc<dyn IAuthorizationCache> = Arc::new(MemoryAuthorizationCache::default());
    let metrics = AuthzMetrics::default();
    let policy = PolicyHandler::init(repository.clone(), repository.clone(), metrics.clone())
        .await
        .expect("policy handler")
        .with_policy_access(policy_access.clone());
    let scim = ScimPrincipalDiscovery::new("corporate-scim", ISSUER).expect("SCIM discovery");
    let principals = PrincipalHandler::new(repository.clone(), Vec::new(), Some(scim));
    let authorization = DefaultAuthorizationHandler::new(
        policy.clone(),
        principals.clone(),
        cache.clone(),
        metrics.clone(),
        scope_delivery,
        AccessContextSigner::new(CONTEXT_SIGNING_KEY).expect("test signer"),
        None,
    )
    .with_backend_apps(&BTreeMap::from([(
        "customer-growth".into(),
        authguard_common::config::ApplicationProperties {
            hosts: ["api.example.com".into()].into_iter().collect(),
            ..Default::default()
        },
    )]));
    TestRuntime {
        policy,
        principals,
        authorization,
        cache,
        metrics,
        repository,
        policy_access,
        binding,
    }
}

fn principal(id: &str, display_name: &str, kind: PrincipalKind) -> IamPrincipalInfo {
    IamPrincipalInfo {
        id: id.to_string(),
        kind,
        display_name: display_name.to_string(),
        status: PrincipalStatus::Active,
        authorization_state: BTreeMap::new(),
    }
}

const READ_URN: &str = "urn:iam:default:customer-growth:job:customer-growth/jobs/*";
const READ_SCOPE: &str = "customer-growth.job.read";

fn selector() -> PolicySelector<'static> {
    PolicySelector { service: Some("customer-growth"), scope: READ_SCOPE, role_id: None }
}

fn jwt(principal_id: &str, principal_kind: &str, groups: &[&str]) -> String {
    jwt_with_subject(principal_id, principal_id, principal_kind, groups)
}

fn jwt_with_subject(
    principal_id: &str,
    subject: &str,
    principal_kind: &str,
    groups: &[&str],
) -> String {
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": "authguard-authn",
            "sub": subject,
            "principal_id": principal_id,
            "principal_kind": principal_kind,
            "authguard_group_ids": groups,
            "partition": "default",
            "tenant_id": "example-corp",
            "name": "Alice Analyst"
        }))
        .expect("JWT claims"),
    );
    format!("header.{payload}.signature")
}

fn check_request(token: Option<&str>) -> CheckRequest {
    let mut headers = HashMap::new();
    if let Some(token) = token {
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
    }
    CheckRequest {
        attributes: Some(AttributeContext {
            request: Some(attribute_context::Request {
                http: Some(attribute_context::HttpRequest {
                    method: "GET".to_string(),
                    path: "/customer-growth/jobs/daily-acquisition-score".to_string(),
                    host: "api.example.com".to_string(),
                    scheme: "https".to_string(),
                    headers,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

fn context_header(response: &envoy_types::ext_authz::v3::pb::CheckResponse) -> Option<&str> {
    let check_response::HttpResponse::OkResponse(ok) = response.http_response.as_ref()? else {
        return None;
    };
    ok.headers
        .iter()
        .filter_map(|header| header.header.as_ref())
        .find(|header| header.key == "x-authguard-context")
        .map(|header| header.value.as_str())
}

fn scope_token(response: &envoy_types::ext_authz::v3::pb::CheckResponse) -> Option<&str> {
    let check_response::HttpResponse::OkResponse(ok) = response.http_response.as_ref()? else {
        return None;
    };
    ok.headers
        .iter()
        .filter_map(|header| header.header.as_ref())
        .find(|header| header.key == "x-authguard-scope-token")
        .map(|header| header.value.as_str())
}

fn decode_direct_context(compact: &str) -> AccessContext {
    let codec = AccessContextSigner::new(CONTEXT_SIGNING_KEY).expect("test signer");
    let encoded = codec.verify(compact).expect("verify signed context");
    AccessContext::decode(&encoded).expect("decode context")
}

#[tokio::test]
async fn gateway_uses_only_current_policy_bindings() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let token = jwt(USER_ID, "USER", &[GROUP_ID]);
    let check = || Request::new(check_request(Some(&token)));
    let first = runtime.authorization.check(check()).await.unwrap().into_inner();
    assert!(context_header(&first).is_some());
    let actor = runtime.policy_access.management_principal().await.unwrap();
    assert!(runtime
        .repository
        .revoke(&runtime.binding, &actor.id, chrono::Utc::now().timestamp_millis())
        .await
        .unwrap());
    let revoked = runtime.authorization.check(check()).await.unwrap().into_inner();
    assert!(matches!(revoked.http_response, Some(check_response::HttpResponse::DeniedResponse(_))));
    let grant = runtime
        .policy_access
        .grant(USER_ID, selector(), BindingRestriction::default(), None)
        .await
        .unwrap();
    let granted = runtime.authorization.check(check()).await.unwrap().into_inner();
    assert!(context_header(&granted).is_some());
    assert!(runtime
        .repository
        .revoke(&grant.id, &actor.id, chrono::Utc::now().timestamp_millis())
        .await
        .unwrap());
    let second = runtime.authorization.check(check()).await.unwrap().into_inner();
    assert!(matches!(second.http_response, Some(check_response::HttpResponse::DeniedResponse(_))));
}

fn api_config() -> AppConfigProperties {
    let mut config = AppConfigProperties::default();
    config.server.authz.api_key = "api-secret".to_string();
    config
}

fn api_request(method: Method, uri: &str, body: &Value) -> HttpRequest<Body> {
    HttpRequest::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Bearer api-secret")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).expect("JSON")))
        .expect("request")
}

async fn response_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.expect("response body");
    serde_json::from_slice(&bytes).expect("response JSON")
}

#[tokio::test]
async fn envoy_ext_auth_returns_internal_principal_and_resource_scope() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let response = runtime
        .authorization
        .check(Request::new(check_request(Some(&jwt(USER_ID, "USER", &[GROUP_ID])))))
        .await
        .expect("check")
        .into_inner();

    assert_eq!(response.status.as_ref().expect("status").code, 0);
    let context = decode_direct_context(context_header(&response).expect("context"));
    assert_eq!(context.principal_id, USER_ID);
    assert_eq!(context.action, "customer-growth.job.read");
    assert!(context.policy_revision > 0);
    assert_eq!(context.allow_resource_urns.len(), 1);
}

#[tokio::test]
async fn unknown_canonical_principal_fails_closed_without_jit_creation() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let response = runtime
        .authorization
        .check(Request::new(check_request(Some(&jwt(
            "01a23491-29ca-7e22-8dfb-6f4283b15776",
            "USER",
            &[GROUP_ID],
        )))))
        .await
        .expect("check")
        .into_inner();
    assert_eq!(response.status.as_ref().expect("status").code, tonic::Code::Unauthenticated as i32);
    assert!(runtime
        .repository
        .get("01a23491-29ca-7e22-8dfb-6f4283b15776")
        .await
        .expect("query")
        .is_none());
}

#[tokio::test]
async fn canonical_principal_ids_drive_resolution() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    runtime
        .repository
        .upsert(&principal("01a2347d-6778-7309-85aa-94ebad3dea09", "Bob", PrincipalKind::User))
        .await
        .expect("second IamPrincipalInfo");
    let first = authguard_common::AuthenticatedPrincipalContext {
        principal_id: USER_ID.to_string(),
        kind: PrincipalKind::User,
        stable_group_ids: Vec::new(),
        trusted_claims: HashMap::new(),
        acr: None,
        amr: Vec::new(),
        audiences: Vec::new(),
        partitions: vec!["default".into()],
        tenants: Vec::new(),
        regions: Vec::new(),
    };
    let second = authguard_common::AuthenticatedPrincipalContext {
        principal_id: "01a2347d-6778-7309-85aa-94ebad3dea09".to_string(),
        ..first.clone()
    };
    let first = runtime.principals.resolve_request(&first).await.expect("first");
    let second = runtime.principals.resolve_request(&second).await.expect("second");
    assert_ne!(first.principal_id, second.principal_id);
}

#[tokio::test]
async fn unknown_group_principal_is_ignored() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let principals = PrincipalHandler::new(runtime.repository.clone(), Vec::new(), None);
    let identity = authguard_common::AuthenticatedPrincipalContext {
        principal_id: USER_ID.to_string(),
        kind: PrincipalKind::User,
        stable_group_ids: vec!["01a23491-29cb-73bd-9ccf-cd5d728d132f".to_string()],
        trusted_claims: HashMap::new(),
        acr: None,
        amr: Vec::new(),
        audiences: Vec::new(),
        partitions: vec!["default".into()],
        tenants: Vec::new(),
        regions: Vec::new(),
    };

    let resolved = principals.resolve_request(&identity).await.expect("known primary principal");

    assert_eq!(resolved.principal_id, USER_ID);
    assert_eq!(resolved.group_principal_ids, Vec::<String>::new());
}

#[tokio::test]
async fn disabled_principal_fails_closed_before_policy_evaluation() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    runtime.principals.update_status(USER_ID, PrincipalStatus::Disabled).await.expect("disable");
    let response = runtime
        .authorization
        .check(Request::new(check_request(Some(&jwt(USER_ID, "USER", &[GROUP_ID])))))
        .await
        .expect("check")
        .into_inner();
    assert_eq!(
        response.status.as_ref().expect("status").code,
        tonic::Code::PermissionDenied as i32
    );
}

#[tokio::test]
async fn explicit_user_deny_overrides_group_allow_on_the_envoy_path() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    runtime
        .repository
        .import_business(
            &serde_json::from_value(json!({
                "policies": [{
                    "scope": READ_SCOPE, "urn": READ_URN, "method": "GET", "version": 2,
                    "statements": [{"effect": "DENY"}]
                }]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    runtime
        .policy_access
        .grant(USER_ID, selector(), BindingRestriction::default(), None)
        .await
        .unwrap();

    let response = runtime
        .authorization
        .check(Request::new(check_request(Some(&jwt(USER_ID, "USER", &[GROUP_ID])))))
        .await
        .expect("check")
        .into_inner();

    assert_eq!(
        response.status.as_ref().expect("status").code,
        tonic::Code::PermissionDenied as i32
    );
    assert!(context_header(&response).is_none());
    assert!(scope_token(&response).is_none());
}

#[tokio::test]
async fn provider_subject_claims_cannot_replace_canonical_principal_ids() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let response = runtime
        .authorization
        .check(Request::new(check_request(Some(&jwt_with_subject(
            USER_ID,
            "github-user-987654",
            "USER",
            &[GROUP_ID],
        )))))
        .await
        .expect("check")
        .into_inner();

    assert_eq!(response.status.as_ref().expect("status").code, tonic::Code::Ok as i32);
    let context = decode_direct_context(context_header(&response).expect("context"));
    assert_eq!(context.principal_id, USER_ID);
    assert_ne!(context.principal_id, "github-user-987654");
}

#[tokio::test]
async fn envoy_path_fails_closed_for_missing_identity_and_unmapped_http_tuple() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let missing_identity = runtime
        .authorization
        .check(Request::new(check_request(None)))
        .await
        .expect("missing identity check")
        .into_inner();
    assert_eq!(
        missing_identity.status.as_ref().expect("status").code,
        tonic::Code::Unauthenticated as i32
    );

    for path in [
        "/unmapped",
        "/customer-growth/jobs//daily",
        "/customer-growth/jobs/../daily",
        "/customer-growth/jobs/daily/",
        "/customer-growth/jobs/encoded%2Fseparator",
    ] {
        let mut unmapped = check_request(Some(&jwt(USER_ID, "USER", &[GROUP_ID])));
        unmapped
            .attributes
            .as_mut()
            .and_then(|a| a.request.as_mut())
            .and_then(|r| r.http.as_mut())
            .unwrap()
            .path = path.into();
        let denied =
            runtime.authorization.check(Request::new(unmapped)).await.unwrap().into_inner();
        assert_eq!(
            denied.status.as_ref().unwrap().code,
            tonic::Code::PermissionDenied as i32,
            "{path}"
        );
    }
}

#[tokio::test]
async fn large_scope_uses_opaque_token_resolved_by_grpc_service() {
    let runtime = runtime(ScopeDeliveryProperties {
        direct_urn_limit: 0,
        ..ScopeDeliveryProperties::default()
    })
    .await;
    let response = runtime
        .authorization
        .clone()
        .check(Request::new(check_request(Some(&jwt(USER_ID, "USER", &[GROUP_ID])))))
        .await
        .expect("check")
        .into_inner();
    let token = scope_token(&response).expect("opaque token").to_string();
    let encoded = runtime
        .authorization
        .resolve_scope(Request::new(token))
        .await
        .expect("resolve")
        .into_inner();
    assert_eq!(AccessContext::decode(&encoded).expect("context").principal_id, USER_ID);
}

#[tokio::test]
async fn principal_api_status_and_reference_conflict_are_enforced() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let app = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );
    let list = app
        .clone()
        .oneshot(api_request(Method::GET, "/api/v1/principals?limit=10", &json!({})))
        .await
        .expect("list");
    assert_eq!(list.status(), StatusCode::OK);

    let disable = app
        .clone()
        .oneshot(api_request(
            Method::PATCH,
            &format!("/api/v1/principals/{USER_ID}"),
            &json!({"status":"DISABLED"}),
        ))
        .await
        .expect("disable");
    assert_eq!(disable.status(), StatusCode::OK);

    let delete_unreferenced = app
        .clone()
        .oneshot(api_request(Method::DELETE, &format!("/api/v1/principals/{USER_ID}"), &json!({})))
        .await
        .expect("delete unreferenced principal");
    assert_eq!(delete_unreferenced.status(), StatusCode::NO_CONTENT);
    let deleted = app
        .clone()
        .oneshot(api_request(Method::GET, &format!("/api/v1/principals/{USER_ID}"), &json!({})))
        .await
        .expect("get deleted principal");
    assert_eq!(deleted.status(), StatusCode::NOT_FOUND);

    let referenced = app
        .oneshot(api_request(Method::DELETE, &format!("/api/v1/principals/{GROUP_ID}"), &json!({})))
        .await
        .expect("delete");
    assert_eq!(referenced.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn binding_manifest_resolves_groups_and_imports_atomically() {
    use authguard_common::storage::IAsyncRepository as _;

    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    sqlx::query(
        "INSERT INTO iam_group(id, name, display_name, source, external_id, created_at, updated_at)
         VALUES (?, 'data-analysts@example.com', 'Data Analysts', 'local', 'data-analysts', 0, 0)",
    )
    .bind(authguard_common::utils::parse_id(GROUP_ID).unwrap())
    .execute(runtime.repository.pool())
    .await
    .unwrap();
    let app = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );
    let manifest = |members: &[&str]| {
        json!({
            "schemaVersion":"v1", "kind":"Binding",
            "metadata":{"name":"growth-binding-v1","description":"Growth test bindings."},
            "data":{"bindings":[{
                "policy":READ_SCOPE,
                "members":members,
                "conditions":{"tenant_id":"example-corp"}
            }]}
        })
    };
    let submit = |body: Value| {
        app.clone().oneshot(api_request(
            Method::PUT,
            "/api/v1/bindings?service=customer-growth",
            &body,
        ))
    };
    let initial = runtime.repository.grants(None).await.unwrap();
    let member = "group:data-analysts@example.com";
    assert_eq!(
        submit(manifest(&[member, "group:unknown"])).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(runtime.repository.grants(None).await.unwrap(), initial);
    for _ in 0..2 {
        assert_eq!(submit(manifest(&[member])).await.unwrap().status(), StatusCode::NO_CONTENT);
    }
    let grants = runtime.repository.grants(None).await.unwrap();
    assert_eq!(grants.len(), initial.len() + 1);
    assert!(grants.iter().any(|grant| {
        grant.principal_id == GROUP_ID
            && grant.scope == READ_SCOPE
            && grant.restriction.conditions.tenant_id.as_deref() == Some("example-corp")
    }));
}

#[tokio::test]
async fn administration_routes_publish_and_revoke_policy_records() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    PolicyHandler::reconcile_system_manifest(None, runtime.repository.as_ref()).await.unwrap();
    let app = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );
    let read =
        |method, path: &str, body: &Value| app.clone().oneshot(api_request(method, path, body));
    let system_uri = "/api/v1/actions/authn.metadata.get";
    assert_eq!(
        read(Method::DELETE, system_uri, &json!({})).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let system = response_json(read(Method::GET, system_uri, &json!({})).await.unwrap()).await;
    assert_eq!(system["resource"]["definition"]["active"], true);
    let invalid = read(Method::DELETE, "/api/v1/policy", &json!({})).await.unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let new = json!({
        "scope": "job.update",
        "urn": "urn:iam:default:customer-growth:job:customer-growth/jobs/*",
        "method": "PUT"
    });
    assert_eq!(
        read(Method::POST, "/api/v1/actions", &new).await.unwrap().status(),
        StatusCode::CREATED
    );
    let action =
        response_json(read(Method::GET, "/api/v1/actions/job.update", &json!({})).await.unwrap())
            .await;
    let id = action["resource"]["id"].as_str().unwrap();
    let role = response_json(
        read(
            Method::POST,
            "/api/v1/roles",
            &json!({
                "name": "Editor", "policy_ids": [id]
            }),
        )
        .await
        .unwrap(),
    )
    .await;
    let role_id = role["id"].as_str().unwrap();
    let binding = response_json(
        read(
            Method::POST,
            "/api/v1/role-bindings",
            &json!({
                "principal_id": USER_ID, "role_id": role_id
            }),
        )
        .await
        .unwrap(),
    )
    .await;
    let old_id = binding["id"].as_str().unwrap();
    let replacement = read(
        Method::PUT,
        &format!("/api/v1/role-bindings/{old_id}"),
        &json!({
            "principal_id": GROUP_ID, "role_id": role_id
        }),
    )
    .await
    .unwrap();
    assert_eq!(replacement.status(), StatusCode::OK);
    let replacement = response_json(replacement).await;
    assert_eq!(replacement["principal_id"], GROUP_ID);
    assert_ne!(replacement["id"], old_id);
    assert_eq!(
        read(Method::GET, &format!("/api/v1/role-bindings/{old_id}"), &json!({}))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        read(Method::DELETE, &format!("/api/v1/actions/{id}"), &json!({})).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let retained = response_json(
        read(Method::GET, &format!("/api/v1/actions/{id}"), &json!({})).await.unwrap(),
    )
    .await;
    assert_eq!(retained["resource"]["definition"]["active"], false);
}

#[tokio::test]
async fn api_authorize_route_delegates_allow_and_default_deny_decisions() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let app = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );
    let request = |resource_urn: &str| {
        api_request(
            Method::POST,
            "/api/v1/authorize",
            &json!({
                "principal_id":USER_ID,
                "group_principal_ids":[GROUP_ID],
                "action":"customer-growth.job.read",
                "resource_urn":resource_urn,
                "parent_urns":[],
                "context":{"requestMethod":"GET"}
            }),
        )
    };

    let allowed = app
        .clone()
        .oneshot(request(
            "urn:iam:default:customer-growth:job:customer-growth/jobs/daily-acquisition-score",
        ))
        .await
        .expect("allow decision");
    assert_eq!(allowed.status(), StatusCode::OK);
    let allowed = response_json(allowed).await;
    assert_eq!(allowed["allowed"], true);
    assert!(allowed["role_binding_id"].is_null());

    let denied = app
        .oneshot(request(
            "urn:iam:default:customer-growth:job:customer-growth/inaccessible/daily-acquisition-score",
        ))
        .await
        .expect("deny decision");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = response_json(denied).await;
    assert_eq!(denied["allowed"], false);
    assert_eq!(denied["reason"], "no effective policy binding permits this operation");
}

#[tokio::test]
async fn api_and_management_routes_are_isolated() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    runtime.policy.readiness().await.expect("reachable SQLite authorization storage");

    let management = AuthzServer::management_router(
        runtime.policy.clone(),
        runtime.cache,
        runtime.metrics.clone(),
        &api_config(),
    );
    let response = management
        .clone()
        .oneshot(api_request(Method::GET, "/readyz", &json!({})))
        .await
        .expect("readiness response");
    assert_eq!(response.status(), StatusCode::OK);
    let response = management
        .oneshot(api_request(Method::GET, "/api/v1/status", &json!({})))
        .await
        .expect("management boundary response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let api = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );
    let response = api
        .oneshot(api_request(Method::GET, "/healthz", &json!({})))
        .await
        .expect("API boundary response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scim_user_and_group_resources_support_rfc_operations() {
    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let app = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );
    let create = app
        .clone()
        .oneshot(api_request(
            Method::POST,
            "/scim/v2/Users",
            &json!({
                "schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
                "externalId":"scim-user-1",
                "userName":"scim.alice",
                "active":true
            }),
        ))
        .await
        .expect("SCIM upsert");
    assert_eq!(create.status(), StatusCode::CREATED);
    assert_eq!(create.headers()["content-type"], "application/scim+json");
    let created = response_json(create).await;
    let id = created["id"].as_str().expect("principal id").to_string();

    let patched = app
        .clone()
        .oneshot(api_request(
            Method::PATCH,
            &format!("/scim/v2/Users/{id}"),
            &json!({
                "schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations":[{"op":"replace","path":"active","value":false}]
            }),
        ))
        .await
        .expect("SCIM PATCH");
    assert_eq!(patched.status(), StatusCode::OK);
    assert_eq!(response_json(patched).await["active"], false);

    let group = app
        .clone()
        .oneshot(api_request(
            Method::POST,
            "/scim/v2/Groups",
            &json!({
                "schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "externalId":"growth-reviewers",
                "displayName":"Growth Reviewers",
                "members":[]
            }),
        ))
        .await
        .expect("SCIM Group create");
    assert_eq!(group.status(), StatusCode::CREATED);
    let group = response_json(group).await;
    let group_id = group["id"].as_str().expect("SCIM Group id").to_string();

    let listed = app
        .clone()
        .oneshot(api_request(
            Method::GET,
            "/scim/v2/Groups?filter=externalId%20eq%20%22growth-reviewers%22",
            &json!({}),
        ))
        .await
        .expect("SCIM Group list");
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = response_json(listed).await;
    assert_eq!(listed["totalResults"], 1);
    assert_eq!(listed["Resources"][0]["id"], group_id);

    let deleted = app
        .clone()
        .oneshot(api_request(Method::DELETE, &format!("/scim/v2/Groups/{group_id}"), &json!({})))
        .await
        .expect("SCIM Group delete");
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

    let tombstone = app
        .oneshot(api_request(Method::GET, &format!("/scim/v2/Groups/{group_id}"), &json!({})))
        .await
        .expect("SCIM deleted Group lookup");
    assert_eq!(tombstone.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn business_policy_import_is_versioned_scoped_and_atomic() {
    use authguard_common::storage::IAsyncRepository as _;

    let runtime = runtime(ScopeDeliveryProperties::default()).await;
    let repository = runtime.repository;
    let app = AuthzServer::api_router(
        runtime.policy,
        runtime.principals,
        runtime.metrics,
        &api_config(),
        None,
    );

    let policy = json!({
        "urn": "urn:iam:default:flowgent:job:jobs/*",
        "scope": "job.delete",
        "method": "DELETE"
    });
    let import = |policies: Vec<Value>| {
        api_request(
            Method::PUT,
            "/api/v1/policy",
            &json!({"schemaVersion":"v1","kind":"Policy","policyVersion":"v1","metadata":{"name":"test-policy-v1","description":"Policies for the API test."},"data":{"policies": policies}}),
        )
    };

    let mut unauthorized = import(vec![policy.clone()]);
    unauthorized.headers_mut().remove("authorization");
    assert_eq!(app.clone().oneshot(unauthorized).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    let accepted = app.clone().oneshot(import(vec![policy.clone()])).await.unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    let normalized = response_json(accepted).await;
    assert_eq!(normalized["policies"][0]["statements"][0]["effect"], "ALLOW");

    let declared = normalized["policies"][0].clone();
    assert_eq!(app.clone().oneshot(import(vec![declared])).await.unwrap().status(), StatusCode::OK);

    let mut wrong_service = policy.clone();
    wrong_service["urn"] = json!("urn:iam:default:authguard:authz:jobs/*");
    let mut second_revision = policy.clone();
    second_revision["version"] = json!(2);
    second_revision["statements"] = json!([{"effect":"DENY"}]);
    let rollback =
        app.clone().oneshot(import(vec![second_revision.clone(), wrong_service])).await.unwrap();
    assert_eq!(rollback.status(), StatusCode::BAD_REQUEST);

    let versions: Vec<i32> = sqlx::query_scalar(
        "SELECT version FROM iam_authz_policy WHERE scope = 'job.delete' ORDER BY version",
    )
    .fetch_all(repository.pool())
    .await
    .unwrap();
    assert_eq!(versions, [1]);

    let mut reserved = policy.clone();
    reserved["urn"] = json!("urn:iam:default:authguard:authz:jobs/*");
    assert_eq!(
        app.clone().oneshot(import(vec![reserved])).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone().oneshot(import(vec![second_revision])).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(app.oneshot(import(vec![policy])).await.unwrap().status(), StatusCode::OK);
    let versions: Vec<i32> = sqlx::query_scalar(
        "SELECT version FROM iam_authz_policy WHERE scope = 'job.delete' ORDER BY version",
    )
    .fetch_all(repository.pool())
    .await
    .unwrap();
    assert_eq!(versions, [1, 2]);
}
