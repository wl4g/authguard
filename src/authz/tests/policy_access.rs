use std::{collections::BTreeMap, str::FromStr as _, sync::Arc, time::Duration};

use authguard_authz::handler::policy_access::{
    ApprovalTarget, PolicyAccess, PolicyAccessError, PolicySelector,
};
use authguard_authz::router::PolicyAccessRoutes;
use authguard_common::{
    config::{AppConfigProperties, PolicyAccessProperties, SqliteProperties},
    model::{
        policy::PolicyManifest, BindingRestriction, IamPrincipalInfo, PolicyBindingRequestStatus,
        PolicyConditions, PolicyRequestContext, PrincipalKind, PrincipalStatus, ResourceUrn,
    },
    storage::{AuthzSqliteRepository, PolicyAccessRepository, PrincipalRepository},
    utils::{jwt, new_id},
};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{TimeZone as _, Utc};
use serde_json::json;
use tower::ServiceExt as _;

const EXACT: &str = "urn:iam:default:growth:job:workspace/team/project/a/job/1";
const STAR: &str = "urn:iam:default:growth:job:workspace/team/project/a/job/*";
const GLOB: &str = "urn:iam:default:growth:job:workspace/team/project/a/job/**";

fn definitions() -> PolicyManifest {
    serde_json::from_value(serde_json::json!({
        "policies": [
            {"urn": EXACT, "scope": "job.get", "method": "GET", "statements": [{"effect": "ALLOW"}]},
            {"urn": STAR, "scope": "job.star", "method": "GET"},
            {"urn": GLOB, "scope": "job.admin"}
        ]
    })).unwrap()
}

fn schema_value() -> serde_json::Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../etc/authz/schema/policy.v1.schema.json"
    )))
    .unwrap()
}

async fn service() -> (Arc<PolicyAccess>, String, String, String) {
    let repository = Arc::new(
        AuthzSqliteRepository::connect(&SqliteProperties {
            url: "sqlite::memory:".into(),
            max_connections: 1,
            connect_timeout: Duration::from_secs(2),
        })
        .await
        .unwrap(),
    );
    let (user, approver, other) = (new_id(), new_id(), new_id());
    for id in [&user, &approver, &other] {
        repository
            .upsert(&IamPrincipalInfo {
                id: id.clone(),
                kind: PrincipalKind::User,
                display_name: id.clone(),
                status: PrincipalStatus::Active,
                authorization_state: BTreeMap::new(),
            })
            .await
            .unwrap();
    }
    let manifest: PolicyManifest = serde_json::from_value(serde_json::json!({
        "policies": [
            {"urn": EXACT, "scope": "job.get", "method": "GET"},
            {"urn": STAR, "scope": "job.star", "method": "GET"},
            {"urn": GLOB, "scope": "job.admin"}
        ]
    }))
    .unwrap();
    repository.import_business(&manifest).await.unwrap();
    let config = PolicyAccessProperties {
        enabled: true,
        environment: "prod".into(),
        request_config: authguard_common::model::policy::PolicyRequestConfig {
            max_duration_seconds: Some(3600),
            allow_permanent: false,
        },
        ..Default::default()
    };
    let service = PolicyAccess::init(&config, repository.clone(), repository).unwrap();
    service.add_approver(&approver, None, ApprovalTarget::default()).await.unwrap();
    (service, user, approver, other)
}

fn req_context<'a>(
    method: &str,
    query: Option<&str>,
    headers: &'a HeaderMap,
    environment: &str,
) -> PolicyRequestContext<'a> {
    PolicyRequestContext {
        method: method.into(),
        query: query.map(str::to_string),
        headers,
        http_context_verified: true,
        subject: None,
        source_ip: Some("10.1.2.3".parse().unwrap()),
        secure_transport: Some(true),
        environment: environment.into(),
        now: Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap(),
    }
}

#[tokio::test]
async fn employee_approval_validates_locally_and_requires_delegation() {
    let (mut service, user, approver, other) = service().await;
    let signing_key =
        jwt::load_signing_key(include_str!("../../sdk/testdata/workload-key.pem")).unwrap();
    Arc::get_mut(&mut service).unwrap().config.public_key_base64 =
        STANDARD.encode(jwt::public_key_pem(&signing_key).unwrap());
    let mut config = AppConfigProperties::default();
    config.authn.canonical.token.issuer = "https://issuer.invalid".into();
    let decision = service
        .request(
            &user,
            policy_selector(None, "job.star"),
            "Need analytics",
            Some(3600),
            BindingRestriction::default(),
        )
        .await
        .unwrap();
    let routes = PolicyAccessRoutes::router(service.clone(), &config).unwrap();
    let now = Utc::now().timestamp();
    let send = |user: &str, audience: &str, token_use: &str, kind: &str, expires, same_origin| {
        let token = jwt::sign(
            &signing_key,
            &serde_json::to_vec(&json!({
                "sub": user, "principal_id": user, "principal_kind": kind,
                "iss": config.authn.canonical.token.issuer, "aud": audience,
                "authguard_token_use": token_use, "exp": expires, "auth_time": now - 5, "jti": "test"
            })).unwrap(),
        ).unwrap();
        let request = Request::post(format!("/api/v1/policy/requests/{}/decision", decision.id))
            .header("host", "account.example")
            .header(
                "origin",
                if same_origin { "https://account.example" } else { "https://other.example" },
            )
            .header("cookie", format!("authguard_token={token}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"approved":true}"#))
            .unwrap();
        routes.clone().oneshot(request)
    };
    let expires = now + 60;
    for (actor, audience, token_use, kind, exp, same_origin, expected) in [
        (&other, "authguard", "access", "USER", expires, true, StatusCode::FORBIDDEN),
        (&approver, "authguard", "access", "USER", expires, false, StatusCode::FORBIDDEN),
        (&approver, "other-api", "access", "USER", expires, true, StatusCode::UNAUTHORIZED),
        (&approver, "authguard", "session", "USER", expires, true, StatusCode::UNAUTHORIZED),
        (&approver, "authguard", "access", "WORKLOAD", expires, true, StatusCode::UNAUTHORIZED),
        (&approver, "authguard", "access", "USER", now - 1, true, StatusCode::UNAUTHORIZED),
        (&approver, "authguard", "access", "USER", expires, true, StatusCode::OK),
    ] {
        assert_eq!(
            send(actor, audience, token_use, kind, exp, same_origin).await.unwrap().status(),
            expected
        );
    }
    assert_eq!(service.active_grants(&user).await.unwrap().len(), 1);
}

#[test]
fn definitions_reject_duplicate_scopes_bad_urns_wildcards_and_unsafe_filters() {
    definitions().validate().unwrap();
    let mut invalid = definitions();
    invalid.policies.push(invalid.policies[0].clone());
    assert!(invalid.validate().is_err(), "duplicate scope");
    for urn in [
        "urn:iam:default:prod:job:corp:workspace/team",
        "urn:iam:customer-growth:example-corp:global:default:workspace/team/job/1",
        "urn:iam:*:growth:job:workspace/team/job/1",
        "urn:iam:default:growth:*:workspace/team/job/1",
        "urn:iam:default:growth:job:workspace/team/job/*x",
        "urn:iam:default:growth:job:workspace/team/**/logs",
        "urn:iam:default:growth:job:workspace/team/**/**",
    ] {
        let mut invalid = definitions();
        invalid.policies[0].urn = urn.into();
        assert!(invalid.validate().is_err(), "must reject {urn}");
    }
    let mut invalid = definitions();
    invalid.policies[0].scope = "job get".into();
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.policies[0].method = Some("get".into());
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.policies[0].statements[0].conditions.http =
        Some(authguard_common::model::HttpConditions {
            headers: vec![authguard_common::model::HttpMatch {
                name: "X-Test".into(),
                op: authguard_common::model::MatchOp::Regex,
                value: Some("(".into()),
            }],
            query_params: Vec::new(),
        });
    assert!(invalid.validate().is_err(), "invalid regex must be rejected");
    let mut invalid = definitions();
    invalid.policies[0].resource_filter = Some(authguard_common::model::ResourceFilter {
        selector: Some("jobs; DROP TABLE jobs".into()),
        key_map: BTreeMap::new(),
    });
    assert!(invalid.validate().is_err(), "unsafe table identifier");
    let mut invalid = definitions();
    invalid.policies[0].resource_filter = Some(authguard_common::model::ResourceFilter {
        selector: Some("jobs".into()),
        key_map: BTreeMap::from([("job".into(), "job_id = 'x'".into())]),
    });
    assert!(invalid.validate().is_err(), "unsafe column identifier");
}

#[test]
fn l0_schema_accepts_the_record_contract() {
    let validator = jsonschema::validator_for(&schema_value()).unwrap();
    let simplified =
        serde_json::json!({"policies":[{"urn":EXACT,"scope":"job.get","method":"GET"}]});
    assert!(validator.is_valid(&serde_json::json!({
        "schemaVersion": "v1",
        "kind": "Policy",
        "policyVersion": "v1",
        "metadata": {"name": "growth-policy-v1", "description": "Growth policies."},
        "data": simplified,
    })));
    let expanded = serde_json::json!({"policies":[{
        "urn":EXACT,"scope":"job.get","method":"GET","statements":[{"effect":"ALLOW"}]
    }]});
    let parse = |policies| {
        authguard_authz::handler::PolicyHandler::parse_manifest(json!({
            "schemaVersion":"v1","kind":"Policy","policyVersion":"v1",
            "metadata":{"name":"test-policy-v1","description":"Policy test."},"data":policies,
        }))
    };
    assert_eq!(parse(simplified.clone()).unwrap(), parse(expanded).unwrap());
    for invalid in [serde_json::Value::Null, serde_json::json!([])] {
        let mut payload = simplified.clone();
        payload["policies"][0]["statements"] = invalid;
        assert!(parse(payload).unwrap_err().to_string().contains("/policies/0/statements"));
    }
    let mut invalid = simplified.clone();
    invalid["policies"][0]["request_config"] = serde_json::json!({});
    assert!(parse(invalid).is_err());
    let mut invalid = simplified;
    invalid["policies"][0]["urn"] = serde_json::json!(
        "urn:iam:customer-growth:example-corp:global:default:workspace/team/job/1"
    );
    assert!(parse(invalid).is_err());
}

#[test]
fn builtin_authguard_manifest_owns_all_system_routes() {
    let catalog = authguard_authz::handler::PolicyHandler::parse_manifest(
        serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../etc/authz/manifests/authguard-authz.v1.policy.yaml"
        )))
        .unwrap(),
    )
    .unwrap();
    catalog.validate_system().unwrap();
    assert_eq!(catalog.policies.len(), 104);

    let binding_schema = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../etc/authz/schema/binding.v1.schema.json"
    )))
    .unwrap();
    let validator = jsonschema::validator_for(&binding_schema).unwrap();
    let bindings: serde_json::Value = serde_yaml::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../etc/authz/manifests/authguard-authz.v1.binding.yaml"
    )))
    .unwrap();
    assert!(validator.is_valid(&bindings));
    for binding in bindings["data"]["bindings"].as_array().unwrap() {
        assert!(catalog
            .policies
            .iter()
            .any(|policy| binding["policy"].as_str() == Some(policy.scope.as_str())));
    }
    let mut invalid = bindings;
    invalid["data"]["bindings"][0]["members"] = json!(["data-analysts@my-corporate.com"]);
    assert!(!validator.is_valid(&invalid));
}

#[tokio::test]
async fn policy_delivers_named_parameter_positions_with_the_resolved_resource() {
    let (service, user, _, _) = service().await;
    let manifest = authguard_authz::handler::PolicyHandler::parse_manifest(json!({
        "schemaVersion": "v1",
        "kind": "Policy",
        "policyVersion": "v1",
        "metadata": {"name": "growth-policy-v1", "description": "Report access policies."},
        "data": {"policies": [{
            "scope": "report.get",
            "urn": "urn:iam:default:growth:job:workspace/team/reports/{reportId}",
            "method": "GET",
            "conditions": {"environment": ["prod"]},
            "resource_filter": {"selector": "reports", "key_map": {"reportId": "report_id"}}
        }]}
    }))
    .unwrap();
    service.repository.import_business(&manifest).await.unwrap();
    service
        .grant(
            &user,
            policy_selector(Some("growth"), "report.get"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();
    let uri = "urn:iam:default:growth:job:workspace/team/reports/42";
    let target = ResourceUrn::from_str(uri).unwrap();
    let headers = HeaderMap::new();
    let mut context = req_context("GET", None, &headers, "prod");
    context.now = Utc::now();
    let principals = [user];
    let (_, scope, _) =
        service.authorize_policy(&target, &context, &principals).await.unwrap().unwrap();
    assert_eq!(scope.policies[0].urn, uri);
    assert_eq!(scope.policies[0].path_parameters, BTreeMap::from([("reportId".into(), 3)]));
    context.environment = "dev".into();
    assert!(matches!(
        service.authorize_policy(&target, &context, &principals).await,
        Err(PolicyAccessError::Forbidden)
    ));
}

#[tokio::test]
async fn policy_route_isolated_by_partition_service_region_and_project() {
    let (service, user, _, _) = service().await;
    service
        .grant(
            &user,
            policy_selector(Some("growth"), "job.get"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();
    let headers = HeaderMap::new();
    let mut context = req_context("GET", None, &headers, "prod");
    context.now = Utc::now();
    let principals = [user];
    let resource = ResourceUrn::from_str(EXACT).unwrap();
    assert!(service.authorize_policy(&resource, &context, &principals).await.unwrap().is_some());

    for boundary in [
        ResourceUrn { partition: "cn".into(), ..resource.clone() },
        ResourceUrn { service: "other-service".into(), ..resource.clone() },
        ResourceUrn { resource_type: "other-type".into(), ..resource },
    ] {
        assert!(service
            .authorize_policy(&boundary, &context, &principals)
            .await
            .unwrap()
            .is_none());
    }
}

#[tokio::test]
async fn create_binding_authorizes_only_its_workspace_and_project_route() {
    let (service, editor, _, reader) = service().await;
    let urn = "urn:iam:default:growth:job:growth/workspace/team/project/retention/jobs";
    let manifest: PolicyManifest = serde_json::from_value(serde_json::json!({
        "policies": [{
            "urn": urn,
            "scope": "job.create",
            "method": "POST",
            "resource_filter": {
                "selector": "jobs",
                "key_map": {"workspace": "workspace_id", "project": "project_id"}
            }
        }]
    }))
    .unwrap();
    service.repository.import_business(&manifest).await.unwrap();
    service
        .grant(
            &editor,
            policy_selector(Some("growth"), "job.create"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();

    let headers = HeaderMap::new();
    let mut context = req_context("POST", None, &headers, "prod");
    context.now = Utc::now();
    let route: ResourceUrn = urn.parse().unwrap();
    let (scope, access, _) = service
        .authorize_policy(&route, &context, std::slice::from_ref(&editor))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(scope, "job.create");
    assert_eq!(access.policies[0].urn, urn);
    assert_eq!(access.policies[0].resource_filter.as_ref().unwrap().key_map.len(), 2);
    assert!(matches!(
        service.authorize_policy(&route, &context, &[reader]).await,
        Err(PolicyAccessError::Forbidden)
    ));
    for path in [
        "growth/workspace/team/project/forecast/jobs",
        "growth/workspace/other/project/retention/jobs",
        "growth/jobs",
    ] {
        let other = format!("urn:iam:default:growth:job:{path}").parse().unwrap();
        assert!(service
            .authorize_policy(&other, &context, std::slice::from_ref(&editor))
            .await
            .unwrap()
            .is_none());
    }
}

#[test]
fn condition_matchers_cover_all_operators_and_timezones() {
    use authguard_common::model::{HttpConditions, HttpMatch, MatchOp, TimeWindow};

    let mut headers = HeaderMap::new();
    headers.insert("x-trace", HeaderValue::from_static("trace-abc"));
    let conditions = PolicyConditions {
        http: Some(HttpConditions {
            query_params: vec![
                HttpMatch { name: "eq".into(), op: MatchOp::Equals, value: Some("1".into()) },
                HttpMatch {
                    name: "contains".into(),
                    op: MatchOp::Contains,
                    value: Some("mid".into()),
                },
                HttpMatch { name: "prefix".into(), op: MatchOp::Prefix, value: Some("pre".into()) },
                HttpMatch { name: "suffix".into(), op: MatchOp::Suffix, value: Some("suf".into()) },
                HttpMatch {
                    name: "regex".into(),
                    op: MatchOp::Regex,
                    value: Some("^r[0-9]+$".into()),
                },
                HttpMatch { name: "present".into(), op: MatchOp::Exists, value: None },
                HttpMatch { name: "missing".into(), op: MatchOp::NotExists, value: None },
            ],
            headers: vec![HttpMatch {
                name: "x-trace".into(),
                op: MatchOp::Prefix,
                value: Some("trace-".into()),
            }],
        }),
        ..PolicyConditions::default()
    };
    let query = "eq=1&contains=midway&prefix=prelude&suffix=thesuf&regex=r42&present=yes";
    let context = req_context("GET", Some(query), &headers, "prod");
    assert!(conditions.evaluate_verified(&context).unwrap());
    let mut wrong = headers.clone();
    wrong.insert("x-trace", HeaderValue::from_static("other"));
    let context = req_context("GET", Some(query), &wrong, "prod");
    assert!(!conditions.evaluate_verified(&context).unwrap());
    let window = TimeWindow {
        start: "2026-12-10 08:00:00".into(),
        end: "2026-12-10 18:00:00".into(),
        timezone: Some("Asia/Shanghai".into()),
    };
    window.validate().unwrap();
    assert!(window.contains(Utc.with_ymd_and_hms(2026, 12, 10, 2, 0, 0).unwrap()));
    assert!(!window.contains(Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap()));
}

fn policy_selector<'a>(service: Option<&'a str>, scope: &'a str) -> PolicySelector<'a> {
    PolicySelector { service, scope, role_id: None }
}

#[tokio::test]
async fn deny_only_policy_is_not_requestable() {
    let (service, user, _, _) = service().await;
    service
        .repository
        .import_business(
            &serde_json::from_value(serde_json::json!({
                "policies": [{
                    "scope": "job.get", "urn": EXACT, "method": "GET", "version": 2,
                    "statements": [{"effect": "DENY"}]
                }]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(service
        .request(
            &user,
            policy_selector(Some("growth"), "job.get"),
            "read the job",
            Some(120),
            BindingRestriction::default()
        )
        .await
        .is_err());
}

#[tokio::test]
async fn requests_and_grants_are_keyed_by_scope_and_minted_into_token_access() {
    let (service, user, approver, other) = service().await;
    assert!(matches!(
        service
            .request(
                &user,
                policy_selector(None, "unknown.scope"),
                "reason",
                Some(3600),
                BindingRestriction::default()
            )
            .await,
        Err(PolicyAccessError::Invalid(_))
    ));
    for duration in [None, Some(0), Some(3601)] {
        assert!(matches!(
            service
                .request(
                    &user,
                    policy_selector(None, "job.star"),
                    "Need analytics",
                    duration,
                    BindingRestriction::default()
                )
                .await,
            Err(PolicyAccessError::Invalid(_))
        ));
    }
    assert!(matches!(
        service
            .request(
                &user,
                policy_selector(Some("other-service"), "job.star"),
                "Need analytics",
                Some(3600),
                BindingRestriction::default()
            )
            .await,
        Err(PolicyAccessError::Invalid(_))
    ));
    let request = service
        .request(
            &user,
            policy_selector(None, "job.star"),
            "Need analytics",
            Some(3600),
            BindingRestriction::default(),
        )
        .await
        .unwrap();
    assert_eq!(request.service.as_deref(), Some("growth"));
    assert_eq!(request.scope, "job.star");
    assert!(matches!(
        service
            .request(
                &user,
                policy_selector(None, "job.star"),
                "duplicate",
                Some(3600),
                BindingRestriction::default()
            )
            .await,
        Err(PolicyAccessError::Conflict)
    ));
    assert!(matches!(
        service.decide(&other, &request.id, true, "nope").await,
        Err(PolicyAccessError::Forbidden)
    ));
    let (first, second) = tokio::join!(
        service.decide(&approver, &request.id, true, "approved"),
        service.decide(&approver, &request.id, true, "approved"),
    );
    assert_ne!(first.is_ok(), second.is_ok());
    let decided = first.or(second).unwrap();
    assert_eq!(decided.status, PolicyBindingRequestStatus::Approved);
    let grants = service.active_grants(&user).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope, "job.star");
    assert_eq!(grants[0].expires_at, decided.decided_at.map(|at| at + 3_600_000));
    let access = service.access_for_principal(&user).await.unwrap();
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].scope, "job.star");
    assert_eq!(access[0].partition, "default");
    assert_eq!(access[0].service, "growth");
    assert!(service
        .repository
        .revoke(&grants[0].id, &approver, chrono::Utc::now().timestamp_millis())
        .await
        .unwrap());
    assert_eq!(service.access_for_principal(&user).await.unwrap().len(), 0);
}

#[tokio::test]
async fn selected_policy_enforces_pinned_versions_and_fails_closed_on_unknown_ip() {
    let (service, user, _, _) = service().await;
    let resource: ResourceUrn = EXACT.parse().unwrap();
    let headers = HeaderMap::new();
    let mut context = req_context("GET", None, &headers, "prod");
    context.now = Utc::now();
    let principal_ids = [user.clone()];
    service
        .grant(
            &user,
            policy_selector(Some("growth"), "job.star"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        service.authorize_policy(&resource, &context, &principal_ids).await,
        Err(PolicyAccessError::Forbidden)
    ));
    service
        .grant(
            &user,
            policy_selector(Some("growth"), "job.get"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();
    let version_two = serde_json::json!({
        "urn": EXACT,
        "scope": "job.get",
        "method": "GET",
        "version": 2,
        "statements": [
            {"effect": "ALLOW"},
            {"effect": "DENY", "conditions": {"ip_range": ["10.9.0.0/16"]}}
        ]
    });
    service
        .repository
        .import_business(
            &serde_json::from_value(serde_json::json!({
                "policies": [version_two]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    context.now = Utc::now();
    let (scope, _, revision) =
        service.authorize_policy(&resource, &context, &principal_ids).await.unwrap().unwrap();
    assert_eq!(scope, "job.get", "the narrower scope is reserved for its original policy");
    assert_eq!(revision, 1, "the binding stays pinned to its original policy version");
    service
        .repository
        .import_business(
            &serde_json::from_value(serde_json::json!({
                "policies": [{"urn": EXACT, "scope": "job.get", "method": "GET", "active": false}]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        service.authorize_policy(&resource, &context, &principal_ids).await,
        Err(PolicyAccessError::Forbidden)
    ));
    service
        .grant(
            &user,
            policy_selector(Some("growth"), "job.get"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();
    context.now = Utc::now();
    let allowed =
        service.authorize_policy(&resource, &context, &principal_ids).await.unwrap().unwrap();
    assert_eq!(allowed.0, "job.get");
    assert_eq!(allowed.2, 2);
    context.source_ip = Some("10.9.0.9".parse().unwrap());
    assert!(matches!(
        service.authorize_policy(&resource, &context, &principal_ids).await,
        Err(PolicyAccessError::Forbidden)
    ));
    context.source_ip = None;
    assert!(matches!(
        service.authorize_policy(&resource, &context, &principal_ids).await,
        Err(PolicyAccessError::Forbidden)
    ));
}

#[test]
fn daily_policy_window_uses_local_time_and_can_cross_midnight() {
    let window: authguard_common::model::policy_access::TimeWindow = serde_json::from_value(
        serde_json::json!({"start":"22:00","end":"06:00","timezone":"Asia/Shanghai"}),
    )
    .unwrap();
    window.validate().unwrap();
    let instant = |hour| Utc.with_ymd_and_hms(2026, 12, 17, hour, 0, 0).unwrap();
    assert!(window.contains(instant(14)));
    assert!(window.contains(instant(20)));
    assert!(!window.contains(instant(22)));
    assert!(!window.contains(instant(8)));
}

#[tokio::test]
async fn mapped_collection_preserves_row_grants_and_scoped_denies() {
    let (service, user, _, broad_reader) = service().await;
    let selector = policy_selector(Some("growth"), "jobs.list");
    let root = "urn:iam:default:growth:job:api/workspace/team/project/retention/jobs";
    let one = format!("{root}/one");
    let two = format!("{root}/two");
    let details = format!("{root}/three/details");
    let mut policy = serde_json::json!({
        "urn": "urn:iam:default:growth:job:api/workspace/*/project/*/jobs/**",
        "scope": "jobs.list",
        "method": "GET",
        "resource_filter": {"selector": "jobs", "key_map": {
            "workspace": "workspace_id", "project": "project_id", "jobs": "job_id"
        }}
    });
    service
        .repository
        .import_business(
            &serde_json::from_value(serde_json::json!({"policies": [policy]})).unwrap(),
        )
        .await
        .unwrap();
    for row in [&one, &two, &details] {
        service
            .grant(
                &user,
                policy_selector(selector.service, selector.scope),
                BindingRestriction {
                    resource_urn: Some(row.clone()),
                    conditions: authguard_common::model::PolicyConditions::default(),
                },
                None,
            )
            .await
            .unwrap();
    }
    service.grant(&broad_reader, selector, BindingRestriction::default(), None).await.unwrap();
    let selector = policy_selector(Some("growth"), "jobs.list");
    policy["version"] = 2.into();
    policy["statements"] = serde_json::json!([{"effect": "DENY"}]);
    service
        .repository
        .import_business(
            &serde_json::from_value(serde_json::json!({"policies": [policy]})).unwrap(),
        )
        .await
        .unwrap();
    service
        .grant(
            &user,
            selector,
            BindingRestriction {
                resource_urn: Some(two.clone()),
                conditions: authguard_common::model::PolicyConditions::default(),
            },
            None,
        )
        .await
        .unwrap();
    let headers = HeaderMap::new();
    let mut context = req_context("GET", None, &headers, "prod");
    context.now = Utc::now();
    let principals = [user];
    let (_, rows, _) = service
        .authorize_policy(&root.parse().unwrap(), &context, &principals)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rows.allow_resource_urns, [one]);
    assert_eq!(rows.policies[0].resource_filter.as_ref().unwrap().key_map["jobs"], "job_id");
    let forecast = root.replace("/retention/", "/forecast/");
    assert!(matches!(
        service.authorize_policy(&forecast.parse().unwrap(), &context, &principals).await,
        Err(PolicyAccessError::Forbidden)
    ));
    let (_, broad_rows, _) = service
        .authorize_policy(&forecast.parse().unwrap(), &context, &[broad_reader])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(broad_rows.allow_resource_urns, [format!("{forecast}/**")]);
    assert!(matches!(
        service.authorize_policy(&two.parse().unwrap(), &context, &principals).await,
        Err(PolicyAccessError::Forbidden)
    ));
    assert!(matches!(
        service
            .authorize_policy(&format!("{root}/three").parse().unwrap(), &context, &principals)
            .await,
        Err(PolicyAccessError::Forbidden)
    ));
    assert!(service
        .authorize_policy(&details.parse().unwrap(), &context, &principals)
        .await
        .unwrap()
        .is_some());
}

#[test]
fn subject_conditions_use_verified_principal_kind_and_token_scope() {
    let manifest: PolicyManifest = serde_json::from_value(serde_json::json!({
        "policies": [{
            "scope": "notification.send",
            "urn": "urn:iam:default:notifications:notification:notify",
            "statements": [{
                "effect": "ALLOW",
                "conditions": {"subject": {"claims": {"principal_kind": "WORKLOAD", "scope": "api"}}}
            }]
        }]
    })).unwrap();
    let conditions = &manifest.policies[0].statements[0].conditions;
    let headers = HeaderMap::new();
    let mut context = req_context("POST", None, &headers, "prod");
    assert!(conditions.evaluate_verified(&context).is_err());

    let identity = |kind: &str, scope: &str| {
        serde_json::from_value(serde_json::json!({
            "principalId": new_id(),
            "kind": kind,
            "trustedClaims": {"principal_kind": "WORKLOAD", "scope": scope}
        }))
        .unwrap()
    };
    let user = identity("USER", "api");
    let wrong_scope = identity("WORKLOAD", "openid");
    let workload = identity("WORKLOAD", "api");
    context.subject = Some(&user);
    assert!(!conditions.evaluate_verified(&context).unwrap());
    context.subject = Some(&wrong_scope);
    assert!(!conditions.evaluate_verified(&context).unwrap());
    context.subject = Some(&workload);
    assert!(conditions.evaluate_verified(&context).unwrap());
}

#[tokio::test]
async fn approver_delegation_is_scoped_to_a_policy_and_revocable() {
    let (service, user, approver, other) = service().await;
    assert!(service.is_approver(&approver).await.unwrap());
    assert!(!service.is_approver(&other).await.unwrap());
    let request = service
        .request(
            &user,
            policy_selector(None, "job.star"),
            "testing",
            Some(3600),
            BindingRestriction::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        service.decide(&other, &request.id, true, "no delegation").await,
        Err(PolicyAccessError::Forbidden)
    ));
    let scoped = service
        .add_approver(
            &other,
            None,
            ApprovalTarget {
                policy_id: request.policy_id.clone(),
                role_id: None,
                resource_urn: Some(EXACT.into()),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        service.decide(&other, &request.id, true, "outside delegated resource").await,
        Err(PolicyAccessError::Forbidden)
    ));
    let narrow = service
        .request(
            &user,
            policy_selector(None, "job.star"),
            "Investigate this job",
            Some(3600),
            BindingRestriction {
                resource_urn: Some(EXACT.into()),
                conditions: authguard_common::model::PolicyConditions::default(),
            },
        )
        .await
        .unwrap();
    let decision =
        service.decide(&other, &narrow.id, true, "within delegated resource").await.unwrap();
    assert_eq!(decision.restriction.resource_urn.as_deref(), Some(EXACT));
    service.remove_approver(&other, Some(&scoped.id)).await.unwrap();
    assert!(matches!(
        service.decide(&other, &request.id, true, "revoked").await,
        Err(PolicyAccessError::Forbidden)
    ));
    service.decide(&approver, &request.id, true, "allowed").await.unwrap();
    service.remove_approver(&approver, None).await.unwrap();
    assert!(!service.is_approver(&approver).await.unwrap());
    assert_eq!(service.active_grants(&user).await.unwrap().len(), 2);
}

#[test]
fn resource_urn_parses_the_order_without_an_environment_segment() {
    let urn = ResourceUrn::from_str(
        "urn:iam:default:customer-growth:job:workspace/customer-insights/project/retention-analytics/job/1",
    )
    .unwrap();
    assert_eq!(urn.partition, "default");
    assert_eq!(urn.resource_type, "job");
    assert_eq!(urn.service, "customer-growth");
    assert_eq!(urn.to_string(), "urn:iam:default:customer-growth:job:workspace/customer-insights/project/retention-analytics/job/1");
}
