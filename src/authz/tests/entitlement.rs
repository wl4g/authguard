use std::{collections::BTreeMap, str::FromStr as _, sync::Arc, time::Duration};

use authguard_authz::handler::entitlement::{
    ApprovalTarget, Entitlement, EntitlementError, PolicySelector,
};
use authguard_common::{
    config::{EntitlementProperties, SqliteProperties},
    model::{
        policy::PolicyManifest, BindingRestriction, EntitlementConditions,
        EntitlementRequestContext, EntitlementRequestStatus, IamPrincipalInfo, PrincipalKind,
        PrincipalStatus, ResourceUrn,
    },
    storage::{AuthzSqliteRepository, EntitlementRepository, PrincipalRepository},
    utils::new_id,
};
use axum::http::{HeaderMap, HeaderValue};
use chrono::{TimeZone as _, Utc};

const EXACT: &str = "urn:iam:global:growth:global:corp:workspace/team/project/a/job/1";
const STAR: &str = "urn:iam:global:growth:global:corp:workspace/team/project/a/job/*";
const GLOB: &str = "urn:iam:global:growth:global:corp:workspace/team/project/a/job/**";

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
        "/../../etc/authz/schema/entitlement.v1.schema.json"
    )))
    .unwrap()
}

async fn service() -> (Arc<Entitlement>, String, String, String) {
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
    let project = serde_json::from_value(serde_json::json!({
        "display_name": "Business Growth",
        "boundaries": [{"service": "growth", "partition": "global"}],
        "request_config": {"max_duration_seconds": 3600}
    }))
    .unwrap();
    repository.register_business_project("corp", &project).await.unwrap();
    let manifest = serde_json::from_value(serde_json::json!({
        "policies": [
            {"urn": EXACT, "scope": "job.get", "method": "GET"},
            {"urn": STAR, "scope": "job.star", "method": "GET"},
            {"urn": GLOB, "scope": "job.admin"}
        ]
    }))
    .unwrap();
    repository.import_business(&manifest).await.unwrap();
    let config =
        EntitlementProperties { enabled: true, environment: "prod".into(), ..Default::default() };
    let service = Entitlement::init(&config, repository.clone(), repository).unwrap();
    service.add_approver(&approver, "corp", None, ApprovalTarget::default()).await.unwrap();
    (service, user, approver, other)
}

fn req_context<'a>(
    method: &str,
    query: Option<&str>,
    headers: &'a HeaderMap,
    environment: &str,
) -> EntitlementRequestContext<'a> {
    EntitlementRequestContext {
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

#[test]
fn definitions_reject_duplicate_scopes_bad_urns_wildcards_and_unsafe_filters() {
    definitions().validate().unwrap();
    let mut invalid = definitions();
    invalid.policies.push(invalid.policies[0].clone());
    assert!(invalid.validate().is_err(), "duplicate scope");
    for urn in [
        "urn:iam:global:prod:global:growth:corp:workspace/team",
        "urn:iam:customer-growth:example-corp:global:workspace/team/job/1",
        "urn:iam:*:growth:global:corp:workspace/team/job/1",
        "urn:iam:global:growth:global:*:workspace/team/job/1",
        "urn:iam:global:growth:global:corp:workspace/team/job/*x",
        "urn:iam:global:growth:global:corp:workspace/team/**/logs",
        "urn:iam:global:growth:global:corp:workspace/team/**/**",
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
    invalid.policies[0].resource_mapping = Some(authguard_common::model::ResourceFilter {
        table: "jobs; DROP TABLE jobs".into(),
        field_map: BTreeMap::new(),
    });
    assert!(invalid.validate().is_err(), "unsafe table identifier");
    let mut invalid = definitions();
    invalid.policies[0].resource_mapping = Some(authguard_common::model::ResourceFilter {
        table: "jobs".into(),
        field_map: BTreeMap::from([("job".into(), "job_id = 'x'".into())]),
    });
    assert!(invalid.validate().is_err(), "unsafe column identifier");
}

#[test]
fn l0_schema_accepts_the_record_contract() {
    let validator = jsonschema::validator_for(&schema_value()).unwrap();
    let simplified =
        serde_json::json!({"policies":[{"urn":EXACT,"scope":"job.get","method":"GET"}]});
    assert!(validator.is_valid(&simplified));
    let expanded = serde_json::json!({"policies":[{
        "urn":EXACT,"scope":"job.get","method":"GET","statements":[{"effect":"ALLOW"}]
    }]});
    let parse = authguard_authz::handler::PolicyHandler::parse_manifest;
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
    invalid["policies"][0]["urn"] =
        serde_json::json!("urn:iam:customer-growth:example-corp:global:workspace/team/job/1");
    assert!(parse(invalid).is_err());
}

#[test]
fn builtin_authguard_manifest_owns_all_system_routes() {
    let catalog = authguard_authz::handler::PolicyHandler::parse_manifest(
        serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../etc/authz/entitlement.base.yaml"
        )))
        .unwrap(),
    )
    .unwrap();
    catalog.validate_system().unwrap();
    assert_eq!(catalog.policies.len(), 103);
}

#[tokio::test]
async fn policy_route_isolated_by_partition_service_region_and_project() {
    let (service, user, _, _) = service().await;
    service
        .grant(
            &user,
            policy_selector(Some("corp"), Some("growth"), "job.get"),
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
        ResourceUrn { region: "eu-west-1".into(), ..resource.clone() },
        ResourceUrn { project: "other-project".into(), ..resource },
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
    let urn = "urn:iam:global:growth:global:corp:growth/workspace/team/project/retention/jobs";
    let manifest = serde_json::from_value(serde_json::json!({
        "policies": [{
            "urn": urn,
            "scope": "job.create",
            "method": "POST",
            "resource_mapping": {
                "table": "jobs",
                "field_map": {"workspace": "workspace_id", "project": "project_id"}
            }
        }]
    }))
    .unwrap();
    service.repository.import_business(&manifest).await.unwrap();
    service
        .grant(
            &editor,
            policy_selector(Some("corp"), Some("growth"), "job.create"),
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
    assert_eq!(access.entitlement[0].urn, urn);
    assert_eq!(access.entitlement[0].resource_filter.as_ref().unwrap().field_map.len(), 2);
    assert!(matches!(
        service.authorize_policy(&route, &context, &[reader]).await,
        Err(EntitlementError::Forbidden)
    ));
    for path in [
        "growth/workspace/team/project/forecast/jobs",
        "growth/workspace/other/project/retention/jobs",
        "growth/jobs",
    ] {
        let other = format!("urn:iam:global:growth:global:corp:{path}").parse().unwrap();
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
    let conditions = EntitlementConditions {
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
        ..EntitlementConditions::default()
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

fn policy_selector<'a>(
    project: Option<&'a str>,
    service: Option<&'a str>,
    scope: &'a str,
) -> PolicySelector<'a> {
    PolicySelector { project, service, scope, role_id: None }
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
            policy_selector(Some("corp"), Some("growth"), "job.get"),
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
                policy_selector(None, None, "unknown.scope"),
                "reason",
                Some(3600),
                BindingRestriction::default()
            )
            .await,
        Err(EntitlementError::Invalid(_))
    ));
    for duration in [None, Some(0), Some(3601)] {
        assert!(matches!(
            service
                .request(
                    &user,
                    policy_selector(Some("corp"), None, "job.star"),
                    "Need analytics",
                    duration,
                    BindingRestriction::default()
                )
                .await,
            Err(EntitlementError::Invalid(_))
        ));
    }
    assert!(matches!(
        service
            .request(
                &user,
                policy_selector(Some("other"), None, "job.star"),
                "Need analytics",
                Some(3600),
                BindingRestriction::default()
            )
            .await,
        Err(EntitlementError::Invalid(_))
    ));
    let request = service
        .request(
            &user,
            policy_selector(Some("corp"), None, "job.star"),
            "Need analytics",
            Some(3600),
            BindingRestriction::default(),
        )
        .await
        .unwrap();
    assert_eq!(request.project.as_deref(), Some("corp"));
    assert_eq!(request.scope, "job.star");
    assert!(matches!(
        service
            .request(
                &user,
                policy_selector(Some("corp"), None, "job.star"),
                "duplicate",
                Some(3600),
                BindingRestriction::default()
            )
            .await,
        Err(EntitlementError::Conflict)
    ));
    assert!(matches!(
        service.decide(&other, &request.id, true, "nope").await,
        Err(EntitlementError::Forbidden)
    ));
    let (first, second) = tokio::join!(
        service.decide(&approver, &request.id, true, "approved"),
        service.decide(&approver, &request.id, true, "approved"),
    );
    assert_ne!(first.is_ok(), second.is_ok());
    let decided = first.or(second).unwrap();
    assert_eq!(decided.status, EntitlementRequestStatus::Approved);
    let grants = service.active_grants(&user).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope, "job.star");
    assert_eq!(grants[0].expires_at, decided.decided_at.map(|at| at + 3_600_000));
    let access = service.access_for_principal(&user).await.unwrap();
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].scope, "job.star");
    assert_eq!(access[0].partition, "global");
    assert_eq!(access[0].service, "growth");
    assert_eq!(access[0].tenant, "corp");
    assert_eq!(access[0].region, "global");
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
            policy_selector(Some("corp"), Some("growth"), "job.star"),
            BindingRestriction::default(),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        service.authorize_policy(&resource, &context, &principal_ids).await,
        Err(EntitlementError::Forbidden)
    ));
    service
        .grant(
            &user,
            policy_selector(Some("corp"), Some("growth"), "job.get"),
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
        Err(EntitlementError::Forbidden)
    ));
    service
        .grant(
            &user,
            policy_selector(Some("corp"), Some("growth"), "job.get"),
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
        Err(EntitlementError::Forbidden)
    ));
    context.source_ip = None;
    assert!(matches!(
        service.authorize_policy(&resource, &context, &principal_ids).await,
        Err(EntitlementError::Forbidden)
    ));
}

#[test]
fn daily_policy_window_uses_local_time_and_can_cross_midnight() {
    let window: authguard_common::model::entitlement::TimeWindow = serde_json::from_value(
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
    let selector = policy_selector(Some("corp"), Some("growth"), "jobs.list");
    let root = "urn:iam:global:growth:global:corp:api/workspace/team/project/retention/jobs";
    let one = format!("{root}/one");
    let two = format!("{root}/two");
    let details = format!("{root}/three/details");
    let mut policy = serde_json::json!({
        "urn": "urn:iam:global:growth:global:corp:api/workspace/*/project/*/jobs/**",
        "scope": "jobs.list",
        "method": "GET",
        "resource_mapping": {"table": "jobs", "field_map": {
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
                policy_selector(selector.project, selector.service, selector.scope),
                BindingRestriction {
                    resource_urn: Some(row.clone()),
                    conditions: authguard_common::model::EntitlementConditions::default(),
                },
                None,
            )
            .await
            .unwrap();
    }
    service.grant(&broad_reader, selector, BindingRestriction::default(), None).await.unwrap();
    let selector = policy_selector(Some("corp"), Some("growth"), "jobs.list");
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
                conditions: authguard_common::model::EntitlementConditions::default(),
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
    assert_eq!(rows.entitlement[0].resource_filter.as_ref().unwrap().field_map["jobs"], "job_id");
    let forecast = root.replace("/retention/", "/forecast/");
    assert!(matches!(
        service.authorize_policy(&forecast.parse().unwrap(), &context, &principals).await,
        Err(EntitlementError::Forbidden)
    ));
    let (_, broad_rows, _) = service
        .authorize_policy(&forecast.parse().unwrap(), &context, &[broad_reader])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(broad_rows.allow_resource_urns, [format!("{forecast}/**")]);
    assert!(matches!(
        service.authorize_policy(&two.parse().unwrap(), &context, &principals).await,
        Err(EntitlementError::Forbidden)
    ));
    assert!(matches!(
        service
            .authorize_policy(&format!("{root}/three").parse().unwrap(), &context, &principals)
            .await,
        Err(EntitlementError::Forbidden)
    ));
    assert!(service
        .authorize_policy(&details.parse().unwrap(), &context, &principals)
        .await
        .unwrap()
        .is_some());
}

#[test]
fn subject_conditions_use_verified_principal_kind_and_token_scope() {
    let manifest = authguard_authz::handler::PolicyHandler::parse_manifest(serde_json::json!({
        "policies": [{
            "scope": "notification.send",
            "urn": "urn:iam:default:notifications:global:corp:notify",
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
async fn approver_delegation_is_scoped_to_a_project_and_revocable() {
    let (service, user, approver, other) = service().await;
    assert!(service.is_approver(&approver).await.unwrap());
    assert!(!service.is_approver(&other).await.unwrap());
    let request = service
        .request(
            &user,
            policy_selector(Some("corp"), None, "job.star"),
            "testing",
            Some(3600),
            BindingRestriction::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        service.add_approver(&other, "system", None, ApprovalTarget::default()).await,
        Err(EntitlementError::Conflict)
    ));
    let definition = serde_json::from_value(serde_json::json!({
        "display_name": "Other",
        "boundaries": [{"service": "growth"}]
    }))
    .unwrap();
    service.repository.register_business_project("other", &definition).await.unwrap();
    service.add_approver(&other, "other", None, ApprovalTarget::default()).await.unwrap();
    assert!(matches!(
        service.decide(&other, &request.id, true, "outside project").await,
        Err(EntitlementError::Forbidden)
    ));
    let scoped = service
        .add_approver(
            &other,
            "corp",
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
        Err(EntitlementError::Forbidden)
    ));
    let narrow = service
        .request(
            &user,
            policy_selector(Some("corp"), None, "job.star"),
            "Investigate this job",
            Some(3600),
            BindingRestriction {
                resource_urn: Some(EXACT.into()),
                conditions: authguard_common::model::EntitlementConditions::default(),
            },
        )
        .await
        .unwrap();
    let decision =
        service.decide(&other, &narrow.id, true, "within delegated resource").await.unwrap();
    assert_eq!(decision.restriction.resource_urn.as_deref(), Some(EXACT));
    service.remove_approver(&other, "corp", Some(&scoped.id)).await.unwrap();
    assert!(matches!(
        service.decide(&other, &request.id, true, "revoked").await,
        Err(EntitlementError::Forbidden)
    ));
    service.decide(&approver, &request.id, true, "allowed").await.unwrap();
    service.remove_approver(&approver, "corp", None).await.unwrap();
    assert!(!service.is_approver(&approver).await.unwrap());
    assert_eq!(service.active_grants(&user).await.unwrap().len(), 2);
}

#[test]
fn resource_urn_parses_the_order_without_an_environment_segment() {
    let urn = ResourceUrn::from_str(
        "urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/1",
    )
    .unwrap();
    assert_eq!(urn.partition, "global");
    assert_eq!(urn.region, "global");
    assert_eq!(urn.service, "customer-growth");
    assert_eq!(urn.project, "example-corp");
    assert_eq!(urn.to_string(), "urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/1");
}
