use std::{collections::BTreeMap, str::FromStr as _, sync::Arc, time::Duration};

use authguard_authz::handler::entitlement::{Entitlement, EntitlementError};
use authguard_common::{
    config::{EntitlementProperties, SqliteProperties},
    model::{
        EntitlementDefinitions, EntitlementMatchError, EntitlementRequestContext,
        EntitlementRequestStatus, IamPrincipalInfo, PrincipalKind, PrincipalStatus, ResourceUrn,
    },
    storage::{AuthzSqliteRepository, PrincipalRepository},
    utils::new_id,
};
use axum::http::{HeaderMap, HeaderValue};
use chrono::{TimeZone as _, Utc};

const EXACT: &str = "urn:iam:global:global:growth:corp:workspace/team/project/a/job/1";
const STAR: &str = "urn:iam:global:global:growth:corp:workspace/team/project/a/job/*";
const GLOB: &str = "urn:iam:global:global:growth:corp:workspace/team/project/a/job/**";

fn definitions_value() -> serde_json::Value {
    serde_json::json!({
        "service": "growth",
        "entitlement": [
            {
                "urn": EXACT,
                "scope": "job.get",
                "method": "GET",
                "conditions": {
                    "environment": ["prod"],
                    "ip_range": ["10.0.0.0/8"],
                    "time_window": {"start": "2020-01-01T00:00:00Z", "end": "2030-01-01T00:00:00Z"},
                    "http": {
                        "headers": [{"name": "X-Source", "op": "prefix", "value": "internal-"}],
                        "query_params": [{"name": "debug", "op": "not_exists"}]
                    }
                },
                "resource_filter": {
                    "table": "jobs",
                    "field_map": {"job": "job_id", "workspace": "workspace_id", "project": "project_id"}
                }
            },
            {"urn": STAR, "scope": "job.star", "method": "GET"},
            {"urn": GLOB, "scope": "job.admin"}
        ]
    })
}

fn definitions() -> EntitlementDefinitions {
    serde_json::from_value(definitions_value()).unwrap()
}

fn schema_value() -> serde_json::Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../etc/authz/schema/entitlement.v1.schema.json"
    )))
    .unwrap()
}

fn write_files(definitions: &serde_json::Value) -> (String, String, std::path::PathBuf) {
    let directory = std::env::temp_dir().join(format!("authguard-entitlement-{}", new_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let schema = directory.join("entitlement.v1.schema.json");
    let definitions_file = directory.join("entitlement.yaml");
    std::fs::write(&schema, serde_json::to_vec(&schema_value()).unwrap()).unwrap();
    std::fs::write(&definitions_file, serde_json::to_vec(definitions).unwrap()).unwrap();
    (
        schema.to_string_lossy().into_owned(),
        definitions_file.to_string_lossy().into_owned(),
        directory,
    )
}

async fn service() -> (Arc<Entitlement>, String, String, String, std::path::PathBuf) {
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
    let (schema_file, definitions_file, directory) = write_files(&definitions_value());
    let config = EntitlementProperties {
        enabled: true,
        environment: "prod".into(),
        bootstrap_approvers: vec![approver.clone()],
        schema_file,
        definitions_file,
        ..Default::default()
    };
    let service = Entitlement::init(
        &config,
        repository.clone(),
        repository,
        Arc::new(authguard_common::cache::MemoryAuthorizationCache::default()),
    )
    .await
    .unwrap()
    .unwrap();
    (service, user, approver, other, directory)
}

fn headers(name: Option<&str>, value: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let (Some(name), Some(value)) = (name, value) {
        headers.insert(
            axum::http::HeaderName::from_str(name).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

#[allow(clippy::too_many_arguments)]
fn req_context<'a>(
    audiences: &[String],
    partitions: &[String],
    tenants: &[String],
    regions: &[String],
    scopes: &[String],
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &'a HeaderMap,
    environment: &str,
) -> EntitlementRequestContext<'a> {
    EntitlementRequestContext {
        service: "growth".into(),
        audiences: audiences.to_vec(),
        partitions: partitions.to_vec(),
        tenants: tenants.to_vec(),
        regions: regions.to_vec(),
        scopes: scopes.to_vec(),
        method: method.into(),
        path: path.into(),
        resource_path: Vec::new(),
        query: query.map(str::to_string),
        headers,
        source_ip: Some("10.1.2.3".parse().unwrap()),
        environment: environment.into(),
        now: Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap(),
    }
}

#[test]
fn definitions_reject_duplicate_scopes_bad_urns_wildcards_and_unsafe_filters() {
    definitions().validate().unwrap();
    let mut invalid = definitions();
    invalid.entitlement.push(invalid.entitlement[0].clone());
    assert!(invalid.validate().is_err(), "duplicate scope");
    for urn in [
        "urn:iam:global:global:prod:growth:corp:workspace/team",
        "urn:iam:customer-growth:example-corp:global:workspace/team/job/1",
        "urn:iam:*:global:growth:corp:workspace/team/job/1",
        "urn:iam:global:global:growth:*:workspace/team/job/1",
        "urn:iam:global:global:growth:corp:workspace/team/job/*x",
        "urn:iam:global:global:growth:corp:workspace/team/**/logs",
        "urn:iam:global:global:growth:corp:workspace/team/**/**",
    ] {
        let mut invalid = definitions();
        invalid.entitlement[0].urn = urn.into();
        assert!(invalid.validate().is_err(), "must reject {urn}");
    }
    let mut invalid = definitions();
    invalid.entitlement[0].scope = "job get".into();
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.entitlement[0].method = Some("get".into());
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.entitlement[0].conditions.http = Some(authguard_common::model::HttpConditions {
        headers: vec![authguard_common::model::HttpMatch {
            name: "X-Test".into(),
            op: authguard_common::model::MatchOp::Regex,
            value: Some("(".into()),
        }],
        ..Default::default()
    });
    assert!(invalid.validate().is_err(), "invalid regex must be rejected");
    let mut invalid = definitions();
    invalid.entitlement[0].resource_filter = Some(authguard_common::model::ResourceFilter {
        table: "jobs; DROP TABLE jobs".into(),
        field_map: BTreeMap::new(),
    });
    assert!(invalid.validate().is_err(), "unsafe table identifier");
    let mut invalid = definitions();
    invalid.entitlement[0].resource_filter = Some(authguard_common::model::ResourceFilter {
        table: "jobs".into(),
        field_map: BTreeMap::from([("job".into(), "job_id = 'x'".into())]),
    });
    assert!(invalid.validate().is_err(), "unsafe column identifier");
}

#[test]
fn l0_schema_accepts_the_record_contract() {
    let validator = jsonschema::validator_for(&schema_value()).unwrap();
    assert!(validator.is_valid(&definitions_value()));
    let mut invalid = definitions_value();
    invalid["entitlement"][0]["conditions"]["unknown"] = serde_json::json!(true);
    assert!(!validator.is_valid(&invalid));
    let mut legacy = definitions_value();
    legacy["entitlement"][0]["urn"] =
        serde_json::json!("urn:iam:customer-growth:example-corp:global:workspace/team/job/1");
    assert!(!validator.is_valid(&legacy), "the legacy service-first URN order is rejected");
}

#[test]
fn builtin_authguard_catalog_passes_schema_and_record_validation() {
    let catalog: serde_json::Value = serde_yaml::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../etc/authz/entitlement.base.yaml"
    )))
    .unwrap();
    jsonschema::validator_for(&schema_value()).unwrap().validate(&catalog).unwrap();
    let definitions: EntitlementDefinitions = serde_json::from_value(catalog).unwrap();
    definitions.validate().unwrap();
    assert_eq!(definitions.service, "authguard");
}

#[test]
#[allow(clippy::too_many_lines)]
fn four_gates_apply_priority_and_conditions() {
    let definitions = definitions();
    let audiences = vec!["growth".to_string()];
    let partitions = vec!["global".to_string()];
    let tenants = vec!["corp".to_string()];
    let regions = vec!["global".to_string()];
    let scopes = vec!["job.get".into(), "job.star".into(), "job.admin".into()];
    let trusted = headers(Some("X-Source"), Some("internal-batch"));
    for (path, label) in [
        ("/api/v1/workspace/team/project/a/job/1", "exact record"),
        ("/api/v1/workspace/team/project/a/job/2", "star record"),
        ("/api/v1/workspace/team/project/a/other/tree", "glob record"),
    ] {
        let context = req_context(
            &audiences,
            &partitions,
            &tenants,
            &regions,
            &scopes,
            "GET",
            path,
            None,
            &trusted,
            "prod",
        );
        assert!(definitions.match_request(&context).is_ok(), "{label}");
    }
    let debug = req_context(
        &audiences,
        &partitions,
        &tenants,
        &regions,
        &scopes,
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        Some("debug=1"),
        &trusted,
        "prod",
    );
    assert!(definitions.match_request(&debug).is_ok());
    let no_audience = req_context(
        &[],
        &partitions,
        &tenants,
        &regions,
        &scopes,
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &trusted,
        "prod",
    );
    assert_eq!(definitions.match_request(&no_audience), Err(EntitlementMatchError::Denied));
    let other_tenant = req_context(
        &audiences,
        &partitions,
        &["other".to_string()],
        &regions,
        &scopes,
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &trusted,
        "prod",
    );
    assert_eq!(definitions.match_request(&other_tenant), Err(EntitlementMatchError::Denied));
    let other_partition = req_context(
        &audiences,
        &["cn".to_string()],
        &tenants,
        &regions,
        &scopes,
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &trusted,
        "prod",
    );
    assert_eq!(definitions.match_request(&other_partition), Err(EntitlementMatchError::Denied));
    let exact_scope = vec!["job.get".to_string()];
    let deny = [
        (
            vec!["job.other".to_string()],
            "GET",
            "prod",
            Some("internal-"),
            None,
            "/job/2",
            "scope mismatch",
        ),
        (
            exact_scope.clone(),
            "DELETE",
            "prod",
            Some("internal-"),
            None,
            "/job/1",
            "method mismatch",
        ),
        (
            exact_scope.clone(),
            "GET",
            "dev",
            Some("internal-"),
            None,
            "/job/1",
            "environment mismatch",
        ),
        (exact_scope.clone(), "GET", "prod", Some("external-"), None, "/job/1", "header mismatch"),
        (
            exact_scope.clone(),
            "GET",
            "prod",
            Some("internal-"),
            Some("debug=1"),
            "/job/1",
            "query mismatch",
        ),
    ];
    for (case_scopes, method, environment, source, query, suffix, label) in deny {
        let trusted = headers(Some("X-Source"), source);
        let path = format!("/api/v1/workspace/team/project/a{suffix}");
        let context = req_context(
            &audiences,
            &partitions,
            &tenants,
            &regions,
            &case_scopes,
            method,
            &path,
            query,
            &trusted,
            environment,
        );
        assert_eq!(
            definitions.match_request(&context),
            Err(EntitlementMatchError::Denied),
            "{label}"
        );
    }
}

#[test]
fn partition_gate_isolates_records_and_access_rows() {
    let definitions = EntitlementDefinitions {
        service: "growth".into(),
        entitlement: vec![authguard_common::model::EntitlementRecord {
            urn: "urn:iam:cn:global:growth:corp:workspace/team/project/a/job/1".into(),
            scope: "job.cn".into(),
            method: Some("GET".into()),
            conditions: authguard_common::model::EntitlementConditions::default(),
            resource_filter: None,
        }],
    };
    definitions.validate().unwrap();
    let trusted = headers(None, None);
    let global = req_context(
        &["growth".into()],
        &["global".into()],
        &["corp".into()],
        &["global".into()],
        &["job.cn".into()],
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &trusted,
        "prod",
    );
    assert_eq!(definitions.match_request(&global), Err(EntitlementMatchError::Denied));
    assert_eq!(definitions.access_for(&global).len(), 0);
    let cn = req_context(
        &["growth".into()],
        &["cn".into()],
        &["corp".into()],
        &["global".into()],
        &["job.cn".into()],
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &trusted,
        "prod",
    );
    assert!(definitions.match_request(&cn).is_ok());
    assert_eq!(definitions.access_for(&cn).len(), 1);
    let no_partition = req_context(
        &["growth".into()],
        &[],
        &["corp".into()],
        &["global".into()],
        &["job.cn".into()],
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &trusted,
        "prod",
    );
    assert_eq!(definitions.match_request(&no_partition), Err(EntitlementMatchError::Denied));
}

#[test]
fn condition_matchers_cover_all_operators_and_timezones() {
    use authguard_common::model::{HttpConditions, HttpMatch, MatchOp, TimeWindow};

    let mut headers = HeaderMap::new();
    headers.insert("x-trace", HeaderValue::from_static("trace-abc"));
    let conditions = HttpConditions {
        methods: vec!["GET".into()],
        path_prefix: Some("/api".into()),
        query_params: vec![
            HttpMatch { name: "eq".into(), op: MatchOp::Equals, value: Some("1".into()) },
            HttpMatch { name: "contains".into(), op: MatchOp::Contains, value: Some("mid".into()) },
            HttpMatch { name: "prefix".into(), op: MatchOp::Prefix, value: Some("pre".into()) },
            HttpMatch { name: "suffix".into(), op: MatchOp::Suffix, value: Some("suf".into()) },
            HttpMatch { name: "regex".into(), op: MatchOp::Regex, value: Some("^r[0-9]+$".into()) },
            HttpMatch { name: "present".into(), op: MatchOp::Exists, value: None },
            HttpMatch { name: "missing".into(), op: MatchOp::NotExists, value: None },
        ],
        headers: vec![HttpMatch {
            name: "x-trace".into(),
            op: MatchOp::Prefix,
            value: Some("trace-".into()),
        }],
    };
    let query = "eq=1&contains=midway&prefix=prelude&suffix=thesuf&regex=r42&present=yes";
    let context = req_context(
        &["growth".into()],
        &["global".into()],
        &["corp".into()],
        &["global".into()],
        &["job.get".into()],
        "GET",
        "/api/v1/resource",
        Some(query),
        &headers,
        "prod",
    );
    assert!(conditions.evaluate(&context));
    let mut wrong = headers.clone();
    wrong.insert("x-trace", HeaderValue::from_static("other"));
    let context = req_context(
        &["growth".into()],
        &["global".into()],
        &["corp".into()],
        &["global".into()],
        &["job.get".into()],
        "GET",
        "/api/v1/resource",
        Some(query),
        &wrong,
        "prod",
    );
    assert!(!conditions.evaluate(&context));
    let window = TimeWindow {
        start: "2026-12-10 08:00:00".into(),
        end: "2026-12-10 18:00:00".into(),
        timezone: Some("Asia/Shanghai".into()),
    };
    window.validate().unwrap();
    assert!(window.contains(Utc.with_ymd_and_hms(2026, 12, 10, 2, 0, 0).unwrap()));
    assert!(!window.contains(Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap()));
}

#[test]
fn access_for_returns_only_granted_records_for_the_request_scope() {
    let definitions = definitions();
    let empty_headers = HeaderMap::new();
    let context = req_context(
        &["growth".into()],
        &["global".into()],
        &["corp".into()],
        &["global".into()],
        &["job.star".into(), "job.admin".into()],
        "GET",
        "/api/v1/workspace/team/project/a/job/1",
        None,
        &empty_headers,
        "prod",
    );
    let access = definitions.access_for(&context);
    assert_eq!(
        access.iter().map(|record| record.scope.as_str()).collect::<Vec<_>>(),
        vec!["job.star", "job.admin"]
    );
}

#[tokio::test]
async fn requests_and_grants_are_keyed_by_scope_and_minted_into_token_access() {
    let (service, user, approver, other, directory) = service().await;
    assert!(matches!(
        service.request(&user, "unknown.scope", "reason").await,
        Err(EntitlementError::Invalid(_))
    ));
    let request = service.request(&user, "job.star", "Need analytics").await.unwrap();
    assert_eq!(request.scope, "job.star");
    assert!(matches!(
        service.request(&user, "job.star", "duplicate").await,
        Err(EntitlementError::Conflict)
    ));
    assert!(matches!(
        service.decide(&other, &request.id, true, "nope").await,
        Err(EntitlementError::Forbidden)
    ));
    let decided = service.decide(&approver, &request.id, true, "approved").await.unwrap();
    assert_eq!(decided.status, EntitlementRequestStatus::Approved);
    let grants = service.active_grants(&user).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope, "job.star");
    let access = service.access_for_principal(&user).await.unwrap();
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].scope, "job.star");
    assert_eq!(access[0].partition, "global");
    assert_eq!(access[0].service, "growth");
    assert_eq!(access[0].tenant, "corp");
    assert_eq!(access[0].region, "global");
    assert!(service.repository.revoke(&grants[0].id, &approver, 1).await.unwrap());
    assert_eq!(service.access_for_principal(&user).await.unwrap().len(), 0);
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn runtime_approvers_are_managed_and_bootstrap_entries_are_immutable() {
    let (service, user, approver, other, directory) = service().await;
    assert!(service.is_approver(&approver).await.unwrap());
    assert!(!service.is_approver(&other).await.unwrap());
    assert!(matches!(service.add_approver(&user, &other).await, Err(EntitlementError::Forbidden)));
    service.add_approver(&approver, &other).await.unwrap();
    assert!(service.is_approver(&other).await.unwrap());
    assert!(matches!(
        service.remove_approver(&approver, &approver).await,
        Err(EntitlementError::Invalid(_))
    ));
    service.remove_approver(&approver, &other).await.unwrap();
    assert!(matches!(
        service.remove_approver(&approver, &other).await,
        Err(EntitlementError::NotFound)
    ));
    std::fs::remove_dir_all(directory).ok();
}

#[test]
fn resource_urn_parses_the_order_without_an_environment_segment() {
    let urn = ResourceUrn::from_str(
        "urn:iam:global:global:customer-growth:example-corp:workspace/customer-insights/project/retention-analytics/job/1",
    )
    .unwrap();
    assert_eq!(urn.partition, "global");
    assert_eq!(urn.region, "global");
    assert_eq!(urn.service, "customer-growth");
    assert_eq!(urn.tenant, "example-corp");
    assert_eq!(urn.to_string(), "urn:iam:global:global:customer-growth:example-corp:workspace/customer-insights/project/retention-analytics/job/1");
}
