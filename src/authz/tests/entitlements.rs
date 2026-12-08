use std::{collections::BTreeMap, str::FromStr as _, sync::Arc, time::Duration};

use authguard_authz::handler::entitlements::{EntitlementError, Entitlements};
use authguard_common::{
    config::{EntitlementsProperties, SqliteProperties},
    model::{
        AuthorizationScope, EntitlementDefinitions, EntitlementRequestStatus, IamPrincipalInfo,
        PrincipalKind, PrincipalStatus, ResourceUrn,
    },
    storage::{AuthzSqliteRepository, PrincipalRepository},
    utils::new_id,
};

const TEAM: &str = "urn:iam:prod:growth:global:corp:workspace/team/**";
const PROJECT: &str = "urn:iam:prod:growth:global:corp:workspace/team/project/a/**";
const OTHER: &str = "urn:iam:prod:growth:global:corp:workspace/other/**";
const UNREGISTERED: &str = "urn:iam:prod:growth:global:corp:workspace/missing/**";

fn definitions_value() -> serde_json::Value {
    serde_json::json!({
        "service": "growth",
        "entitlements": [
            {"urn": TEAM, "scopes": ["read"]},
            {"urn": PROJECT, "scopes": ["read", "execute"], "conditions": {"environment": "prod"}},
            {"urn": OTHER, "scopes": ["read"]}
        ]
    })
}

fn definitions() -> EntitlementDefinitions {
    serde_json::from_value(definitions_value()).unwrap()
}

fn schema_value() -> serde_json::Value {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["service", "entitlements"],
        "additionalProperties": false,
        "properties": {
            "service": {"type": "string"},
            "entitlements": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": ["urn", "scopes"],
                    "additionalProperties": false,
                    "properties": {
                        "urn": {"type": "string", "pattern": "^urn:iam:"},
                        "scopes": {"type": "array", "minItems": 1, "items": {"enum": ["read", "write", "execute", "admin"]}},
                        "conditions": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {"environment": {"enum": ["dev", "staging", "prod"]}}
                        }
                    }
                }
            }
        }
    })
}

fn write_files(definitions: &serde_json::Value) -> (String, String, std::path::PathBuf) {
    let directory = std::env::temp_dir().join(format!("authguard-entitlements-{}", new_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let schema = directory.join("entitlements-schema.json");
    let definitions_file = directory.join("entitlements-urns.json");
    std::fs::write(&schema, serde_json::to_vec(&schema_value()).unwrap()).unwrap();
    std::fs::write(&definitions_file, serde_json::to_vec(definitions).unwrap()).unwrap();
    (
        schema.to_string_lossy().into_owned(),
        definitions_file.to_string_lossy().into_owned(),
        directory,
    )
}

async fn service() -> (Arc<Entitlements>, String, String, String, std::path::PathBuf) {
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
    let config = EntitlementsProperties {
        enabled: true,
        bootstrap_approvers: vec![approver.clone()],
        schema_file,
        definitions_file,
        ..Default::default()
    };
    let service =
        Entitlements::init(&config, repository.clone(), repository).await.unwrap().unwrap();
    (service, user, approver, other, directory)
}

#[test]
fn definitions_reject_duplicate_invalid_or_empty_entries() {
    definitions().validate().unwrap();
    let mut invalid = definitions();
    invalid.entitlements.push(invalid.entitlements[0].clone());
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.entitlements[0].urn = "not-a-urn".into();
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.entitlements[0].scopes.clear();
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.entitlements[0].scopes.push("read".into());
    assert!(invalid.validate().is_err());
    let mut invalid = definitions();
    invalid.service = "Growth Service".into();
    assert!(invalid.validate().is_err());
}

#[test]
fn definitions_govern_scope_roots_without_matching_only_exact_rows() {
    let definitions = definitions();
    for resource in [
        "urn:iam:prod:growth:global:corp:workspace/team/project/a",
        "urn:iam:prod:growth:global:corp:workspace/team/project/a/job/1",
        "urn:iam:prod:growth:global:corp:workspace/team",
        "urn:iam:prod:growth:global:corp:workspace/other",
    ] {
        assert!(
            definitions.governs(&ResourceUrn::from_str(resource).unwrap()),
            "registered region must govern {resource}"
        );
    }
    assert!(!definitions.governs(
        &ResourceUrn::from_str("urn:iam:prod:growth:global:corp:workspace/missing").unwrap()
    ));
}

#[test]
fn l0_schema_accepts_arn_style_paths_of_arbitrary_depth() {
    let schema: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../etc/entitlements-schema.json"
    )))
    .unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let registration = |urn: &str| {
        serde_json::json!({
            "service": "growth",
            "entitlements": [{"urn": urn, "scopes": ["read"]}]
        })
    };
    for urn in [
        "urn:iam:prod:growth:global:corp:dataset/orders/partition/2026-12-08",
        "urn:iam:prod:growth:global:corp:region/eu/dataset/*/partition/**",
        "urn:iam:prod:growth:global:corp:dataset/*/partition",
        "urn:iam:prod:growth:global:corp:**",
    ] {
        let instance = registration(urn);
        assert!(validator.is_valid(&instance), "L0 rejected accepted path {urn}");
        let definitions: EntitlementDefinitions = serde_json::from_value(instance).unwrap();
        definitions.validate().unwrap();
    }
    for urn in [
        "urn:iam:prod:growth:global:corp:",
        "urn:iam:prod:growth:global:corp:dataset/**/partition",
    ] {
        assert!(!validator.is_valid(&registration(urn)), "L0 accepted invalid path {urn}");
    }
}

#[tokio::test]
async fn l0_schema_rejects_nonconforming_l1_registration() {
    let repository = Arc::new(
        AuthzSqliteRepository::connect(&SqliteProperties {
            url: "sqlite::memory:".into(),
            max_connections: 1,
            connect_timeout: Duration::from_secs(2),
        })
        .await
        .unwrap(),
    );
    let mut invalid = definitions_value();
    invalid["entitlements"][0]["urn"] = serde_json::json!("not-a-urn");
    let (schema_file, definitions_file, directory) = write_files(&invalid);
    let config = EntitlementsProperties {
        enabled: true,
        bootstrap_approvers: vec![new_id()],
        schema_file,
        definitions_file,
        ..Default::default()
    };
    let error = Entitlements::init(&config, repository.clone(), repository)
        .await
        .err()
        .expect("L0 must reject the nonconforming L1 definition");
    let message = error.to_string();
    assert!(message.contains("rejected at"), "{message}");
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn requests_are_private_stateful_and_decisions_are_atomic() {
    let (service, user, approver, other, directory) = service().await;
    assert!(matches!(
        service.request(&user, UNREGISTERED, "reason").await,
        Err(EntitlementError::Invalid(_))
    ));
    assert!(service.request(&user, TEAM, " ").await.is_err());
    assert!(service.request(&user, TEAM, &"x".repeat(1025)).await.is_err());
    let request = service
        .request(&user, PROJECT, "Need analytics; '); DROP TABLE iam_principal; --")
        .await
        .unwrap();
    assert!(matches!(
        service.request(&user, PROJECT, "duplicate").await,
        Err(EntitlementError::Conflict)
    ));
    assert_eq!(service.repository.requests(Some(&other), false, None, 50).await.unwrap().len(), 0);
    assert!(matches!(
        service.decide(&other, &request.id, true, "").await,
        Err(EntitlementError::Forbidden)
    ));
    assert!(matches!(
        service.decide(&approver, &request.id, false, " ").await,
        Err(EntitlementError::Invalid(_))
    ));
    let (accepted, declined) = tokio::join!(
        service.decide(&approver, &request.id, true, "approved"),
        service.decide(&approver, &request.id, false, "declined")
    );
    assert_eq!(usize::from(accepted.is_ok()) + usize::from(declined.is_ok()), 1);
    let recorded = service.repository.request(&request.id).await.unwrap().unwrap();
    let grants = service.active_grants(&user).await.unwrap();
    assert_eq!(grants.len(), usize::from(recorded.status == EntitlementRequestStatus::Approved));
    assert!(matches!(
        service.decide(&approver, &request.id, true, "again").await,
        Err(EntitlementError::Conflict)
    ));
    let own = service.request(&approver, TEAM, "own request").await.unwrap();
    assert!(matches!(
        service.decide(&approver, &own.id, true, "").await,
        Err(EntitlementError::Forbidden)
    ));
    assert!(!service.repository.cancel(&own.id, &user, 1).await.unwrap());
    assert!(service.repository.cancel(&own.id, &approver, 1).await.unwrap());
    assert!(!service.repository.cancel(&own.id, &approver, 1).await.unwrap());
    assert_eq!(
        service.repository.request(&own.id).await.unwrap().unwrap().status,
        EntitlementRequestStatus::Cancelled
    );
    service.request(&approver, TEAM, "may reapply").await.unwrap();
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn grants_intersect_roles_preserve_denies_and_revoke_without_token_refresh() {
    let (service, user, approver, _, directory) = service().await;
    let resource =
        ResourceUrn::from_str("urn:iam:prod:growth:global:corp:workspace/team/project/a/job/1")
            .unwrap();
    let deny = "urn:iam:prod:growth:global:corp:workspace/team/project/a/job/private";
    let base = AuthorizationScope {
        allow_resource_urns: vec![TEAM.into()],
        deny_resource_urns: vec![deny.into()],
    };
    let mut scope = base.clone();
    service.scope(&user, &resource, &mut scope).await.unwrap();
    assert_eq!(scope.allow_resource_urns.len(), 0);
    assert_eq!(scope.deny_resource_urns, base.deny_resource_urns);
    let project_root =
        ResourceUrn::from_str("urn:iam:prod:growth:global:corp:workspace/team/project/a").unwrap();
    let mut scoped_root = base.clone();
    service.scope(&user, &project_root, &mut scoped_root).await.unwrap();
    assert_eq!(scoped_root.allow_resource_urns.len(), 0);
    assert!(matches!(
        service.grant(&approver, &approver.to_uppercase(), PROJECT).await,
        Err(EntitlementError::Forbidden)
    ));
    let grant = service.grant(&approver, &user, PROJECT).await.unwrap();
    let mut scope = base.clone();
    service.scope(&user, &resource, &mut scope).await.unwrap();
    assert_eq!(scope.allow_resource_urns, vec![PROJECT]);
    let mut scoped_root = base.clone();
    service.scope(&user, &project_root, &mut scoped_root).await.unwrap();
    assert_eq!(scoped_root.allow_resource_urns, vec![PROJECT]);
    assert_eq!(scope.deny_resource_urns, base.deny_resource_urns);
    assert!(matches!(
        service.request(&user, PROJECT, "covered").await,
        Err(EntitlementError::Conflict)
    ));
    let mut denied = AuthorizationScope { allow_resource_urns: vec![], deny_resource_urns: vec![] };
    service.scope(&user, &resource, &mut denied).await.unwrap();
    assert_eq!(denied.allow_resource_urns.len(), 0);
    let mut unrelated = base.clone();
    service
        .scope(
            &user,
            &ResourceUrn::from_str("urn:iam:prod:other:global:corp:workspace/team").unwrap(),
            &mut unrelated,
        )
        .await
        .unwrap();
    assert_eq!(unrelated.allow_resource_urns, base.allow_resource_urns);
    assert!(service.repository.revoke(&grant.id, &approver, 1).await.unwrap());
    assert!(!service.repository.revoke(&grant.id, &approver, 1).await.unwrap());
    let mut scope = base;
    service.scope(&user, &resource, &mut scope).await.unwrap();
    assert_eq!(scope.allow_resource_urns.len(), 0);

    service.grant(&approver, &user, PROJECT).await.unwrap();
    let mut retired = service.as_ref().clone();
    let mut definitions = (*retired.definitions).clone();
    definitions.entitlements.retain(|definition| definition.urn != PROJECT);
    retired.definitions = Arc::new(definitions);
    assert_eq!(retired.active_grants(&user).await.unwrap().len(), 0);
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn definition_upserts_preserve_grants_and_disabled_principals_are_rejected() {
    let (service, user, approver, _, directory) = service().await;
    let grant = service.grant(&approver, &user, TEAM).await.unwrap();
    let definitions = definitions().entitlements;
    service.repository.upsert_definitions("growth", &definitions).await.unwrap();
    service.repository.upsert_definitions("growth", &definitions).await.unwrap();
    assert_eq!(service.repository.grants(Some(&user)).await.unwrap()[0].id, grant.id);
    let mut principal = service.require_user(&user).await.unwrap();
    principal.status = PrincipalStatus::Disabled;
    service.principals.upsert(&principal).await.unwrap();
    assert!(matches!(service.require_user(&user).await, Err(EntitlementError::Forbidden)));
    assert!(matches!(
        service.grant(&approver, &user, PROJECT).await,
        Err(EntitlementError::Forbidden)
    ));
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn runtime_approvers_are_managed_and_bootstrap_entries_are_immutable() {
    let (service, user, approver, other, directory) = service().await;
    assert!(service.is_approver(&approver).await.unwrap());
    assert!(!service.is_approver(&other).await.unwrap());
    assert!(matches!(service.add_approver(&user, &other).await, Err(EntitlementError::Forbidden)));
    let added = service.add_approver(&approver, &other).await.unwrap();
    assert_eq!(added.principal_id, other);
    assert!(service.is_approver(&other).await.unwrap());
    assert!(matches!(
        service.add_approver(&approver, &other).await,
        Err(EntitlementError::Conflict)
    ));
    let listed = service.approvers().await.unwrap();
    assert!(listed.iter().any(|(entry, bootstrap)| entry.principal_id == other && !*bootstrap));
    assert!(matches!(
        service.remove_approver(&approver, &approver).await,
        Err(EntitlementError::Invalid(_))
    ));
    service.remove_approver(&approver, &other).await.unwrap();
    assert!(!service.is_approver(&other).await.unwrap());
    assert!(matches!(
        service.remove_approver(&approver, &other).await,
        Err(EntitlementError::NotFound)
    ));
    std::fs::remove_dir_all(directory).ok();
}
