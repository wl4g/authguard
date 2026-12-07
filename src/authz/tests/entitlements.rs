use std::{collections::BTreeMap, str::FromStr as _, sync::Arc, time::Duration};

use authguard_authz::handler::entitlements::{EntitlementError, Entitlements};
use authguard_common::{
    config::{EntitlementsProperties, SqliteProperties},
    model::{
        AuthorizationScope, EntitlementCatalog, EntitlementRequestStatus, IamPrincipalInfo,
        PrincipalKind, PrincipalStatus, ResourceUrn, UrnPattern,
    },
    storage::{AuthzSqliteRepository, PrincipalRepository},
    utils::new_id,
};

const ROOT: &str = "urn:iam:prod:growth:global:corp:workspace/**";
const TEAM: &str = "urn:iam:prod:growth:global:corp:workspace/team/**";
const PROJECT: &str = "urn:iam:prod:growth:global:corp:workspace/team/project/a/**";
const OTHER: &str = "urn:iam:prod:growth:global:corp:workspace/other/**";

fn catalog() -> EntitlementCatalog {
    serde_json::from_value(serde_json::json!({"version":1,"urns":[
        {"urn":ROOT,"name":"Workspaces","parent_urn":null,"requestable":false,"enabled":true},
        {"urn":TEAM,"name":"Team","parent_urn":ROOT,"requestable":true,"enabled":true},
        {"urn":PROJECT,"name":"Project A","parent_urn":TEAM,"requestable":true,"enabled":true},
        {"urn":OTHER,"name":"Other","parent_urn":ROOT,"requestable":true,"enabled":true}
    ]}))
    .unwrap()
}

async fn service() -> (Arc<Entitlements>, String, String, String) {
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
    let path = std::env::temp_dir().join(format!("authguard-entitlements-{}.json", new_id()));
    std::fs::write(&path, serde_json::to_vec(&catalog()).unwrap()).unwrap();
    let config = EntitlementsProperties {
        enabled: true,
        approvers: vec![approver.clone()],
        urns_config_file: path.to_str().unwrap().into(),
        ..Default::default()
    };
    let service =
        Entitlements::open(&config, repository.clone(), repository).await.unwrap().unwrap();
    std::fs::remove_file(path).unwrap();
    (service, user, approver, other)
}

#[test]
fn urn_intersection_never_broadens_permissions() {
    for (left, right, expected) in [
        (ROOT, TEAM, Some(TEAM)),
        (TEAM, PROJECT, Some(PROJECT)),
        (TEAM, OTHER, None),
        (ROOT, "urn:iam:prod:other:global:corp:workspace/**", None),
        ("urn:iam:*:growth:*:*:workspace/*/project/**", PROJECT, Some(PROJECT)),
        (
            "urn:iam:prod:growth:global:corp:workspace/team",
            TEAM,
            Some("urn:iam:prod:growth:global:corp:workspace/team"),
        ),
    ] {
        let (a, b) = (UrnPattern::from_str(left).unwrap(), UrnPattern::from_str(right).unwrap());
        let intersection = a.intersection(&b).map(|value| value.to_string());
        assert_eq!(intersection.as_deref(), expected);
        assert_eq!(a.intersection(&b), b.intersection(&a));
        if let Some(value) = a.intersection(&b) {
            assert!(a.contains_pattern(&value) && b.contains_pattern(&value));
        }
    }
}

#[test]
fn catalog_rejects_ambiguous_or_invalid_hierarchies() {
    catalog().validate().unwrap();
    let mut invalid = catalog();
    invalid.urns.push(invalid.urns[0].clone());
    assert!(invalid.validate().is_err());
    let mut invalid = catalog();
    invalid.urns[1].parent_urn = Some(PROJECT.into());
    assert!(invalid.validate().is_err());
    let mut invalid = catalog();
    invalid.urns[1].urn = "not-a-urn".into();
    assert!(invalid.validate().is_err());
    let mut invalid = catalog();
    invalid.urns[1].parent_urn = Some("urn:iam:prod:growth:global:corp:missing/**".into());
    assert!(invalid.validate().is_err());
    let mut disabled = catalog();
    disabled.urns[1].enabled = false;
    assert!(!disabled.enabled(PROJECT));
    let mut invalid = catalog();
    invalid.version = 2;
    assert!(invalid.validate().is_err());
}

#[tokio::test]
async fn requests_are_private_stateful_and_decisions_are_atomic() {
    let (service, user, approver, other) = service().await;
    assert!(matches!(
        service.request(&user, ROOT, "reason").await,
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
}

#[tokio::test]
async fn grants_intersect_roles_preserve_denies_and_revoke_without_token_refresh() {
    let (service, user, approver, _) = service().await;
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
    assert!(matches!(
        service.grant(&approver, &approver.to_uppercase(), PROJECT).await,
        Err(EntitlementError::Forbidden)
    ));
    let grant = service.grant(&approver, &user, PROJECT).await.unwrap();
    let mut scope = base.clone();
    service.scope(&user, &resource, &mut scope).await.unwrap();
    assert_eq!(scope.allow_resource_urns, vec![PROJECT]);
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
    let mut disabled = service.as_ref().clone();
    let mut catalog = (*disabled.catalog).clone();
    catalog.urns.iter_mut().find(|node| node.urn == TEAM).unwrap().enabled = false;
    disabled.catalog = Arc::new(catalog);
    assert_eq!(disabled.active_grants(&user).await.unwrap().len(), 0);
}

#[tokio::test]
async fn catalog_upserts_preserve_requests_and_explicitly_disable_retired_resources() {
    let (service, user, approver, _) = service().await;
    let grant = service.grant(&approver, &user, TEAM).await.unwrap();
    let mut nodes = service.repository.catalog().await.unwrap();
    nodes.iter_mut().find(|node| node.urn == TEAM).unwrap().name = "Renamed team".into();
    service.repository.upsert_catalog(&nodes).await.unwrap();
    service.repository.upsert_catalog(&nodes).await.unwrap();
    assert_eq!(service.repository.catalog().await.unwrap().len(), 4);
    assert_eq!(service.repository.grants(Some(&user)).await.unwrap()[0].id, grant.id);
    let mut principal = service.require_user(&user).await.unwrap();
    principal.status = PrincipalStatus::Disabled;
    service.principals.upsert(&principal).await.unwrap();
    assert!(matches!(service.require_user(&user).await, Err(EntitlementError::Forbidden)));
    assert!(matches!(
        service.grant(&approver, &user, PROJECT).await,
        Err(EntitlementError::Forbidden)
    ));
}
