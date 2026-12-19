use authguard_authz::storage::{
    EntitlementRepository, PolicyRepository, PrincipalReferenced, PrincipalRepository,
};
use authguard_authz::{IamPrincipalInfo, PrincipalKind, PrincipalStatus};
use authguard_common::model::role::{PublishedRoleBinding, RoleGrantInput};
use authguard_common::model::{
    EntitlementConditions, ExternalIdentityKey, IamPrincipalIdentityInfo,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::future::Future;

const USER_ID: &str = "01a2347d-677a-7e62-9ccb-b2438593c4c2";
const GROUP_ID: &str = "01a2347d-677c-738e-bf80-33d23594486a";
const WORKLOAD_ID: &str = "01a2347d-677b-7b11-bc36-735c66861ccf";
const ROUTE: &str = "urn:iam:global:customer-growth:global:example-corp:jobs/*";
pub const MARK_POLICY_SHARED: &str =
    "UPDATE iam_authz_policy SET project_id = NULL WHERE scope = 'job.shared.read'";

/// Exercises the versioned catalog and identity history in both databases.
pub async fn assert_repository_contract<R>(repository: &R)
where
    R: PolicyRepository + PrincipalRepository + Sync,
{
    repository.ping().await.expect("repository ping");
    assert_eq!(repository.published_definitions().await.unwrap(), []);
    let principals = assert_principal_projection_contract(repository).await;
    assert_versioned_policy_contract(repository, &principals).await;
    assert_bound_principal_history_is_retained(repository, &principals.partner).await;
}

pub async fn assert_shared_policy_contract<R>(repository: &R, mark_shared: impl Future<Output = ()>)
where
    R: PolicyRepository + EntitlementRepository + Sync,
{
    repository
        .register_project(
            "partner",
            &serde_json::from_value(json!({
                "display_name": "Partner",
                "boundaries": [{"partition": "global", "service": "customer-growth"}],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let manifest = serde_json::from_value(json!({"policies": [{
        "urn": "urn:iam:global:customer-growth:global:example-corp:shared/jobs/*",
        "scope": "job.shared.read",
        "method": "GET",
    }]}))
    .unwrap();
    repository.import_policies(&manifest).await.unwrap();
    mark_shared.await;
    let policies = repository.published_definitions().await.unwrap();
    let policy =
        policies.iter().find(|policy| policy.definition.scope == "job.shared.read").unwrap();
    let role = repository
        .publish_role(
            &serde_json::from_value(json!({
                "name": "Shared reader", "policy_ids": [policy.id],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    let mut binding = PublishedRoleBinding {
        id: authguard_common::utils::new_id(),
        grant: RoleGrantInput {
            principal_id: USER_ID.into(),
            project: "partner".into(),
            role_id: role.id,
            resource_urn: None,
            conditions: EntitlementConditions::default(),
            valid_from: Some(now),
            expires_at: None,
        },
        granted_by: USER_ID.into(),
        granted_at: now,
    };
    let principal_ids = [USER_ID.into()];
    assert!(repository.grant_role(&binding).await.is_err());
    let cross_project =
        repository.policy_access("customer-growth", "partner", &principal_ids, now).await.unwrap();
    assert_eq!(cross_project, []);

    binding.grant.project = "example-corp".into();
    assert!(repository.grant_role(&binding).await.unwrap());
    assert!(repository
        .policy_access("customer-growth", "example-corp", &principal_ids, now)
        .await
        .unwrap()
        .iter()
        .any(|(policy, binding)| { policy.scope == "job.shared.read" && binding.is_some() }));
}

async fn assert_bound_principal_history_is_retained<R>(repository: &R, principal: &IamPrincipalInfo)
where
    R: PrincipalRepository + Sync,
{
    let key = ExternalIdentityKey::new("oidc", "https://directory.example.test", "partner")
        .expect("build external identity");
    repository
        .upsert_with_identity(
            principal,
            &IamPrincipalIdentityInfo {
                principal_id: principal.id.clone(),
                provider: key.provider.clone(),
                issuer: key.issuer.clone(),
                subject: key.subject.clone(),
                claims: json!({}),
            },
        )
        .await
        .expect("bind the principal");
    let error = repository.delete(&principal.id).await.expect_err("identity protects principal");
    assert_eq!(
        error.downcast_ref::<PrincipalReferenced>(),
        Some(&PrincipalReferenced { id: principal.id.clone() }),
    );
    assert_eq!(
        repository.find_by_identity(&key).await.expect("read binding").as_ref(),
        Some(principal)
    );
}

struct ContractPrincipals {
    user: IamPrincipalInfo,
    group: IamPrincipalInfo,
    workload: IamPrincipalInfo,
    partner: IamPrincipalInfo,
}

async fn assert_principal_projection_contract<R>(repository: &R) -> ContractPrincipals
where
    R: PrincipalRepository + Sync,
{
    let user = principal(USER_ID, "Growth Analyst 42", PrincipalKind::User);
    let group = principal(GROUP_ID, "Growth Team", PrincipalKind::Group);
    let workload = principal(WORKLOAD_ID, "Growth Scheduler", PrincipalKind::Workload);
    for principal in [&user, &group, &workload] {
        assert_eq!(repository.upsert(principal).await.expect("project principal"), *principal);
    }

    let mut refreshed = user.clone();
    refreshed.display_name = "Growth Analyst 42".to_string();
    let refreshed = repository.upsert(&refreshed).await.expect("refresh projection");
    assert_eq!(refreshed.id, USER_ID);
    assert_eq!(refreshed.display_name, "Growth Analyst 42");

    let partner = principal(
        "01a23491-29cc-77aa-9eab-6c00005d9585",
        "Partner Growth Analyst",
        PrincipalKind::User,
    );
    repository.upsert(&partner).await.expect("project partner principal");
    let principal_ids = vec![
        workload.id.clone(),
        "01a2347d-6773-791e-b45a-82a641391a27".to_string(),
        group.id.clone(),
    ];
    let projected = repository
        .find_by_ids(&principal_ids)
        .await
        .expect("batch canonical IamPrincipalInfo lookup");
    assert_eq!(
        projected.iter().map(|principal| principal.id.as_str()).collect::<Vec<_>>(),
        vec![WORKLOAD_ID, GROUP_ID]
    );

    ContractPrincipals { user: refreshed, group, workload, partner }
}

async fn assert_versioned_policy_contract<R>(repository: &R, principals: &ContractPrincipals)
where
    R: PolicyRepository + PrincipalRepository + Sync,
{
    repository
        .register_project(
            "example-corp",
            &serde_json::from_value(json!({
                "display_name": "Customer Growth",
                "boundaries": [{"partition": "global", "service": "customer-growth"}],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    repository
        .import_policies(
            &serde_json::from_value(json!({
                "policies": [{"urn": ROUTE, "scope": "job.read", "method": "GET"}]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let definitions = repository.published_definitions().await.unwrap();
    let role_input = serde_json::from_value(json!({
        "name": "Growth reader", "project": "example-corp", "policy_ids": [definitions[0].id],
    }))
    .unwrap();
    let role = repository.publish_role(&role_input).await.unwrap();
    assert_eq!(repository.publish_role(&role_input).await.unwrap(), role);

    let invalid = serde_json::from_value(json!({
        "name": "Invalid reader", "project": "example-corp", "policy_ids": [authguard_common::utils::new_id()],
    })).unwrap();
    assert!(repository.publish_role(&invalid).await.is_err());
    assert_eq!(repository.published_roles().await.unwrap(), std::slice::from_ref(&role));

    let now = chrono::Utc::now().timestamp_millis();
    let binding = PublishedRoleBinding {
        id: authguard_common::utils::new_id(),
        grant: RoleGrantInput {
            role_id: role.id,
            principal_id: principals.group.id.clone(),
            project: "example-corp".into(),
            resource_urn: Some(
                "urn:iam:global:customer-growth:global:example-corp:jobs/daily".into(),
            ),
            conditions: EntitlementConditions::default(),
            valid_from: Some(now),
            expires_at: None,
        },
        granted_by: principals.user.id.clone(),
        granted_at: now,
    };
    assert!(repository.grant_role(&binding).await.unwrap());
    assert!(!repository.grant_role(&binding).await.unwrap());
    assert_eq!(repository.published_role_bindings().await.unwrap(), std::slice::from_ref(&binding));

    let mut invalid = binding.clone();
    invalid.id = authguard_common::utils::new_id();
    invalid.grant.resource_urn =
        Some("urn:iam:global:customer-growth:global:another-project:jobs/daily".into());
    assert!(repository.replace_role_binding(&binding.id, &invalid).await.is_err());
    assert_eq!(repository.published_role_bindings().await.unwrap(), std::slice::from_ref(&binding));
    assert!(repository.revoke_role(&binding.id, &principals.user.id, now).await.unwrap());
    assert_eq!(repository.published_role_bindings().await.unwrap(), []);

    let disabled =
        repository.update_status(GROUP_ID, PrincipalStatus::Disabled).await.unwrap().unwrap();
    let referenced =
        repository.delete(GROUP_ID).await.expect_err("revoked binding retains principal history");
    assert_eq!(
        referenced.downcast_ref::<PrincipalReferenced>(),
        Some(&PrincipalReferenced { id: GROUP_ID.into() })
    );
    assert_eq!(repository.get(GROUP_ID).await.unwrap(), Some(disabled));
    assert!(repository.delete(&principals.workload.id).await.expect("delete unbound workload"));
    assert!(!repository.delete(&principals.workload.id).await.expect("idempotent absent delete"));
}

fn principal(id: &str, display_name: &str, kind: PrincipalKind) -> IamPrincipalInfo {
    IamPrincipalInfo {
        id: id.to_string(),
        kind,
        display_name: display_name.to_string(),
        status: PrincipalStatus::Active,
        authorization_state: BTreeMap::from([("department".to_string(), json!("customer-growth"))]),
    }
}
