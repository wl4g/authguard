//! Crate-internal SCIM projection tests.

use std::collections::BTreeMap;

use crate::principal::IPrincipalDiscovery;

use super::*;

#[tokio::test]
async fn provisions_users_and_groups_with_stable_external_keys() {
    let discovery = ScimPrincipalDiscovery::new(
        "corporate-scim",
        "https://identity.example.com/scim/customer-growth",
    )
    .expect("discovery");
    let user = discovery
        .discover(ScimProvisioningRequest::UpsertUser {
            principal_id: "01a2347d-6782-77c3-8a02-73156431d0d1".to_string(),
            resource: ScimUserResource {
                schemas: vec![USER_SCHEMA.to_string()],
                id: None,
                external_id: Some("oidc-sub-42".to_string()),
                user_name: "alice".to_string(),
                display_name: Some("Alice Analyst".to_string()),
                active: Some(true),
                emails: Vec::new(),
                meta: None,
                attributes: BTreeMap::new(),
            },
        })
        .await
        .expect("user");
    let group = discovery
        .discover(ScimProvisioningRequest::UpsertGroup {
            principal_id: "01a2347d-6779-7e35-b54d-0e6806cd4fa6".to_string(),
            resource: ScimGroupResource {
                schemas: vec![GROUP_SCHEMA.to_string()],
                id: None,
                external_id: Some("group:growth-team-uuid".to_string()),
                display_name: "Growth Team".to_string(),
                members: Vec::new(),
                meta: None,
                attributes: BTreeMap::new(),
            },
        })
        .await
        .expect("group");

    let ScimProjectionEvent::Upsert { projection: user, .. } = user else { panic!("upsert user") };
    let ScimProjectionEvent::Upsert { projection: group, .. } = group else {
        panic!("upsert group")
    };
    assert_eq!(user.reference.external_id, "oidc-sub-42");
    assert_eq!(group.reference.external_id, "group:growth-team-uuid");
}

#[test]
fn rfc_models_preserve_wire_names_extensions_and_defaults() {
    let user: ScimUserResource = serde_json::from_value(serde_json::json!({
        "schemas": [
            USER_SCHEMA,
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
        ],
        "id": "P123",
        "externalId": "EMP00123",
        "userName": "alice",
        "displayName": "Alice",
        "active": true,
        "meta": {
            "resourceType": "User",
            "created": "2026-09-13T01:00:00Z",
            "lastModified": "2026-09-13T02:00:00Z",
            "version": "W/\"42\"",
            "location": "/scim/v2/Users/P123"
        },
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
            "employeeNumber": "EMP00123"
        }
    }))
    .expect("RFC User resource");
    let wire = serde_json::to_value(user).expect("serialize RFC User resource");
    assert_eq!(wire["externalId"], "EMP00123");
    assert_eq!(wire["meta"]["lastModified"], "2026-09-13T02:00:00Z");
    assert_eq!(
        wire["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]["employeeNumber"],
        "EMP00123"
    );

    let query: ScimListQuery = serde_json::from_value(serde_json::json!({})).expect("list query");
    assert_eq!(query.start_index, 1);
    assert_eq!(query.count, 100);
    assert!(query.filter.is_none());

    let patch: ScimPatchRequest = serde_json::from_value(serde_json::json!({
        "schemas": [PATCH_SCHEMA],
        "Operations": [{"op": "replace", "path": "active", "value": false}]
    }))
    .expect("RFC PatchOp request");
    assert_eq!(patch.operations[0].op, ScimPatchVerb::Replace);
}

#[test]
fn list_profile_normalizes_pagination_and_filters_rfc_attributes() {
    let discovery = ScimPrincipalDiscovery::new("corporate-scim", "https://id.example/scim")
        .expect("discovery");
    let resource = ScimResource::User(ScimUserResource {
        schemas: vec![USER_SCHEMA.to_string()],
        id: Some("P123".to_string()),
        external_id: Some("EMP00123".to_string()),
        user_name: "alice".to_string(),
        display_name: Some("Alice".to_string()),
        active: Some(true),
        emails: Vec::new(),
        meta: None,
        attributes: BTreeMap::new(),
    });

    let empty_page = discovery
        .list_page(
            vec![resource.clone()],
            &ScimListQuery { start_index: 0, count: 0, filter: None },
        )
        .expect("zero-count page");
    assert_eq!(empty_page.start_index, 1);
    assert_eq!(empty_page.total_results, 1);
    assert!(empty_page.resources.is_empty());

    let filtered = discovery
        .list_page(
            vec![resource],
            &ScimListQuery {
                start_index: 1,
                count: 100,
                filter: Some("externalId eq \"EMP00123\"".to_string()),
            },
        )
        .expect("filtered page");
    assert_eq!(filtered.items_per_page, 1);
}

#[tokio::test]
async fn pulls_scim_users_groups_and_resolves_stable_external_references() {
    use crate::config::ScimPrincipalDiscoveryProperties;
    use crate::principal::{PrincipalKind, PrincipalSearchQuery};
    use authguard_common::principal::http::StaticBearerToken;
    use axum::{
        extract::{Path, Query},
        http::{HeaderMap, StatusCode},
        routing::get,
        Json, Router,
    };
    use std::sync::Arc;

    async fn resources(
        Path(kind): Path<String>,
        Query(query): Query<BTreeMap<String, String>>,
        headers: HeaderMap,
    ) -> Json<serde_json::Value> {
        assert_eq!(headers.get("authorization").unwrap(), "Bearer directory-token");
        assert_eq!(query["startIndex"], "1");
        assert!(query["filter"].contains(" co ") || query["filter"].contains(" eq "));
        let resource = if kind == "Groups" {
            serde_json::json!({"id":"scim-g1","externalId":"group-1","displayName":"Analysts"})
        } else {
            serde_json::json!({"id":"scim-u1","externalId":"user-1","userName":"alice","displayName":"Alice","active":true,"emails":[{"value":"alice@example.org","primary":true}]})
        };
        Json(serde_json::json!({"totalResults":1,"Resources":[resource]}))
    }
    async fn resource(
        Path((kind, id)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> Result<Json<serde_json::Value>, StatusCode> {
        assert_eq!(headers.get("authorization").unwrap(), "Bearer directory-token");
        if id == "missing" {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(Json(if kind == "Groups" {
            serde_json::json!({"id":"scim-g1","displayName":"Analysts"})
        } else {
            serde_json::json!({"id":"scim-u1","userName":"alice"})
        }))
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/scim/v2/{kind}", get(resources))
                .route("/scim/v2/{kind}/{id}", get(resource)),
        )
        .await
        .unwrap();
    });
    let config = ScimPrincipalDiscoveryProperties {
        endpoint: format!("http://{address}/scim/v2"),
        allow_insecure_http: true,
        ..Default::default()
    };
    let discovery = ScimSearchDiscovery::with_bearer_provider(
        &config,
        Arc::new(StaticBearerToken("directory-token".into())),
    )
    .unwrap();
    let page =
        discovery.discover(PrincipalSearchQuery::new("alice\" or active eq false")).await.unwrap();
    assert_eq!(page.principals.len(), 2);
    let user = page.principals.iter().find(|item| item.kind == PrincipalKind::User).unwrap();
    assert_eq!(user.reference.external_id, "scim-u1");
    assert_eq!(user.email.as_deref(), Some("alice@example.org"));
    assert_eq!(
        discovery.resolve_principal(&user.reference).await.unwrap().unwrap().reference,
        user.reference
    );
    let group = page.principals.iter().find(|item| item.kind == PrincipalKind::Group).unwrap();
    assert_eq!(group.reference.external_id, "group:scim-g1");
    assert_eq!(
        discovery.resolve_principal(&group.reference).await.unwrap().unwrap().reference,
        group.reference
    );
    let mut reference = user.reference.clone();
    reference.external_id = "missing".into();
    assert!(discovery.resolve_principal(&reference).await.unwrap().is_none());
    reference.external_id = "mismatched-id".into();
    assert!(discovery.resolve_principal(&reference).await.is_err());
    task.abort();
}
