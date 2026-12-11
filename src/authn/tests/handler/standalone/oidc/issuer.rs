use std::collections::{BTreeMap, HashMap};

use authguard_common::model::{ExternalIdentity, PrincipalKind};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{TimeZone as _, Utc};

use super::*;

const TEST_PRIVATE_KEY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem"
));

#[test]
fn every_protocol_uses_the_same_canonical_jwt_claims() {
    let mut config = AuthnProperties::default();
    config.standalone.password.enabled = true;
    config.canonical.token.private_key_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, TEST_PRIVATE_KEY);
    let issuer = OidcIssuer::from_config(&config).expect("token issuer");
    let principal = AuthenticatedPrincipalContext {
        principal_id: "01a2347d-6762-72ab-aa5e-eda3f2f01672".to_string(),
        kind: PrincipalKind::User,
        stable_group_ids: vec!["G_team".to_string()],
        trusted_claims: HashMap::new(),
        acr: None,
        amr: Vec::new(),
        audiences: Vec::new(),
        partitions: Vec::new(),
        tenants: Vec::new(),
        regions: Vec::new(),
        scopes: Vec::new(),
    };
    let authenticated_at = Utc.timestamp_opt(1_700_000_000, 0).single().expect("timestamp");
    let authentication = AuthenticationResult::new(
        ExternalIdentity {
            provider: "wallet".to_string(),
            issuer: "caip-122".to_string(),
            subject: "eip155:1:0x0000000000000000000000000000000000000001".to_string(),
            claims: BTreeMap::new(),
        },
        ["wallet", "siwx", "eoa"],
        Some("urn:authguard:acr:wallet-possession".to_string()),
        authenticated_at,
    );

    let token = issuer.issue(&principal, &authentication).expect("canonical JWT");
    let payload = token.split('.').nth(1).expect("payload");
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url payload"))
            .expect("JSON claims");

    assert_eq!(claims["sub"], "01a2347d-6762-72ab-aa5e-eda3f2f01672");
    assert_eq!(claims["principal_id"], "01a2347d-6762-72ab-aa5e-eda3f2f01672");
    assert_eq!(claims["amr"], json!(["wallet", "siwx", "eoa"]));
    assert_eq!(claims["acr"], "urn:authguard:acr:wallet-possession");
    assert_eq!(claims["auth_time"], 1_700_000_000_u64);
    assert!(claims["iat"].as_u64().is_some());
    assert!(claims["exp"].as_u64() > claims["iat"].as_u64());
    assert!(claims.get("provider").is_none());
    assert!(claims.get("subject").is_none());

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}").parse().expect("authorization header"),
    );
    assert_eq!(
        issuer.bearer_session(&headers).expect("valid token").principal.principal_id,
        "01a2347d-6762-72ab-aa5e-eda3f2f01672"
    );
}

#[test]
fn canonical_issuer_accepts_a_base64_pkcs8_key() {
    let mut config = AuthnProperties::default();
    config.standalone.password.enabled = true;
    config.canonical.token.private_key_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, TEST_PRIVATE_KEY);

    OidcIssuer::from_config(&config).expect("base64 canonical token key");
}

#[test]
fn authority_session_deadline_caps_the_local_sso_session() {
    let mut config = AuthnProperties::default();
    config.canonical.token.private_key_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, TEST_PRIVATE_KEY);
    let issuer = OidcIssuer::from_config(&config).unwrap();
    let mut authentication = AuthenticationResult::new(
        ExternalIdentity {
            provider: "saml".into(),
            issuer: "https://idp.example".into(),
            subject: "subject".into(),
            claims: BTreeMap::new(),
        },
        ["saml"],
        None,
        Utc::now(),
    );
    let principal = AuthenticatedPrincipalContext {
        principal_id: authguard_common::utils::new_id(),
        kind: PrincipalKind::User,
        stable_group_ids: vec![],
        trusted_claims: HashMap::new(),
        acr: None,
        amr: vec!["saml".into()],
        audiences: Vec::new(),
        partitions: Vec::new(),
        tenants: Vec::new(),
        regions: Vec::new(),
        scopes: Vec::new(),
    };
    authentication.valid_until = Some(Utc::now() + chrono::Duration::seconds(60));
    let session = issuer.session(&authentication, principal.clone()).unwrap();
    assert!(session.expires_at <= authguard_common::epoch_seconds() + 60);
    authentication.valid_until = Some(Utc::now() - chrono::Duration::seconds(1));
    assert!(issuer.session(&authentication, principal).is_err());
}

#[test]
fn canonical_token_emits_entitlement_partition_audience_tenant_region_and_scope_claims() {
    let mut config = AuthnProperties::default();
    config.standalone.password.enabled = true;
    config.canonical.token.private_key_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, TEST_PRIVATE_KEY);
    let issuer = OidcIssuer::from_config(&config).expect("token issuer");
    let principal = AuthenticatedPrincipalContext {
        principal_id: "01a2347d-6762-72ab-aa5e-eda3f2f01672".to_string(),
        kind: PrincipalKind::User,
        stable_group_ids: Vec::new(),
        trusted_claims: HashMap::new(),
        acr: None,
        amr: vec!["pwd".into()],
        audiences: vec!["customer-growth".into()],
        partitions: vec!["global".into()],
        tenants: vec!["example-corp".into()],
        regions: vec!["global".into()],
        scopes: vec!["job.get".into()],
    };
    let token = issuer
        .issue(
            &principal,
            &AuthenticationResult::new(
                authguard_common::model::ExternalIdentity {
                    provider: "standalone".into(),
                    issuer: "authguard:standalone".into(),
                    subject: principal.principal_id.clone(),
                    claims: BTreeMap::new(),
                },
                ["pwd"],
                None,
                Utc::now(),
            ),
        )
        .expect("token");
    let payload = token.split('.').nth(1).expect("payload");
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url payload"))
            .expect("JSON claims");
    assert!(claims["aud"].as_array().unwrap().iter().any(|value| value == "customer-growth"));
    assert_eq!(claims["partition"], "global");
    assert_eq!(claims["tenant"], "example-corp");
    assert_eq!(claims["region"], "global");
    assert_eq!(claims["authguard_scope"], serde_json::json!(["job.get"]));
}
