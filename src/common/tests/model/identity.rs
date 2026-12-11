use axum::http::{header, HeaderMap, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;

#[test]
fn extracts_only_canonical_identity_and_safe_scalar_claims() {
    let payload = URL_SAFE_NO_PAD.encode(
            br#"{"principal_id":"P123","principal_kind":"USER","authguard_group_ids":["G2","G1","G1"],"provider":"github","sub":"987","tenant":"acme","amr":["pwd","mfa"]}"#,
        );
    let context = AuthenticatedPrincipalContext::from_verified_jwt(&format!("x.{payload}.x"))
        .expect("canonical context");
    assert_eq!(context.principal_id, "P123");
    assert_eq!(context.stable_group_ids, ["G1", "G2"]);
    assert!(!context.trusted_claims.contains_key("provider"));
    assert_eq!(context.tenants, ["acme"]);
    assert_eq!(context.trusted_claims.get("mfa").map(String::as_str), Some("true"));
}

#[test]
fn accepts_the_gateway_validated_browser_cookie_transport() {
    let payload = URL_SAFE_NO_PAD
        .encode(br#"{"principal_id":"P123","principal_kind":"USER","authguard_group_ids":[]}"#);
    let token = format!("x.{payload}.x");
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("theme=dark; authguard_token={token}")).expect("cookie"),
    );
    let context = AuthenticatedPrincipalContext::from_gateway_headers(
        &headers,
        "authorization",
        "principal_id",
        "principal_kind",
        "authguard_group_ids",
    )
    .expect("cookie identity");
    assert_eq!(context.principal_id, "P123");
}

#[test]
fn retains_canonical_oauth_scope_without_exposing_identity_protocol_fields() {
    let payload = URL_SAFE_NO_PAD.encode(
        br#"{"principal_id":"P123","principal_kind":"WORKLOAD","scope":"api","client_id":"growth-service"}"#,
    );
    let context = AuthenticatedPrincipalContext::from_verified_jwt(&format!("x.{payload}.x"))
        .expect("canonical workload");
    assert_eq!(context.kind, PrincipalKind::Workload);
    assert_eq!(context.scopes.len(), 0);
    assert_eq!(context.trusted_claims.get("scope").map(String::as_str), Some("api"));
    assert!(!context.trusted_claims.contains_key("principal_kind"));
    assert!(!context.trusted_claims.contains_key("client_id"));
}

#[test]
fn parses_entitlement_claims_for_the_five_gates() {
    let payload = URL_SAFE_NO_PAD.encode(
        br#"{"principal_id":"P123","principal_kind":"USER","authguard_group_ids":[],"aud":["authguard:authn","customer-growth"],"partition":["cn","global"],"tenant":["example-corp"],"region":"global","authguard_scope":["job.get","job.admin"]}"#,
    );
    let context = AuthenticatedPrincipalContext::from_verified_jwt(&format!("x.{payload}.x"))
        .expect("canonical context");
    assert_eq!(context.audiences, ["authguard:authn", "customer-growth"]);
    assert_eq!(context.partitions, ["cn", "global"]);
    assert_eq!(context.tenants, ["example-corp"]);
    assert_eq!(context.regions, ["global"]);
    assert_eq!(context.scopes, ["job.get", "job.admin"]);
    assert!(!context.trusted_claims.contains_key("authguard_scope"));
    assert!(!context.trusted_claims.contains_key("partition"));
    assert!(!context.trusted_claims.contains_key("tenant"));
    assert!(!context.trusted_claims.contains_key("region"));
}
