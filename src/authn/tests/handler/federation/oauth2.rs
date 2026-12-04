use std::collections::BTreeMap;

use serde_json::json;

use super::*;
use authguard_common::model::ExternalIdentity;

#[test]
fn federation_connect_accepts_only_the_current_return_parameter() {
    let uri = "/connect?return_to=%2Fauth%2Faccount%2Fsecurity".parse().unwrap();
    let Query(query) = Query::<AuthorizeQuery>::try_from_uri(&uri).unwrap();
    assert_eq!(query.return_to, "/auth/account/security");
    for query in ["return_uri=%2F", "returnTo=%2F"] {
        assert!(Query::<AuthorizeQuery>::try_from_uri(
            &format!("/connect?{query}").parse().unwrap()
        )
        .is_err());
    }
}

#[test]
fn oidc_authentication_preserves_the_actual_evidence() {
    let authentication = ProviderRegistration::authentication(
        ExternalIdentity {
            provider: "corporate".to_string(),
            issuer: "https://id.example".to_string(),
            subject: "123".to_string(),
            claims: BTreeMap::from([
                ("amr".to_string(), json!(["pwd", "otp"])),
                ("acr".to_string(), json!("urn:example:mfa")),
            ]),
        },
        ProviderProtocol::Oidc,
    );
    assert_eq!(authentication.amr, ["pwd", "otp"]);
    assert_eq!(authentication.acr.as_deref(), Some("urn:example:mfa"));
    assert!(!authentication.external_identity.claims.contains_key("amr"));
    assert!(!authentication.external_identity.claims.contains_key("acr"));
}
