use super::*;

fn profile() -> (OidcAuthnProperties, TokenProperties) {
    let token = TokenProperties {
        issuer: "https://login.authguard.example".into(),
        ..TokenProperties::default()
    };
    let oidc = OidcAuthnProperties {
        enabled: true,
        clients: BTreeMap::from([
            (
                "biz-app".into(),
                OidcClientProperties {
                    grants: BTreeSet::from([OidcGrantType::AuthorizationCode]),
                    redirect_uris: BTreeSet::from(["https://app.example/callback".into()]),
                    scopes: BTreeSet::from(["openid".into(), "profile".into()]),
                    ..OidcClientProperties::default()
                },
            ),
            (
                "browser".into(),
                OidcClientProperties {
                    grants: BTreeSet::from([OidcGrantType::ClientCredentials]),
                    auth_method: OidcClientAuthMethod::PrivateKeyJwt,
                    jwks: jwks(),
                    principal_id: "01a2347d-676b-7d2c-b140-85791b020652".into(),
                    scopes: BTreeSet::from(["api".into()]),
                    ..OidcClientProperties::default()
                },
            ),
        ]),
        ..OidcAuthnProperties::default()
    };
    (oidc, token)
}

#[test]
fn requires_https_issuers_and_exact_registered_redirects() {
    let (oidc, mut token) = profile();
    oidc.validate(&token).unwrap();
    for issuer in [
        "http://login.example",
        "https://user:secret@login.example",
        "https://login.example/path",
        "https://login.example?query=1",
        "https://login.example#fragment",
    ] {
        token.issuer = issuer.into();
        assert!(oidc.validate(&token).is_err());
    }
    for redirect in [
        "http://app.example/callback",
        "https://app.example/**",
        "https://app.example/callback#fragment",
        "https://user:secret@app.example/callback",
    ] {
        let (mut oidc, token) = profile();
        oidc.clients.get_mut("biz-app").unwrap().redirect_uris = BTreeSet::from([redirect.into()]);
        assert!(oidc.validate(&token).is_err());
    }
}

#[test]
fn does_not_infer_identity_from_client_id_and_rejects_mixed_grants_or_owners() {
    let (mut oidc, token) = profile();
    let workload = oidc.clients["browser"].clone();
    oidc.clients.insert("second-workload".into(), workload);
    assert!(oidc.validate(&token).is_err());
    oidc.clients.remove("second-workload");
    oidc.clients.get_mut("biz-app").unwrap().grants.insert(OidcGrantType::ClientCredentials);
    assert!(oidc.validate(&token).is_err());
    let (mut oidc, token) = profile();
    oidc.clients.get_mut("browser").unwrap().auth_method = OidcClientAuthMethod::None;
    assert!(oidc.validate(&token).is_err());
}

#[test]
fn lifetimes_scopes_claims_browser_sessions_and_ldap_bindings_are_bounded() {
    let (mut oidc, token) = profile();
    oidc.code_ttl = Duration::from_millis(1);
    assert!(oidc.validate(&token).is_err());
    oidc.code_ttl = Duration::from_secs(60);
    oidc.clients.get_mut("browser").unwrap().token_ttl = Duration::from_millis(1);
    assert!(oidc.validate(&token).is_err());
    let (mut oidc, token) = profile();
    oidc.clients.get_mut("browser").unwrap().scopes.insert("openid".into());
    assert!(oidc.validate(&token).is_err());
    let (mut oidc, token) = profile();
    oidc.clients.get_mut("browser").unwrap().claims.insert("principal_kind".into(), "USER".into());
    assert!(oidc.validate(&token).is_err());
    let (mut oidc, token) = profile();
    oidc.clients.get_mut("biz-app").unwrap().browser_session = true;
    assert!(oidc.validate(&token).is_err());
    let (mut oidc, token) = profile();
    oidc.clients.get_mut("browser").unwrap().jwks = serde_json::json!({"keys":[]});
    assert!(oidc.validate(&token).is_err());
    oidc.enabled = false;
    oidc.validate(&TokenProperties::default()).unwrap();
}

fn jwks() -> serde_json::Value {
    use base64::Engine as _;
    let key = crate::utils::jwt::load_signing_key(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem"))).unwrap();
    let (n, e) = crate::utils::jwt::public_key_jwk_components(&key);
    serde_json::json!({"keys":[{"kty":"RSA","kid":"primary","n":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(n),"e":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(e)}]})
}
