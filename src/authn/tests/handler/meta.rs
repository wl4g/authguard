use std::collections::BTreeMap;

use authguard_common::config::{EvmWalletChainProperties, OidcProviderProperties};
use serde_json::json;

use super::*;

#[test]
fn discovery_exposes_capabilities_without_provider_secrets() {
    let mut config = AuthnProperties::default();
    let oidc = OidcProviderProperties {
        issuer: "https://id.example".to_string(),
        client_secret: "must-not-leak".to_string(),
        ..OidcProviderProperties::default()
    };
    config.federation.oidc =
        OidcProviderProperties { enabled: true, provider_id: "corporate".into(), ..oidc };
    config.standalone.password.enabled = true;
    config.standalone.webauthn.enabled = true;
    config.standalone.wallet.enabled = true;
    config.standalone.wallet.chains.eip155 = BTreeMap::from([(
        "1".to_string(),
        EvmWalletChainProperties { rpc: Some("https://secret-rpc.example".to_string()) },
    )]);

    let value =
        serde_json::to_value(MetaHandler::build_metadata(&config, None)).expect("metadata JSON");
    assert_eq!(value["federation"]["oidc"]["providers"][0]["id"], "corporate");
    assert_eq!(value["standalone"]["webauthn"]["enabled"], true);
    assert_eq!(value["standalone"]["wallet"]["chains"], json!(["eip155:1"]));
    assert_eq!(value["standalone"]["wallet"]["contractVerificationChains"], json!(["eip155:1"]));
    let rendered = value.to_string();
    assert!(!rendered.contains("must-not-leak"));
    assert!(!rendered.contains("secret-rpc"));
}

#[test]
fn ldap_only_login_is_discoverable_without_directory_credentials() {
    let mut config = AuthnProperties::default();
    config.federation.ldap.enabled = true;
    config.federation.ldap.url = "ldaps://private-directory.example".into();
    config.federation.ldap.bind_password = "must-not-leak".into();
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    assert_eq!(value["federation"]["ldap"]["enabled"], true);
    assert_eq!(value["standalone"]["password"]["enabled"], false);
    assert_eq!(
        value["federation"]["ldap"]["providers"][0]["loginEndpoint"],
        "/auth/federation/ldap/verify"
    );
    assert!(!value.to_string().contains("must-not-leak"));
    assert!(!value.to_string().contains("private-directory"));
}

#[test]
fn metadata_is_grouped_by_protocol_with_leaf_enable_flags() {
    let mut config = AuthnProperties::default();
    config.standalone.password.totp.enabled = true;
    config.federation.ldap.enabled = true;
    config.federation.oauth2.providers.insert(
        "github".into(),
        ProviderProperties::OAuth2(authguard_common::config::OAuthProviderProperties::default()),
    );
    config.federation.saml = authguard_common::config::SamlProviderProperties {
        enabled: true,
        provider_id: "corporate-saml".into(),
        issuer: "urn:corporate:idp".into(),
        metadata_url: "https://private.example/metadata".into(),
        private_key_file: "/private/key.pem".into(),
        ..Default::default()
    };
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    assert_eq!(value["version"], "2");
    assert_eq!(
        value["federation"]["oauth2"]["providers"][0]["authorizationEndpoint"],
        "/auth/federation/oauth2/github/connect"
    );
    assert_eq!(
        value["federation"]["saml"]["providers"][0]["authorizationEndpoint"],
        "/auth/federation/saml/corporate-saml/connect"
    );
    assert_eq!(value["federation"]["oidc"]["providers"], json!([]));
    assert_eq!(value["standalone"]["password"]["enabled"], false);
    assert_eq!(value["standalone"]["password"]["totp"]["enabled"], true);
    assert_eq!(value["federation"]["ldap"]["providers"][0]["totp"]["enabled"], true);
    for field in ["password", "webauthn", "wallet", "oidc"] {
        assert!(value["standalone"][field]["enabled"].is_boolean());
    }
    for field in ["methods", "oauth2", "oidc", "ldap", "wallet", "application"] {
        assert!(value.get(field).is_none());
    }
    assert!(!value.to_string().contains("private"));
}
