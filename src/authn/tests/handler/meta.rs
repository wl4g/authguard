use std::collections::BTreeMap;

use authguard_common::config::{EvmWalletChainProperties, OidcProviderProperties};
use serde_json::json;

use super::*;

#[test]
fn discovery_exposes_capabilities_without_provider_secrets() {
    let mut config = AuthnProperties::default();
    let oidc = OidcProviderProperties {
        metadata_url: "https://id.example/.well-known/openid-configuration".to_string(),
        client_secret: "must-not-leak".to_string(),
        ..OidcProviderProperties::default()
    };
    config.federation.oidc = OidcProviderProperties { enabled: true, ..oidc };
    config.standalone.password.enabled = true;
    config.standalone.webauthn.enabled = true;
    config.standalone.wallet.enabled = true;
    config.standalone.wallet.chains.eip155 = BTreeMap::from([(
        "1".to_string(),
        EvmWalletChainProperties { rpc: Some("https://secret-rpc.example".to_string()) },
    )]);

    let value =
        serde_json::to_value(MetaHandler::build_metadata(&config, None)).expect("metadata JSON");
    assert_eq!(value["federation"]["oidc"]["providers"][0]["id"], "oidc");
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
    config.canonical.account_linking.support_providers.insert("ldap".into());
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    assert_eq!(value["federation"]["ldap"]["enabled"], true);
    assert_eq!(
        value["accountLinking"]["providers"][0]["linkEndpoint"],
        "/auth/federation/ldap/link"
    );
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
    config.federation.oauth2.enabled = true;
    config
        .federation
        .oauth2
        .providers
        .insert("github".into(), authguard_common::config::OAuthProviderProperties::default());
    config.federation.saml2 = authguard_common::config::Saml2ProviderProperties {
        enabled: true,
        metadata_url: "https://private.example/metadata".into(),

        ..Default::default()
    };
    config.canonical.account_linking.support_providers.insert("oauth2:github".into());
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    assert_eq!(value["version"], "2");
    assert_eq!(
        value["federation"]["oauth2"]["providers"][0]["authorizationEndpoint"],
        "/auth/federation/oauth2/github/connect"
    );
    assert_eq!(
        value["federation"]["saml2"]["providers"][0]["authorizationEndpoint"],
        "/auth/federation/saml2/saml2/connect"
    );
    assert_eq!(value["federation"]["oidc"]["providers"], json!([]));
    assert_eq!(value["standalone"]["password"]["enabled"], false);
    assert_eq!(value["standalone"]["password"]["totp"]["enabled"], true);
    assert_eq!(value["federation"]["ldap"]["providers"][0]["totp"]["enabled"], true);
    for field in ["password", "webauthn", "wallet", "oidcServer", "mobile"] {
        assert!(value["standalone"][field]["enabled"].is_boolean());
    }
    assert_eq!(value["accountLinking"]["providers"][0]["id"], "github");
    assert_eq!(
        value["accountLinking"]["providers"][0]["linkEndpoint"],
        "/auth/federation/oauth2/github/link"
    );
    for field in ["methods", "oauth2", "oidc", "ldap", "wallet", "application"] {
        assert!(value.get(field).is_none());
    }
    assert!(!value.to_string().contains("private"));
}

#[test]
fn complete_reference_definitions_do_not_activate_disabled_features() {
    let config = authguard_common::config::AppConfigProperties::from_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/authguard.yaml"),
    )
    .unwrap();
    let value = serde_json::to_value(MetaHandler::build_metadata(&config.authn, None)).unwrap();
    for section in ["standalone", "federation"] {
        for (_, feature) in value[section].as_object().unwrap() {
            assert_eq!(feature["enabled"], false, "{section}: {feature}");
        }
    }
    assert!(!value.to_string().contains("AG_AUTH"));
}

#[test]
fn registration_capabilities_gate_modes_and_never_publish_bot_or_mail_credentials() {
    let mut config = AuthnProperties::default();
    config.standalone.password.enabled = true;
    let registration = &mut config.standalone.password.registration;
    registration.public.turnstile.site_key = "public-site-key".into();
    registration.public.turnstile.secret_key = "private-bot-secret".into();
    registration.smtp.auth.password = "private-mail-secret".into();
    registration.smtp.host = "private-smtp.internal".into();
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    let public = &value["standalone"]["password"]["registration"]["public"];
    assert_eq!(public["enabled"], true);
    assert_eq!(public["siteKey"], "public-site-key");
    assert_eq!(value["standalone"]["password"]["registration"]["challengeTtlSeconds"], 3600);
    for secret in ["private-bot-secret", "private-mail-secret", "private-smtp.internal"] {
        assert!(!value.to_string().contains(secret));
    }
    config.standalone.password.registration.invitation.enabled = false;
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    assert_eq!(value["standalone"]["password"]["registration"]["public"]["enabled"], true);
    assert_eq!(value["standalone"]["password"]["registration"]["invitation"]["enabled"], false);
    config.standalone.password.enabled = false;
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None)).unwrap();
    assert_eq!(value["standalone"]["password"]["registration"]["public"]["enabled"], false);
}
