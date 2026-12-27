use std::collections::BTreeMap;

use authguard_common::config::{EvmWalletChainProperties, OidcProviderProperties};
use serde_json::json;

use super::*;

#[test]
fn discovery_request_requires_one_valid_email_or_domain() {
    for (value, expected) in [
        (json!({"email": "user+tag@Business.Example"}), Some("business.example")),
        (json!({"domain": "Business.Example"}), Some("business.example")),
        (json!({"domain": "business..example"}), None),
        (json!({"email": "user@@business.example"}), None),
        (json!({"email": ".user@business.example"}), None),
        (json!({"email": "user", "domain": "business.example"}), None),
        (json!({}), None),
    ] {
        let request: FederationDiscoveryRequest = serde_json::from_value(value).unwrap();
        assert_eq!(request.domain().as_deref(), expected);
    }
}

#[test]
fn named_static_provider_uses_its_protocol_for_explicit_linking() {
    let mut config = AuthnProperties::default();
    config.federation.oidc.static_providers.push(OidcProviderProperties {
        id: "partner".into(),
        enabled: true,
        ..Default::default()
    });
    config.canonical.account_linking.support_providers.insert("partner".into());
    let metadata = serde_json::to_value(MetaHandler::build_metadata(&config, None, false)).unwrap();
    assert!(metadata["federation"].get("sso").is_none());
    assert_eq!(
        metadata["accountLinking"]["providers"][0],
        json!({
            "id": "partner", "protocol": "oidc", "linkEndpoint": "/auth/federation/oidc/partner/link"
        })
    );
}

#[test]
fn discovery_exposes_capabilities_without_provider_secrets() {
    let mut config = AuthnProperties::default();
    let oidc = OidcProviderProperties {
        id: "oidc".into(),
        issuer: "https://id.example".into(),
        client_secret: "must-not-leak".to_string(),
        ..OidcProviderProperties::default()
    };
    config.federation.oidc.static_providers.push(OidcProviderProperties { enabled: true, ..oidc });
    config.standalone.password.enabled = true;
    config.standalone.webauthn.enabled = true;
    config.standalone.wallet.enabled = true;
    config.standalone.wallet.chains.eip155 = BTreeMap::from([(
        "1".to_string(),
        EvmWalletChainProperties { rpc: Some("https://secret-rpc.example".to_string()) },
    )]);

    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, false))
        .expect("metadata JSON");
    assert_eq!(value["federation"]["oidc"][0]["id"], "oidc");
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
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, false)).unwrap();
    assert!(value["federation"]["ldap"][0].get("enabled").is_none());
    assert_eq!(
        value["accountLinking"]["providers"][0]["linkEndpoint"],
        "/auth/federation/ldap/link"
    );
    assert_eq!(value["standalone"]["password"]["enabled"], false);
    assert_eq!(value["federation"]["ldap"][0]["loginEndpoint"], "/auth/federation/ldap/verify");
    assert!(!value.to_string().contains("must-not-leak"));
    assert!(!value.to_string().contains("private-directory"));
}

#[test]
fn metadata_lists_enabled_static_providers_by_protocol() {
    let mut config = AuthnProperties::default();
    config.standalone.password.totp.enabled = true;
    config.federation.ldap.enabled = true;
    config.federation.oauth2.static_providers.push(
        authguard_common::config::OAuthProviderProperties {
            id: "github".into(),
            enabled: true,
            ..Default::default()
        },
    );
    config.federation.saml2.static_providers.push(
        authguard_common::config::Saml2ProviderProperties {
            id: "saml2".into(),
            enabled: true,
            metadata_url: "https://private.example/metadata".into(),
            ..Default::default()
        },
    );
    config.canonical.account_linking.support_providers.insert("oauth2:github".into());
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, false)).unwrap();
    assert_eq!(value["version"], "3");
    assert_eq!(
        value["federation"]["oauth2"][0]["endpoint"],
        "/auth/federation/oauth2/github/connect"
    );
    assert_eq!(
        value["federation"]["saml2"][0],
        json!({
            "id": "saml2",
            "endpoint": "/auth/federation/saml2/saml2/connect",
            "metadataEndpoint": "/auth/federation/saml2/saml2/metadata",
            "callbackEndpoint": "/auth/federation/saml2/saml2/callback",
        })
    );
    assert_eq!(
        value["federation"]["oauth2"][0]["tokenExchangeEndpoint"],
        "/auth/federation/oauth2/github/token-exchange"
    );
    assert_eq!(value["federation"]["oidc"], json!([]));
    assert_eq!(value["standalone"]["password"]["enabled"], false);
    assert_eq!(value["standalone"]["password"]["totp"]["enabled"], true);
    assert_eq!(value["federation"]["ldap"][0]["totp"]["enabled"], true);
    for field in ["password", "webauthn", "wallet", "oidcServer", "saml2Server", "mobile"] {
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
fn discovers_native_endpoints_without_a_hosted_login_client() {
    let mut config = AuthnProperties::default();
    config.canonical.token.issuer = "https://iam.example.com".into();
    config.standalone.oidc_server.enabled = true;
    config.standalone.saml2_server.enabled = true;
    config.standalone.saml2_server.entity_id = "urn:example:iam".into();
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, true)).unwrap();
    let oidc = &value["standalone"]["oidcServer"];
    assert_eq!(oidc["enabled"], false);
    assert_eq!(
        oidc["openidConfigurationEndpoint"],
        "https://iam.example.com/.well-known/openid-configuration"
    );
    assert_eq!(oidc["tokenEndpoint"], "https://iam.example.com/auth/oidc/token");
    assert_eq!(oidc["userinfoEndpoint"], "https://iam.example.com/auth/oidc/userinfo");
    assert_eq!(
        value["standalone"]["saml2Server"],
        json!({
            "enabled": true,
            "entityId": "urn:example:iam",
            "metadataEndpoint": "https://iam.example.com/auth/saml2/metadata",
            "ssoEndpoint": "https://iam.example.com/auth/saml2/sso"
        })
    );
    let dynamic = &value["federation"]["dynamicRoutes"];
    assert_eq!(
        dynamic["oidc"]["tokenExchangeEndpoint"],
        "/auth/federation/oidc/{provider}/token-exchange"
    );
    assert!(dynamic["oauth2"].get("tokenExchangeEndpoint").is_none());
    assert_eq!(dynamic["saml2"]["callbackEndpoint"], "/auth/federation/saml2/{provider}/callback");
}

#[test]
fn complete_reference_definitions_do_not_activate_disabled_features() {
    let config = authguard_common::config::AppConfigProperties::from_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/authguard.yaml"),
    )
    .unwrap();
    let value =
        serde_json::to_value(MetaHandler::build_metadata(&config.authn, None, false)).unwrap();
    for (_, feature) in value["standalone"].as_object().unwrap() {
        assert_eq!(feature["enabled"], false, "{feature}");
    }
    for protocol in ["ldap", "oidc", "saml2", "oauth2"] {
        assert_eq!(value["federation"][protocol], json!([]));
    }
    assert_eq!(value["federation"]["discoverEndpoint"], "/auth/federation/discover");
    assert!(value["federation"].get("dynamicRoutes").is_none());
    assert_eq!(value["standalone"]["saml2Server"], json!({"enabled": false}));
    assert_eq!(
        value["session"],
        json!({
            "endpoint": "/auth/session",
            "logoutEndpoint": "/auth/logout"
        })
    );
    assert_eq!(value["accountLinking"]["bindingsEndpoint"], "/auth/account/bindings");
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
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, false)).unwrap();
    let public = &value["standalone"]["password"]["registration"]["public"];
    assert_eq!(public["enabled"], true);
    assert_eq!(public["siteKey"], "public-site-key");
    assert_eq!(value["standalone"]["password"]["registration"]["challengeTtlSeconds"], 3600);
    for secret in ["private-bot-secret", "private-mail-secret", "private-smtp.internal"] {
        assert!(!value.to_string().contains(secret));
    }
    config.standalone.password.registration.invitation.enabled = false;
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, false)).unwrap();
    assert_eq!(value["standalone"]["password"]["registration"]["public"]["enabled"], true);
    assert_eq!(value["standalone"]["password"]["registration"]["invitation"]["enabled"], false);
    config.standalone.password.enabled = false;
    let value = serde_json::to_value(MetaHandler::build_metadata(&config, None, false)).unwrap();
    assert_eq!(value["standalone"]["password"]["registration"]["public"]["enabled"], false);
}
