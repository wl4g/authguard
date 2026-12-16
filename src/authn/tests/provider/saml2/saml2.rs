use super::*;
use crate::handler::standalone::oidc::OidcIssuer;
use authguard_common::cache::MemoryAuthorizationCache;
use gamlastan::core::assertion::{
    attribute::{Attribute, AttributeValue},
    name_id::NameId,
};
use gamlastan::profiles::sso::idp::create_signed_response;
use gamlastan::profiles::sso::web_browser::{ResponseOptions, ResponseTimes};
use std::fmt::Write as _;

const KEY: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/realm-signing-key.pem"));
const OTHER_KEY: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../use-cases/customer-growth-analysis-platform/deploy/mock-biz-gateway-service/config/jwt-keys/resign-jwt-key.pem"));
const IDP: &str = "https://idp.example/realm";
const SP: &str = "urn:authguard:test:sp";
const ACS: &str = "https://login.example/auth/federation/saml2/corporate/callback";
const REQUEST: &str = "_request";

struct Fixture {
    provider: Saml2Provider,
    certificate: String,
}

impl Fixture {
    fn certificate(key: &str) -> String {
        let pair = rcgen::KeyPair::from_pem(key).unwrap();
        rcgen::CertificateParams::new(vec!["idp.example".into()])
            .unwrap()
            .self_signed(&pair)
            .unwrap()
            .pem()
    }
    fn config() -> Saml2ProviderProperties {
        Saml2ProviderProperties {
            entity_id: SP.into(),
            metadata_base64: STANDARD.encode("trusted metadata"),
            callback_url: ACS.into(),
            attribute_mapping: BTreeMap::from([("tenant_id".into(), "tenant".into())]),
            ..Default::default()
        }
    }
    fn metadata(certificates: &[String], signed_requests: bool) -> String {
        let mut keys = String::new();
        for certificate in certificates {
            let value =
                certificate.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
            write!(keys, "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{value}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>").unwrap();
        }
        format!("<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"{DSIG}\" entityID=\"{IDP}\"><md:IDPSSODescriptor protocolSupportEnumeration=\"{PROTOCOL_SAML2}\" WantAuthnRequestsSigned=\"{signed_requests}\">{keys}<md:SingleSignOnService Binding=\"{BINDING_HTTP_REDIRECT}\" Location=\"https://idp.example/sso\"/></md:IDPSSODescriptor></md:EntityDescriptor>")
    }
    fn new() -> Self {
        let certificate = Self::certificate(KEY);
        let provider = Saml2Provider::from_metadata(
            "corporate",
            Self::config(),
            &Self::metadata(std::slice::from_ref(&certificate), false),
            Arc::new(MemoryAuthorizationCache::default()),
        )
        .unwrap();
        Self { provider, certificate }
    }
    fn options() -> ResponseOptions {
        ResponseOptions {
            idp_entity_id: IDP.into(),
            in_response_to: Some(REQUEST.into()),
            sp_entity_id: SP.into(),
            acs_url: ACS.into(),
            assertion_lifetime_seconds: 300,
            session_index: Some("session".into()),
            session_not_on_or_after: Some(Utc::now() + chrono::Duration::minutes(2)),
            authn_context_class_ref: Some("urn:example:mfa".into()),
            client_address: None,
            attributes: vec![Attribute {
                name: "tenant".into(),
                name_format: None,
                friendly_name: None,
                values: vec![AttributeValue::String("tenant-a".into())],
            }],
            authenticating_authorities: vec![],
        }
    }
    fn signed(
        &self,
        options: &ResponseOptions,
        times: ResponseTimes,
        assertion: bool,
        response: bool,
        key: &str,
        format: &str,
    ) -> String {
        let keys = gamlastan::crypto::keys::build_idp_keys_manager(key.as_bytes()).unwrap();
        let signer = SamlSigner::new(keys);
        let name = NameId {
            value: "user-001".into(),
            format: Some(format.into()),
            name_qualifier: Some(IDP.into()),
            sp_name_qualifier: Some(SP.into()),
            sp_provided_id: None,
        };
        let certificate =
            if key == KEY { self.certificate.clone() } else { Self::certificate(key) };
        let certificate =
            certificate.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
        create_signed_response(options, &name, times, &signer, &certificate, assertion, response)
            .unwrap()
    }
    fn response(&self) -> String {
        self.signed(
            &Self::options(),
            ResponseTimes::at(Utc::now()),
            true,
            true,
            KEY,
            &self.provider.config.name_id_format,
        )
    }
    async fn verify(&self, xml: &str) -> Result<AuthenticationResult, ProviderError> {
        self.provider.authenticate(STANDARD.encode(xml), REQUEST.into()).await
    }
}

#[tokio::test]
async fn validates_signed_identity_session_deadline_and_distributed_replay() {
    let fixture = Fixture::new();
    let xml = fixture.response();
    let proof = fixture.verify(&xml).await.unwrap();
    assert_eq!(proof.external_identity.subject, "user-001");
    assert_eq!(proof.external_identity.issuer, IDP);
    assert_eq!(proof.external_identity.claims["tenant_id"], "tenant-a");
    assert_eq!(proof.amr, ["saml"]);
    assert_eq!(proof.acr.as_deref(), Some("urn:example:mfa"));
    assert!(proof.valid_until.unwrap() <= Utc::now() + chrono::Duration::minutes(2));
    let other_pod = fixture.provider.clone();
    assert!(other_pod.authenticate(STANDARD.encode(xml), REQUEST.into()).await.is_err());
    let xml = fixture.response();
    let (first, second) = tokio::join!(fixture.verify(&xml), fixture.verify(&xml));
    assert_ne!(first.is_ok(), second.is_ok());
}

#[tokio::test]
async fn rejects_unsigned_response_only_wrong_keys_tampering_and_unsafe_xml() {
    let fixture = Fixture::new();
    for (assertion, response, key) in
        [(false, false, KEY), (false, true, KEY), (true, true, OTHER_KEY)]
    {
        let xml = fixture.signed(
            &Fixture::options(),
            ResponseTimes::at(Utc::now()),
            assertion,
            response,
            key,
            &fixture.provider.config.name_id_format,
        );
        assert!(fixture.verify(&xml).await.is_err());
    }
    let xml = fixture.response();
    assert!(fixture.verify(&xml.replace("user-001", "attacker")).await.is_err());
    assert!(fixture.verify("<!DOCTYPE Response [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><Response>&xxe;</Response>").await.is_err());
    assert!(fixture.verify("<Response>").await.is_err());
    assert!(fixture.provider.authenticate("!not-base64".into(), REQUEST.into()).await.is_err());
    assert!(fixture.provider.authenticate("A".repeat(131_073), REQUEST.into()).await.is_err());
}

#[tokio::test]
async fn rejects_signed_wrong_audience_recipient_issuer_request_time_and_name_id() {
    let fixture = Fixture::new();
    for variant in 0..7 {
        let mut options = Fixture::options();
        match variant {
            0 => options.sp_entity_id = "urn:other:sp".into(),
            1 => options.acs_url = "https://evil.example/callback".into(),
            2 => options.idp_entity_id = "https://evil.example/idp".into(),
            3 => options.in_response_to = Some("_other".into()),
            4 => options.in_response_to = None,
            5 => options.session_not_on_or_after = Some(Utc::now() - chrono::Duration::seconds(1)),
            _ => {}
        }
        let format = if variant == 6 {
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
        } else {
            fixture.provider.config.name_id_format.as_str()
        };
        let xml = fixture.signed(&options, ResponseTimes::at(Utc::now()), true, true, KEY, format);
        assert!(fixture.verify(&xml).await.is_err(), "accepted invalid SAML variant {variant}");
    }
    for offset in [-600, 600] {
        let xml = fixture.signed(
            &Fixture::options(),
            ResponseTimes::at(Utc::now() + chrono::Duration::seconds(offset)),
            true,
            true,
            KEY,
            &fixture.provider.config.name_id_format,
        );
        assert!(fixture.verify(&xml).await.is_err());
    }
}

#[tokio::test]
async fn metadata_rotation_signed_requests_and_sp_descriptor_are_consistent() {
    let fixture = Fixture::new();
    let metadata =
        Fixture::metadata(&[Fixture::certificate(OTHER_KEY), fixture.certificate.clone()], true);
    let config = Saml2ProviderProperties {
        signing: authguard_common::config::Saml2SigningProperties {
            secret_ref: String::new(),
            private_key_base64: STANDARD.encode(KEY),
            certificate_base64: STANDARD.encode(&fixture.certificate),
        },
        ..Fixture::config()
    };
    let provider = Saml2Provider::from_metadata(
        "corporate",
        config,
        &metadata,
        Arc::new(MemoryAuthorizationCache::default()),
    )
    .unwrap();
    let xml = fixture.response();
    assert!(provider.authenticate(STANDARD.encode(xml), REQUEST.into()).await.is_ok());
    let (request_id, uri) = provider.authorize(&OidcIssuer::random_id()).unwrap();
    assert_ne!(request_id, "");
    let uri = url::Url::parse(&uri).unwrap();
    assert!(uri.query_pairs().any(|(name, _)| name == "Signature"));
    let xml = provider.metadata().unwrap();
    let document = parse_secure_metadata(&xml).unwrap();
    let entity = parse_saml::<EntityDescriptorRef<'_>>(&document).unwrap().to_owned();
    assert_eq!(entity.entity_id, SP);
    assert_eq!(entity.sp_sso_descriptors()[0].authn_requests_signed, Some(true));
    assert_eq!(entity.sp_sso_descriptors()[0].want_assertions_signed, Some(true));
    assert_eq!(
        entity.sp_sso_descriptors()[0].assertion_consumer_services[0].endpoint.location,
        ACS
    );
    let removed = Fixture::metadata(&[Fixture::certificate(OTHER_KEY)], false);
    let provider = Saml2Provider::from_metadata(
        "corporate",
        Fixture::config(),
        &removed,
        Arc::new(MemoryAuthorizationCache::default()),
    )
    .unwrap();
    assert!(provider
        .authenticate(STANDARD.encode(fixture.response()), REQUEST.into())
        .await
        .is_err());
}

#[test]
fn rejects_untrusted_metadata_ambiguous_signing_config_and_unsupported_profile() {
    let fixture = Fixture::new();
    for metadata in [
        Fixture::metadata(&[], false),
        Fixture::metadata(&vec![fixture.certificate.clone(); 9], false),
        Fixture::metadata(std::slice::from_ref(&fixture.certificate), true),
    ] {
        assert!(Saml2Provider::from_metadata(
            "corporate",
            Fixture::config(),
            &metadata,
            Arc::new(MemoryAuthorizationCache::default())
        )
        .is_err());
    }
    let mut config = Fixture::config();
    config.metadata_url = "https://idp.example/metadata".into();
    assert!(config.validate().is_err());
    config.metadata_base64.clear();
    config.callback_url = "http://login.example/callback".into();
    assert!(config.validate().is_err());
    config.callback_url = ACS.into();
    config.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".into();
    assert!(config.validate().is_err());
}

#[tokio::test]
async fn rejects_missing_authentication_statement_multiple_assertions_and_unsigned_envelope_changes(
) {
    use gamlastan::profiles::sso::idp::{create_response, sign_response_xml};
    let fixture = Fixture::new();
    let name = NameId {
        value: "user-001".into(),
        format: Some(fixture.provider.config.name_id_format.clone()),
        name_qualifier: Some(IDP.into()),
        sp_name_qualifier: Some(SP.into()),
        sp_provided_id: None,
    };
    let signer =
        SamlSigner::new(gamlastan::crypto::keys::build_idp_keys_manager(KEY.as_bytes()).unwrap());
    let certificate =
        fixture.certificate.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
    for variant in 0..3 {
        let mut response =
            create_response(&Fixture::options(), &name, ResponseTimes::at(Utc::now()));
        if variant == 0 {
            response.assertions[0].authn_statements.clear();
        }
        if variant == 1 {
            let mut extra = response.assertions[0].clone();
            extra.id = "_unsigned_attacker".into();
            response.assertions.push(extra);
        }
        let xml = response.to_xml_string().unwrap();
        let mut xml = sign_response_xml(
            &xml,
            &signer,
            &certificate,
            &response.base.id,
            Some(&response.assertions[0].id),
            true,
            false,
        )
        .unwrap();
        if variant == 2 {
            xml = xml.replacen("InResponseTo=\"_request\"", "InResponseTo=\"_other_request\"", 1);
        }
        assert!(fixture.verify(&xml).await.is_err(), "accepted SAML structure variant {variant}");
    }
    for (algorithm, replacement) in [
        (RSA_SHA256, "http://www.w3.org/2000/09/xmldsig#rsa-sha1"),
        (C14N, "http://www.w3.org/TR/1999/REC-xpath-19991116"),
    ] {
        let xml = fixture.response().replacen(algorithm, replacement, 1);
        assert!(fixture.verify(&xml).await.is_err());
    }
}

#[test]
fn private_sp_credentials_are_not_printed_by_config_debug() {
    let config = Saml2ProviderProperties {
        signing: authguard_common::config::Saml2SigningProperties {
            secret_ref: String::new(),
            private_key_base64: "do-not-print-private-key".into(),
            certificate_base64: "large-certificate".into(),
        },
        ..Fixture::config()
    };
    let debug = format!("{config:?}");
    assert!(!debug.contains("do-not-print-private-key"));
    assert!(!debug.contains("large-certificate"));
}
