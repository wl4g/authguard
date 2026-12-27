use std::time::Duration;

use anyhow::{bail, Context as _};
use authguard_common::config::Saml2ClientProperties;
use authguard_common::utils::{key_material::material_bytes, sha256_base64url_parts};
use chrono::{TimeDelta, Utc};
use gamlastan::bindings::encoding::{parse_query_string_raw, url_decode};
use gamlastan::bindings::redirect::{redirect_decode, redirect_verify_signature, RedirectDecoded};
use gamlastan::bindings::{traits::HttpRequest, RelayState};
use gamlastan::core::constants::{BINDING_HTTP_POST, NAMEID_UNSPECIFIED, PROTOCOL_SAML2};
use gamlastan::core::protocol::request::{AuthnContextComparison, AuthnRequestRef};
use gamlastan::crypto::{
    AlgorithmPolicy, DigestMethod, KeyUsage, KeysManager, SamlVerifier, SignatureMethod,
};
use gamlastan::metadata::{
    Endpoint, IndexedEndpoint, RoleDescriptorBase, SpSsoDescriptor, SsoDescriptorBase,
};
use gamlastan::profiles::sso::idp::process_authn_request;
use gamlastan::xml::{parse_saml, parse_secure};
use serde::{Deserialize, Serialize};

use crate::handler::ApiError;

const REQUEST_AGE: TimeDelta = TimeDelta::minutes(5);
const CLOCK_SKEW: TimeDelta = TimeDelta::seconds(60);

pub(super) struct SamlClient {
    descriptor: SpSsoDescriptor,
    verifiers: Vec<SamlVerifier>,
    revision: String,
}

impl SamlClient {
    pub(super) fn new(client: &Saml2ClientProperties) -> anyhow::Result<Self> {
        use gamlastan::crypto::keys::loader::{load_x509_cert_der, load_x509_cert_pem};

        let mut verifiers = Vec::new();
        for encoded in &client.signing_certificates_base64 {
            let certificate =
                material_bytes(encoded)?.context("SAML client certificate is required")?;
            let mut key = if certificate.starts_with(b"-----BEGIN CERTIFICATE-----") {
                load_x509_cert_pem(&certificate)?
            } else {
                load_x509_cert_der(&certificate)?
            };
            anyhow::ensure!(
                key.algorithm_name() == "RSA",
                "SAML client requires an RSA signing certificate"
            );
            key.usage = KeyUsage::Verify;
            let mut keys = KeysManager::new();
            keys.add_key(key);
            verifiers.push(SamlVerifier::new(keys).with_algorithm_policy(
                AlgorithmPolicy::allow_only(
                    [SignatureMethod::RsaSha256.uri()],
                    [DigestMethod::Sha256.uri()],
                ),
            ));
        }
        let mut registration =
            vec![client.entity_id.as_str(), client.assertion_consumer_service_url.as_str()];
        registration.extend(client.signing_certificates_base64.iter().map(String::as_str));
        Ok(Self {
            revision: sha256_base64url_parts(&registration),
            descriptor: SpSsoDescriptor {
                sso_base: SsoDescriptorBase {
                    base: RoleDescriptorBase::new(vec![PROTOCOL_SAML2.into()]),
                    artifact_resolution_services: vec![],
                    single_logout_services: vec![],
                    manage_name_id_services: vec![],
                    name_id_formats: vec![NAMEID_UNSPECIFIED.into()],
                },
                authn_requests_signed: Some(!verifiers.is_empty()),
                want_assertions_signed: Some(true),
                assertion_consumer_services: vec![IndexedEndpoint::new_default(
                    Endpoint::new(BINDING_HTTP_POST, &client.assertion_consumer_service_url),
                    0,
                )],
                attribute_consuming_services: vec![],
            },
            verifiers,
        })
    }

    pub(super) fn matches(&self, request: &SamlRequest) -> bool {
        self.revision == request.client_revision
    }

    fn acs(&self) -> &str {
        &self.descriptor.assertion_consumer_services[0].endpoint.location
    }

    fn verify(&self, decoded: &RedirectDecoded) -> anyhow::Result<bool> {
        match decoded.sig_alg {
            None if self.verifiers.is_empty() => Ok(false),
            Some(_)
                if self.verifiers.iter().any(|verifier| {
                    redirect_verify_signature(decoded, verifier).unwrap_or(false)
                }) =>
            {
                Ok(true)
            }
            _ => bail!("invalid AuthnRequest signature"),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct SamlRequest {
    pub(super) id: String,
    pub(super) issuer: String,
    client_revision: String,
    pub(super) acs: String,
    pub(super) relay_state: Option<String>,
    pub(super) force_authn: bool,
    pub(super) is_passive: bool,
    pub(super) contexts: Option<Vec<String>>,
    pub(super) started_at: u64,
    pub(super) previous_session: Option<String>,
}

impl SamlRequest {
    pub(super) fn parse(
        uri: &str,
        destination: &str,
        clients: &std::collections::BTreeMap<String, SamlClient>,
    ) -> Result<Self, ApiError> {
        Self::decode(uri, destination, clients).map_err(|error| {
            tracing::debug!(%error, "SAML AuthnRequest rejected");
            ApiError::bad_request("invalid SAML AuthnRequest")
        })
    }

    fn decode(
        uri: &str,
        destination: &str,
        clients: &std::collections::BTreeMap<String, SamlClient>,
    ) -> anyhow::Result<Self> {
        let request = RedirectRequest::new(uri)?;
        let decoded = redirect_decode(&request)?;
        if !decoded.is_request || decoded.saml_xml.len() > 32_768 {
            bail!("unsupported SAML message");
        }
        let xml = std::str::from_utf8(&decoded.saml_xml)?;
        let document = parse_secure(xml)?;
        let authn = parse_saml::<AuthnRequestRef>(&document)?.to_owned();
        let now = Utc::now();
        if !authn.base.version.is_v2_0()
            || authn.base.has_signature
            || (authn.base.destination.as_deref() != Some(destination)
                && (authn.base.destination.is_some() || decoded.signature.is_some()))
            || authn.base.issue_instant < now - REQUEST_AGE
            || authn.base.issue_instant > now + CLOCK_SKEW
            || authn.base.id.is_empty()
            || authn.base.id.len() > 128
            || authn.subject.is_some()
            || authn.conditions.is_some()
            || authn.scoping.is_some()
            || authn.extensions.is_some()
            || authn.attribute_consuming_service_index.is_some()
        {
            bail!("unsupported AuthnRequest");
        }
        let issuer = &authn.base.issuer.as_ref().context("missing SP issuer")?.value;
        let client = clients.get(issuer).context("unregistered SP issuer")?;
        let processed =
            process_authn_request(&authn, &client.descriptor, client.verify(&decoded)?)?;
        if processed.acs_binding != BINDING_HTTP_POST || processed.acs_url != client.acs() {
            bail!("invalid assertion consumer service");
        }
        if processed
            .requested_name_id_format
            .as_deref()
            .is_some_and(|format| format != NAMEID_UNSPECIFIED)
            || processed
                .requested_sp_name_qualifier
                .as_deref()
                .is_some_and(|qualifier| qualifier != issuer)
        {
            bail!("unsupported NameID policy");
        }
        let contexts = processed.authn_context_comparison.map(|comparison| {
            if comparison == AuthnContextComparison::Exact
                && processed.requested_authn_context_decl_refs.is_empty()
            {
                processed.requested_authn_context_class_refs
            } else {
                Vec::new()
            }
        });
        let relay_state = decoded
            .relay_state
            .as_deref()
            .map(RelayState::new)
            .transpose()?
            .map(RelayState::into_string);
        Ok(Self {
            id: processed.request_id,
            issuer: processed.sp_entity_id,
            client_revision: client.revision.clone(),
            acs: processed.acs_url,
            relay_state,
            force_authn: processed.force_authn,
            is_passive: processed.is_passive,
            contexts,
            started_at: authguard_common::epoch_seconds(),
            previous_session: None,
        })
    }

    // A request accepted near the end of the browser interaction can still be
    // replayed while its original IssueInstant is within the allowed window.
    pub(super) fn replay_ttl(interaction_ttl: Duration) -> Duration {
        interaction_ttl + (REQUEST_AGE + CLOCK_SKEW).to_std().expect("positive request window")
    }
}

struct RedirectRequest<'a> {
    uri: &'a str,
    query: Vec<(String, &'a str)>,
}

impl<'a> RedirectRequest<'a> {
    fn new(uri: &'a str) -> anyhow::Result<Self> {
        let query = uri.split_once('?').context("missing Redirect binding parameters")?.1;
        let query: Vec<_> = parse_query_string_raw(query)
            .into_iter()
            .map(|(key, value)| Ok((url_decode(key)?, value)))
            .collect::<anyhow::Result<_>>()?;
        if query.iter().any(|(name, _)| {
            !matches!(name.as_str(), "SAMLRequest" | "RelayState" | "SigAlg" | "Signature")
        }) {
            bail!("unexpected Redirect binding parameter");
        }
        Ok(Self { uri, query })
    }
}

impl HttpRequest for RedirectRequest<'_> {
    fn method(&self) -> &'static str {
        "GET"
    }
    fn url(&self) -> &str {
        self.uri
    }
    fn query_param(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(key, _)| key == name).map(|(_, value)| *value)
    }
    fn form_param(&self, _: &str) -> Option<&str> {
        None
    }
    fn header(&self, _: &str) -> Option<&str> {
        None
    }
    fn body(&self) -> &[u8] {
        &[]
    }
    fn remote_addr(&self) -> Option<&str> {
        None
    }
}
