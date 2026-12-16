//! SAML 2.0 SP Web SSO: trusted metadata, Redirect requests and signed POST assertions.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context as _};
use authguard_common::cache::ICache;
use authguard_common::config::Saml2ProviderProperties;
use authguard_common::model::{AuthenticationResult, ExternalIdentity};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use gamlastan::bindings::redirect::{redirect_encode, RedirectEncodeParams};
use gamlastan::bindings::relay_state::RelayState;
use gamlastan::core::constants::{BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, PROTOCOL_SAML2};
use gamlastan::core::protocol::ResponseRef;
use gamlastan::crypto::{AlgorithmPolicy, KeyUsage, KeysManager, SamlSigner, SamlVerifier};
use gamlastan::metadata::{
    Endpoint, EntityDescriptor, EntityDescriptorRef, IndexedEndpoint, KeyDescriptor,
    RoleDescriptorBase, SpSsoDescriptor, SsoDescriptorBase,
};
use gamlastan::profiles::sso::sp::{
    create_authn_request, process_response_with_verified_signatures,
};
use gamlastan::profiles::sso::web_browser::AuthnRequestOptions;
use gamlastan::security::{ReplayCache, SecurityConfig};
use gamlastan::xml::{parse_saml, parse_secure, parse_secure_metadata, SamlSerialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::provider::ProviderError;

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

#[derive(Clone)]
pub(crate) struct Saml2Provider {
    id: String,
    pub(crate) config: Saml2ProviderProperties,
    idp_issuer: String,
    destination: String,
    verifier: Arc<SamlVerifier>,
    signer: Option<Arc<SamlSigner>>,
    signing_certificate: Option<String>,
    cache: Arc<dyn ICache>,
}

impl Saml2Provider {
    pub(crate) async fn init(
        id: &str,
        mut config: Saml2ProviderProperties,
        cache: Arc<dyn ICache>,
    ) -> anyhow::Result<Self> {
        if config.sso_url.is_empty() {
            Self::refresh_metadata(&mut config).await?;
        }
        Self::from_config(id, config, cache)
    }

    pub(crate) async fn refresh_metadata(
        config: &mut Saml2ProviderProperties,
    ) -> anyhow::Result<()> {
        config.validate()?;
        if config.metadata_url.is_empty() && config.metadata_base64.is_empty() {
            bail!("SAML refresh requires an IdP metadata source");
        }
        let xml = if config.metadata_base64.is_empty() {
            let mut response = authguard_common::utils::tls::client_trust(
                reqwest::Client::builder(),
                config.tls.as_ref(),
            )?
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?
            .get(&config.metadata_url)
            .send()
            .await?
            .error_for_status()?;
            if response.content_length().is_some_and(|length| length > 1_048_576) {
                bail!("SAML metadata exceeds 1 MiB");
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if bytes.len() + chunk.len() > 1_048_576 {
                    bail!("SAML metadata exceeds 1 MiB");
                }
                bytes.extend_from_slice(&chunk);
            }
            String::from_utf8(bytes).context("SAML metadata must be UTF-8")?
        } else {
            String::from_utf8(STANDARD.decode(&config.metadata_base64)?)
                .context("decode trusted SAML metadata")?
        };
        Self::apply_metadata(config, &xml)
    }

    #[cfg(test)]
    pub(crate) fn from_metadata(
        id: &str,
        mut config: Saml2ProviderProperties,
        xml: &str,
        cache: Arc<dyn ICache>,
    ) -> anyhow::Result<Self> {
        Self::apply_metadata(&mut config, xml)?;
        Self::from_config(id, config, cache)
    }

    fn apply_metadata(config: &mut Saml2ProviderProperties, xml: &str) -> anyhow::Result<()> {
        if xml.len() > 1_048_576 {
            bail!("SAML metadata exceeds 1 MiB");
        }
        let document = parse_secure_metadata(xml).context("parse trusted SAML metadata")?;
        let entity = parse_saml::<EntityDescriptorRef<'_>>(&document)?.to_owned();
        if entity.entity_id.is_empty() || entity.valid_until.is_some_and(|end| end <= Utc::now()) {
            bail!("SAML metadata issuer is unexpected or metadata has expired");
        }
        let idp = entity
            .idp_sso_descriptors()
            .iter()
            .find(|idp| idp.sso_base.base.supports_protocol(PROTOCOL_SAML2))
            .context("SAML metadata has no SAML 2.0 IdP descriptor")?;
        let destination = idp
            .single_sign_on_service(BINDING_HTTP_REDIRECT)
            .context("SAML IdP must support HTTP Redirect AuthnRequests")?
            .location
            .clone();
        config.validate_url(&destination)?;
        let certificates = idp.signing_certificates_der();
        if certificates.is_empty() || certificates.len() > 8 {
            bail!("SAML IdP metadata must contain 1 to 8 trusted signing certificates");
        }
        config.idp_issuer.clone_from(&entity.entity_id);
        config.sso_url = destination;
        config.want_authn_requests_signed = idp.want_authn_requests_signed == Some(true);
        config.signing_certificates_base64 =
            certificates.iter().map(|certificate| STANDARD.encode(certificate)).collect();
        config.metadata_valid_until = entity.valid_until;
        config.metadata_base64.clear();
        Ok(())
    }

    pub(crate) fn from_config(
        id: &str,
        config: Saml2ProviderProperties,
        cache: Arc<dyn ICache>,
    ) -> anyhow::Result<Self> {
        Self::validate_metadata(&config)?;
        let verifier = Self::verifier(&config)?;
        let (signer, signing_certificate) = Self::sp_signer(&config)?;
        Ok(Self {
            id: id.to_string(),
            idp_issuer: config.idp_issuer.clone(),
            destination: config.sso_url.clone(),
            config,
            verifier: Arc::new(verifier),
            signer,
            signing_certificate,
            cache,
        })
    }

    pub(crate) fn validate_registration(config: &Saml2ProviderProperties) -> anyhow::Result<()> {
        Self::validate_metadata(config)?;
        Self::verifier(config)?;
        Self::sp_signer(config)?;
        Ok(())
    }

    fn validate_metadata(config: &Saml2ProviderProperties) -> anyhow::Result<()> {
        config.validate()?;
        if config.sso_url.is_empty()
            || config.metadata_valid_until.is_some_and(|end| end <= Utc::now())
        {
            bail!("SAML IdP metadata is missing or expired");
        }
        Ok(())
    }

    fn verifier(config: &Saml2ProviderProperties) -> anyhow::Result<SamlVerifier> {
        let certificates = config
            .signing_certificates_base64
            .iter()
            .map(|certificate| STANDARD.decode(certificate))
            .collect::<Result<Vec<_>, _>>()?;
        let mut keys = KeysManager::new();
        for certificate in certificates {
            let mut key = gamlastan::crypto::keys::loader::load_x509_cert_der(&certificate)?;
            key.usage = KeyUsage::Verify;
            keys.add_key(key);
            keys.add_trusted_cert(certificate);
        }
        Ok(SamlVerifier::new(keys)
            .with_algorithm_policy(AlgorithmPolicy::allow_only([RSA_SHA256], [SHA256])))
    }

    fn sp_signer(
        config: &Saml2ProviderProperties,
    ) -> anyhow::Result<(Option<Arc<SamlSigner>>, Option<String>)> {
        let private_key = if config.signing.secret_ref.is_empty() {
            config.signing.private_key_base64.clone()
        } else {
            authguard_common::config::federation_secret("saml2", &config.signing.secret_ref)?
        };
        Ok(if private_key.is_empty() {
            if config.want_authn_requests_signed {
                bail!("SAML IdP requires signed AuthnRequests; configure private_key_base64 and certificate_base64");
            }
            (None, None)
        } else {
            let key = Self::signing_material(&private_key)?;
            let certificate_bytes = Self::signing_material(&config.signing.certificate_base64)?;
            let certificate =
                String::from_utf8(certificate_bytes).context("SAML SP certificate must be PEM")?;
            let mut signing_key = gamlastan::crypto::keys::loader::load_pem_auto(&key, None)?;
            let public_key =
                gamlastan::crypto::keys::loader::load_x509_cert_pem(certificate.as_bytes())?;
            if signing_key.algorithm_name() != "RSA"
                || signing_key.data.to_spki_der() != public_key.data.to_spki_der()
            {
                bail!("SAML SP signing requires a matching RSA private key and certificate");
            }
            signing_key.usage = KeyUsage::Sign;
            let mut keys = KeysManager::new();
            keys.add_key(signing_key);
            (Some(Arc::new(SamlSigner::new(keys))), Some(certificate))
        })
    }

    fn signing_material(encoded: &str) -> anyhow::Result<Vec<u8>> {
        authguard_common::utils::key_material::material_bytes(encoded)?
            .context("SAML signing material is required")
    }

    pub(crate) fn metadata(&self) -> anyhow::Result<String> {
        let mut base = RoleDescriptorBase::new(vec![PROTOCOL_SAML2.into()]);
        if let Some(certificate) = &self.signing_certificate {
            let compact =
                certificate.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
            // Only base64 certificate data enters this fixed XML-DSig KeyInfo template.
            STANDARD.decode(&compact).context("invalid SP certificate")?;
            base.key_descriptors.push(KeyDescriptor::signing(
                gamlastan::crypto::build_x509_key_info(&[compact.as_str()]),
            ));
        }
        EntityDescriptor::for_sp(
            &self.config.entity_id,
            SpSsoDescriptor {
                sso_base: SsoDescriptorBase {
                    base,
                    artifact_resolution_services: vec![],
                    single_logout_services: vec![],
                    manage_name_id_services: vec![],
                    name_id_formats: vec![self.config.name_id_format.clone()],
                },
                authn_requests_signed: Some(self.signer.is_some()),
                want_assertions_signed: Some(true),
                assertion_consumer_services: vec![IndexedEndpoint::new_default(
                    Endpoint::new(BINDING_HTTP_POST, &self.config.callback_url),
                    0,
                )],
                attribute_consuming_services: vec![],
            },
        )
        .to_xml_string()
        .context("serialize SAML SP metadata")
    }

    pub(crate) fn authorize(&self, state: &str) -> Result<(String, String), ProviderError> {
        let request = create_authn_request(&AuthnRequestOptions {
            sp_entity_id: self.config.entity_id.clone(),
            acs_url: Some(self.config.callback_url.clone()),
            protocol_binding: Some(BINDING_HTTP_POST.into()),
            destination: Some(self.destination.clone()),
            name_id_format: Some(self.config.name_id_format.clone()),
            allow_create: true,
            ..AuthnRequestOptions::default()
        })
        .map_err(|_| ProviderError::Unavailable("SAML AuthnRequest creation failed"))?;
        let xml = request
            .to_xml_string()
            .map_err(|_| ProviderError::Unavailable("SAML AuthnRequest serialization failed"))?;
        let relay = RelayState::new(state)
            .map_err(|_| ProviderError::InvalidCredentials("invalid SAML RelayState"))?;
        let url = redirect_encode(&RedirectEncodeParams {
            saml_xml: xml.as_bytes(),
            is_request: true,
            destination: &self.destination,
            relay_state: Some(&relay),
            signer: self.signer.as_deref().map(|signer| (signer, RSA_SHA256)),
        })
        .map_err(|_| ProviderError::Unavailable("SAML redirect creation failed"))?;
        Ok((request.base.id, url))
    }

    pub(crate) async fn authenticate(
        &self,
        encoded: String,
        request_id: String,
    ) -> Result<AuthenticationResult, ProviderError> {
        let provider = self.clone();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let _runtime = runtime.enter();
            provider.verify(&encoded, &request_id)
        })
        .await
        .map_err(|_| ProviderError::Unavailable("SAML verification is unavailable"))?
    }

    fn verify(
        &self,
        encoded: &str,
        request_id: &str,
    ) -> Result<AuthenticationResult, ProviderError> {
        let invalid = || ProviderError::InvalidCredentials("SAML assertion validation failed");
        if encoded.len() > 131_072 {
            return Err(invalid());
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| invalid())?;
        let xml = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let document = parse_secure(xml).map_err(|_| invalid())?;
        Self::validate_signature_profile(&document)?;
        let verified = self.verifier.verify_all_enveloped(xml).map_err(|error| {
            tracing::warn!(reason = %error, "SAML XML signature rejected");
            invalid()
        })?;
        if verified.is_empty()
            || verified.iter().any(|signature| !signature.all_reference_digests_verified())
        {
            let reasons = verified
                .iter()
                .filter_map(|result| match result {
                    gamlastan::crypto::VerifyResult::Invalid { reason } => Some(reason.as_str()),
                    gamlastan::crypto::VerifyResult::Valid { .. } => None,
                })
                .collect::<Vec<_>>();
            tracing::warn!(reasons = ?reasons, "SAML signature or reference digest rejected");
            return Err(invalid());
        }
        let signed_ids = verified
            .iter()
            .flat_map(|signature| match signature {
                gamlastan::crypto::VerifyResult::Valid { references, .. } => references.as_slice(),
                gamlastan::crypto::VerifyResult::Invalid { .. } => &[],
            })
            .filter_map(|reference| reference.uri.strip_prefix('#'))
            .collect::<Vec<_>>();
        let response = parse_saml::<ResponseRef<'_>>(&document).map_err(|_| invalid())?.to_owned();
        if response.assertions.len() != 1 || !response.encrypted_assertions.is_empty() {
            tracing::warn!("SAML login requires one signed plaintext assertion; multiple or encrypted assertions are unsupported");
            return Err(invalid());
        }
        let policy = SecurityConfig { clock_skew_seconds: 60, ..SecurityConfig::default() };
        let result = process_response_with_verified_signatures(
            &response,
            &policy,
            self,
            &self.config.entity_id,
            &self.config.callback_url,
            Some(request_id),
            &self.idp_issuer,
            &signed_ids,
            Utc::now(),
        )
        .map_err(|error| {
            tracing::warn!(reason = %error, "SAML response profile rejected");
            invalid()
        })?;
        if result.name_id_format.as_deref() != Some(self.config.name_id_format.as_str())
            || result.session_not_on_or_after.is_some_and(|end| end <= Utc::now())
        {
            return Err(invalid());
        }
        let mut claims = BTreeMap::new();
        for (claim, name) in &self.config.attribute_mapping {
            let attributes = result
                .attributes
                .iter()
                .filter(|attribute| &attribute.name == name)
                .collect::<Vec<_>>();
            if attributes.len() > 1 {
                return Err(invalid());
            }
            if let Some(attribute) = attributes.first() {
                let values = attribute
                    .values
                    .iter()
                    .map(|value| value.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(invalid)?;
                if values.len() == 1 {
                    claims.insert(claim.clone(), json!(values[0]));
                } else if !values.is_empty() {
                    claims.insert(claim.clone(), json!(values));
                }
            }
        }
        let identity = ExternalIdentity {
            provider: self.id.clone(),
            issuer: self.idp_issuer.clone(),
            subject: result.name_id,
            claims,
        };
        identity.key().map_err(|_| invalid())?;
        let mut authentication = AuthenticationResult::new(
            identity,
            ["saml"],
            result.authn_context_class_ref,
            result.authn_instant,
        );
        authentication.valid_until = result.session_not_on_or_after;
        Ok(authentication)
    }

    fn validate_signature_profile(
        document: &gamlastan::xml::uppsala::Document<'_>,
    ) -> Result<(), ProviderError> {
        let root = document
            .document_element()
            .ok_or(ProviderError::InvalidCredentials("invalid SAML XML"))?;
        for node in std::iter::once(root).chain(document.descendants(root)) {
            let Some(element) = document.element(node) else {
                continue;
            };
            if element.name.namespace_uri.as_deref() != Some(DSIG) {
                continue;
            }
            let unsupported = match element.name.local_name.as_ref() {
                "Transform" => !matches!(
                    element.get_attribute("Algorithm"),
                    Some(C14N | "http://www.w3.org/2000/09/xmldsig#enveloped-signature")
                ),
                "SignatureValue" => {
                    let value = document
                        .text_content_deep(node)
                        .chars()
                        .filter(|value| !value.is_ascii_whitespace())
                        .collect::<String>();
                    STANDARD
                        .decode(value)
                        .map_or(true, |bytes| !(256..=1024).contains(&bytes.len()))
                }
                "CanonicalizationMethod" => element.get_attribute("Algorithm") != Some(C14N),
                "Reference" => element
                    .get_attribute("URI")
                    .is_none_or(|uri| !uri.starts_with('#') || uri.len() < 2),
                _ => false,
            };
            if unsupported {
                tracing::warn!(
                    event = "authguard.authn.saml.rejected",
                    "unsupported SAML signature transform, canonicalization or reference"
                );
                return Err(ProviderError::InvalidCredentials(
                    "unsupported SAML signature profile",
                ));
            }
        }
        Ok(())
    }
}

impl ReplayCache for Saml2Provider {
    fn check_and_insert(&self, id: &str, expiry: DateTime<Utc>) -> bool {
        let ttl = expiry.signed_duration_since(Utc::now()).num_seconds().saturating_add(60);
        if ttl <= 0 {
            return false;
        }
        let key = format!(
            "authn-saml-replay:{:x}",
            Sha256::digest(
                format!("{}\0{}\0{id}", self.idp_issuer, self.config.entity_id).as_bytes()
            )
        );
        // Verification runs only on Tokio's blocking pool; Redis TTL owns expiry cleanup.
        tokio::runtime::Handle::current()
            .block_on(self.cache.put_if_absent(
                &key,
                b"used",
                Duration::from_secs(ttl.unsigned_abs()),
            ))
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "SAML replay store is unavailable");
                false
            })
    }

    fn cleanup(&self) {}
}

#[cfg(test)]
#[path = "../../../tests/provider/saml2/saml2.rs"]
mod tests;
