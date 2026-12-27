use anyhow::Context as _;
use authguard_common::config::Saml2ServerSigningProperties;
use authguard_common::utils::key_material::material_bytes;
use axum::http::{header, HeaderValue};
use axum::response::{Html, IntoResponse, Response};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use gamlastan::bindings::{post::post_encode, RelayState};
use gamlastan::core::assertion::name_id::NameId;
use gamlastan::core::constants::{
    BINDING_HTTP_REDIRECT, NAMEID_UNSPECIFIED, PROTOCOL_SAML2, STATUS_RESPONDER,
};
use gamlastan::core::protocol::status::Status;
use gamlastan::crypto::{build_x509_key_info, KeyUsage, KeysManager, SamlSigner};
use gamlastan::metadata::types::{entity_descriptor::EntityRoles, idp::IdpSsoDescriptor};
use gamlastan::metadata::{
    Endpoint, EntityDescriptor, KeyDescriptor, RoleDescriptorBase, SsoDescriptorBase,
};
use gamlastan::profiles::sso::idp::{
    create_error_response, create_signed_response, sign_response_xml,
};
use gamlastan::profiles::sso::web_browser::{ResponseOptions, ResponseTimes};
use gamlastan::xml::SamlSerialize;

use super::request::SamlRequest;
use crate::handler::{standalone::oidc::TokenSession, ApiError};

pub(super) struct SamlIssuer {
    entity_id: String,
    signer: SamlSigner,
    certificate: String,
}

impl SamlIssuer {
    pub(super) fn new(
        entity_id: &str,
        properties: &Saml2ServerSigningProperties,
    ) -> anyhow::Result<Self> {
        use gamlastan::crypto::keys::loader::{load_pem_auto, load_x509_cert_pem};

        let private_key = material_bytes(&properties.private_key_base64)?
            .context("SAML IdP private key is required")?;
        let certificate = material_bytes(&properties.certificate_base64)?
            .context("SAML IdP certificate is required")?;
        let mut signing_key = load_pem_auto(&private_key, None)?;
        let public_key = load_x509_cert_pem(&certificate)?;
        let spki = public_key.data.to_spki_der().context("invalid SAML IdP public key")?;
        anyhow::ensure!(
            signing_key.algorithm_name() == "RSA"
                && signing_key.data.has_private_key()
                && signing_key.data.to_spki_der().as_ref() == Some(&spki),
            "SAML IdP signing requires a matching RSA private key and certificate"
        );
        let certificate = STANDARD
            .encode(public_key.x509_chain.first().context("missing SAML IdP signing certificate")?);
        signing_key.usage = KeyUsage::Sign;
        let mut keys = KeysManager::new();
        keys.add_key(signing_key);
        Ok(Self { entity_id: entity_id.into(), signer: SamlSigner::new(keys), certificate })
    }

    pub(super) fn metadata(&self, endpoint: &str) -> anyhow::Result<String> {
        let mut base = RoleDescriptorBase::new(vec![PROTOCOL_SAML2.into()]);
        base.key_descriptors
            .push(KeyDescriptor::signing(build_x509_key_info(&[&self.certificate])));
        let descriptor = IdpSsoDescriptor {
            sso_base: SsoDescriptorBase {
                base,
                artifact_resolution_services: vec![],
                single_logout_services: vec![],
                manage_name_id_services: vec![],
                name_id_formats: vec![NAMEID_UNSPECIFIED.into()],
            },
            // AuthnRequest signing is enforced independently for each SP.
            want_authn_requests_signed: None,
            single_sign_on_services: vec![Endpoint::new(BINDING_HTTP_REDIRECT, endpoint)],
            name_id_mapping_services: vec![],
            assertion_id_request_services: vec![],
            attribute_profiles: vec![],
            attributes: vec![],
        };
        let entity = EntityDescriptor {
            entity_id: self.entity_id.clone(),
            id: None,
            valid_until: None,
            cache_duration: None,
            has_signature: false,
            extensions: None,
            roles: EntityRoles::Roles {
                idp_sso: vec![descriptor],
                sp_sso: vec![],
                authn_authority: vec![],
                attr_authority: vec![],
                pdp: vec![],
            },
            organization: None,
            contact_persons: vec![],
            additional_metadata_locations: vec![],
        };
        Ok(entity.to_xml_string()?)
    }

    pub(super) fn issue(
        &self,
        request: &SamlRequest,
        session: TokenSession,
        ttl: u64,
        context: &str,
    ) -> Result<Response, ApiError> {
        let now = Utc::now();
        let timestamp = |seconds| {
            i64::try_from(seconds)
                .ok()
                .and_then(|seconds| DateTime::from_timestamp_secs(seconds))
                .ok_or_else(|| ApiError::unauthorized("invalid SAML browser session"))
        };
        let expires = timestamp(session.expires_at)?;
        let remaining = (expires - now).to_std().unwrap_or_default().as_secs();
        if remaining == 0 {
            return Err(ApiError::unauthorized("expired SAML browser session"));
        }
        let name_id = NameId {
            value: session.principal.principal_id,
            format: Some(NAMEID_UNSPECIFIED.into()),
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };
        let xml = create_signed_response(
            &ResponseOptions {
                idp_entity_id: self.entity_id.clone(),
                in_response_to: Some(request.id.clone()),
                sp_entity_id: request.issuer.clone(),
                acs_url: request.acs.clone(),
                assertion_lifetime_seconds: ttl.min(remaining),
                session_index: None,
                session_not_on_or_after: Some(expires),
                authn_context_class_ref: Some(context.into()),
                client_address: None,
                attributes: vec![],
                authenticating_authorities: vec![],
            },
            &name_id,
            ResponseTimes { issue_instant: now, authn_instant: timestamp(session.auth_time)? },
            &self.signer,
            &self.certificate,
            true,
            true,
        )
        .map_err(Self::signing_error)?;
        Ok(Self::post(request, &xml))
    }

    pub(super) fn deny(&self, request: &SamlRequest, code: &str) -> Result<Response, ApiError> {
        let response = create_error_response(
            &self.entity_id,
            Some(&request.id),
            &request.acs,
            Status::with_sub_status(STATUS_RESPONDER, code, None),
            Utc::now(),
        );
        let xml = response.to_xml_string().map_err(Self::signing_error)?;
        let xml = sign_response_xml(
            &xml,
            &self.signer,
            &self.certificate,
            &response.base.id,
            None,
            false,
            true,
        )
        .map_err(Self::signing_error)?;
        Ok(Self::post(request, &xml))
    }

    fn post(request: &SamlRequest, xml: &str) -> Response {
        let relay = request.relay_state.as_deref().map(RelayState::echo);
        let mut response =
            Html(post_encode(xml.as_bytes(), false, &request.acs, relay.as_ref())).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        response
    }

    fn signing_error(error: impl std::fmt::Display) -> ApiError {
        tracing::error!(%error, "SAML response signing failed");
        ApiError::internal("SAML response could not be signed")
    }
}
