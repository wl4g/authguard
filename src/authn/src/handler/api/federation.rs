//! Administration of persisted federation provider definitions.

use std::sync::Arc;

use authguard_common::{
    config::{valid_federation_id, AppConfig, ProviderProperties},
    storage::authn::federation::{
        FederationProvider, FederationRepository, FederationRepositoryError,
    },
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::{
    handler::{federation::ProviderRegistration, ApiError},
    provider::{oidc::OidcProvider, saml2::Saml2Provider},
};

#[derive(Deserialize)]
pub(crate) struct RegistrationRequest {
    id: Option<String>,
    tenant_id: String,
    protocol: String,
    enabled: bool,
    display_name: String,
    email_domain: String,
    #[serde(flatten)]
    settings: Map<String, Value>,
}

pub(crate) struct FederationHandler;

impl FederationHandler {
    pub(crate) async fn list(
        State(repository): State<Arc<dyn FederationRepository>>,
    ) -> Result<Json<Vec<Value>>, ApiError> {
        let providers = repository.list().await.map_err(|error| Self::repository_error(&error))?;
        Ok(Json(providers.into_iter().map(Self::summary).collect()))
    }

    pub(crate) async fn get(
        State(repository): State<Arc<dyn FederationRepository>>,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, ApiError> {
        Self::find(repository.as_ref(), &id).await.map(Self::summary).map(Json)
    }

    pub(crate) async fn create(
        State(repository): State<Arc<dyn FederationRepository>>,
        Json(mut request): Json<RegistrationRequest>,
    ) -> Result<(StatusCode, Json<Value>), ApiError> {
        let id =
            request.id.take().ok_or_else(|| ApiError::bad_request("provider id is required"))?;
        let registration = Self::prepare(id, request, None).await?;
        let saved = repository
            .create(&registration)
            .await
            .map_err(|error| Self::repository_error(&error))?;
        tracing::info!(provider = %saved.id, "authguard.audit.federation_provider_created");
        Ok((StatusCode::CREATED, Json(Self::summary(saved))))
    }

    pub(crate) async fn update(
        State(repository): State<Arc<dyn FederationRepository>>,
        Path(id): Path<String>,
        Json(request): Json<RegistrationRequest>,
    ) -> Result<Json<Value>, ApiError> {
        if request.id.as_ref().is_some_and(|body_id| body_id != &id) {
            return Err(ApiError::bad_request("provider id must match the route"));
        }
        let current = Self::find(repository.as_ref(), &id).await?;
        let prepared = Self::prepare(id, request, Some(&current)).await?;
        let saved = repository
            .update(&prepared, current.updated_at)
            .await
            .map_err(|error| Self::repository_error(&error))?;
        tracing::info!(provider = %saved.id, "authguard.audit.federation_provider_updated");
        Ok(Json(Self::summary(saved)))
    }

    pub(crate) async fn delete(
        State(repository): State<Arc<dyn FederationRepository>>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        if !repository.delete(&id).await.map_err(|error| Self::repository_error(&error))? {
            return Err(ApiError::not_found("federation provider is not registered"));
        }
        tracing::info!(provider = %id, "authguard.audit.federation_provider_deleted");
        Ok(StatusCode::NO_CONTENT)
    }

    pub(crate) async fn refresh(
        State(repository): State<Arc<dyn FederationRepository>>,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, ApiError> {
        let mut registration = Self::find(repository.as_ref(), &id).await?;
        let previous = registration.updated_at;
        let settings = ProviderRegistration::decode_provider(
            &registration.protocol,
            registration.config_json.clone(),
        )
        .map_err(|_| ApiError::bad_request("stored federation configuration is invalid"))?;
        registration.config_json = Self::resolve(&id, settings, true).await?;
        registration.updated_at = Utc::now();
        let saved = repository
            .update(&registration, previous)
            .await
            .map_err(|error| Self::repository_error(&error))?;
        tracing::info!(provider = %saved.id, "authguard.audit.federation_provider_refreshed");
        Ok(Json(Self::summary(saved)))
    }

    async fn find(
        repository: &dyn FederationRepository,
        id: &str,
    ) -> Result<FederationProvider, ApiError> {
        repository
            .find(id)
            .await
            .map_err(|error| Self::repository_error(&error))?
            .ok_or_else(|| ApiError::not_found("federation provider is not registered"))
    }

    async fn prepare(
        id: String,
        mut request: RegistrationRequest,
        current: Option<&FederationProvider>,
    ) -> Result<FederationProvider, ApiError> {
        let config = AppConfig::get();
        if !valid_federation_id(&id) || config.get_authn().federation.static_id(&id) {
            return Err(ApiError::bad_request("invalid or reserved federation provider id"));
        }
        if request.tenant_id.trim().is_empty() || request.display_name.trim().is_empty() {
            return Err(ApiError::bad_request("tenant_id and display_name are required"));
        }
        let email_domain = ProviderRegistration::normalize_email_domain(&request.email_domain)
            .ok_or_else(|| ApiError::bad_request("invalid business email domain"))?;
        if current.is_some_and(|current| current.protocol != request.protocol) {
            return Err(ApiError::bad_request(
                "the protocol of a registered provider is immutable",
            ));
        }
        let callback_path = format!("/auth/federation/{}/{id}/callback", request.protocol);
        let default_callback = format!(
            "{}{}",
            config.get_authn().canonical.token.issuer.trim_end_matches('/'),
            callback_path
        );
        let callback =
            request.settings.entry("callback_url").or_insert(Value::String(default_callback));
        if !callback.as_str().is_some_and(|value| {
            ProviderRegistration::valid_https_url(value)
                && reqwest::Url::parse(value)
                    .is_ok_and(|url| url.path() == callback_path && url.query().is_none())
        }) {
            return Err(ApiError::bad_request("the provider requires its own HTTPS callback URL"));
        }
        if request.protocol == "saml2" {
            if let Some(xml) = request.settings.remove("idp_metadata_xml") {
                let xml = xml
                    .as_str()
                    .ok_or_else(|| ApiError::bad_request("idp_metadata_xml must be XML text"))?;
                request
                    .settings
                    .insert("metadata_base64".into(), Value::String(STANDARD.encode(xml)));
            }
        }
        if request.protocol == "oauth2" {
            for (field, section) in [("authorize_url", "authorization"), ("token_url", "token")] {
                if let Some(url) = request.settings.remove(field) {
                    let target = request.settings.entry(section).or_insert_with(|| json!({}));
                    let target = target.as_object_mut().ok_or_else(|| {
                        ApiError::bad_request("invalid OAuth2 endpoint configuration")
                    })?;
                    if target.insert("endpoint".into(), url).is_some() {
                        return Err(ApiError::bad_request("configure each OAuth2 endpoint once"));
                    }
                }
            }
        }

        let mut settings = ProviderRegistration::decode_provider(
            &request.protocol,
            Value::Object(request.settings),
        )
        .map_err(|_| {
            ApiError::bad_request("configuration does not match the federation protocol schema")
        })?;
        if let (ProviderProperties::Oidc(settings), Some(current)) = (&mut settings, current) {
            let ProviderProperties::Oidc(saved) =
                ProviderRegistration::decode_provider("oidc", current.config_json.clone())
                    .map_err(|_| ApiError::bad_request("stored OIDC metadata is invalid"))?
            else {
                unreachable!("OIDC decoder returned a different protocol");
            };
            if settings.issuer != saved.issuer {
                return Err(ApiError::bad_request(
                    "register a new provider to change the OIDC issuer",
                ));
            }
            settings.authorization_endpoint = saved.authorization_endpoint;
            settings.token_endpoint = saved.token_endpoint;
            settings.jwks_uri = saved.jwks_uri;
            settings.userinfo_endpoint = saved.userinfo_endpoint;
            settings.id_token_signing_alg_values_supported =
                saved.id_token_signing_alg_values_supported;
        }
        let config_json =
            Self::resolve(&id, settings, current.is_none() || request.protocol != "oidc").await?;
        let now = Utc::now();
        Ok(FederationProvider {
            id,
            tenant_id: request.tenant_id.trim().to_string(),
            protocol: request.protocol,
            enabled: request.enabled,
            email_domain,
            display_name: request.display_name,
            config_json,
            created_at: current.map_or(now, |value| value.created_at),
            updated_at: now,
        })
    }

    async fn resolve(
        id: &str,
        mut settings: ProviderProperties,
        refresh: bool,
    ) -> Result<Value, ApiError> {
        match &mut settings {
            ProviderProperties::Oidc(config) if refresh => {
                OidcProvider::refresh_metadata(config).await.map_err(|error| {
                    if error.to_string().contains("issuer does not match") {
                        ApiError::bad_request(
                            "OIDC discovery issuer does not match the registered issuer",
                        )
                    } else {
                        ApiError::bad_request("could not resolve valid OIDC discovery endpoints")
                    }
                })?;
            }
            ProviderProperties::Saml2(config) => {
                if config.allow_insecure_http {
                    return Err(ApiError::bad_request("SAML IdP endpoints require HTTPS"));
                }
                if !config.metadata_url.is_empty() || !config.metadata_base64.is_empty() {
                    Saml2Provider::refresh_metadata(config).await.map_err(|_| {
                        ApiError::bad_request("could not resolve valid SAML IdP metadata")
                    })?;
                }
                Saml2Provider::validate_registration(config).map_err(|_| {
                    ApiError::bad_request("invalid SAML endpoints or signing credentials")
                })?;
                return Self::encode(config);
            }
            _ => {}
        }
        ProviderRegistration::new(id, settings.clone())
            .map_err(|_| ApiError::bad_request("invalid federation endpoints or secret_ref"))?;
        match settings {
            ProviderProperties::Oidc(provider) => Self::encode(provider),
            ProviderProperties::OAuth2(provider) => Self::encode(provider),
            _ => unreachable!("protocol-specific configuration was validated"),
        }
    }

    fn encode(config: impl serde::Serialize) -> Result<Value, ApiError> {
        let mut value = serde_json::to_value(config)
            .map_err(|_| ApiError::internal("cannot encode federation configuration"))?;
        if let Some(settings) = value.as_object_mut() {
            for field in ["id", "display_name", "enabled"] {
                settings.remove(field);
            }
        }
        Ok(value)
    }

    fn summary(provider: FederationProvider) -> Value {
        let issuer = match provider.protocol.as_str() {
            "oidc" => provider.config_json.get("issuer").cloned(),
            "saml2" => provider.config_json.get("idp_issuer").cloned(),
            _ => None,
        };
        let mut summary = serde_json::to_value(provider).expect("stored provider is serializable");
        if let Some(issuer) = issuer {
            summary["issuer"] = issuer;
        }
        summary
    }

    fn repository_error(error: &FederationRepositoryError) -> ApiError {
        match error {
            FederationRepositoryError::Conflict => ApiError::conflict(
                "the provider id, email domain, or enabled tenant SSO registration conflicts",
            ),
            FederationRepositoryError::Stale => {
                ApiError::conflict("the provider changed during the operation")
            }
            FederationRepositoryError::Backend(_) => {
                ApiError::unavailable("federation storage is unavailable")
            }
        }
    }
}
