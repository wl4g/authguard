//! RFC 7644 pull discovery alongside the independent SCIM provisioning handler.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::{Client, Url};
use serde_json::Value;

use crate::config::ScimPrincipalDiscoveryProperties;
use crate::principal::{
    validate_search_query, BearerTokenProvider, ExternalPrincipalRef, IPrincipalDiscovery,
    PrincipalDiscoveryError, PrincipalKind, PrincipalProjection, PrincipalSearchPage,
    PrincipalSearchQuery,
};
use authguard_common::principal::auth::bearer_provider;
use authguard_common::principal::http::{discovery_client, response_json};

pub struct ScimSearchDiscovery {
    config: ScimPrincipalDiscoveryProperties,
    endpoint: Url,
    client: Client,
    bearer: Arc<dyn BearerTokenProvider>,
}

impl ScimSearchDiscovery {
    /// Opens an outbound SCIM discovery source with a reusable bearer provider.
    ///
    /// # Errors
    /// Rejects unsafe endpoints, TLS material or empty source identifiers.
    pub fn with_bearer_provider(
        config: &ScimPrincipalDiscoveryProperties,
        bearer: Arc<dyn BearerTokenProvider>,
    ) -> Result<Self, PrincipalDiscoveryError> {
        let (endpoint, client) = Self::transport(config)?;
        Ok(Self { config: config.clone(), endpoint, client, bearer })
    }

    /// Opens a configured API-key or private-key OIDC discovery identity.
    ///
    /// # Errors
    /// Rejects invalid endpoint, trust or service-account credentials.
    pub fn new(config: &ScimPrincipalDiscoveryProperties) -> Result<Self, PrincipalDiscoveryError> {
        let (endpoint, client) = Self::transport(config)?;
        let bearer =
            bearer_provider("scim", &config.auth, client.clone(), "", config.allow_insecure_http)?;
        Ok(Self { config: config.clone(), endpoint, client, bearer })
    }

    fn transport(
        config: &ScimPrincipalDiscoveryProperties,
    ) -> Result<(Url, Client), PrincipalDiscoveryError> {
        let endpoint =
            Url::parse(&config.endpoint).map_err(|_| invalid("invalid SCIM endpoint"))?;
        if endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !(endpoint.scheme() == "https"
                || (config.allow_insecure_http && endpoint.scheme() == "http"))
        {
            return Err(invalid(
                "SCIM endpoint must use HTTPS without URL credentials, query or fragment",
            ));
        }
        if config.response_max_bytes == 0
            || config.connect_timeout.is_zero()
            || config.request_timeout.is_zero()
            || !(1..=PrincipalSearchQuery::MAX_PAGE_SIZE).contains(&config.max_page_size)
        {
            return Err(invalid("SCIM source, timeouts and response bounds must be configured"));
        }
        Ok((
            endpoint,
            discovery_client(config.tls.as_ref(), config.connect_timeout, config.request_timeout)?,
        ))
    }

    fn invalid_response(message: &str) -> PrincipalDiscoveryError {
        PrincipalDiscoveryError::InvalidResponse {
            provider_id: "scim".into(),
            message: message.into(),
        }
    }

    async fn page(
        &self,
        kind: PrincipalKind,
        filter: String,
        offset: u32,
        limit: u32,
    ) -> Result<Value, PrincipalDiscoveryError> {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .map_err(|()| invalid("SCIM endpoint is not hierarchical"))?
            .pop_if_empty()
            .push(if kind == PrincipalKind::Group { "Groups" } else { "Users" });
        url.query_pairs_mut()
            .append_pair("filter", &filter)
            .append_pair("startIndex", &(offset + 1).to_string())
            .append_pair("count", &limit.to_string());
        let token = self.bearer.bearer_token().await?;
        let response = self.client.get(url).bearer_auth(&token).send().await.map_err(|_| {
            PrincipalDiscoveryError::Transport {
                provider_id: "scim".into(),
                operation: "search",
                reason: "SCIM transport failed",
            }
        })?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            self.bearer.invalidate_bearer_token(&token).await;
        }
        if !response.status().is_success() {
            return Err(PrincipalDiscoveryError::HttpStatus {
                provider_id: "scim".into(),
                operation: "search",
                status: response.status().as_u16(),
            });
        }
        response_json("scim", response, self.config.response_max_bytes).await
    }

    fn projection(
        &self,
        resource: &Value,
        kind: PrincipalKind,
    ) -> Result<PrincipalProjection, PrincipalDiscoveryError> {
        let id = resource
            .get("id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && value.trim() == *value)
            .ok_or_else(|| Self::invalid_response("SCIM resource requires a stable id"))?;
        let name = resource
            .get("displayName")
            .or_else(|| resource.get("userName"))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Self::invalid_response("SCIM resource requires a name"))?;
        let attributes = resource
            .as_object()
            .ok_or_else(|| Self::invalid_response("SCIM resource must be an object"))?
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Ok(PrincipalProjection {
            reference: ExternalPrincipalRef {
                provider_id: "scim".into(),
                issuer: self.config.issuer(),
                external_id: if kind == PrincipalKind::Group {
                    format!("group:{id}")
                } else {
                    id.into()
                },
            },
            kind,
            display_name: name.into(),
            username: resource.get("userName").and_then(Value::as_str).map(str::to_owned),
            email: resource
                .get("emails")
                .and_then(Value::as_array)
                .and_then(|values| {
                    values
                        .iter()
                        .find(|item| item.get("primary").and_then(Value::as_bool) == Some(true))
                        .or_else(|| values.first())
                })
                .and_then(|email| email.get("value"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            enabled: resource.get("active").and_then(Value::as_bool).unwrap_or(true),
            attributes,
        })
    }
}

#[async_trait]
impl IPrincipalDiscovery<PrincipalSearchQuery> for ScimSearchDiscovery {
    type Output = PrincipalSearchPage;

    fn provider(&self) -> &'static str {
        "FED_SCIM"
    }
    fn provider_id(&self) -> &'static str {
        "scim"
    }

    async fn discover(
        &self,
        query: PrincipalSearchQuery,
    ) -> Result<Self::Output, PrincipalDiscoveryError> {
        validate_search_query(&query)?;
        let mut result = PrincipalSearchPage::default();
        for (kind, stream, attribute) in [
            (PrincipalKind::User, "users", "userName"),
            (PrincipalKind::Group, "groups", "displayName"),
        ] {
            if !query.supports_kind(kind) {
                continue;
            }
            let offset = query.offset_cursor("scim", stream)?;
            let limit = query.per_provider_limit.min(self.config.max_page_size);
            let filter = format!(
                "{attribute} co {}",
                serde_json::to_string(query.text.trim())
                    .map_err(|_| invalid("cannot encode SCIM filter"))?
            );
            let response = self.page(kind, filter, offset, limit).await?;
            let items = response
                .get("Resources")
                .and_then(Value::as_array)
                .ok_or_else(|| Self::invalid_response("SCIM response requires Resources"))?;
            if items.len() > limit as usize {
                return Err(Self::invalid_response(
                    "SCIM response exceeds the requested page size",
                ));
            }
            for item in items {
                result.principals.push(self.projection(item, kind)?);
            }
            let total = response
                .get("totalResults")
                .and_then(Value::as_u64)
                .ok_or_else(|| Self::invalid_response("SCIM response requires totalResults"))?;
            if u64::from(offset) + (items.len() as u64) < total {
                result.next_cursors.insert(
                    PrincipalSearchQuery::cursor_key("scim", stream),
                    (offset + limit).to_string(),
                );
            }
        }
        Ok(result)
    }

    async fn resolve_principal(
        &self,
        reference: &ExternalPrincipalRef,
    ) -> Result<Option<PrincipalProjection>, PrincipalDiscoveryError> {
        if reference.provider_id != "scim" || reference.issuer != self.config.issuer() {
            return Err(PrincipalDiscoveryError::UnknownProvider(reference.provider_id.clone()));
        }
        let (kind, id) = reference
            .external_id
            .strip_prefix("group:")
            .map_or((PrincipalKind::User, reference.external_id.as_str()), |id| {
                (PrincipalKind::Group, id)
            });
        if id.is_empty() {
            return Err(invalid("SCIM reference requires an external id"));
        }
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .map_err(|()| invalid("SCIM endpoint is not hierarchical"))?
            .pop_if_empty()
            .push(if kind == PrincipalKind::Group { "Groups" } else { "Users" })
            .push(id);
        let token = self.bearer.bearer_token().await?;
        let response = self.client.get(url).bearer_auth(&token).send().await.map_err(|_| {
            PrincipalDiscoveryError::Transport {
                provider_id: "scim".into(),
                operation: "resolve",
                reason: "SCIM transport failed",
            }
        })?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            self.bearer.invalidate_bearer_token(&token).await;
        }
        if !response.status().is_success() {
            return Err(PrincipalDiscoveryError::HttpStatus {
                provider_id: "scim".into(),
                operation: "resolve",
                status: response.status().as_u16(),
            });
        }
        let resource = response_json("scim", response, self.config.response_max_bytes).await?;
        let projection = self.projection(&resource, kind)?;
        if projection.reference != *reference {
            return Err(Self::invalid_response("SCIM resource does not match the requested id"));
        }
        Ok(Some(projection))
    }
}

fn invalid(message: &str) -> PrincipalDiscoveryError {
    PrincipalDiscoveryError::InvalidConfiguration(message.into())
}
