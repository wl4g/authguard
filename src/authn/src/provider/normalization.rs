use crate::config::{IdentityMappingProperties, OAuthProviderProperties};
use crate::model::ExternalIdentity;
use crate::provider::ProviderError;
use reqwest::Url;
use serde_json::Value;
use std::collections::BTreeMap;

pub(in crate::provider) struct IdentityNormalizer;

impl IdentityNormalizer {
    pub(super) fn validate_provider(
        provider_id: &str,
        config: &OAuthProviderProperties,
    ) -> Result<(), ProviderError> {
        IdentityNormalizer::require_canonical("provider id", provider_id)?;
        IdentityNormalizer::parse_http_url(
            "authorization endpoint",
            &config.authorization.endpoint,
        )?;
        IdentityNormalizer::parse_http_url("token endpoint", &config.token.endpoint)?;
        if let Some(endpoint) = &config.identity.endpoint {
            IdentityNormalizer::parse_http_url("identity endpoint", endpoint)?;
        }
        IdentityNormalizer::validate_json_path(&config.token.access_token)?;
        IdentityNormalizer::validate_json_path(&config.identity.subject)?;
        for path in config
            .identity
            .fallback_subject
            .iter()
            .chain(config.identity.username.iter())
            .chain(config.identity.email.iter())
            .chain(config.identity.trusted_claims.values())
        {
            IdentityNormalizer::validate_json_path(path)?;
        }
        Ok(())
    }

    pub(super) fn normalize_oauth_identity(
        provider: &str,
        mapping: &IdentityMappingProperties,
        token: &Value,
        profile: Option<&Value>,
    ) -> Result<ExternalIdentity, ProviderError> {
        let source = format!("oauth2:{provider}");
        Self::normalize_identity(
            &source,
            &format!("authguard:authn:{source}"),
            mapping,
            token,
            profile,
        )
    }

    pub(in crate::provider) fn normalize_identity(
        provider: &str,
        issuer: &str,
        mapping: &IdentityMappingProperties,
        token_response: &Value,
        identity_response: Option<&Value>,
    ) -> Result<ExternalIdentity, ProviderError> {
        let source = identity_response.unwrap_or(token_response);
        let subject = IdentityNormalizer::string_at(source, &mapping.subject)
            .or_else(|| {
                mapping
                    .fallback_subject
                    .as_deref()
                    .and_then(|path| IdentityNormalizer::string_at(source, path))
            })
            .ok_or(ProviderError::MissingSubject)?;
        IdentityNormalizer::require_canonical("subject", &subject)?;

        let mut claims = BTreeMap::new();
        for (name, path) in &mapping.trusted_claims {
            IdentityNormalizer::insert_claim(&mut claims, name, source, path);
        }
        if let Some(path) = mapping.username.as_deref() {
            IdentityNormalizer::insert_claim(&mut claims, "username", source, path);
        }
        if let Some(path) = mapping.email.as_deref() {
            // Correlation is opt-in and runs only after the provider proof is verified.
            IdentityNormalizer::insert_claim(&mut claims, "email", source, path);
            if let Some(Value::Bool(verified)) =
                source.get("email_verified").or_else(|| source.get("verified_email"))
            {
                claims.insert("email_verified".into(), Value::Bool(*verified));
            }
        }
        Ok(ExternalIdentity {
            provider: provider.to_string(),
            issuer: issuer.to_string(),
            subject,
            claims,
        })
    }

    pub(super) fn string_at(value: &Value, path: &str) -> Option<String> {
        match IdentityNormalizer::value_at(value, path)? {
            Value::String(value) => Some(value.clone()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        }
    }

    fn insert_claim(claims: &mut BTreeMap<String, Value>, name: &str, source: &Value, path: &str) {
        if let Some(value) =
            IdentityNormalizer::value_at(source, path).filter(|value| !value.is_null())
        {
            claims.insert(name.to_string(), value.clone());
        }
    }

    fn parse_http_url(name: &'static str, input: &str) -> Result<(), ProviderError> {
        let url = Url::parse(input).map_err(|_| ProviderError::InvalidConfiguration(name))?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
            return Err(ProviderError::InvalidConfiguration(name));
        }
        Ok(())
    }

    fn require_canonical(name: &'static str, input: &str) -> Result<(), ProviderError> {
        if input.is_empty() || input.trim() != input || input.len() > 512 {
            return Err(ProviderError::InvalidConfiguration(name));
        }
        Ok(())
    }

    fn validate_json_path(path: &str) -> Result<(), ProviderError> {
        if path == "$"
            || path.strip_prefix("$.").is_some_and(|tail| {
                !tail.is_empty() && tail.split('.').all(IdentityNormalizer::valid_path_segment)
            })
        {
            return Ok(());
        }
        Err(ProviderError::InvalidConfiguration(
            "identity mappings support only simple JSON paths like $.data.user.id",
        ))
    }

    fn valid_path_segment(segment: &str) -> bool {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    }

    fn value_at<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
        if path == "$" {
            return Some(value);
        }
        path.strip_prefix("$.")?
            .split('.')
            .try_fold(value, |current, key| current.as_object()?.get(key))
    }
}

#[cfg(test)]
#[path = "../../tests/provider/normalization.rs"]
mod tests;
