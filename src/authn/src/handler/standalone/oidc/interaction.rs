//! One-time, browser-bound continuation through Hosted Login.

use authguard_common::cache::ICache;
use authguard_common::model::identity::cookie_value;
use authguard_common::utils::sha256_base64url_parts;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use serde::{de::DeserializeOwned, Serialize};

use crate::handler::{ApiError, LoginResponse};

use super::{challenge::ChallengeError, OidcIssuer};

pub(crate) struct BrowserInteraction {
    purpose: &'static str,
    endpoint: &'static str,
}

impl BrowserInteraction {
    pub(crate) fn valid_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }

    pub(in crate::handler::standalone) const fn new(
        purpose: &'static str,
        endpoint: &'static str,
    ) -> Self {
        Self { purpose, endpoint }
    }

    pub(in crate::handler::standalone) async fn start<T: Serialize>(
        &self,
        issuer: &OidcIssuer,
        cache: &dyn ICache,
        payload: &T,
    ) -> Result<Response, ApiError> {
        let id = OidcIssuer::random_id();
        let binding = OidcIssuer::random_id();
        let ttl = issuer.config.canonical.challenge_ttl;
        OidcIssuer::put_json(
            cache,
            self.purpose,
            &sha256_base64url_parts(&[&id, &binding]),
            payload,
            ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        let continuation = format!("{}?interaction_id={id}", self.endpoint);
        let mut login = url::Url::parse(&issuer.endpoint("/auth/login"))
            .map_err(|_| ApiError::internal("Hosted Login URL is invalid"))?;
        login.query_pairs_mut().append_pair("return_to", &continuation);
        let mut response = Redirect::to(login.as_str()).into_response();
        response.headers_mut().append(
            header::SET_COOKIE,
            LoginResponse::cookie(
                &Self::cookie_name(&issuer.http_params().interaction_cookie_prefix, &id),
                &binding,
                ttl.as_secs(),
            )?,
        );
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    pub(in crate::handler::standalone) async fn consume<T: DeserializeOwned>(
        &self,
        cache: &dyn ICache,
        headers: &HeaderMap,
        cookie_prefix: &str,
        id: &str,
    ) -> Result<(T, String), ChallengeError> {
        if !Self::valid_id(id) {
            return Err(ChallengeError::InvalidState);
        }
        let name = Self::cookie_name(cookie_prefix, id);
        let binding = cookie_value(headers, &name).ok_or(ChallengeError::InvalidState)?;
        let payload =
            OidcIssuer::consume_json(cache, self.purpose, &sha256_base64url_parts(&[id, binding]))
                .await?
                .ok_or(ChallengeError::InvalidState)?;
        Ok((payload, name))
    }

    pub(in crate::handler::standalone) fn clear(
        response: &mut Response,
        name: &str,
    ) -> Result<(), ApiError> {
        response.headers_mut().append(header::SET_COOKIE, LoginResponse::cookie(name, "", 0)?);
        Ok(())
    }

    fn cookie_name(prefix: &str, id: &str) -> String {
        format!("{prefix}{}", &sha256_base64url_parts(&[id])[..16])
    }
}
