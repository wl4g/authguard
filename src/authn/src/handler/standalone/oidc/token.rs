use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Form, State};
use axum::response::Response;
use axum::Json;
use serde_json::json;

use super::*;
use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::standalone::oidc::TokenProfile;

use crate::handler::standalone::oidc::TokenRequest;

impl OidcStandaloneHandler {
    pub(crate) async fn token(
        State(server): State<Arc<OidcStandaloneHandler>>,
        headers: HeaderMap,
        form: Result<Form<TokenRequest>, axum::extract::rejection::FormRejection>,
    ) -> Result<Response, OidcError> {
        let started = std::time::Instant::now();
        let result = if let Ok(_permit) = server.capacity.try_acquire() {
            OidcStandaloneHandler::issue(&server, headers, form).await
        } else {
            Err(OidcError::unavailable())
        };
        server.metrics.record_flow(
            "authguard",
            "token",
            if result.is_ok() { "success" } else { "invalid_request" },
            started.elapsed().as_secs_f64(),
        );
        tracing::debug!(
            event = "authguard.authn.token.completed",
            outcome = if result.is_ok() { "success" } else { "failure" },
            "OIDC token request completed"
        );
        result
    }

    async fn issue(
        server: &OidcStandaloneHandler,
        headers: HeaderMap,
        form: Result<Form<TokenRequest>, axum::extract::rejection::FormRejection>,
    ) -> Result<Response, OidcError> {
        let Form(request) =
            form.map_err(|_| OidcError::request("A valid form-encoded token request is required"))?;
        if request.grant.is_empty() {
            return Err(OidcError::request("grant_type is required"));
        }
        if !request.unsupported.is_empty() {
            tracing::warn!(event = "authguard.authn.oidc.rejected", parameters = ?request.unsupported.keys().collect::<Vec<_>>(), "unsupported OIDC token parameters");
            return Err(OidcError::request("Unsupported token request parameter"));
        }
        if request
            .assertion_type
            .as_deref()
            .is_some_and(|value| value != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        {
            return Err(OidcError {
                description: "Unsupported client_assertion_type",
                ..OidcError::client()
            });
        }
        if request.unsupported_secret.is_some() {
            return Err(OidcError::request("Use only the registered client authentication method"));
        }
        let (client_id, client) = server
            .oidc
            .authenticate_client(server.cache.as_ref(), &headers, &request)
            .await
            .map_err(OidcError::client_authentication)?;
        let now = authguard_common::epoch_seconds();
        let (session, scope, nonce) = match request.grant.as_str() {
            "client_credentials" => {
                OidcStandaloneHandler::workload_grant(server, client, &request, now).await?
            }
            "authorization_code" => {
                OidcStandaloneHandler::code_grant(server, client_id, client, &request, &headers)
                    .await?
            }
            _ => {
                return Err(OidcError::code(
                    "unsupported_grant_type",
                    "Only authorization_code and client_credentials are supported",
                ))
            }
        };
        let remaining = session.expires_at.saturating_sub(now);
        let ttl = client
            .token_ttl
            .min(server.oidc.config.canonical.token.ttl)
            .min(Duration::from_secs(remaining));
        if ttl.as_secs() == 0 {
            return Err(OidcError::grant());
        }
        let audience = if client.audience.is_empty() {
            &server.oidc.config.canonical.token.audience
        } else {
            &client.audience
        };
        let tokens = &server.oidc;
        let deadline = now.saturating_add(ttl.as_secs());
        let access_token = tokens
            .issue_profile(
                &session.principal,
                session.auth_time,
                &TokenProfile {
                    client_id,
                    audience,
                    ttl,
                    scope: &scope,
                    token_use: "access",
                    not_after: Some(deadline),
                },
            )
            .map_err(|_| OidcError::unavailable())?;
        let mut body = json!({"access_token":access_token,"token_type":"Bearer","expires_in":ttl.as_secs(),"scope":scope});
        if session.principal.kind == PrincipalKind::User
            && scope.split_ascii_whitespace().any(|scope| scope == "openid")
        {
            body["id_token"] = json!(tokens
                .id_token(&session, client_id, nonce.as_deref(), deadline)
                .map_err(|_| OidcError::unavailable())?);
        }
        let expires_in = deadline.saturating_sub(authguard_common::epoch_seconds());
        if expires_in == 0 {
            return Err(OidcError::grant());
        }
        body["expires_in"] = json!(expires_in);
        let cookie = (client.browser_session && session.principal.kind == PrincipalKind::User)
            .then_some((access_token.as_str(), expires_in));
        OidcStandaloneHandler::token_response(body, cookie)
    }

    fn token_response(
        body: serde_json::Value,
        cookie: Option<(&str, u64)>,
    ) -> Result<Response, OidcError> {
        let mut response = Json(body).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        if let Some((access_token, expires_in)) = cookie {
            response.headers_mut().append(
                header::SET_COOKIE,
                crate::handler::LoginResponse::cookie(
                    crate::handler::TOKEN_COOKIE,
                    access_token,
                    expires_in,
                )
                .map_err(|_| OidcError::unavailable())?,
            );
        }
        Ok(response)
    }

    async fn workload_grant(
        server: &OidcStandaloneHandler,
        client: &OidcClientProperties,
        request: &TokenRequest,
        now: u64,
    ) -> Result<TokenGrant, OidcError> {
        if !client.grants.contains(&OidcGrantType::ClientCredentials)
            || client.auth_method != OidcClientAuthMethod::PrivateKeyJwt
        {
            return Err(OidcError::code(
                "unauthorized_client",
                "Client is not registered for this grant",
            ));
        }
        if request.code.is_some() || request.redirect_uri.is_some() || request.verifier.is_some() {
            return Err(OidcError::request("Parameter is not supported for client_credentials"));
        }
        let scope = OidcIssuer::scopes(client, request.scope.as_deref()).ok_or_else(|| {
            OidcError::code("invalid_scope", "The requested scope is not registered")
        })?;
        let principal = server
            .identities
            .find_principal(&client.principal_id)
            .await
            .map_err(|_| OidcError::unavailable())?
            .ok_or_else(OidcError::grant)?;
        if principal.kind != PrincipalKind::Workload || principal.status != PrincipalStatus::Active
        {
            return Err(OidcError::grant());
        }
        let context = AuthenticatedPrincipalContext {
            principal_id: principal.id,
            kind: PrincipalKind::Workload,
            stable_group_ids: Vec::new(),
            trusted_claims: client.claims.clone().into_iter().collect::<HashMap<_, _>>(),
            acr: None,
            amr: vec!["private_key_jwt".to_string()],
            audiences: Vec::new(),
            partitions: Vec::new(),
            tenants: Vec::new(),
            regions: Vec::new(),
            scopes: Vec::new(),
        };
        let expiry = now.saturating_add(client.token_ttl.as_secs());
        Ok((
            TokenSession {
                federated: false,
                principal: context,
                auth_time: now,
                expires_at: expiry,
                scope: scope.clone(),
                session_id: String::new(),
            },
            scope,
            None,
        ))
    }

    async fn code_grant(
        server: &OidcStandaloneHandler,
        client_id: &str,
        client: &OidcClientProperties,
        request: &TokenRequest,
        headers: &HeaderMap,
    ) -> Result<TokenGrant, OidcError> {
        if !client.grants.contains(&OidcGrantType::AuthorizationCode) {
            return Err(OidcError::code(
                "unauthorized_client",
                "Client is not registered for this grant",
            ));
        }
        if request.scope.is_some() {
            return Err(OidcError::request(
                "scope cannot change during authorization_code redemption",
            ));
        }
        let browser = if client.browser_session {
            Some(server.oidc.browser_session(headers).map_err(|_| OidcError::grant())?)
        } else {
            None
        };
        let code = request.code.as_deref().ok_or_else(|| OidcError::request("code is required"))?;
        let redirect = request
            .redirect_uri
            .as_deref()
            .ok_or_else(|| OidcError::request("redirect_uri is required"))?;
        let verifier = request
            .verifier
            .as_deref()
            .ok_or_else(|| OidcError::request("code_verifier is required"))?;
        if code.len() > 128
            || !client.redirect_uris.contains(redirect)
            || !(43..=128).contains(&verifier.len())
            || !verifier.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
            })
        {
            return Err(OidcError::grant());
        }
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let key = OidcStandaloneHandler::code_key(code, client_id, redirect, &challenge);
        let grant: AuthorizationCode =
            OidcIssuer::consume_json(server.cache.as_ref(), "authguard-oidc-code:v1", &key)
                .await
                .map_err(|_| OidcError::unavailable())?
                .ok_or_else(OidcError::grant)?;
        if browser.is_some_and(|browser| {
            browser.session_id != grant.session.session_id
                || browser.principal.principal_id != grant.session.principal.principal_id
        }) {
            return Err(OidcError::grant());
        }
        server.active_principal(&grant.session.principal, PrincipalKind::User).await?;
        Ok((grant.session, grant.authorization.scope, grant.authorization.nonce))
    }
}

type TokenGrant = (TokenSession, String, Option<String>);
