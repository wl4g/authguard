use axum::extract::{Query, State};
use axum::response::Response;

use super::*;
use crate::handler::standalone::oidc::OidcIssuer;

#[derive(Deserialize)]
pub(crate) struct AuthorizeQuery {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    response_type: Option<String>,
    response_mode: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    #[serde(rename = "code_challenge")]
    challenge: Option<String>,
    #[serde(rename = "code_challenge_method")]
    challenge_method: Option<String>,
    prompt: Option<String>,
    max_age: Option<u64>,
    interaction_id: Option<String>,
    #[serde(flatten)]
    unsupported: std::collections::BTreeMap<String, String>,
}

impl OidcStandaloneHandler {
    pub(crate) async fn authorize(
        State(server): State<Arc<OidcStandaloneHandler>>,
        query: Result<Query<AuthorizeQuery>, axum::extract::rejection::QueryRejection>,
        headers: HeaderMap,
    ) -> Result<Response, OidcError> {
        let Query(query) =
            query.map_err(|_| OidcError::request("Invalid authorization request"))?;
        let tokens = &server.oidc;
        if query.interaction_id.is_some()
            && (query.client_id.is_some()
                || query.redirect_uri.is_some()
                || query.response_type.is_some()
                || query.response_mode.is_some()
                || query.scope.is_some()
                || query.state.is_some()
                || query.nonce.is_some()
                || query.challenge.is_some()
                || query.challenge_method.is_some()
                || query.prompt.is_some()
                || query.max_age.is_some()
                || !query.unsupported.is_empty())
        {
            return Err(OidcError::request(
                "interaction_id cannot be combined with authorization parameters",
            ));
        }
        if let Some(interaction_id) = query.interaction_id.as_deref() {
            return OidcStandaloneHandler::resume(&server, &headers, interaction_id).await;
        }
        let protocol_error = query.protocol_error();
        let id = query.client_id.ok_or_else(|| OidcError::request("client_id is required"))?;
        let client = server
            .oidc
            .client(&id)
            .map_err(|_| OidcError::request("client_id is not registered"))?;
        let redirect =
            query.redirect_uri.ok_or_else(|| OidcError::request("redirect_uri is required"))?;
        if !client.redirect_uris.contains(&redirect) {
            return Err(OidcError::request("redirect_uri is not registered"));
        }
        if query
            .state
            .as_ref()
            .is_some_and(|value| value.len() > 2048 || value.chars().any(char::is_control))
            || query
                .nonce
                .as_ref()
                .is_some_and(|value| value.len() > 512 || value.chars().any(char::is_control))
        {
            return Err(OidcError::request("Authorization request parameter is invalid"));
        }
        let mut authorization = AuthorizationRequest {
            client_id: id,
            redirect_uri: redirect,
            scope: String::new(),
            state: query.state,
            nonce: query.nonce,
            challenge: query.challenge.unwrap_or_default(),
            requested_at: authguard_common::epoch_seconds(),
            require_fresh: false,
            previous_session: None,
            max_age: query.max_age,
        };
        if !client.grants.contains(&OidcGrantType::AuthorizationCode) {
            return OidcStandaloneHandler::authorization_error(
                &authorization,
                "unauthorized_client",
            );
        }
        if let Some(code) = protocol_error {
            return Self::authorization_error(&authorization, code);
        }
        authorization.scope = match OidcIssuer::scopes(client, query.scope.as_deref()) {
            Some(scope) => scope,
            None => {
                return OidcStandaloneHandler::authorization_error(&authorization, "invalid_scope")
            }
        };
        let prompt = query.prompt.as_deref().unwrap_or_default();
        let session = tokens.browser_session(&headers).ok();
        authorization.require_fresh = matches!(prompt, "login" | "select_account")
            || query.max_age.is_some_and(|age| {
                age == 0
                    || session.as_ref().is_none_or(|session| {
                        session.federated
                            || authguard_common::epoch_seconds().saturating_sub(session.auth_time)
                                > age
                    })
            });
        if !authorization.require_fresh {
            if let Some(session) = session.clone() {
                return server.finish_authorization(authorization, session).await;
            }
        }
        if prompt == "none" {
            return OidcStandaloneHandler::authorization_error(&authorization, "login_required");
        }
        OidcStandaloneHandler::interact(&server, authorization, session).await
    }

    async fn resume(
        server: &OidcStandaloneHandler,
        headers: &HeaderMap,
        request: &str,
    ) -> Result<Response, OidcError> {
        let tokens = &server.oidc;
        if request.len() > 128 {
            return Err(OidcError::grant());
        }
        let cookie_name =
            format!("authguard_flow_{}", &OidcStandaloneHandler::digest(&[request])[..16]);
        let binding =
            OidcStandaloneHandler::cookie(headers, &cookie_name).ok_or_else(OidcError::grant)?;
        let session = tokens.browser_session(headers).map_err(|_| OidcError::grant())?;
        let request_key = OidcStandaloneHandler::digest(&[request, &binding]);
        let authorization: AuthorizationRequest = OidcIssuer::consume_json(
            server.cache.as_ref(),
            "authguard-oidc-interaction:v1",
            &request_key,
        )
        .await
        .map_err(|_| OidcError::unavailable())?
        .ok_or_else(OidcError::grant)?;
        let fresh = !authorization.require_fresh
            || (!session.federated
                && session.auth_time >= authorization.requested_at
                && authorization.previous_session.as_deref() != Some(session.session_id.as_str()));
        let mut response = if fresh {
            server.finish_authorization(authorization, session).await?
        } else {
            OidcStandaloneHandler::authorization_error(&authorization, "login_required")?
        };
        response.headers_mut().append(
            header::SET_COOKIE,
            crate::handler::LoginResponse::cookie(&cookie_name, "", 0)
                .map_err(|_| OidcError::unavailable())?,
        );
        Ok(response)
    }

    async fn interact(
        server: &OidcStandaloneHandler,
        mut authorization: AuthorizationRequest,
        session: Option<TokenSession>,
    ) -> Result<Response, OidcError> {
        authorization.previous_session = session.map(|session| session.session_id);
        let request = OidcIssuer::random_id();
        let binding = OidcIssuer::random_id();
        let key = OidcStandaloneHandler::digest(&[&request, &binding]);
        OidcIssuer::put_json(
            server.cache.as_ref(),
            "authguard-oidc-interaction:v1",
            &key,
            &authorization,
            server.oidc.config.canonical.challenge_ttl,
        )
        .await
        .map_err(|_| OidcError::unavailable())?;
        let return_to = format!("/auth/oidc/authorize?interaction_id={request}");
        let mut login = url::Url::parse(&server.oidc.endpoint("/auth/login"))
            .map_err(|_| OidcError::unavailable())?;
        login.query_pairs_mut().append_pair("return_to", &return_to);
        let mut response = Redirect::to(login.as_str()).into_response();
        let cookie_name =
            format!("authguard_flow_{}", &OidcStandaloneHandler::digest(&[&request])[..16]);
        response.headers_mut().append(
            header::SET_COOKIE,
            crate::handler::LoginResponse::cookie(
                &cookie_name,
                &binding,
                server.oidc.config.canonical.challenge_ttl.as_secs(),
            )
            .map_err(|_| OidcError::unavailable())?,
        );
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    pub(super) fn code_key(
        code: &str,
        client: &str,
        redirect_uri: &str,
        challenge: &str,
    ) -> String {
        OidcStandaloneHandler::digest(&[code, client, redirect_uri, challenge])
    }

    fn authorization_error(
        authorization: &AuthorizationRequest,
        code: &str,
    ) -> Result<Response, OidcError> {
        tracing::warn!(
            event = "authguard.authn.oidc.rejected",
            error_code = code,
            "OIDC authorization request rejected"
        );
        let mut values = vec![("error", code)];
        if let Some(state) = &authorization.state {
            values.push(("state", state));
        }
        OidcStandaloneHandler::redirect(&authorization.redirect_uri, &values)
    }
}

impl OidcStandaloneHandler {
    async fn finish_authorization(
        &self,
        authorization: AuthorizationRequest,
        session: TokenSession,
    ) -> Result<Response, OidcError> {
        self.active_principal(&session.principal, PrincipalKind::User).await?;
        let client = self.oidc.client(&authorization.client_id).map_err(|_| OidcError::client())?;
        if !client.grants.contains(&OidcGrantType::AuthorizationCode)
            || !client.redirect_uris.contains(&authorization.redirect_uri)
        {
            return Err(OidcError::grant());
        }
        let code = OidcIssuer::random_id();
        let key = OidcStandaloneHandler::code_key(
            &code,
            &authorization.client_id,
            &authorization.redirect_uri,
            &authorization.challenge,
        );
        let mut values = vec![("code", code.as_str())];
        if let Some(state) = &authorization.state {
            values.push(("state", state));
        }
        let response = OidcStandaloneHandler::redirect(&authorization.redirect_uri, &values)?;
        OidcIssuer::put_json(
            self.cache.as_ref(),
            "authguard-oidc-code:v1",
            &key,
            &AuthorizationCode { authorization, session },
            self.oidc.config.standalone.oidc_server.code_ttl,
        )
        .await
        .map_err(|_| OidcError::unavailable())?;
        Ok(response)
    }
}

impl AuthorizeQuery {
    fn protocol_error(&self) -> Option<&'static str> {
        if !self.unsupported.is_empty()
            || self.response_mode.as_deref().is_some_and(|mode| mode != "query")
        {
            tracing::warn!(event = "authguard.authn.oidc.rejected", parameters = ?self.unsupported.keys().collect::<Vec<_>>(), response_mode = ?self.response_mode, "unsupported OIDC authorization parameters");
            return Some("invalid_request");
        }
        let Some(response_type) = self.response_type.as_deref() else {
            return Some("invalid_request");
        };
        if response_type != "code" {
            return Some("unsupported_response_type");
        }
        let challenge = self.challenge.as_deref().unwrap_or_default();
        if self.challenge_method.as_deref() != Some("S256")
            || challenge.len() != 43
            || !challenge
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || !matches!(
                self.prompt.as_deref().unwrap_or_default(),
                "" | "login" | "none" | "select_account"
            )
        {
            return Some("invalid_request");
        }
        None
    }
}
