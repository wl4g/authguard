//! Native OIDC authorization server endpoints, issuance and one-time state.

mod authorize;
pub(crate) mod challenge;
mod discovery;
mod error;
#[path = "oidc.rs"]
mod implementation;
pub(crate) mod interaction;
mod issuer;
mod token;

pub(crate) const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
pub(crate) const OAUTH_DISCOVERY_PATH: &str = "/.well-known/oauth-authorization-server";
pub(crate) const AUTHORIZE_PATH: &str = "/auth/oidc/authorize";
pub(crate) const TOKEN_PATH: &str = "/auth/oidc/token";
pub(crate) const USERINFO_PATH: &str = "/auth/oidc/userinfo";
pub(crate) const JWKS_PATH: &str = "/auth/oidc/jwks";

pub(crate) use implementation::OidcStandaloneHandler;
pub(crate) use issuer::{OidcIssuer, TokenError, TokenProfile, TokenRequest, TokenSession};

use std::collections::BTreeSet;
use std::sync::Arc;

use authguard_common::cache::ICache;
use authguard_common::config::{OidcClientAuthMethod, OidcClientProperties, OidcGrantType};
use authguard_common::model::{
    AuthenticatedPrincipalContext, IamPrincipalInfo, PrincipalKind, PrincipalStatus,
};
use authguard_common::storage::IdentityBindingRepository;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::server::AuthnServer;
use error::OidcError;

#[derive(Clone, Serialize, Deserialize)]
struct AuthorizationRequest {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    challenge: String,
    requested_at: u64,
    require_fresh: bool,
    previous_session: Option<String>,
    max_age: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct AuthorizationCode {
    authorization: AuthorizationRequest,
    session: TokenSession,
}
