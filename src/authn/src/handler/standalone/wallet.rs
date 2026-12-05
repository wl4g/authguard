//! HTTP and cache orchestration for CAIP/SIWX wallet authentication.

use crate::provider::principal::PrincipalProvider;
use std::sync::Arc;

use authguard_common::cache::ICache;
use authguard_common::model::PrincipalKind;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::handler::standalone::oidc::OidcIssuer;
use crate::provider::wallet::WalletVerificationMethod;
use crate::provider::wallet::{WalletChallenge, WalletProvider, WalletProviderError};

use crate::handler::{ApiError, LoginResponse};
use crate::server::AuthnServer;

#[derive(Clone)]
pub(crate) struct WalletStandaloneHandler {
    provider: WalletProvider,
    challenges: Arc<dyn ICache>,
    oidc: Arc<OidcIssuer>,
    principals: Arc<PrincipalProvider>,
    challenge_ttl: std::time::Duration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WalletChallengeRequest {
    account_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WalletChallengeResponse {
    challenge_id: String,
    account_id: String,
    message: String,
    expires_at: String,
    signature_encoding: &'static str,
    verification_methods: Vec<&'static str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WalletVerifyRequest {
    challenge_id: String,
    signature: String,
    #[serde(default)]
    verification_method: WalletVerificationMethod,
    #[serde(default)]
    return_to: String,
}

impl WalletStandaloneHandler {
    pub(crate) fn open(server: &AuthnServer) -> anyhow::Result<Option<Self>> {
        let application = authguard_common::config::AppConfig::get();
        let authn = application.get_authn();
        if !authn.standalone.wallet.enabled {
            return Ok(None);
        }
        Ok(Some(Self {
            provider: WalletProvider::new(
                authn.standalone.wallet.clone(),
                authn.canonical.challenge_ttl,
            )?,
            challenges: server
                .challenges
                .clone()
                .ok_or_else(|| anyhow::anyhow!("wallet AuthN requires the challenge cache"))?,
            oidc: server.oidc.clone(),
            principals: server.principals.clone(),
            challenge_ttl: authn.canonical.challenge_ttl,
        }))
    }

    async fn verify_challenge(
        &self,
        request: WalletVerifyRequest,
    ) -> Result<authguard_common::model::AuthenticationResult, ApiError> {
        let challenge = OidcIssuer::consume_json::<WalletChallenge>(
            self.challenges.as_ref(),
            WalletProvider::CHALLENGE_PURPOSE,
            &request.challenge_id,
        )
        .await
        .map_err(ApiError::challenge)?
        .ok_or_else(|| ApiError::bad_request("invalid or expired wallet challenge"))?;
        self.provider
            .verify(
                challenge,
                &request.challenge_id,
                &request.signature,
                request.verification_method,
            )
            .await
            .map_err(WalletStandaloneHandler::wallet_error)
    }
}

impl WalletStandaloneHandler {
    pub(crate) async fn challenge(
        State(state): State<WalletStandaloneHandler>,
        Json(request): Json<WalletChallengeRequest>,
    ) -> Result<Json<WalletChallengeResponse>, ApiError> {
        let challenge_id = OidcIssuer::random_id();
        let prepared = state
            .provider
            .prepare_challenge(&request.account_id, &challenge_id)
            .map_err(WalletStandaloneHandler::wallet_error)?;
        OidcIssuer::put_json(
            state.challenges.as_ref(),
            WalletProvider::CHALLENGE_PURPOSE,
            &challenge_id,
            &prepared.state,
            state.challenge_ttl,
        )
        .await
        .map_err(ApiError::challenge)?;
        Ok(Json(WalletChallengeResponse {
            challenge_id,
            account_id: prepared.account_id,
            message: prepared.message,
            expires_at: prepared.expires_at,
            signature_encoding: prepared.signature_encoding,
            verification_methods: prepared.verification_methods,
        }))
    }

    pub(crate) async fn verify(
        State(state): State<WalletStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<WalletVerifyRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let return_to = crate::router::appresolver::ApplicationResolver::new(
            authguard_common::config::AppConfig::get().get_authn(),
            &headers,
        )
        .validate_return_to(&request.return_to)?;
        let authentication = state.verify_challenge(request).await?;
        let issued = state
            .principals
            .resolve_login(&authentication, PrincipalKind::User)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, issued, &state.oidc, return_to)
    }

    pub(crate) async fn link(
        State(state): State<WalletStandaloneHandler>,
        headers: HeaderMap,
        Json(request): Json<WalletVerifyRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let principal_id = state.oidc.authenticate_token(&headers).map_err(ApiError::token)?;
        let authentication = state.verify_challenge(request).await?;
        let issued = state
            .principals
            .link_identity(&principal_id, &authentication)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, issued, &state.oidc, String::new())
    }

    fn wallet_error(error: WalletProviderError) -> ApiError {
        match error {
            WalletProviderError::InvalidAccount => {
                ApiError::bad_request("invalid CAIP-10 account id")
            }
            WalletProviderError::ChainNotConfigured => {
                ApiError::bad_request("wallet chain is not configured")
            }
            WalletProviderError::UnsupportedNamespace => {
                ApiError::bad_request("unsupported CAIP namespace")
            }
            WalletProviderError::SignatureTooLarge => {
                ApiError::bad_request("wallet signature is too large")
            }
            WalletProviderError::InvalidSignatureEncoding => {
                ApiError::bad_request("wallet signature encoding is invalid")
            }
            WalletProviderError::Backend => {
                ApiError::unavailable("wallet verification service is unavailable")
            }
            WalletProviderError::ContractVerificationNotConfigured => ApiError::not_implemented(
                "contract_wallet_not_supported",
                "contract-wallet verification is not configured for this chain",
            ),
            WalletProviderError::VerificationMethodMismatch => {
                ApiError::unauthorized("wallet verification method does not match the proof")
            }
            WalletProviderError::Verification => {
                ApiError::unauthorized("wallet signature verification failed")
            }
        }
    }
}
