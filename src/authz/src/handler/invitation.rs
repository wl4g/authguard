//! Administrator-approved invitations delegate one bounded activation to `AuthN`.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use authguard_common::{
    config::{AppConfigProperties, CacheProperties},
    model::{IamPrincipalInfo, PrincipalKind, PrincipalStatus},
    principal::activation::{ActivationGrant, ActivationSource, ActivationStore},
};
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;

use super::{PrincipalHandler, PrincipalHandlerError};

#[derive(Clone)]
pub struct InvitationHandler {
    principals: PrincipalHandler,
    cache: CacheProperties,
    store: Arc<OnceCell<ActivationStore>>,
    issuer: String,
    ttl: Duration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationRequest {
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    pub principal_id: Option<String>,
}

#[derive(Serialize)]
pub struct InvitationResponse {
    pub principal: IamPrincipalInfo,
    pub invitation_url: String,
    pub challenge_id: String,
    pub expires_at: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum InvitationError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("invitation storage is unavailable")]
    Unavailable,
    #[error(transparent)]
    Principal(#[from] PrincipalHandlerError),
}

impl InvitationHandler {
    #[must_use]
    pub fn new(principals: PrincipalHandler, config: &AppConfigProperties) -> Option<Self> {
        let registration = &config.authn.standalone.password.registration;
        if !config.authn.standalone.password.enabled || !registration.invitation.enabled {
            return None;
        }
        Some(Self {
            principals,
            cache: config.cache.clone(),
            store: Arc::new(OnceCell::new()),
            issuer: config.authn.canonical.token.issuer.clone(),
            ttl: registration.challenge_ttl,
        })
    }

    async fn store(&self) -> Result<&ActivationStore, InvitationError> {
        self.store
            .get_or_try_init(|| async {
                if !matches!(
                    self.cache.provider.to_ascii_lowercase().as_str(),
                    "redis" | "redis_cluster"
                ) {
                    return Err(InvitationError::Unavailable);
                }
                let cache = authguard_common::cache::open_protocol_cache(&self.cache)
                    .await
                    .map_err(|_| InvitationError::Unavailable)?;
                Ok(ActivationStore::new(cache, &self.issuer))
            })
            .await
    }

    /// Issues a one-use link for an existing or explicitly provisioned USER.
    ///
    /// # Errors
    /// Rejects invalid recipients, disabled/non-USER targets or unavailable stores.
    pub async fn issue(
        &self,
        request: InvitationRequest,
    ) -> Result<InvitationResponse, InvitationError> {
        let email =
            ActivationGrant::normalize_email(&request.email).map_err(InvitationError::Invalid)?;
        let new_principal = request.principal_id.is_none();
        let principal = if let Some(id) = request.principal_id {
            self.principals.get(&id).await?.ok_or_else(|| PrincipalHandlerError::NotFound(id))?
        } else {
            if request.display_name.trim().is_empty() || request.display_name.len() > 256 {
                return Err(InvitationError::Invalid("display_name is required"));
            }
            IamPrincipalInfo {
                id: authguard_common::utils::new_id(),
                kind: PrincipalKind::User,
                status: PrincipalStatus::Active,
                display_name: request.display_name.trim().into(),
                authorization_state: BTreeMap::new(),
            }
        };
        if principal.kind != PrincipalKind::User {
            return Err(PrincipalHandlerError::KindMismatch(principal.id).into());
        }
        if principal.status != PrincipalStatus::Active {
            return Err(PrincipalHandlerError::Disabled(principal.id).into());
        }
        let mut link = reqwest::Url::parse(&self.issuer)
            .map_err(|_| InvitationError::Invalid("a public AuthN issuer URL is required"))?;
        if link.scheme() != "https" || link.host_str().is_none() || self.ttl.is_zero() {
            return Err(InvitationError::Invalid(
                "HTTPS issuer and a positive challenge TTL are required",
            ));
        }
        let store = self.store().await?;
        let grant = ActivationGrant {
            principal_id: principal.id.clone(),
            email,
            display_name: principal.display_name.clone(),
            source: ActivationSource::Invitation,
            expires_at: 0,
        };
        let (code, expires_at) =
            store.issue(grant, self.ttl).await.map_err(|_| InvitationError::Unavailable)?;
        if new_principal {
            if let Err(error) = self.principals.repository.upsert(&principal).await {
                let _ = store.consume(&ActivationStore::digest(&code)).await;
                return Err(InvitationError::Principal(PrincipalHandlerError::Storage(error)));
            }
        }
        link.set_path("/auth/activate");
        link.set_query(None);
        link.set_fragment(Some(&format!("code={code}")));
        let digest = ActivationStore::digest(&code);
        tracing::info!(event = "authguard.authz.invitation.issued", principal_id = %principal.id, challenge_id = %digest, "account activation delegated");
        Ok(InvitationResponse {
            principal,
            invitation_url: link.into(),
            challenge_id: digest,
            expires_at,
        })
    }

    /// Revokes an outstanding invitation without exposing its bearer code.
    ///
    /// # Errors
    /// Returns invalid-identifier or storage errors.
    pub async fn revoke(&self, digest: &str) -> Result<(), InvitationError> {
        if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(InvitationError::Invalid("invalid invitation challenge_id"));
        }
        self.store().await?.consume(digest).await.map_err(|_| InvitationError::Unavailable)?;
        Ok(())
    }
}
