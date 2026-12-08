use std::collections::BTreeMap;
use std::sync::Mutex;

use super::*;
use crate::model::ExternalIdentityKey;
use async_trait::async_trait;
use chrono::Utc;

#[derive(Default)]
struct MemoryRepository {
    bindings: Mutex<BTreeMap<ExternalIdentityKey, IamPrincipalInfo>>,
}

#[async_trait]
impl IdentityBindingRepository for MemoryRepository {
    async fn find_principal(
        &self,
        id: &str,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        Ok(self
            .bindings
            .lock()
            .expect("state")
            .values()
            .find(|principal| principal.id == id)
            .cloned())
    }
    async fn find_principal_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        Ok(self.bindings.lock().expect("state").get(identity).cloned())
    }

    async fn create_principal_and_bind(
        &self,
        principal: &IamPrincipalInfo,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let mut bindings = self.bindings.lock().expect("state");
        let key =
            identity.key().map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        bindings.insert(key, principal.clone());
        Ok(principal.clone())
    }

    async fn bind_identity(
        &self,
        principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let mut bindings = self.bindings.lock().expect("state");
        let key =
            identity.key().map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        if bindings.contains_key(&key) {
            return Err(IdentityRepositoryError::IdentityAlreadyBound);
        }
        let principal =
            bindings
                .values()
                .find(|principal| principal.id == principal_id)
                .cloned()
                .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".into()))?;
        bindings.insert(key, principal.clone());
        Ok(principal)
    }

    async fn transfer_identity(
        &self,
        from_principal_id: &str,
        to_principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let mut bindings = self.bindings.lock().expect("state");
        let key =
            identity.key().map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        let Some(existing) = bindings.get(&key).cloned() else {
            return Err(IdentityRepositoryError::IdentityAlreadyBound);
        };
        if existing.id != from_principal_id {
            return Err(IdentityRepositoryError::IdentityAlreadyBound);
        }
        let principal = bindings
            .values()
            .find(|principal| principal.id == to_principal_id)
            .cloned()
            .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".into()))?;
        bindings.insert(key, principal.clone());
        Ok(principal)
    }

    async fn principal_has_provider(
        &self,
        principal_id: &str,
        provider: &str,
    ) -> Result<bool, IdentityRepositoryError> {
        Ok(self
            .bindings
            .lock()
            .expect("state")
            .iter()
            .any(|(key, principal)| principal.id == principal_id && key.provider == provider))
    }

    async fn list_identities(
        &self,
        principal_id: &str,
    ) -> Result<Vec<crate::model::BoundIdentity>, IdentityRepositoryError> {
        Ok(self
            .bindings
            .lock()
            .expect("state")
            .iter()
            .filter(|(_, principal)| principal.id == principal_id)
            .map(|(key, _)| crate::model::BoundIdentity {
                provider: key.provider.clone(),
                issuer: key.issuer.clone(),
                subject: key.subject.clone(),
            })
            .collect())
    }
}

fn identity(provider: &str, subject: &str) -> ExternalIdentity {
    ExternalIdentity {
        provider: provider.to_string(),
        issuer: format!("https://{provider}.example"),
        subject: subject.to_string(),
        claims: BTreeMap::new(),
    }
}

fn authentication(provider: &str, subject: &str) -> AuthenticationResult {
    AuthenticationResult::new(identity(provider, subject), ["test"], None, Utc::now())
}

fn correlated(provider: &str, subject: &str, email: &str) -> AuthenticationResult {
    let mut identity = identity(provider, subject);
    identity.claims.insert("email".into(), serde_json::json!(email));
    AuthenticationResult::new(identity, ["test"], None, Utc::now())
}

fn service(support_providers: &[&str]) -> (PrincipalProvider, std::sync::Arc<MemoryRepository>) {
    let repository = std::sync::Arc::new(MemoryRepository::default());
    let provider = PrincipalProvider::new(
        AccountLinkingProperties {
            support_providers: support_providers.iter().map(|value| (*value).to_string()).collect(),
        },
        repository.clone(),
    );
    (provider, repository)
}

async fn register_primary(
    repository: &MemoryRepository,
    provider: &str,
    subject: &str,
    kind: PrincipalKind,
) -> IamPrincipalInfo {
    let principal = IamPrincipalInfo {
        id: authguard_common::utils::new_id(),
        kind,
        display_name: "primary".into(),
        status: PrincipalStatus::Active,
        authorization_state: BTreeMap::default(),
    };
    repository
        .create_principal_and_bind(&principal, &identity(provider, subject))
        .await
        .expect("primary binding");
    principal
}

#[tokio::test]
async fn first_login_provisions_independent_accounts_without_email_merging() {
    let (service, repository) = service(&["oidc", "ldap"]);
    let oidc = service
        .resolve_login(&correlated("oidc", "subject-1", "alice@example.com"), PrincipalKind::User)
        .await
        .expect("OIDC first login");
    let ldap = service
        .resolve_login(&correlated("ldap", "entry-1", "alice@example.com"), PrincipalKind::User)
        .await
        .expect("LDAP first login");
    let repeated = service
        .resolve_login(&correlated("oidc", "subject-1", "changed@example.com"), PrincipalKind::User)
        .await
        .expect("repeated OIDC login");
    assert_ne!(oidc.principal_id, ldap.principal_id);
    assert_eq!(oidc.principal_id, repeated.principal_id);
    assert_eq!(repository.bindings.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn existing_binding_resolves_the_canonical_principal() {
    let (service, repository) = service(&["oidc"]);
    let primary = register_primary(&repository, "standalone", "user-1", PrincipalKind::User).await;
    let resolved =
        service.resolve_login(&authentication("standalone", "user-1"), PrincipalKind::User).await;
    assert_eq!(resolved.expect("bound login").principal_id, primary.id);
}

#[tokio::test]
async fn explicit_link_converges_two_identities_on_one_principal() {
    let (service, repository) = service(&["oauth2:github"]);
    let primary = register_primary(&repository, "standalone", "user-1", PrincipalKind::User).await;
    service.ensure_link_allowed("oauth2:github").expect("supported link provider");
    let github = service
        .link_identity(&primary.id, &authentication("oauth2:github", "987654"))
        .await
        .expect("link GitHub");
    let later_login = service
        .resolve_login(&authentication("oauth2:github", "987654"), PrincipalKind::User)
        .await
        .expect("GitHub login");

    assert_eq!(github.principal_id, primary.id);
    assert_eq!(later_login.principal_id, primary.id);
}

#[tokio::test]
async fn unsupported_link_providers_are_rejected() {
    let (service, _) = service(&["oauth2:github"]);
    service.ensure_link_allowed("oauth2:github").expect("supported provider");
    assert_eq!(
        service.ensure_link_allowed("oauth2:wechat"),
        Err(AuthenticationError::LinkNotAllowed { provider: "oauth2:wechat".into() })
    );
}

#[tokio::test]
async fn explicit_link_is_idempotent_and_merges_only_unclaimed_jit_accounts() {
    let (service, repository) = service(&["oauth2:github"]);
    let primary = register_primary(&repository, "standalone", "user-1", PrincipalKind::User).await;
    let other = register_primary(&repository, "standalone", "user-2", PrincipalKind::User).await;
    service
        .link_identity(&primary.id, &authentication("oauth2:github", "1"))
        .await
        .expect("explicit link");
    service
        .link_identity(&primary.id, &authentication("oauth2:github", "1"))
        .await
        .expect("repeated link is idempotent");
    assert_eq!(
        service.link_identity(&other.id, &authentication("oauth2:github", "1")).await,
        Err(AuthenticationError::IdentityAlreadyBound)
    );

    let jit = service
        .resolve_login(&authentication("oauth2:github", "2"), PrincipalKind::User)
        .await
        .expect("JIT first login");
    assert_ne!(jit.principal_id, primary.id);
    let merged = service
        .link_identity(&primary.id, &authentication("oauth2:github", "2"))
        .await
        .expect("unclaimed JIT account merges into the claimed primary");
    assert_eq!(merged.principal_id, primary.id);
}

#[tokio::test]
async fn resolve_login_rejects_disabled_and_kind_mismatched_principals() {
    let (service, repository) = service(&["oidc"]);
    let user = register_primary(&repository, "standalone", "user-1", PrincipalKind::User).await;
    assert!(matches!(
        service
            .resolve_login(&authentication("standalone", "user-1"), PrincipalKind::Workload)
            .await,
        Err(AuthenticationError::PrincipalKindMismatch)
    ));
    repository.bindings.lock().unwrap().values_mut().for_each(|principal| {
        if principal.id == user.id {
            principal.status = PrincipalStatus::Disabled;
        }
    });
    assert!(matches!(
        service.resolve_login(&authentication("standalone", "user-1"), PrincipalKind::User).await,
        Err(AuthenticationError::PrincipalDisabled(_))
    ));
}

#[tokio::test]
async fn linking_preserves_protocol_supplied_authentication_metadata() {
    let (service, repository) = service(&["wallet"]);
    let primary = register_primary(&repository, "standalone", "user-1", PrincipalKind::User).await;
    let authentication = AuthenticationResult::new(
        identity("wallet", "eip155:1:0x0000000000000000000000000000000000000001"),
        ["wallet", "siwx", "eoa"],
        Some("urn:authguard:loa:wallet".to_string()),
        Utc::now(),
    );

    let context = service.link_identity(&primary.id, &authentication).await.expect("wallet link");
    let resolved =
        service.resolve_login(&authentication, PrincipalKind::User).await.expect("wallet login");

    assert_eq!(resolved.principal_id, primary.id);
    assert_eq!(resolved.amr, ["wallet", "siwx", "eoa"]);
    assert_eq!(resolved.acr.as_deref(), Some("urn:authguard:loa:wallet"));
    assert_eq!(context.principal_id, primary.id);
}
