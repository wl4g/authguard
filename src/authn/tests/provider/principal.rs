use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use super::*;
use crate::model::ExternalIdentityKey;
use async_trait::async_trait;
use chrono::Utc;

#[derive(Default)]
struct MemoryRepository {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    bindings: BTreeMap<ExternalIdentityKey, IamPrincipalInfo>,
    profiles: BTreeMap<ExternalIdentityKey, BTreeMap<String, serde_json::Value>>,
    providers: BTreeMap<String, BTreeSet<String>>,
}

#[async_trait]
impl IdentityBindingRepository for MemoryRepository {
    async fn find_principals_by_attribute(
        &self,
        attribute: &str,
        value: &str,
    ) -> Result<Vec<IamPrincipalInfo>, IdentityRepositoryError> {
        let state = self.state.lock().unwrap();
        let found = state
            .bindings
            .iter()
            .filter_map(|(key, principal)| {
                let profile = state.profiles.get(key)?.get("authguard_binding_attributes")?;
                (principal.kind == PrincipalKind::User
                    && profile.get(attribute)?.as_str() == Some(value))
                .then(|| (principal.id.clone(), principal.clone()))
            })
            .collect::<BTreeMap<_, _>>();
        Ok(found.into_values().collect())
    }

    async fn find_principal(
        &self,
        id: &str,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        Ok(self
            .state
            .lock()
            .expect("state")
            .bindings
            .values()
            .find(|principal| principal.id == id)
            .cloned())
    }
    async fn find_principal_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> Result<Option<IamPrincipalInfo>, IdentityRepositoryError> {
        Ok(self.state.lock().expect("state").bindings.get(identity).cloned())
    }

    async fn create_principal_and_bind(
        &self,
        principal: &IamPrincipalInfo,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let mut state = self.state.lock().expect("state");
        let key =
            identity.key().map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        state.profiles.insert(key.clone(), identity.claims.clone());
        state.bindings.insert(key, principal.clone());
        state.providers.entry(principal.id.clone()).or_default().insert(identity.provider.clone());
        Ok(principal.clone())
    }

    async fn bind_identity(
        &self,
        principal_id: &str,
        identity: &ExternalIdentity,
    ) -> Result<IamPrincipalInfo, IdentityRepositoryError> {
        let mut state = self.state.lock().expect("state");
        let key =
            identity.key().map_err(|error| IdentityRepositoryError::Backend(error.to_string()))?;
        if state.bindings.contains_key(&key) {
            return Err(IdentityRepositoryError::IdentityAlreadyBound);
        }
        let principal = state
            .bindings
            .values()
            .find(|principal| principal.id == principal_id)
            .cloned()
            .ok_or_else(|| IdentityRepositoryError::Backend("missing principal".into()))?;
        state.profiles.insert(key.clone(), identity.claims.clone());
        state.bindings.insert(key, principal.clone());
        state.providers.entry(principal.id.clone()).or_default().insert(identity.provider.clone());
        Ok(principal)
    }

    async fn principal_has_provider(
        &self,
        principal_id: &str,
        provider: &str,
    ) -> Result<bool, IdentityRepositoryError> {
        Ok(self
            .state
            .lock()
            .expect("state")
            .providers
            .get(principal_id)
            .is_some_and(|providers| providers.contains(provider)))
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
    let mut value = authentication(provider, subject);
    value.external_identity.claims.insert("email".into(), serde_json::json!(email));
    value.external_identity.claims.insert("email_verified".into(), serde_json::json!(true));
    value
}

fn automatic(repository: std::sync::Arc<MemoryRepository>) -> PrincipalProvider {
    PrincipalProvider::new(
        AccountLinkingProperties {
            strategy: LinkingStrategy::FirstLogin,
            auto_binding_attribute: "email".into(),
            authoritative_providers: BTreeSet::from(["oidc".into(), "ldap".into()]),
            ..Default::default()
        },
        repository,
    )
}

#[tokio::test]
async fn automatic_binding_reuses_unique_principal_and_keeps_changed_email_bound() {
    let service = automatic(std::sync::Arc::new(MemoryRepository::default()));
    let primary = service
        .resolve_login(&correlated("oidc", "subject-a", "Alice@Example.com"), PrincipalKind::User)
        .await
        .unwrap();
    let linked = service
        .resolve_login(
            &correlated("ldap", "entry-uuid", " alice@example.com "),
            PrincipalKind::User,
        )
        .await
        .unwrap();
    assert_eq!(primary.principal_id, linked.principal_id);
    let again = service
        .resolve_login(
            &correlated("ldap", "entry-uuid", "someone-else@example.com"),
            PrincipalKind::User,
        )
        .await
        .unwrap();
    assert_eq!(primary.principal_id, again.principal_id);
}

#[tokio::test]
async fn automatic_binding_rejects_missing_unverified_and_untrusted_attributes() {
    let service = automatic(std::sync::Arc::new(MemoryRepository::default()));
    assert!(service
        .resolve_login(&authentication("ldap", "missing"), PrincipalKind::User)
        .await
        .is_err());
    let mut unverified = correlated("ldap", "unverified", "alice@example.com");
    unverified.external_identity.claims.insert("email_verified".into(), serde_json::json!(false));
    assert!(service.resolve_login(&unverified, PrincipalKind::User).await.is_err());
    assert!(service
        .resolve_login(
            &correlated("oauth2:untrusted", "subject", "alice@example.com"),
            PrincipalKind::User
        )
        .await
        .is_err());
}

#[tokio::test]
async fn automatic_binding_rejects_ambiguous_and_disabled_targets() {
    let repository = std::sync::Arc::new(MemoryRepository::default());
    let explicit = PrincipalProvider::new(
        AccountLinkingProperties {
            authoritative_providers: BTreeSet::from(["oidc".into()]),
            ..Default::default()
        },
        repository.clone(),
    );
    explicit
        .resolve_login(&correlated("oidc", "one", "duplicate@example.com"), PrincipalKind::User)
        .await
        .unwrap();
    explicit
        .resolve_login(&correlated("oidc", "two", "duplicate@example.com"), PrincipalKind::User)
        .await
        .unwrap();
    assert!(automatic(repository.clone())
        .resolve_login(&correlated("ldap", "entry", "duplicate@example.com"), PrincipalKind::User)
        .await
        .is_err());
    let disabled = explicit
        .resolve_login(&correlated("oidc", "disabled", "disabled@example.com"), PrincipalKind::User)
        .await
        .unwrap();
    for principal in repository.state.lock().unwrap().bindings.values_mut() {
        if principal.id == disabled.principal_id {
            principal.status = PrincipalStatus::Disabled;
        }
    }
    assert!(automatic(repository)
        .resolve_login(
            &correlated("ldap", "disabled-entry", "disabled@example.com"),
            PrincipalKind::User
        )
        .await
        .is_err());
}

fn service() -> PrincipalProvider {
    PrincipalProvider::new(
        AccountLinkingProperties {
            strategy: LinkingStrategy::Explicit,
            auto_binding_attribute: "email".into(),
            authoritative_providers: BTreeSet::from(["oidc".to_string()]),
            allow_link: BTreeMap::from([(
                "oidc".to_string(),
                BTreeSet::from(["oauth2:github".to_string(), "oauth2:wechat".to_string()]),
            )]),
        },
        std::sync::Arc::new(MemoryRepository::default()),
    )
}

#[tokio::test]
async fn explicit_strategy_rejects_unbound_secondary_login() {
    let service = service();
    let result = service
        .resolve_login(&authentication("oauth2:github", "987654"), PrincipalKind::User)
        .await;
    assert!(matches!(result, Err(AuthenticationError::AuthoritativeLoginRequired { .. })));
}

#[tokio::test]
async fn explicit_link_converges_two_identities_on_one_principal() {
    let service = service();
    let corporate = service
        .resolve_login(&authentication("oidc", "EMP00123"), PrincipalKind::User)
        .await
        .expect("authoritative login");
    let github = service
        .link_identity(&corporate.principal_id, &authentication("oauth2:github", "987654"))
        .await
        .expect("link GitHub");
    let later_login = service
        .resolve_login(&authentication("oauth2:github", "987654"), PrincipalKind::User)
        .await
        .expect("GitHub login");

    assert_eq!(github.principal_id, corporate.principal_id);
    assert_eq!(later_login.principal_id, corporate.principal_id);
}

#[tokio::test]
async fn explicit_authoritative_sources_do_not_merge_by_email() {
    let service = PrincipalProvider::new(
        AccountLinkingProperties {
            strategy: LinkingStrategy::Explicit,
            authoritative_providers: BTreeSet::from([
                "oauth2:github".into(),
                "oauth2:wechat".into(),
            ]),
            ..AccountLinkingProperties::default()
        },
        std::sync::Arc::new(MemoryRepository::default()),
    );
    let mut github = authentication("oauth2:github", "987654");
    github
        .external_identity
        .claims
        .insert("email".to_string(), serde_json::json!("alice@example.com"));
    let mut wechat = authentication("oauth2:wechat", "openid-123");
    wechat
        .external_identity
        .claims
        .insert("email".to_string(), serde_json::json!("alice@example.com"));

    let first =
        service.resolve_login(&github, PrincipalKind::User).await.expect("first GitHub login");
    let repeated =
        service.resolve_login(&github, PrincipalKind::User).await.expect("repeated GitHub login");
    let other_provider =
        service.resolve_login(&wechat, PrincipalKind::User).await.expect("first WeChat login");

    assert_eq!(repeated.principal_id, first.principal_id);
    assert_ne!(other_provider.principal_id, first.principal_id);
}

#[tokio::test]
async fn linking_preserves_protocol_supplied_authentication_metadata() {
    let service = PrincipalProvider::new(
        AccountLinkingProperties {
            strategy: LinkingStrategy::Explicit,
            authoritative_providers: BTreeSet::from(["wallet".into()]),
            ..AccountLinkingProperties::default()
        },
        std::sync::Arc::new(MemoryRepository::default()),
    );
    let authentication = AuthenticationResult::new(
        identity("wallet", "eip155:1:0x0000000000000000000000000000000000000001"),
        ["wallet", "siwx", "eoa"],
        Some("urn:authguard:loa:wallet".to_string()),
        Utc::now(),
    );

    let context =
        service.resolve_login(&authentication, PrincipalKind::User).await.expect("wallet login");

    assert_eq!(context.amr, ["wallet", "siwx", "eoa"]);
    assert_eq!(context.acr.as_deref(), Some("urn:authguard:loa:wallet"));
}
