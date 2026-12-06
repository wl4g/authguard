use super::*;
use crate::{cache::MemoryAuthorizationCache, config::RegistrationProperties};

#[tokio::test]
async fn activation_grants_are_private_bounded_and_consumed_once_across_concurrent_redeemers() {
    let policy = RegistrationProperties::default();
    assert!(policy.public.enabled && policy.invitation.enabled);
    assert_eq!(policy.challenge_ttl, Duration::from_hours(1));
    assert_eq!(policy.rate_limit.lock_ttl, Duration::from_hours(72));
    let cache: Arc<dyn ICache> = Arc::new(MemoryAuthorizationCache::default());
    let store = ActivationStore::new(cache.clone(), "https://auth.example.test");
    let principal_id = crate::utils::new_id();
    let (code, expires) = store
        .issue(
            ActivationGrant {
                principal_id: principal_id.clone(),
                email: "owner@example.test".into(),
                display_name: "Owner".into(),
                source: ActivationSource::Invitation,
                expires_at: 0,
            },
            policy.challenge_ttl,
        )
        .await
        .unwrap();
    assert_eq!(code.len(), 43);
    assert!(expires >= epoch_seconds() + 3599);
    assert!(cache.get(&code).await.unwrap().is_none());
    assert_eq!(store.read(&code).await.unwrap().unwrap().principal_id, principal_id);
    assert!(store.read("invalid-or-forged-code").await.unwrap().is_none());
    let digest = ActivationStore::digest(&code);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let store = store.clone();
        let digest = digest.clone();
        tasks.spawn(async move { store.consume(&digest).await.unwrap().is_some() });
    }
    let mut successes = 0;
    while let Some(result) = tasks.join_next().await {
        successes += usize::from(result.unwrap());
    }
    assert_eq!(successes, 1);
    assert!(store.read(&code).await.unwrap().is_none());
}

#[tokio::test]
async fn rejects_expired_payload_even_if_the_cache_record_has_not_expired() {
    let cache: Arc<dyn ICache> = Arc::new(MemoryAuthorizationCache::default());
    let store = ActivationStore::new(cache.clone(), "https://auth.example.test");
    let (code, _) = store
        .issue(
            ActivationGrant {
                principal_id: crate::utils::new_id(),
                email: "owner@example.test".into(),
                display_name: "Owner".into(),
                source: ActivationSource::Invitation,
                expires_at: 0,
            },
            Duration::from_hours(1),
        )
        .await
        .unwrap();
    let digest = ActivationStore::digest(&code);
    let key = store.key(&digest);
    let mut grant: ActivationGrant =
        serde_json::from_slice(&cache.take(&key).await.unwrap().unwrap()).unwrap();
    grant.expires_at = epoch_seconds() - 1;
    cache
        .put_if_absent(&key, &serde_json::to_vec(&grant).unwrap(), Duration::from_hours(1))
        .await
        .unwrap();
    assert!(store.read(&code).await.unwrap().is_none());
    assert!(store.consume(&digest).await.unwrap().is_none());
}

#[test]
fn normalizes_one_email_without_accepting_invalid_or_injected_recipients() {
    assert_eq!(
        ActivationGrant::normalize_email("  Owner@Example.Test  ").unwrap(),
        "owner@example.test"
    );
    for value in [
        "",
        "missing-domain",
        "one@example.test,two@example.test",
        "owner@example.test\r\nBcc: attacker@example.test",
    ] {
        assert!(ActivationGrant::normalize_email(value).is_err(), "{value:?}");
    }
}

#[tokio::test]
async fn activation_proofs_cannot_cross_authorities_sharing_one_cache() {
    let cache: Arc<dyn ICache> = Arc::new(MemoryAuthorizationCache::default());
    let origin = ActivationStore::new(cache.clone(), "https://auth.example.test");
    let other = ActivationStore::new(cache, "https://another-authority.example.test");
    let (code, _) = origin
        .issue(
            ActivationGrant {
                principal_id: crate::utils::new_id(),
                email: "owner@example.test".into(),
                display_name: "Owner".into(),
                source: ActivationSource::Invitation,
                expires_at: 0,
            },
            Duration::from_hours(1),
        )
        .await
        .unwrap();
    assert!(other.read(&code).await.unwrap().is_none());
    assert!(other.consume(&ActivationStore::digest(&code)).await.unwrap().is_none());
    assert!(origin.read(&code).await.unwrap().is_some());
    assert!(origin.consume(&ActivationStore::digest(&code)).await.unwrap().is_some());
}
