use super::*;

#[tokio::test]
async fn preserves_protocol_deadlines_and_atomically_counts_a_fixed_window() {
    let cache = std::sync::Arc::new(MemoryAuthorizationCache::default());
    let ttl = Duration::from_hours(72);
    assert!(cache.put_if_absent("lock", b"locked", ttl).await.unwrap());
    let expiry = cache.values.lock().await["lock"].expires_at_epoch_seconds;
    assert!(expiry >= epoch_seconds() + ttl.as_secs() - 1);
    assert_eq!(cache.get("lock").await.unwrap().as_deref(), Some(b"locked".as_slice()));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let cache = cache.clone();
        tasks.spawn(
            async move { cache.increment("attempts", Duration::from_hours(1)).await.unwrap() },
        );
    }
    let mut counts = std::collections::BTreeSet::new();
    while let Some(count) = tasks.join_next().await {
        counts.insert(count.unwrap());
    }
    assert_eq!(counts, (1..=32).collect());
    cache.values.lock().await.get_mut("attempts").unwrap().expires_at_epoch_seconds = 0;
    assert_eq!(cache.increment("attempts", Duration::from_hours(1)).await.unwrap(), 1);
    assert_eq!(cache.take("lock").await.unwrap().as_deref(), Some(b"locked".as_slice()));
    assert!(cache.get("lock").await.unwrap().is_none());
}

#[tokio::test]
async fn evicts_the_least_recently_used_scope() {
    let cache = MemoryAuthorizationCache::new(&MemoryCacheProperties {
        initial_capacity: 1,
        max_capacity: 2,
        ttl: Duration::from_secs(60),
        eviction_policy: "LRU".to_string(),
    });
    cache.store_scope("token-a", "context-a", Duration::from_secs(30)).await.unwrap();
    cache.store_scope("token-b", "context-b", Duration::from_secs(30)).await.unwrap();
    assert_eq!(cache.load_scope("token-a").await.unwrap().as_deref(), Some("context-a"));

    cache.store_scope("token-c", "context-c", Duration::from_secs(30)).await.unwrap();

    assert_eq!(cache.load_scope("token-b").await.unwrap(), None);
    assert_eq!(cache.load_scope("token-a").await.unwrap().as_deref(), Some("context-a"));
    assert_eq!(cache.load_scope("token-c").await.unwrap().as_deref(), Some("context-c"));
}

#[tokio::test]
async fn removes_expired_scope_entries() {
    let cache = MemoryAuthorizationCache::default();
    cache.store_scope("token", "context", Duration::from_secs(30)).await.unwrap();
    cache.scopes.lock().await.entries.get_mut("token").unwrap().expires_at_epoch_seconds = 0;
    assert!(cache.load_scope("token").await.unwrap().is_none());
}
