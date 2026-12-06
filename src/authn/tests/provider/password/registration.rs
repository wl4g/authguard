use super::*;
use authguard_common::cache::MemoryAuthorizationCache;

fn provider(email_attempts: u32, ip_attempts: u32) -> RegistrationProvider {
    let mut config = RegistrationProperties::default();
    config.public.enabled = false;
    config.rate_limit.email_attempts = email_attempts;
    config.rate_limit.ip_attempts = ip_attempts;
    RegistrationProvider::new(&config, Arc::new(MemoryAuthorizationCache::default()), false)
        .unwrap()
}

#[tokio::test]
async fn locks_email_and_ip_independently_without_extending_the_deadline() {
    let provider = provider(2, 3);
    for last in [1, 2] {
        provider
            .check_rate("email", "owner@example.test", IpAddr::from([192, 0, 2, last]))
            .await
            .unwrap();
    }
    let blocked = provider
        .check_rate("email", "owner@example.test", IpAddr::from([192, 0, 2, 3]))
        .await
        .unwrap_err();
    assert!(matches!(blocked, RegistrationError::RateLimited { retry_after: 259_200 }));
    let key = format!("{}:lock", RegistrationProvider::key("email:email", "owner@example.test"));
    let before = provider.cache.get(&key).await.unwrap();
    assert!(provider
        .check_rate("email", "owner@example.test", IpAddr::from([192, 0, 2, 4]))
        .await
        .is_err());
    assert_eq!(provider.cache.get(&key).await.unwrap(), before);
    let ip = IpAddr::from([198, 51, 100, 1]);
    for number in 0..3 {
        provider.check_rate("email", &format!("other{number}@example.test"), ip).await.unwrap();
    }
    assert!(matches!(
        provider.check_rate("email", "overflow@example.test", ip).await,
        Err(RegistrationError::RateLimited { .. })
    ));
}

#[tokio::test]
async fn concurrent_attempts_cannot_bypass_the_account_threshold() {
    let provider = provider(5, 100);
    let mut tasks = tokio::task::JoinSet::new();
    for index in 1..=32 {
        let provider = provider.clone();
        tasks.spawn(async move {
            provider
                .check_rate("email", "parallel@example.test", IpAddr::from([192, 0, 2, index]))
                .await
                .is_ok()
        });
    }
    let mut allowed = 0;
    while let Some(result) = tasks.join_next().await {
        allowed += usize::from(result.unwrap());
    }
    assert_eq!(allowed, 5);
}

#[tokio::test]
async fn locked_ip_cannot_allocate_more_email_counters() {
    let provider = provider(5, 1);
    let ip = IpAddr::from([192, 0, 2, 1]);
    provider.check_rate("email", "first@example.test", ip).await.unwrap();
    for email in ["blocked@example.test", "another@example.test"] {
        assert!(matches!(
            provider.check_rate("email", email, ip).await,
            Err(RegistrationError::RateLimited { .. })
        ));
        assert!(provider
            .cache
            .get(&RegistrationProvider::key("email:email", email))
            .await
            .unwrap()
            .is_none());
    }
}
