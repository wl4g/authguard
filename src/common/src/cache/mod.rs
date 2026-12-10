mod memory;
#[cfg(feature = "redis-cache")]
mod redis;

use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "redis-cache")]
use anyhow::Context as _;
use async_trait::async_trait;

use crate::config::AppConfig;
pub use memory::MemoryAuthorizationCache;
#[cfg(feature = "redis-cache")]
pub use redis::RedisAuthorizationCache;

#[async_trait]
pub trait ICache: Send + Sync {
    /// Reads unexpired protocol state without consuming its challenge.
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>>;

    /// Atomically increments a counter whose window starts on the first attempt.
    async fn increment(&self, key: &str, ttl: Duration) -> anyhow::Result<u64>;

    /// Stores a value only when the key does not already exist.
    async fn put_if_absent(&self, key: &str, value: &[u8], ttl: Duration) -> anyhow::Result<bool>;

    /// Atomically returns and removes a value.
    async fn take(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>>;

    async fn ping(&self) -> anyhow::Result<()>;
}

#[async_trait]
pub trait IAuthorizationCache: Send + Sync {
    async fn store_scope(
        &self,
        token: &str,
        encoded_context: &str,
        ttl: Duration,
    ) -> anyhow::Result<()>;
    async fn load_scope(&self, token: &str) -> anyhow::Result<Option<String>>;
    /// Replaces one access-set key with `values` and refreshes its TTL.
    async fn replace_set(&self, key: &str, values: &[String], ttl: Duration) -> anyhow::Result<()>;
    /// Returns `None` when the set has expired, otherwise membership.
    async fn set_contains(&self, key: &str, value: &str) -> anyhow::Result<Option<bool>>;
    async fn ping(&self) -> anyhow::Result<()>;
}

/// Opens the configured authorization cache implementation.
///
/// # Errors
///
/// Returns an error when the provider is unsupported or cannot be initialized.
pub async fn init() -> anyhow::Result<Arc<dyn IAuthorizationCache>> {
    let app_config = AppConfig::get();
    let config = app_config.get_cache();
    match config.provider.to_ascii_lowercase().as_str() {
        "memory" => Ok(Arc::new(MemoryAuthorizationCache::new(&config.memory))),
        "redis" | "redis_cluster" => {
            #[cfg(feature = "redis-cache")]
            {
                Ok(Arc::new(
                    RedisAuthorizationCache::connect(&config.redis)
                        .await
                        .context("open Redis Cluster authorization cache")?,
                ))
            }
            #[cfg(not(feature = "redis-cache"))]
            {
                anyhow::bail!("Redis cache support is not enabled in this service build")
            }
        }
        provider => anyhow::bail!("unsupported authorization cache provider `{provider}`"),
    }
}

/// Opens the configured cache through the protocol-neutral cache interface.
///
/// # Errors
///
/// Returns an error when the provider is unsupported or cannot be initialized.
pub async fn open_cache() -> anyhow::Result<Arc<dyn ICache>> {
    let app_config = AppConfig::get();
    open_protocol_cache(app_config.get_cache()).await
}

/// Opens protocol state from an explicit service configuration snapshot.
///
/// # Errors
/// Returns unsupported-provider or connection errors.
pub async fn open_protocol_cache(
    config: &crate::config::CacheProperties,
) -> anyhow::Result<Arc<dyn ICache>> {
    match config.provider.to_ascii_lowercase().as_str() {
        "memory" => Ok(Arc::new(MemoryAuthorizationCache::new(&config.memory))),
        "redis" | "redis_cluster" => {
            #[cfg(feature = "redis-cache")]
            {
                Ok(Arc::new(
                    RedisAuthorizationCache::connect(&config.redis)
                        .await
                        .context("open Redis Cluster cache")?,
                ))
            }
            #[cfg(not(feature = "redis-cache"))]
            {
                anyhow::bail!("Redis cache support is not enabled in this service build")
            }
        }
        provider => anyhow::bail!("unsupported cache provider `{provider}`"),
    }
}
