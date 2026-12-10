use std::time::Duration;

use async_trait::async_trait;
use redis::cluster::ClusterClientBuilder;
use redis::cluster_async::ClusterConnection;
use redis::AsyncCommands as _;
use sha2::{Digest as _, Sha256};
use tokio::time::sleep;

use super::{IAuthorizationCache, ICache};
use crate::config::RedisClusterProperties;

#[derive(Clone)]
pub struct RedisAuthorizationCache {
    connection: ClusterConnection,
    key_prefix: String,
}

impl RedisAuthorizationCache {
    /// Connects to Redis Cluster and verifies the initial topology.
    ///
    /// # Errors
    ///
    /// Returns an error when nodes, credentials, or topology are unavailable.
    pub async fn connect(config: &RedisClusterProperties) -> anyhow::Result<Self> {
        let mut builder = ClusterClientBuilder::new(config.nodes.clone())
            .connection_timeout(config.connection_timeout)
            .response_timeout(config.response_timeout)
            .retries(config.retries)
            .max_retry_wait(duration_millis(config.max_retry_wait))
            .min_retry_wait(duration_millis(config.min_retry_wait));
        if !config.username.is_empty() {
            builder = builder.username(&config.username);
        }
        if !config.password.is_empty() {
            builder = builder.password(&config.password);
        }
        let client = builder.build()?;
        for attempt in 0..=config.retries {
            let connection = async {
                let mut connection = client.get_async_connection().await?;
                redis::cmd("PING").query_async::<String>(&mut connection).await?;
                redis::RedisResult::Ok(connection)
            }
            .await;
            match connection {
                Ok(connection) => {
                    return Ok(Self {
                        connection,
                        key_prefix: config.key_prefix.trim_end_matches(':').to_string(),
                    });
                }
                Err(error) if attempt < config.retries => {
                    let delay = retry_delay(config.min_retry_wait, config.max_retry_wait, attempt);
                    tracing::warn!(
                        %error,
                        attempt = attempt + 1,
                        max_attempts = config.retries + 1,
                        retry_delay_ms = delay.as_millis(),
                        "Redis Cluster is not ready; retrying initial connection"
                    );
                    sleep(delay).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
        unreachable!("the inclusive Redis connection-attempt loop always executes")
    }

    fn scope_key(&self, token: &str) -> String {
        scope_key(&self.key_prefix, token)
    }

    fn cache_key(&self, key: &str) -> String {
        format!("{}:{}", self.key_prefix, key.trim_start_matches(':'))
    }
}

fn scope_key(key_prefix: &str, token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    // Do not use a constant Redis Cluster hash tag here. Scope tokens are
    // independent single-key records, so hashing the complete key distributes
    // them across all cluster slots instead of concentrating traffic on one
    // primary.
    format!("{key_prefix}:scope:v3:{digest:x}")
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn retry_delay(minimum: Duration, maximum: Duration, attempt: u32) -> Duration {
    minimum.saturating_mul(1_u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX)).min(maximum)
}

#[async_trait]
impl IAuthorizationCache for RedisAuthorizationCache {
    async fn store_scope(
        &self,
        token: &str,
        encoded_context: &str,
        ttl: Duration,
    ) -> anyhow::Result<()> {
        let mut connection = self.connection.clone();
        connection
            .set_ex::<_, _, ()>(self.scope_key(token), encoded_context, ttl.as_secs())
            .await?;
        Ok(())
    }

    async fn load_scope(&self, token: &str) -> anyhow::Result<Option<String>> {
        let mut connection = self.connection.clone();
        Ok(connection.get(self.scope_key(token)).await?)
    }

    async fn replace_set(&self, key: &str, values: &[String], ttl: Duration) -> anyhow::Result<()> {
        let mut connection = self.connection.clone();
        let cache_key = self.cache_key(key);
        let mut pipe = redis::pipe();
        pipe.cmd("DEL").arg(&cache_key).ignore();
        if !values.is_empty() {
            pipe.cmd("SADD").arg(&cache_key).arg(values).ignore();
            pipe.cmd("EXPIRE").arg(&cache_key).arg(ttl.as_secs().max(1)).ignore();
        }
        pipe.query_async::<()>(&mut connection).await?;
        Ok(())
    }

    async fn set_contains(&self, key: &str, value: &str) -> anyhow::Result<Option<bool>> {
        let mut connection = self.connection.clone();
        let cache_key = self.cache_key(key);
        let exists: bool = connection.exists(&cache_key).await?;
        if !exists {
            return Ok(None);
        }
        Ok(Some(connection.sismember(cache_key, value).await?))
    }

    async fn ping(&self) -> anyhow::Result<()> {
        let mut connection = self.connection.clone();
        redis::cmd("PING").query_async::<String>(&mut connection).await?;
        Ok(())
    }
}

#[async_trait]
impl ICache for RedisAuthorizationCache {
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let mut connection = self.connection.clone();
        Ok(connection.get(self.cache_key(key)).await?)
    }

    async fn increment(&self, key: &str, ttl: Duration) -> anyhow::Result<u64> {
        let mut connection = self.connection.clone();
        Ok(redis::cmd("EVAL")
            .arg(
                "local count = redis.call('INCR', KEYS[1]); \
             if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]); end; return count",
            )
            .arg(1)
            .arg(self.cache_key(key))
            .arg(duration_millis(ttl).max(1))
            .query_async(&mut connection)
            .await?)
    }

    async fn put_if_absent(&self, key: &str, value: &[u8], ttl: Duration) -> anyhow::Result<bool> {
        let mut connection = self.connection.clone();
        let response = redis::cmd("SET")
            .arg(self.cache_key(key))
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl.as_secs().max(1))
            .query_async::<Option<String>>(&mut connection)
            .await?;
        Ok(response.is_some())
    }

    async fn take(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let mut connection = self.connection.clone();
        Ok(redis::cmd("GETDEL").arg(self.cache_key(key)).query_async(&mut connection).await?)
    }

    async fn ping(&self) -> anyhow::Result<()> {
        let mut connection = self.connection.clone();
        redis::cmd("PING").query_async::<String>(&mut connection).await?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/cache/redis.rs"]
mod tests;
