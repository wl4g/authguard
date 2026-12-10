use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Mutex;

use super::{IAuthorizationCache, ICache};
use crate::config::MemoryCacheProperties;
use crate::epoch_seconds;

pub struct MemoryAuthorizationCache {
    scopes: Mutex<MemoryScopes>,
    sets: Mutex<HashMap<String, MemorySet>>,
    values: Mutex<HashMap<String, MemoryValue>>,
    max_capacity: usize,
    default_ttl: Duration,
}

struct MemoryScopes {
    entries: HashMap<String, MemoryScope>,
    next_access_sequence: u64,
}

struct MemoryScope {
    encoded_context: String,
    expires_at_epoch_seconds: u64,
    last_access_sequence: u64,
}

struct MemoryValue {
    value: Vec<u8>,
    expires_at_epoch_seconds: u64,
}

struct MemorySet {
    values: std::collections::HashSet<String>,
    expires_at_epoch_seconds: u64,
}

impl MemoryAuthorizationCache {
    #[must_use]
    pub fn new(config: &MemoryCacheProperties) -> Self {
        Self {
            scopes: Mutex::new(MemoryScopes {
                entries: HashMap::with_capacity(config.initial_capacity.min(config.max_capacity)),
                next_access_sequence: 0,
            }),
            sets: Mutex::new(HashMap::new()),
            values: Mutex::new(HashMap::new()),
            max_capacity: config.max_capacity,
            default_ttl: config.ttl,
        }
    }

    fn expires_at(ttl: Duration) -> u64 {
        let effective_ttl = ttl.as_secs().max(1);
        epoch_seconds().saturating_add(effective_ttl)
    }
}

#[async_trait]
impl ICache for MemoryAuthorizationCache {
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let now = epoch_seconds();
        let mut values = self.values.lock().await;
        values.retain(|_, value| value.expires_at_epoch_seconds > now);
        Ok(values.get(key).map(|entry| entry.value.clone()))
    }

    async fn increment(&self, key: &str, ttl: Duration) -> anyhow::Result<u64> {
        let now = epoch_seconds();
        let mut values = self.values.lock().await;
        values.retain(|_, value| value.expires_at_epoch_seconds > now);
        if !values.contains_key(key) && values.len() >= self.max_capacity {
            anyhow::bail!("authentication state cache capacity is exhausted");
        }
        let entry = values.entry(key.into()).or_insert_with(|| MemoryValue {
            value: b"0".to_vec(),
            expires_at_epoch_seconds: Self::expires_at(ttl),
        });
        let count = std::str::from_utf8(&entry.value)?
            .parse::<u64>()?
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("rate counter is exhausted"))?;
        entry.value = count.to_string().into_bytes();
        Ok(count)
    }

    async fn put_if_absent(&self, key: &str, value: &[u8], ttl: Duration) -> anyhow::Result<bool> {
        let now = epoch_seconds();
        let mut values = self.values.lock().await;
        values.retain(|_, value| value.expires_at_epoch_seconds > now);
        if values.contains_key(key) {
            return Ok(false);
        }
        if values.len() >= self.max_capacity {
            anyhow::bail!("authentication state cache capacity is exhausted");
        }
        values.insert(
            key.to_string(),
            MemoryValue { value: value.to_vec(), expires_at_epoch_seconds: Self::expires_at(ttl) },
        );
        Ok(true)
    }

    async fn take(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let now = epoch_seconds();
        let mut values = self.values.lock().await;
        values.retain(|_, value| value.expires_at_epoch_seconds > now);
        Ok(values.remove(key).map(|value| value.value))
    }

    async fn ping(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

impl Default for MemoryAuthorizationCache {
    fn default() -> Self {
        Self::new(&MemoryCacheProperties::default())
    }
}

#[async_trait]
impl IAuthorizationCache for MemoryAuthorizationCache {
    async fn store_scope(
        &self,
        token: &str,
        encoded_context: &str,
        ttl: Duration,
    ) -> anyhow::Result<()> {
        let mut scopes = self.scopes.lock().await;
        let now = epoch_seconds();
        scopes.entries.retain(|_, scope| scope.expires_at_epoch_seconds > now);
        if !scopes.entries.contains_key(token) && scopes.entries.len() >= self.max_capacity {
            let least_recently_used = scopes
                .entries
                .iter()
                .min_by_key(|(_, scope)| scope.last_access_sequence)
                .map(|(token, _)| token.clone());
            if let Some(token) = least_recently_used {
                scopes.entries.remove(&token);
            }
        }
        scopes.next_access_sequence = scopes.next_access_sequence.saturating_add(1);
        let last_access_sequence = scopes.next_access_sequence;
        scopes.entries.insert(
            token.to_string(),
            MemoryScope {
                encoded_context: encoded_context.to_string(),
                expires_at_epoch_seconds: Self::expires_at(ttl.min(self.default_ttl)),
                last_access_sequence,
            },
        );
        Ok(())
    }

    async fn load_scope(&self, token: &str) -> anyhow::Result<Option<String>> {
        let mut scopes = self.scopes.lock().await;
        let now = epoch_seconds();
        scopes.entries.retain(|_, scope| scope.expires_at_epoch_seconds > now);
        scopes.next_access_sequence = scopes.next_access_sequence.saturating_add(1);
        let next_access_sequence = scopes.next_access_sequence;
        Ok(scopes.entries.get_mut(token).map(|scope| {
            scope.last_access_sequence = next_access_sequence;
            scope.encoded_context.clone()
        }))
    }

    async fn replace_set(&self, key: &str, values: &[String], ttl: Duration) -> anyhow::Result<()> {
        let now = epoch_seconds();
        let mut sets = self.sets.lock().await;
        sets.retain(|_, set| set.expires_at_epoch_seconds > now);
        if !sets.contains_key(key) && sets.len() >= self.max_capacity {
            anyhow::bail!("authorization set cache capacity is exhausted");
        }
        sets.insert(
            key.to_string(),
            MemorySet {
                values: values.iter().cloned().collect(),
                expires_at_epoch_seconds: Self::expires_at(ttl.min(self.default_ttl)),
            },
        );
        Ok(())
    }

    async fn set_contains(&self, key: &str, value: &str) -> anyhow::Result<Option<bool>> {
        let now = epoch_seconds();
        let mut sets = self.sets.lock().await;
        sets.retain(|_, set| set.expires_at_epoch_seconds > now);
        Ok(sets.get(key).map(|set| set.values.contains(value)))
    }

    async fn ping(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/cache/memory.rs"]
mod tests;
