//! Accept forwarded client addresses only across an explicitly trusted proxy boundary.

use std::{collections::BTreeSet, net::IpAddr, sync::Arc, time::Duration};

use axum::http::HeaderMap;
use tokio::{sync::Mutex, time::Instant};

use crate::config::{RequestProperties, TrustedProxy};

#[derive(Clone)]
pub struct ClientAddressResolver {
    sources: Vec<TrustedProxy>,
    peers: Arc<Mutex<Option<ProxyPeers>>>,
}

struct ProxyPeers {
    addresses: BTreeSet<IpAddr>,
    expires_at: Instant,
}

impl ClientAddressResolver {
    #[must_use]
    pub fn new(policy: &RequestProperties) -> Self {
        Self { sources: policy.trusted_proxies.clone(), peers: Arc::new(Mutex::new(None)) }
    }

    async fn trusted(&self, peer: IpAddr) -> bool {
        if self.sources.iter().any(|source| {
            matches!(source, TrustedProxy::Network(network) if network.contains(&peer) || network.contains(&peer.to_canonical()))
        }) {
            return true;
        }
        if !self.sources.iter().any(|source| matches!(source, TrustedProxy::Host(_))) {
            return false;
        }
        let mut cached = self.peers.lock().await;
        if let Some(peers) = cached.as_ref().filter(|peers| peers.expires_at > Instant::now()) {
            return peers.addresses.contains(&peer.to_canonical());
        }
        let mut addresses = BTreeSet::new();
        for source in &self.sources {
            if let TrustedProxy::Host(host) = source {
                if let Ok(Ok(peers)) = tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::net::lookup_host((host.as_str(), 0)),
                )
                .await
                {
                    addresses.extend(peers.map(|peer| peer.ip().to_canonical()));
                }
            }
        }
        let trusted = addresses.contains(&peer.to_canonical());
        *cached =
            Some(ProxyPeers { addresses, expires_at: Instant::now() + Duration::from_secs(5) });
        trusted
    }

    /// Walks `X-Forwarded-For` from the trusted proxy boundary towards the client.
    ///
    /// # Errors
    /// Rejects malformed addresses supplied by a trusted forwarding source.
    pub async fn client_ip(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
    ) -> Result<IpAddr, &'static str> {
        let mut client = peer.to_canonical();
        if !self.trusted(peer).await {
            return Ok(client);
        }
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            for address in
                value.to_str().map_err(|_| "invalid forwarded client address")?.rsplit(',')
            {
                client = address
                    .trim()
                    .parse::<IpAddr>()
                    .map_err(|_| "invalid forwarded client address")?
                    .to_canonical();
                if !self.trusted(client).await {
                    return Ok(client);
                }
            }
        }
        Ok(client)
    }
}

#[cfg(test)]
#[path = "../../tests/route/client_address.rs"]
mod tests;
