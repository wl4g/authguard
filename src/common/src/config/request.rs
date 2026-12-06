//! Trusted forwarding sources: explicit networks or DNS-discovered proxy peers.

use std::{net::IpAddr, str::FromStr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum TrustedProxy {
    Network(IpNet),
    Host(String),
}

impl FromStr for TrustedProxy {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Ok(network) = value.parse::<IpNet>() {
            return Ok(Self::Network(network));
        }
        if let Ok(address) = value.parse::<IpAddr>() {
            return Ok(Self::Network(IpNet::from(address)));
        }
        let host = value.strip_suffix('.').unwrap_or(value);
        let labels = host.split('.').collect::<Vec<_>>();
        if host.len() <= 253
            && !(labels.len() == 4
                && labels.iter().all(|label| label.bytes().all(|c| c.is_ascii_digit())))
            && labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Ok(Self::Host(host.to_ascii_lowercase()));
        }
        Err("trusted proxy must be an IP address, CIDR or DNS hostname")
    }
}

impl TryFrom<String> for TrustedProxy {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<TrustedProxy> for String {
    fn from(source: TrustedProxy) -> Self {
        match source {
            TrustedProxy::Network(network) => network.to_string(),
            TrustedProxy::Host(host) => host,
        }
    }
}
