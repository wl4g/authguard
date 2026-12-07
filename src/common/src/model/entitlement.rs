//! Business-owned URN catalog and small, auditable entitlement decisions.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr as _,
};

use super::UrnPattern;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct EntitlementUrn {
    pub urn: String,
    pub name: String,
    #[serde(default)]
    pub parent_urn: Option<String>,
    pub requestable: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementCatalog {
    pub version: u32,
    pub urns: Vec<EntitlementUrn>,
}

impl EntitlementCatalog {
    /// Validates a complete catalog before any definitions are persisted.
    ///
    /// # Errors
    /// Rejects duplicate URNs, invalid prefixes, missing parents and cycles.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.version == 1, "unsupported entitlement catalog version");
        anyhow::ensure!(
            !self.urns.is_empty() && self.urns.len() <= 4096,
            "catalog requires 1 to 4096 URN definitions"
        );
        let mut nodes = BTreeMap::new();
        for node in &self.urns {
            anyhow::ensure!(
                node.urn.len() <= 2048
                    && node.urn.trim() == node.urn
                    && !node.name.trim().is_empty()
                    && node.name.len() <= 256,
                "invalid entitlement URN or display name"
            );
            UrnPattern::from_str(&node.urn)?;
            anyhow::ensure!(nodes.insert(&node.urn, node).is_none(), "duplicate entitlement URN");
        }
        for node in &self.urns {
            let mut visited = BTreeSet::new();
            let mut current = node;
            while let Some(parent) = &current.parent_urn {
                anyhow::ensure!(
                    visited.insert(&current.urn),
                    "entitlement catalog contains a cycle"
                );
                let parent = nodes
                    .get(parent)
                    .ok_or_else(|| anyhow::anyhow!("entitlement parent URN is missing"))?;
                anyhow::ensure!(
                    current.urn != parent.urn
                        && UrnPattern::from_str(&parent.urn)?
                            .contains_pattern(&UrnPattern::from_str(&current.urn)?),
                    "entitlement child must be within its parent URN prefix"
                );
                current = parent;
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn enabled(&self, urn: &str) -> bool {
        let Some(mut node) = self.urns.iter().find(|node| node.urn == urn) else {
            return false;
        };
        loop {
            if !node.enabled {
                return false;
            }
            let Some(parent) = &node.parent_urn else {
                return true;
            };
            let Some(next) = self.urns.iter().find(|item| &item.urn == parent) else {
                return false;
            };
            node = next;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntitlementRequestStatus {
    Pending,
    Approved,
    Rejected,
    Cancelled,
}

impl EntitlementRequestStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
            Self::Cancelled => "CANCELLED",
        }
    }
}

impl TryFrom<String> for EntitlementRequestStatus {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "PENDING" => Ok(Self::Pending),
            "APPROVED" => Ok(Self::Approved),
            "REJECTED" => Ok(Self::Rejected),
            "CANCELLED" => Ok(Self::Cancelled),
            _ => Err("invalid entitlement request status"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementRequest {
    pub id: String,
    pub principal_id: String,
    pub resource_urn: String,
    pub reason: String,
    pub status: EntitlementRequestStatus,
    pub reviewer_id: Option<String>,
    pub review_note: String,
    pub created_at: i64,
    pub decided_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementGrant {
    pub id: String,
    pub principal_id: String,
    pub resource_urn: String,
    pub granted_by: String,
    pub created_at: i64,
    pub revoked_by: Option<String>,
    pub revoked_at: Option<i64>,
}
