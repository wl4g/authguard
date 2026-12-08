//! Business-owned entitlement definitions and small, auditable decisions.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr as _,
};

use super::{PathPattern, ResourceUrn, SegmentPattern, UrnPattern};

/// L1 registration: one service's complete entitlement definitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementDefinitions {
    pub service: String,
    pub entitlements: Vec<EntitlementDefinition>,
}

/// One configurable URN expression with its scopes and runtime conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementDefinition {
    pub urn: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub conditions: BTreeMap<String, serde_json::Value>,
}

/// Fixed runtime mapping inferred from the L0 schema's condition declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementConditionType {
    CidrList,
    Equality,
    TimeWindow,
}

impl EntitlementDefinitions {
    /// Validates semantic constraints the L0 JSON Schema cannot express.
    ///
    /// # Errors
    /// Rejects invalid service names, URNs, scopes or duplicate definitions.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.service.is_empty()
                && self.service.len() <= 128
                && self
                    .service
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "entitlement service must be a stable ASCII name"
        );
        anyhow::ensure!(
            !self.entitlements.is_empty() && self.entitlements.len() <= 4096,
            "definitions require 1 to 4096 entitlements"
        );
        let mut urns = BTreeSet::new();
        for definition in &self.entitlements {
            anyhow::ensure!(
                definition.urn.len() <= 2048
                    && definition.urn.trim() == definition.urn
                    && urns.insert(&definition.urn),
                "invalid or duplicate entitlement URN"
            );
            UrnPattern::from_str(&definition.urn)?;
            anyhow::ensure!(
                !definition.scopes.is_empty() && definition.scopes.len() <= 16,
                "each entitlement requires 1 to 16 scopes"
            );
            let mut scopes = BTreeSet::new();
            for scope in &definition.scopes {
                anyhow::ensure!(
                    !scope.is_empty()
                        && scope.len() <= 32
                        && scope.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'_' | b'-')
                        })
                        && scopes.insert(scope),
                    "invalid or duplicate entitlement scope"
                );
            }
            anyhow::ensure!(
                definition.conditions.len() <= 16,
                "an entitlement may declare at most 16 conditions"
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn definition(&self, urn: &str) -> Option<&EntitlementDefinition> {
        self.entitlements.iter().find(|definition| definition.urn == urn)
    }

    /// Returns whether any registered definition governs the resource region.
    ///
    /// A route resource is a scope root: definitions may narrow data rows
    /// beneath it, so the check is an intersection with the region rooted at
    /// `resource` rather than an exact match.
    #[must_use]
    pub fn governs(&self, resource: &ResourceUrn) -> bool {
        let mut path =
            resource.path.iter().cloned().map(PathPattern::Exact).collect::<Vec<_>>();
        path.push(PathPattern::GlobStar);
        let region = UrnPattern {
            partition: SegmentPattern::Exact(resource.partition.clone()),
            service: SegmentPattern::Exact(resource.service.clone()),
            region: SegmentPattern::Exact(resource.region.clone()),
            tenant: SegmentPattern::Exact(resource.tenant.clone()),
            path,
        };
        self.entitlements.iter().any(|definition| {
            UrnPattern::from_str(&definition.urn)
                .is_ok_and(|pattern| pattern.intersection(&region).is_some())
        })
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

/// A runtime-managed entitlement approver. Bootstrap approvers live in config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementApprover {
    pub principal_id: String,
    pub granted_by: String,
    pub created_at: i64,
}
