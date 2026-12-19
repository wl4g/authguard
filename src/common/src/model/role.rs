use serde::{Deserialize, Serialize};

use super::EvaluationContext;
use crate::ResourceUrn;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDefinition {
    pub name: String,
    pub project: Option<String>,
    #[serde(default = "first_version")]
    pub version: u32,
    #[serde(default = "default_active")]
    pub active: bool,
    #[serde(default)]
    pub description: String,
    pub policy_ids: Vec<String>,
    #[serde(default)]
    pub request_config: super::policy::PolicyRequestConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRole {
    pub id: String,
    #[serde(flatten)]
    pub definition: RoleDefinition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleGrantInput {
    pub principal_id: String,
    pub project: String,
    pub role_id: String,
    pub resource_urn: Option<String>,
    #[serde(default)]
    pub conditions: super::EntitlementConditions,
    pub valid_from: Option<i64>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRoleBinding {
    pub id: String,
    #[serde(flatten)]
    pub grant: RoleGrantInput,
    pub granted_by: String,
    pub granted_at: i64,
}

const fn first_version() -> u32 {
    1
}

const fn default_active() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub principal_id: String,
    #[serde(default)]
    pub group_principal_ids: Vec<String>,
    pub action: String,
    pub resource_urn: ResourceUrn,
    #[serde(default)]
    pub parent_urns: Vec<ResourceUrn>,
    #[serde(default)]
    pub context: EvaluationContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDecision {
    pub allowed: bool,
    pub reason: String,
    pub role_binding_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationScope {
    pub allow_resource_urns: Vec<String>,
    pub deny_resource_urns: Vec<String>,
    #[serde(default)]
    pub entitlement: Vec<crate::model::EntitlementAccessRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Effect {
    Allow,
    Deny,
}

impl Effect {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }
}
