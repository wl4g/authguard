mod context;
mod sql;
mod urn;

pub(crate) use context::AccessContextSigner;
pub use context::{
    AccessContext, AccessContextError, AccessContextInput, EntitlementAccessRecord, ResourceFilter,
};
pub use sql::SqlCompileError;
pub use sql::{PathMap, ResourceSqlMapping, SegmentMap, SqlScope};
pub use urn::UrnError;
pub use urn::{PathPattern, ResourceUrn, SegmentPattern, UrnPattern};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGrantSet {
    pub allow_resource_urns: Vec<String>,
    pub deny_resource_urns: Vec<String>,
    pub entitlement: Vec<EntitlementAccessRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAccess {
    pub principal_id: String,
    pub action: String,
    pub resource_urn: String,
    pub grants: AccessGrantSet,
}

impl RequestAccess {
    #[must_use]
    pub fn from_context(context: &AccessContext) -> Self {
        Self {
            principal_id: context.principal_id.clone(),
            action: context.action.clone(),
            resource_urn: context.resource_urn.clone(),
            grants: AccessGrantSet::from_context(context),
        }
    }

    #[must_use]
    pub fn from_grants(grants: AccessGrantSet) -> Self {
        Self {
            principal_id: String::new(),
            action: String::new(),
            resource_urn: String::new(),
            grants,
        }
    }
}

impl AccessGrantSet {
    #[must_use]
    pub fn new(allow_resource_urns: Vec<String>, deny_resource_urns: Vec<String>) -> Self {
        Self { allow_resource_urns, deny_resource_urns, entitlement: Vec::new() }
    }

    #[must_use]
    pub fn with_entitlement(
        allow_resource_urns: Vec<String>,
        deny_resource_urns: Vec<String>,
        entitlement: Vec<EntitlementAccessRecord>,
    ) -> Self {
        Self { allow_resource_urns, deny_resource_urns, entitlement }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self {
            allow_resource_urns: Vec::new(),
            deny_resource_urns: Vec::new(),
            entitlement: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_context(context: &AccessContext) -> Self {
        Self::with_entitlement(
            context.allow_resource_urns.clone(),
            context.deny_resource_urns.clone(),
            context.entitlement.clone(),
        )
    }
}
