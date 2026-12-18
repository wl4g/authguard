//! Product-wide configuration constants.

/// Default path mounted into both `AuthGuard` services.
pub const DEFAULT_CONFIG: &str = "/etc/authguard/authguard.yaml";

/// Fully expanded reference used by configuration contract tests.
#[cfg(test)]
pub(crate) const DEFAULT_CONFIG_YAML: &str = include_str!("../../../../etc/authguard.yaml");

/// Environment prefix used for Spring Boot-like nested property overrides.
pub const ENV_PREFIX: &str = "AUTHGUARD__";

/// Deployment-only credential bundle supplied by CSI or Vault.
pub const CONFIG_ENV_FILE_ENV: &str = "AG_RUNTIME_CONFIG_ENV_FILE";

/// Gateway-verified canonical access token header.
pub const CANONICAL_TOKEN_HEADER: &str = "authorization";
/// Canonical JWT principal identifier claim.
pub const PRINCIPAL_ID_CLAIM: &str = "principal_id";
/// Canonical JWT principal classification claim.
pub const PRINCIPAL_KIND_CLAIM: &str = "principal_kind";
/// Canonical JWT stable group identifier claim.
pub const PRINCIPAL_GROUPS_CLAIM: &str = "authguard_group_ids";
