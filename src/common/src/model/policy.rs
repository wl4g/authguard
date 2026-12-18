//! Persisted authorization catalog data. Evaluation lives in `utils`.

use serde::{Deserialize, Serialize};

/// A batch of versioned policies. Each entry owns its route and conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyManifest {
    pub policies: Vec<PolicyDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDefinition {
    pub urn: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default = "enabled_by_default")]
    pub active: bool,
    #[serde(default = "initial_version")]
    pub version: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_statements", deserialize_with = "require_statements")]
    pub statements: Vec<PolicyStatement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_mapping: Option<super::ResourceFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPolicy {
    pub id: String,
    #[serde(flatten)]
    pub definition: PolicyDefinition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatement {
    pub effect: super::Effect,
    #[serde(default)]
    pub conditions: super::EntitlementConditions,
}

/// Describes the service boundaries registered by a deployment administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectDefinition {
    pub display_name: String,
    pub boundaries: Vec<ProjectBoundary>,
    #[serde(default)]
    pub request_config: PolicyRequestConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyRequestConfig {
    pub allow_permanent: bool,
    pub max_duration_seconds: Option<u32>,
}

impl PolicyRequestConfig {
    #[must_use]
    pub fn allows(&self, duration_seconds: Option<u32>) -> bool {
        duration_seconds.map_or(self.allow_permanent, |duration| {
            duration != 0 && self.max_duration_seconds.is_some_and(|max| duration <= max)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectBoundary {
    pub service: String,
    #[serde(default = "default_partition")]
    pub partition: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

impl ProjectDefinition {
    /// # Errors
    /// Rejects malformed project keys and reserved system boundaries.
    pub fn validate(&self, key: &str) -> anyhow::Result<()> {
        use std::collections::BTreeSet;
        anyhow::ensure!(valid_id(key, true) && key != "system", "invalid business project key");
        anyhow::ensure!(!self.display_name.trim().is_empty(), "project display name is required");
        anyhow::ensure!(
            self.request_config.max_duration_seconds != Some(0),
            "maximum request duration must be positive"
        );
        anyhow::ensure!(
            (1..=64).contains(&self.boundaries.len()),
            "project requires between 1 and 64 service boundaries"
        );
        let mut boundaries = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        for boundary in &self.boundaries {
            anyhow::ensure!(
                boundary.service != "authguard"
                    && [&boundary.service, &boundary.partition, &boundary.region]
                        .into_iter()
                        .all(|segment| valid_id(segment, true))
                    && boundaries.insert((
                        &boundary.service,
                        &boundary.partition,
                        &boundary.region
                    )),
                "invalid, reserved or repeated project boundary"
            );
            anyhow::ensure!(
                boundary.hosts.iter().all(|host| {
                    crate::config::ApplicationProperties::request_host(host).as_deref()
                        == Some(host)
                        && !host.ends_with('.')
                        && hosts.insert(host)
                }),
                "project hosts must be canonical and unique"
            );
        }
        Ok(())
    }
}

impl ProjectBoundary {
    #[must_use]
    pub fn covers(&self, route: &PolicyRoute<'_>) -> bool {
        self.service == route.service
            && self.partition == route.partition
            && self.region == route.region
    }
}

fn default_partition() -> String {
    "default".into()
}

fn default_region() -> String {
    "global".into()
}

#[derive(Debug)]
pub struct PolicyRoute<'a> {
    pub partition: &'a str,
    pub service: &'a str,
    pub region: &'a str,
    pub project: &'a str,
    pub pattern: super::UrnPattern,
}

impl PolicyRoute<'_> {
    /// The collection marker whose direct children can be projected as row constraints.
    #[must_use]
    pub fn collection_marker(&self, method: Option<&str>) -> Option<&str> {
        let [.., super::PathPattern::Exact(marker), super::PathPattern::GlobStar] =
            self.pattern.path.as_slice()
        else {
            return None;
        };
        (method == Some("GET")).then_some(marker.as_str())
    }
}

impl PolicyDefinition {
    /// Parses and validates the route and all statements.
    ///
    /// # Errors
    /// Rejects malformed identifiers, methods, resources and conditions.
    pub fn route(&self) -> anyhow::Result<PolicyRoute<'_>> {
        let segments: Vec<&str> = self.urn.splitn(7, ':').collect();
        let ["urn", "iam", partition, service, region, project, _path] = segments.as_slice() else {
            anyhow::bail!(
                "expected urn:iam:<partition>:<service>:<region>:<project>:<resource_path>"
            );
        };
        anyhow::ensure!(
            self.urn.len() <= 2048
                && [partition, service, region, project]
                    .into_iter()
                    .all(|segment| valid_id(segment, true)),
            "policy URN requires exact lowercase partition, service, region and project"
        );
        anyhow::ensure!(valid_id(&self.scope, false), "invalid scope {}", self.scope);
        anyhow::ensure!(
            self.version > 0 && i32::try_from(self.version).is_ok(),
            "invalid policy version"
        );
        if let Some(method) = self.method.as_deref() {
            anyhow::ensure!(
                matches!(
                    method,
                    "GET"
                        | "HEAD"
                        | "POST"
                        | "PUT"
                        | "PATCH"
                        | "DELETE"
                        | "OPTIONS"
                        | "CONNECT"
                        | "TRACE"
                ),
                "invalid policy HTTP method"
            );
        }
        anyhow::ensure!(
            (1..=64).contains(&self.statements.len()),
            "a policy requires one to 64 statements"
        );
        for statement in &self.statements {
            statement.conditions.validate()?;
        }
        let route = PolicyRoute { partition, service, region, project, pattern: self.urn.parse()? };
        if let Some(mapping) = &self.resource_mapping {
            mapping.validate()?;
            for marker in mapping.field_map.keys() {
                let matches = route
                    .pattern
                    .path
                    .windows(2)
                    .filter(|pair| {
                        matches!(&pair[0], super::PathPattern::Exact(field) if field == marker)
                            && (!matches!(pair[1], super::PathPattern::GlobStar)
                                || route.collection_marker(self.method.as_deref()) == Some(marker))
                    })
                    .count();
                anyhow::ensure!(
                    matches == 1,
                    "resource mapping field {marker} must identify one path segment followed by a value"
                );
            }
        }
        Ok(route)
    }
}

impl PolicyManifest {
    /// Checks logical scope identity and route overlaps before publication.
    ///
    /// # Errors
    /// Rejects repeated revisions, moved routes and overlapping scopes at equal priority.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=4096).contains(&self.policies.len()),
            "a policy batch requires one to 4096 entries"
        );
        self.validate_catalog()
    }

    /// Validates the combined definitions in storage.
    ///
    /// # Errors
    /// Rejects invalid definitions, conflicting versions and overlapping routes at equal priority.
    pub fn validate_catalog(&self) -> anyhow::Result<()> {
        use std::collections::{BTreeMap, BTreeSet};
        let mut scopes = BTreeMap::new();
        let mut versions = BTreeSet::new();
        let mut routes = BTreeMap::<_, Vec<(&super::UrnPattern, &str)>>::new();
        let mut patterns = Vec::with_capacity(self.policies.len());
        for definition in &self.policies {
            patterns.push(definition.route()?);
        }
        for (definition, route) in self.policies.iter().zip(&patterns) {
            let key = (route.service, route.project, definition.scope.as_str());
            anyhow::ensure!(
                versions.insert((key, definition.version)),
                "duplicate version of scope {}",
                definition.scope
            );
            let identity = (&definition.urn, &definition.method);
            if let Some(existing) = scopes.insert(key, identity) {
                anyhow::ensure!(
                    existing == identity,
                    "scope {} changes its route",
                    definition.scope
                );
                continue;
            }
            let rank = route.pattern.route_rank(definition.method.is_some());
            let candidates = routes
                .entry((
                    route.partition,
                    route.service,
                    route.region,
                    route.project,
                    rank,
                    definition.method.as_deref(),
                ))
                .or_default();
            for (other, other_scope) in &*candidates {
                anyhow::ensure!(
                    route.pattern.intersection(other).is_none(),
                    "ambiguous route for scopes {} and {other_scope}",
                    definition.scope
                );
            }
            candidates.push((&route.pattern, definition.scope.as_str()));
        }
        Ok(())
    }

    /// Applies the trusted source boundary of the built-in manifest.
    ///
    /// # Errors
    /// Rejects invalid records or definitions outside the `AuthGuard` system boundary.
    pub fn validate_system(&self) -> anyhow::Result<()> {
        self.validate()?;
        anyhow::ensure!(!self.policies.is_empty(), "the system manifest is empty");
        for definition in &self.policies {
            let route = definition.route()?;
            anyhow::ensure!(
                (route.partition, route.service, route.region, route.project)
                    == ("default", "authguard", "global", "system"),
                "system policy {} is outside the AuthGuard system boundary",
                definition.scope
            );
        }
        Ok(())
    }
}

fn valid_id(value: &str, lowercase: bool) -> bool {
    value.len() <= 128
        && value.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && value.bytes().all(|byte| {
            byte.is_ascii_digit()
                || byte.is_ascii_lowercase()
                || !lowercase && byte.is_ascii_uppercase()
                || matches!(byte, b'.' | b'_' | b'-')
        })
}

const fn enabled_by_default() -> bool {
    true
}

const fn initial_version() -> u32 {
    1
}

fn default_statements() -> Vec<PolicyStatement> {
    vec![PolicyStatement {
        effect: super::Effect::Allow,
        conditions: super::EntitlementConditions::default(),
    }]
}

fn require_statements<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<PolicyStatement>, D::Error> {
    let statements = Vec::<PolicyStatement>::deserialize(deserializer)?;
    if statements.is_empty() {
        Err(serde::de::Error::custom("statements must be a nonempty array"))
    } else {
        Ok(statements)
    }
}
