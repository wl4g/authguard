use std::{error::Error, fmt, str::FromStr, time::Instant};

pub use crate::sdk::authz::model::{SqlCompileError, UrnError};

use crate::sdk::authz::{
    access::{self, AccessError},
    model::{
        AccessContext, AccessContextError, EntitlementAccessRecord, PathPattern, RequestAccess,
        ResourceSqlMapping, SqlScope, UrnPattern,
    },
};

pub const ACCESS_CONTEXT_HEADER: &str = "x-authguard-context";
pub const SCOPE_TOKEN_HEADER: &str = "x-authguard-scope-token";
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Encodes the trusted, versioned context returned by Authguard extAuth.
///
/// # Errors
///
/// Returns an error when JSON serialization fails.
pub fn encode_access_context(context: &AccessContext) -> Result<String, serde_json::Error> {
    context.encode()
}

/// Decodes the trusted, versioned context returned by Authguard extAuth.
///
/// # Errors
///
/// Returns an error for malformed `Base64URL`, JSON, or unsupported versions.
pub fn decode_access_context(encoded: &str) -> Result<AccessContext, AccessContextError> {
    let started = Instant::now();
    match decode_access_context_internal(encoded) {
        Ok(context) => {
            tracing::debug!(
                event = "authguard.access_context.decode.succeeded",
                principal_id = %context.principal_id,
                action = %context.action,
                allow_count = context.allow_resource_urns.len(),
                deny_count = context.deny_resource_urns.len(),
                policy_revision = context.policy_revision,
                duration_ms = elapsed_millis(started),
            );
            Ok(context)
        }
        Err(error) => {
            tracing::debug!(
                event = "authguard.access_context.decode.failed",
                error_category = access_context_error_category(&error),
                duration_ms = elapsed_millis(started),
            );
            Err(error)
        }
    }
}

pub(crate) fn decode_access_context_internal(
    encoded: &str,
) -> Result<AccessContext, AccessContextError> {
    AccessContext::decode(encoded)
}

/// Encodes and signs a context for direct HTTP-header delivery.
///
/// # Errors
///
/// Returns an error for invalid serialization or signing keys.
pub fn sign_access_context(
    context: &AccessContext,
    key: impl AsRef<[u8]>,
) -> Result<String, AccessContextError> {
    let encoded = context.encode()?;
    crate::sdk::authz::model::AccessContextSigner::new(key)?.sign_encoded(&encoded)
}

#[derive(Debug)]
pub enum CurrentScopeError {
    Access(AccessError),
    Compile(SqlCompileError),
}

impl fmt::Display for CurrentScopeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access(error) => write!(formatter, "{error}"),
            Self::Compile(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for CurrentScopeError {}

impl From<AccessError> for CurrentScopeError {
    fn from(error: AccessError) -> Self {
        Self::Access(error)
    }
}

impl From<SqlCompileError> for CurrentScopeError {
    fn from(error: SqlCompileError) -> Self {
        Self::Compile(error)
    }
}

/// Parses a Resource URN pattern.
///
/// # Errors
///
/// Returns [`UrnError`] when the URN does not follow Authguard's supported
/// `urn:iam:<partition>:<service>:<region>:<project>:<path>` form.
pub fn parse_urn_pattern(raw: &str) -> Result<UrnPattern, UrnError> {
    UrnPattern::from_str(raw)
}

/// Compiles allow/deny Resource URN strings into a SQL scope for a table mapping.
///
/// # Errors
///
/// Returns [`SqlCompileError`] when a Resource URN is invalid or cannot be
/// represented safely as SQL predicates for the supplied mapping.
pub fn compile_scope<A, D>(
    mapping: &ResourceSqlMapping,
    allow: A,
    deny: D,
) -> Result<SqlScope, SqlCompileError>
where
    A: IntoIterator,
    A::Item: AsRef<str>,
    D: IntoIterator,
    D::Item: AsRef<str>,
{
    let allow = allow.into_iter().map(|item| item.as_ref().to_string()).collect::<Vec<_>>();
    let deny = deny.into_iter().map(|item| item.as_ref().to_string()).collect::<Vec<_>>();
    observe_scope_compilation(allow.len(), deny.len(), || {
        compile_scope_internal(mapping, &allow, &deny)
    })
}

fn observe_scope_compilation(
    allow_count: usize,
    deny_count: usize,
    compile: impl FnOnce() -> Result<SqlScope, SqlCompileError>,
) -> Result<SqlScope, SqlCompileError> {
    let started = Instant::now();
    tracing::debug!(
        event = "authguard.sql_scope.compile.started",
        allow_count = allow_count,
        deny_count = deny_count,
    );
    let result = compile();
    match &result {
        Ok(scope) => tracing::debug!(
            event = "authguard.sql_scope.compile.succeeded",
            allow_count = allow_count,
            deny_count = deny_count,
            scope_kind = scope_kind(scope),
            parameter_count = scope.params.len(),
            duration_ms = elapsed_millis(started),
        ),
        Err(error) => tracing::debug!(
            event = "authguard.sql_scope.compile.failed",
            allow_count = allow_count,
            deny_count = deny_count,
            error_category = sql_compile_error_category(error),
            duration_ms = elapsed_millis(started),
        ),
    }
    result
}

fn compile_scope_internal(
    mapping: &ResourceSqlMapping,
    allow: &[String],
    deny: &[String],
) -> Result<SqlScope, SqlCompileError> {
    let allow = parse_patterns(allow)?;
    let deny = parse_patterns(deny)?;
    mapping.compile_scope(&allow, &deny)
}

/// Compiles the current execution context's grants into a SQL scope.
///
/// # Errors
///
/// Returns [`CurrentScopeError::Access`] when no grants are present, or
/// [`CurrentScopeError::Compile`] when the grants cannot be represented safely
/// as SQL predicates for the supplied mapping.
pub fn current_scope(mapping: &ResourceSqlMapping) -> Result<SqlScope, CurrentScopeError> {
    let grants = access::require_current()?;
    Ok(compile_scope(
        mapping,
        grants.allow_resource_urns.iter().map(String::as_str),
        grants.deny_resource_urns.iter().map(String::as_str),
    )?)
}

/// Validates the current request action and compiles its grants into a SQL scope.
///
/// # Errors
///
/// Returns an access error for missing or mismatched context and a compile error
/// for grants that cannot be represented by the supplied mapping.
pub fn current_scope_for_action(
    expected_action: &str,
    mapping: &ResourceSqlMapping,
) -> Result<SqlScope, CurrentScopeError> {
    let request_access = access::require_current_access()?;
    scope_for_action(&request_access, expected_action, mapping)
}

/// Validates an explicit request access value and compiles its SQL scope.
///
/// # Errors
///
/// Returns an action mismatch or SQL compilation error.
pub fn scope_for_action(
    request_access: &RequestAccess,
    expected_action: &str,
    mapping: &ResourceSqlMapping,
) -> Result<SqlScope, CurrentScopeError> {
    if request_access.action != expected_action {
        tracing::debug!(
            event = "authguard.sql_scope.action_mismatch",
            principal_id = %request_access.principal_id,
            expected_action,
            actual_action = %request_access.action,
        );
        return Err(AccessError::ActionMismatch {
            expected: expected_action.to_string(),
            actual: request_access.action.clone(),
        }
        .into());
    }
    Ok(compile_scope(
        mapping,
        request_access.grants.allow_resource_urns.iter().map(String::as_str),
        request_access.grants.deny_resource_urns.iter().map(String::as_str),
    )?)
}

pub(crate) fn access_context_error_category(error: &AccessContextError) -> &'static str {
    match error {
        AccessContextError::Base64(_) => "base64",
        AccessContextError::Json(_) => "json",
        AccessContextError::UnsupportedVersion(_) => "unsupported_version",
        AccessContextError::Expired => "expired",
        AccessContextError::IssuedInFuture => "issued_in_future",
        AccessContextError::InvalidLifetime => "invalid_lifetime",
        AccessContextError::InvalidSigningKey => "invalid_signing_key",
        AccessContextError::InvalidSignedFormat => "invalid_signed_format",
        AccessContextError::InvalidSignature => "invalid_signature",
    }
}

fn sql_compile_error_category(error: &SqlCompileError) -> &'static str {
    match error {
        SqlCompileError::InvalidPattern(_) => "invalid_pattern",
        SqlCompileError::UnsupportedRemainderPattern(_) => "unsupported_remainder_pattern",
        SqlCompileError::UnsafeIdentifier(_) => "unsafe_identifier",
        SqlCompileError::MissingTable(_) => "missing_table",
    }
}

fn scope_kind(scope: &SqlScope) -> &'static str {
    match scope.where_clause.as_str() {
        "0=1" => "deny_all",
        "1=1" => "allow_all",
        _ => "filtered",
    }
}

pub(crate) fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn parse_patterns<I>(patterns: I) -> Result<Vec<UrnPattern>, SqlCompileError>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    patterns
        .into_iter()
        .map(|raw| {
            let raw = raw.as_ref();
            parse_urn_pattern(raw).map_err(|_| SqlCompileError::InvalidPattern(raw.to_string()))
        })
        .collect()
}

/// Validates the current action and compiles granted entitlement records for a table.
///
/// # Errors
///
/// Returns an access error for missing or mismatched context and a compile error
/// for records that cannot be represented safely as SQL predicates.
pub fn current_scope_for_table(
    expected_action: &str,
    table: &str,
    mapping: &ResourceSqlMapping,
) -> Result<SqlScope, CurrentScopeError> {
    let request_access = access::require_current_access()?;
    scope_for_table(&request_access, expected_action, table, mapping)
}

/// Validates an explicit request access value and compiles its SQL scope.
///
/// # Errors
///
/// Returns an action mismatch or SQL compilation error.
pub fn scope_for_table(
    request_access: &RequestAccess,
    expected_action: &str,
    table: &str,
    mapping: &ResourceSqlMapping,
) -> Result<SqlScope, CurrentScopeError> {
    if request_access.action != expected_action {
        tracing::debug!(
            event = "authguard.sql_scope.action_mismatch",
            principal_id = %request_access.principal_id,
            expected_action,
            actual_action = %request_access.action,
        );
        return Err(AccessError::ActionMismatch {
            expected: expected_action.to_string(),
            actual: request_access.action.clone(),
        }
        .into());
    }
    if request_access.grants.entitlement.is_empty() {
        return Ok(compile_scope(
            mapping,
            request_access.grants.allow_resource_urns.iter().map(String::as_str),
            request_access.grants.deny_resource_urns.iter().map(String::as_str),
        )?);
    }
    let scope = compile_entitlement_scope(&request_access.grants.entitlement, table, mapping)?;
    Ok(apply_deny(scope, mapping, &request_access.grants.deny_resource_urns)?)
}

fn apply_deny(
    mut scope: SqlScope,
    mapping: &ResourceSqlMapping,
    deny: &[String],
) -> Result<SqlScope, SqlCompileError> {
    for raw in deny {
        let deny_scope = compile_scope(mapping, [raw.as_str()], [] as [&str; 0])?;
        if deny_scope.where_clause == "1=1" {
            return Ok(SqlScope::deny_all());
        }
        if deny_scope.where_clause == "0=1" {
            continue;
        }
        scope.where_clause =
            format!("({}) AND NOT ({})", scope.where_clause, deny_scope.where_clause);
        scope.params.extend(deny_scope.params);
    }
    Ok(scope)
}

/// Compiles granted entitlement policy records into a parameterized SQL scope.
///
/// Each record applies only to its declared table (or the default final path
/// segment). Path pairs map to `field = value`; `field_map` renames columns and
/// single/glob wildcards contribute no predicate.
///
/// # Errors
///
/// Rejects malformed URNs and unsafe table/column identifiers.
pub fn compile_entitlement_scope(
    records: &[EntitlementAccessRecord],
    table: &str,
    mapping: &ResourceSqlMapping,
) -> Result<SqlScope, SqlCompileError> {
    observe_scope_compilation(records.len(), 0, || {
        compile_entitlement_scope_internal(records, table, mapping)
    })
}

fn compile_entitlement_scope_internal(
    records: &[EntitlementAccessRecord],
    table: &str,
    mapping: &ResourceSqlMapping,
) -> Result<SqlScope, SqlCompileError> {
    if !valid_sql_identifier(table) {
        return Err(SqlCompileError::UnsafeIdentifier(table.to_string()));
    }
    let mut scopes = Vec::new();
    for record in records {
        let pattern = UrnPattern::from_str(&record.urn)
            .map_err(|error| SqlCompileError::InvalidPattern(error.to_string()))?;
        let filter = record.resource_filter.as_ref();
        let target = filter
            .map(|filter| filter.table.as_str())
            .or_else(|| default_entitlement_table(&pattern.path));
        if target != Some(table) {
            continue;
        }
        let Some((mut clauses, mut params)) = mapping.compile_urn_segments(&pattern) else {
            continue;
        };
        let step = if filter.is_some() { 1 } else { 2 };
        let mut mapped_fields = std::collections::BTreeSet::new();
        for pair in pattern.path.windows(2).step_by(step) {
            let PathPattern::Exact(field) = &pair[0] else {
                continue;
            };
            let column = if let Some(filter) = filter {
                let Some(column) = filter.field_map.get(field) else { continue };
                if !mapped_fields.insert(field) {
                    return Err(SqlCompileError::InvalidPattern(record.urn.clone()));
                }
                column.as_str()
            } else {
                field.as_str()
            };
            if !valid_sql_identifier(column) {
                return Err(SqlCompileError::UnsafeIdentifier(column.to_string()));
            }
            if let PathPattern::Exact(value) = &pair[1] {
                clauses.push(format!("{column} = ?"));
                params.push(value.clone());
            }
        }
        if filter.is_some_and(|filter| mapped_fields.len() != filter.field_map.len()) {
            continue;
        }
        scopes.push(if clauses.is_empty() {
            SqlScope::allow_all()
        } else {
            SqlScope { where_clause: clauses.join(" AND "), params }
        });
    }
    if scopes.is_empty() {
        return Ok(SqlScope::deny_all());
    }
    let mut scope = scopes.remove(0);
    for other in scopes {
        if scope.where_clause == "1=1" || other.where_clause == "1=1" {
            scope = SqlScope::allow_all();
            break;
        }
        scope.where_clause = format!("({}) OR ({})", scope.where_clause, other.where_clause);
        scope.params.extend(other.params);
    }
    Ok(scope)
}

fn default_entitlement_table(path: &[PathPattern]) -> Option<&str> {
    if path.len() % 2 == 1 {
        if let Some(PathPattern::Exact(table)) = path.last() {
            return Some(table);
        }
    }
    None
}

fn valid_sql_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
