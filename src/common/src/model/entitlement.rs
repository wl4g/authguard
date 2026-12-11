//! Business-owned entitlement policy records and small, auditable decisions.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    str::FromStr as _,
};

use axum::http::HeaderMap;
use chrono::{DateTime, NaiveDateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use super::{PathPattern, UrnPattern};

/// L1 registration: one service's complete entitlement policy records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementDefinitions {
    pub service: String,
    pub entitlement: Vec<EntitlementRecord>,
}

/// One registered URN policy record. `scope` is the stable policy identifier
/// carried by tokens; a path may have several records for different methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementRecord {
    pub urn: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub conditions: EntitlementConditions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_filter: Option<ResourceFilter>,
}

/// Request-context constraints. They only allow or deny; they never generate SQL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntitlementConditions {
    pub environment: Vec<String>,
    pub ip_range: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_window: Option<TimeWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpConditions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeWindow {
    pub start: String,
    pub end: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConditions {
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    pub query_params: Vec<HttpMatch>,
    pub headers: Vec<HttpMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpMatch {
    pub name: String,
    pub op: MatchOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOp {
    Exists,
    NotExists,
    Equals,
    Contains,
    Prefix,
    Suffix,
    Regex,
}

/// Declarative row-filter override returned to business SDKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceFilter {
    pub table: String,
    #[serde(default)]
    pub field_map: BTreeMap<String, String>,
}

/// One granted policy record delivered in the signed access context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementAccessRecord {
    pub urn: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_filter: Option<ResourceFilter>,
}

impl From<&EntitlementRecord> for EntitlementAccessRecord {
    fn from(record: &EntitlementRecord) -> Self {
        Self {
            urn: record.urn.clone(),
            scope: record.scope.clone(),
            method: record.method.clone(),
            resource_filter: record.resource_filter.clone(),
        }
    }
}

/// Verified request context used by the gateway PEP five gates (partition,
/// service, tenant, region and path/method/scope/conditions).
#[derive(Debug)]
pub struct EntitlementRequestContext<'a> {
    pub service: String,
    pub audiences: Vec<String>,
    pub partitions: Vec<String>,
    pub tenants: Vec<String>,
    pub regions: Vec<String>,
    pub scopes: Vec<String>,
    pub method: String,
    pub path: String,
    /// Route-mapped resource path root configured for the HTTP route.
    pub resource_path: Vec<String>,
    pub query: Option<String>,
    pub headers: &'a HeaderMap,
    pub source_ip: Option<IpAddr>,
    pub environment: String,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitlementMatch {
    pub record_index: usize,
    /// Concrete resource path suffix matched by the record URN.
    pub path: Vec<String>,
    /// 0 = exact, 1 = single-segment `*`, 2 = trailing `**`.
    pub specificity: u8,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EntitlementMatchError {
    #[error("request is not authorized by a registered entitlement record")]
    Denied,
}

/// Maximum length accepted for a policy regex pattern or its input.
const MAX_REGEX_PATTERN: usize = 256;
const MAX_REGEX_INPUT: usize = 4096;
const MAX_REGEX_BYTES: usize = 1 << 20;
const MAX_HTTP_MATCHES: usize = 32;
const MAX_CONDITIONS: usize = 16;

impl EntitlementDefinitions {
    /// Validates the L1 semantics that JSON Schema cannot express.
    ///
    /// # Errors
    /// Rejects invalid services, duplicate scopes, malformed URNs, unsupported
    /// methods and conditions that cannot be evaluated safely.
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
            !self.entitlement.is_empty() && self.entitlement.len() <= 4096,
            "definitions require 1 to 4096 entitlement records"
        );
        let mut scopes = BTreeSet::new();
        for record in &self.entitlement {
            anyhow::ensure!(
                record.urn.len() <= 2048 && record.urn.trim() == record.urn,
                "invalid entitlement URN"
            );
            let pattern = UrnPattern::from_str(&record.urn)?;
            anyhow::ensure!(
                pattern.service == super::SegmentPattern::Exact(self.service.clone()),
                "entitlement URN service must match the registration service"
            );
            anyhow::ensure!(
                [&pattern.partition, &pattern.region, &pattern.tenant]
                    .into_iter()
                    .all(|segment| matches!(segment, super::SegmentPattern::Exact(_))),
                "entitlement URN partition, region and tenant must be exact values"
            );
            anyhow::ensure!(
                valid_scope(&record.scope) && scopes.insert(&record.scope),
                "entitlement scopes must be syntactically valid and unique within a service"
            );
            if let Some(method) = &record.method {
                anyhow::ensure!(valid_method(method), "invalid entitlement record method");
            }
            record.conditions.validate()?;
            if let Some(filter) = &record.resource_filter {
                filter.validate()?;
            }
        }
        Ok(())
    }

    /// Matches a verified gateway request against this service's records.
    ///
    /// Returns `Ok(None)` when no record path covers the request at all, so the
    /// coarse role decision remains authoritative. Once a record path covers
    /// the request, every gate must pass or the request is denied.
    ///
    /// # Errors
    /// Returns [`EntitlementMatchError::Denied`] when a covering record exists
    /// but no record passes the five gates.
    pub fn match_request(
        &self,
        context: &EntitlementRequestContext<'_>,
    ) -> Result<Option<EntitlementMatch>, EntitlementMatchError> {
        let segments = request_segments(&context.path);
        let mut candidates = self
            .entitlement
            .iter()
            .enumerate()
            .filter_map(|(index, record)| {
                let pattern = UrnPattern::from_str(&record.urn).ok()?;
                let path = suffix_match(&pattern, &segments)
                    .or_else(|| governed_resource_path(&pattern, &context.resource_path))?;
                Some((pattern.path_specificity(), index, path))
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return Ok(None);
        }
        candidates.sort_by_key(|(specificity, index, _)| (*specificity, *index));
        for (specificity, index, path) in candidates {
            let record = &self.entitlement[index];
            let pattern =
                UrnPattern::from_str(&record.urn).map_err(|_| EntitlementMatchError::Denied)?;
            if self.record_allows(record, &pattern, context) {
                return Ok(Some(EntitlementMatch { record_index: index, path, specificity }));
            }
        }
        Err(EntitlementMatchError::Denied)
    }

    fn record_allows(
        &self,
        record: &EntitlementRecord,
        pattern: &UrnPattern,
        context: &EntitlementRequestContext<'_>,
    ) -> bool {
        // Gate 1: partition (legal/compliance isolation domain) and service audience.
        if !segment_in(&pattern.partition, &context.partitions) {
            return false;
        }
        if context.audiences.is_empty()
            || !context.audiences.iter().any(|audience| audience == &self.service)
        {
            return false;
        }
        if pattern.service != super::SegmentPattern::Any
            && pattern.service != super::SegmentPattern::Exact(self.service.clone())
        {
            return false;
        }
        // Gate 2: tenant.
        if !segment_in(&pattern.tenant, &context.tenants) {
            return false;
        }
        // Gate 3: region, skipping the deployment-neutral `global`.
        if pattern.region != super::SegmentPattern::Any
            && pattern.region != super::SegmentPattern::Exact("global".to_string())
            && !segment_in(&pattern.region, &context.regions)
        {
            return false;
        }
        // Gate 4: method and scope.
        if record
            .method
            .as_deref()
            .is_some_and(|method| !method.eq_ignore_ascii_case(&context.method))
        {
            return false;
        }
        if !context.scopes.iter().any(|scope| scope == &record.scope) {
            return false;
        }
        record.region_scope_matches(context)
    }

    /// Records granted to the principal that apply to the current request's
    /// partition, service, tenant and region. SDKs use these row filters.
    #[must_use]
    pub fn access_for(
        &self,
        context: &EntitlementRequestContext<'_>,
    ) -> Vec<EntitlementAccessRecord> {
        self.entitlement
            .iter()
            .filter(|record| context.scopes.iter().any(|scope| scope == &record.scope))
            .filter(|record| {
                UrnPattern::from_str(&record.urn).is_ok_and(|pattern| {
                    pattern.service == super::SegmentPattern::Exact(self.service.clone())
                        && segment_in(&pattern.partition, &context.partitions)
                        && segment_in(&pattern.tenant, &context.tenants)
                        && (pattern.region == super::SegmentPattern::Any
                            || pattern.region == super::SegmentPattern::Exact("global".to_string())
                            || segment_in(&pattern.region, &context.regions))
                })
            })
            .filter(|record| record.non_http_conditions_match(context))
            .map(EntitlementAccessRecord::from)
            .collect()
    }

    #[must_use]
    pub fn record(&self, scope: &str) -> Option<&EntitlementRecord> {
        self.entitlement.iter().find(|record| record.scope == scope)
    }
}

impl EntitlementRecord {
    fn region_scope_matches(&self, context: &EntitlementRequestContext<'_>) -> bool {
        self.conditions.evaluate(context)
    }

    fn non_http_conditions_match(&self, context: &EntitlementRequestContext<'_>) -> bool {
        let environment = self.conditions.environment.is_empty()
            || self
                .conditions
                .environment
                .iter()
                .any(|environment| environment == &context.environment);
        environment
            && ip_allowed(&self.conditions.ip_range, context.source_ip)
            && self
                .conditions
                .time_window
                .as_ref()
                .is_none_or(|window| window.contains(context.now))
    }
}

impl EntitlementConditions {
    /// # Errors
    /// Rejects unbounded or malformed condition values.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.environment.len() <= MAX_CONDITIONS
                && self
                    .environment
                    .iter()
                    .all(|value| { !value.is_empty() && value.len() <= 64 && value.is_ascii() }),
            "invalid environment condition"
        );
        anyhow::ensure!(
            self.ip_range.len() <= 64
                && self.ip_range.iter().all(|value| IpNet::from_str(value).is_ok()),
            "invalid ip_range condition"
        );
        if let Some(window) = &self.time_window {
            window.validate()?;
        }
        if let Some(http) = &self.http {
            http.validate()?;
        }
        Ok(())
    }

    #[must_use]
    pub fn evaluate(&self, context: &EntitlementRequestContext<'_>) -> bool {
        if !self.environment.is_empty()
            && !self.environment.iter().any(|environment| environment == &context.environment)
        {
            return false;
        }
        if !ip_allowed(&self.ip_range, context.source_ip) {
            return false;
        }
        if self.time_window.as_ref().is_some_and(|window| !window.contains(context.now)) {
            return false;
        }
        self.http.as_ref().is_none_or(|http| http.evaluate(context))
    }
}

impl TimeWindow {
    /// # Errors
    /// Rejects unparsable times or an empty window.
    pub fn validate(&self) -> anyhow::Result<()> {
        let (start, end) = self.instants()?;
        anyhow::ensure!(start < end, "time_window start must be earlier than end");
        Ok(())
    }

    #[must_use]
    pub fn contains(&self, now: DateTime<Utc>) -> bool {
        self.instants().is_ok_and(|(start, end)| now >= start && now <= end)
    }

    fn instants(&self) -> anyhow::Result<(DateTime<Utc>, DateTime<Utc>)> {
        Ok((
            parse_window_time(&self.start, self.timezone.as_deref())?,
            parse_window_time(&self.end, self.timezone.as_deref())?,
        ))
    }
}

impl HttpConditions {
    /// # Errors
    /// Rejects unsupported methods and unsafe matchers.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.methods.len() <= MAX_CONDITIONS
                && self.methods.iter().all(|method| valid_method(method)),
            "invalid http.methods condition"
        );
        anyhow::ensure!(
            self.path_prefix.as_ref().is_none_or(|prefix| prefix.starts_with('/')),
            "http.path_prefix must start with /"
        );
        anyhow::ensure!(
            self.query_params.len() <= MAX_HTTP_MATCHES,
            "invalid http.query_params condition"
        );
        anyhow::ensure!(self.headers.len() <= MAX_HTTP_MATCHES, "invalid http.headers condition");
        for matcher in self.query_params.iter().chain(&self.headers) {
            matcher.validate()?;
        }
        Ok(())
    }

    #[must_use]
    pub fn evaluate(&self, context: &EntitlementRequestContext<'_>) -> bool {
        if !self.methods.is_empty()
            && !self.methods.iter().any(|method| method.eq_ignore_ascii_case(&context.method))
        {
            return false;
        }
        if self.path_prefix.as_ref().is_some_and(|prefix| !context.path.starts_with(prefix)) {
            return false;
        }
        if !self.headers.iter().all(|matcher| header_matches(matcher, context.headers)) {
            return false;
        }
        let query = context.query.as_deref().map(query_values).unwrap_or_default();
        self.query_params.iter().all(|matcher| query_matches(matcher, &query))
    }
}

impl HttpMatch {
    /// # Errors
    /// Rejects empty names and missing or unsafe values.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.name.is_empty() && self.name.len() <= 128 && self.name.is_ascii(),
            "http matcher name is invalid"
        );
        if matches!(self.op, MatchOp::Exists | MatchOp::NotExists) {
            return Ok(());
        }
        let value = self
            .value
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("http matcher `{}` requires a value", self.name))?;
        anyhow::ensure!(value.len() <= MAX_REGEX_INPUT, "http matcher value is too long");
        if self.op == MatchOp::Regex {
            anyhow::ensure!(value.len() <= MAX_REGEX_PATTERN, "regex matcher value is too long");
            regex::RegexBuilder::new(value)
                .size_limit(MAX_REGEX_BYTES)
                .dfa_size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|error| anyhow::anyhow!("invalid regex matcher: {error}"))?;
        }
        Ok(())
    }
}

impl ResourceFilter {
    /// # Errors
    /// Rejects unsafe table or column identifiers.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(valid_identifier(&self.table), "resource_filter.table is invalid");
        anyhow::ensure!(self.field_map.len() <= 64, "resource_filter.field_map is too large");
        for (segment, column) in &self.field_map {
            anyhow::ensure!(
                !segment.is_empty()
                    && segment.len() <= 128
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
                    }),
                "resource_filter field segment is invalid"
            );
            anyhow::ensure!(
                valid_identifier(column),
                "resource_filter column must be a SQL identifier"
            );
        }
        Ok(())
    }
}

fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 128
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

fn valid_method(method: &str) -> bool {
    !method.is_empty() && method.len() <= 16 && method.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn valid_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn segment_in(pattern: &super::SegmentPattern, values: &[String]) -> bool {
    pattern == &super::SegmentPattern::Any && !values.is_empty()
        || values.iter().any(|value| pattern.matches(value))
}

fn request_segments(path: &str) -> Vec<String> {
    path.split('?')
        .next()
        .unwrap_or(path)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect()
}

fn governed_resource_path(pattern: &UrnPattern, resource_path: &[String]) -> Option<Vec<String>> {
    if resource_path.is_empty() || pattern.path.len() < resource_path.len() {
        return None;
    }
    for (expected, value) in pattern.path.iter().zip(resource_path) {
        let matches = match expected {
            PathPattern::Exact(expected) => expected == value,
            PathPattern::Any => true,
            PathPattern::GlobStar => false,
        };
        if !matches {
            return None;
        }
    }
    Some(resource_path.to_vec())
}

fn suffix_match(pattern: &UrnPattern, segments: &[String]) -> Option<Vec<String>> {
    for start in 0..segments.len() {
        let candidate = &segments[start..];
        if pattern.matches_path(candidate) {
            return Some(candidate.to_vec());
        }
    }
    None
}

fn ip_allowed(ranges: &[String], source_ip: Option<IpAddr>) -> bool {
    if ranges.is_empty() {
        return true;
    }
    let Some(source_ip) = source_ip else { return false };
    ranges
        .iter()
        .filter_map(|range| IpNet::from_str(range).ok())
        .any(|net| net.contains(&source_ip))
}

fn parse_window_time(value: &str, timezone: Option<&str>) -> anyhow::Result<DateTime<Utc>> {
    if let Ok(time) = DateTime::parse_from_rfc3339(value) {
        return Ok(time.with_timezone(&Utc));
    }
    let naive = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S"))
        .map_err(|_| anyhow::anyhow!("time_window values must be RFC3339 or local date-time"))?;
    let timezone = timezone.ok_or_else(|| anyhow::anyhow!("time_window requires a timezone"))?;
    if let Ok(offset) = chrono::FixedOffset::from_str(timezone) {
        return naive
            .and_local_timezone(offset)
            .single()
            .map(|time| time.with_timezone(&Utc))
            .ok_or_else(|| anyhow::anyhow!("ambiguous time_window local time"));
    }
    let zone = chrono_tz::Tz::from_str(timezone)
        .map_err(|_| anyhow::anyhow!("invalid time_window timezone"))?;
    naive
        .and_local_timezone(zone)
        .single()
        .map(|time| time.with_timezone(&Utc))
        .ok_or_else(|| anyhow::anyhow!("ambiguous time_window local time"))
}

fn query_values(query: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

fn query_matches(matcher: &HttpMatch, values: &[(String, String)]) -> bool {
    let matching = values
        .iter()
        .filter(|(name, _)| name == &matcher.name)
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>();
    match_values(matcher, &matching)
}

fn header_matches(matcher: &HttpMatch, headers: &HeaderMap) -> bool {
    let matching = headers
        .get_all(&matcher.name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    match_values(matcher, &matching)
}

fn match_values(matcher: &HttpMatch, values: &[&str]) -> bool {
    match matcher.op {
        MatchOp::Exists => !values.is_empty(),
        MatchOp::NotExists => values.is_empty(),
        MatchOp::Equals => values.iter().any(|value| Some(*value) == matcher.value.as_deref()),
        MatchOp::Contains => values
            .iter()
            .any(|value| matcher.value.as_deref().is_some_and(|expect| value.contains(expect))),
        MatchOp::Prefix => values
            .iter()
            .any(|value| matcher.value.as_deref().is_some_and(|expect| value.starts_with(expect))),
        MatchOp::Suffix => values
            .iter()
            .any(|value| matcher.value.as_deref().is_some_and(|expect| value.ends_with(expect))),
        MatchOp::Regex => matcher.value.as_deref().is_some_and(|pattern| {
            regex::RegexBuilder::new(pattern)
                .size_limit(MAX_REGEX_BYTES)
                .dfa_size_limit(MAX_REGEX_BYTES)
                .build()
                .is_ok_and(|regex| {
                    values
                        .iter()
                        .any(|value| value.len() <= MAX_REGEX_INPUT && regex.is_match(value))
                })
        }),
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
    pub scope: String,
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
    pub scope: String,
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

/// Active granted record fields used to mint canonical token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementAccess {
    pub scope: String,
    pub partition: String,
    pub region: String,
    pub service: String,
    pub tenant: String,
}
