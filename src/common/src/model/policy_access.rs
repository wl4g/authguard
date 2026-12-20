//! Business policies and their authorization records.

use std::{collections::BTreeMap, net::IpAddr, str::FromStr as _};

use axum::http::HeaderMap;
use chrono::{DateTime, NaiveDateTime, NaiveTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use super::{AuthenticatedPrincipalContext, UrnPattern};
use crate::utils::context::SubjectConditionSpec;

/// Request-context constraints. They only allow or deny; they never generate SQL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConditions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub environment: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip_range: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip_exclude: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_transport: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_window: Option<TimeWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpConditions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectConditionSpec>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(default)]
    pub key_map: BTreeMap<String, String>,
}

/// One granted policy record delivered in the signed access context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAccessRecord {
    pub urn: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_filter: Option<ResourceFilter>,
    /// Position of each parameter in the policy path, retained after scope resolution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_parameters: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub row_constraints: BTreeMap<String, String>,
}

/// Trusted input used to evaluate the conditions of a selected policy and binding.
#[derive(Debug)]
pub struct PolicyRequestContext<'a> {
    pub method: String,
    pub query: Option<String>,
    pub headers: &'a HeaderMap,
    pub http_context_verified: bool,
    pub subject: Option<&'a AuthenticatedPrincipalContext>,
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
    pub environment: String,
    pub now: DateTime<Utc>,
}

/// Maximum length accepted for a policy regex pattern or its input.
const MAX_REGEX_PATTERN: usize = 256;
const MAX_REGEX_INPUT: usize = 4096;
const MAX_REGEX_BYTES: usize = 1 << 20;
const MAX_HTTP_MATCHES: usize = 32;
const MAX_CONDITIONS: usize = 16;

impl PolicyConditions {
    /// # Errors
    /// Rejects unbounded or malformed condition values.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            [&self.project_id, &self.tenant_id, &self.region].into_iter().flatten().all(|value| {
                (1..=128).contains(&value.len())
                    && value.as_bytes()[0].is_ascii_alphanumeric()
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            }),
            "invalid project, tenant or region binding condition"
        );
        anyhow::ensure!(
            self.environment.len() <= MAX_CONDITIONS
                && self
                    .environment
                    .iter()
                    .all(|value| { !value.is_empty() && value.len() <= 64 && value.is_ascii() }),
            "invalid environment condition"
        );
        for ranges in [&self.ip_range, &self.ip_exclude] {
            anyhow::ensure!(
                ranges.len() <= 64 && ranges.iter().all(|value| IpNet::from_str(value).is_ok()),
                "invalid IP range condition"
            );
        }
        if let Some(window) = &self.time_window {
            window.validate()?;
        }
        if let Some(http) = &self.http {
            http.validate()?;
        }
        if let Some(subject) = &self.subject {
            anyhow::ensure!(
                (subject.mfa.is_some() || !subject.claims.is_empty())
                    && subject.claims.len() <= MAX_CONDITIONS
                    && subject.claims.iter().all(|(name, value)| {
                        !name.is_empty()
                            && name.len() <= 128
                            && name.bytes().all(|byte| byte.is_ascii_graphic())
                            && !value.is_empty()
                            && value.len() <= MAX_REGEX_INPUT
                            && !value.chars().any(char::is_control)
                    }),
                "invalid subject claim condition"
            );
        }
        Ok(())
    }

    fn evaluate_request(&self, context: &PolicyRequestContext<'_>) -> bool {
        if !self.environment.is_empty()
            && !self.environment.iter().any(|environment| environment == &context.environment)
        {
            return false;
        }
        if !ip_allowed(&self.ip_range, context.source_ip)
            || (!self.ip_exclude.is_empty() && ip_allowed(&self.ip_exclude, context.source_ip))
            || self
                .secure_transport
                .is_some_and(|expected| context.secure_transport != Some(expected))
        {
            return false;
        }
        if self.time_window.as_ref().is_some_and(|window| !window.contains(context.now)) {
            return false;
        }
        self.http.as_ref().is_none_or(|http| http.evaluate(context))
    }

    /// Evaluates a policy condition using the verified request context.
    ///
    /// # Errors
    /// A required condition could not be evaluated. This also applies to DENY statements.
    pub fn evaluate_verified(&self, context: &PolicyRequestContext<'_>) -> anyhow::Result<bool> {
        anyhow::ensure!(
            (self.ip_range.is_empty() && self.ip_exclude.is_empty()) || context.source_ip.is_some(),
            "verified source IP is required"
        );
        anyhow::ensure!(
            self.secure_transport.is_none() || context.secure_transport.is_some(),
            "verified transport is required"
        );
        anyhow::ensure!(
            self.environment.is_empty() || !context.environment.is_empty(),
            "trusted environment is required"
        );
        if let Some(http) = &self.http {
            anyhow::ensure!(context.http_context_verified, "verified HTTP context is required");
            for matcher in &http.headers {
                if !matches!(matcher.op, MatchOp::Exists | MatchOp::NotExists) {
                    anyhow::ensure!(
                        context.headers.get_all(&matcher.name).iter().all(|value| {
                            value.to_str().is_ok()
                                && (matcher.op != MatchOp::Regex
                                    || value.as_bytes().len() <= MAX_REGEX_INPUT)
                        }),
                        "HTTP header condition cannot be evaluated"
                    );
                }
            }
            if !http.query_params.is_empty() {
                if let Some(query) = &context.query {
                    anyhow::ensure!(valid_query_encoding(query), "invalid HTTP query encoding");
                    let values = query_values(query);
                    anyhow::ensure!(
                        values.iter().all(|(key, value)| {
                            !key.contains('\u{fffd}') && !value.contains('\u{fffd}')
                        }),
                        "HTTP query parameter is not UTF-8"
                    );
                    for (key, value) in values {
                        anyhow::ensure!(
                            value.len() <= MAX_REGEX_INPUT
                                || !http.query_params.iter().any(|matcher| {
                                    matcher.name == key && matcher.op == MatchOp::Regex
                                }),
                            "HTTP query condition cannot be evaluated"
                        );
                    }
                }
            }
        }
        Ok(self.matches_subject(context.subject)? && self.evaluate_request(context))
    }

    fn matches_subject(
        &self,
        principal: Option<&AuthenticatedPrincipalContext>,
    ) -> anyhow::Result<bool> {
        if self.subject.is_none() && !self.has_data_boundary() {
            return Ok(true);
        }
        let principal = principal.ok_or_else(|| anyhow::anyhow!("verified subject is required"))?;
        for (claim, expected, values) in [
            ("project_id", self.project_id.as_deref(), &[][..]),
            ("tenant_id", self.tenant_id.as_deref(), principal.tenants.as_slice()),
            ("region", self.region.as_deref(), principal.regions.as_slice()),
        ] {
            if let Some(expected) = expected {
                let direct = principal.trusted_claims.get(claim).map(String::as_str);
                anyhow::ensure!(
                    direct.is_some() || !values.is_empty(),
                    "verified subject claim {claim} is required"
                );
                if !direct.map_or_else(
                    || values.iter().any(|value| value == expected),
                    |value| value == expected,
                ) {
                    return Ok(false);
                }
            }
        }
        let Some(subject) = &self.subject else { return Ok(true) };
        if let Some(expected) = subject.mfa {
            let actual = principal
                .trusted_claims
                .get("mfa")
                .and_then(|mfa| mfa.parse::<bool>().ok())
                .ok_or_else(|| anyhow::anyhow!("verified MFA state is required"))?;
            if actual != expected {
                return Ok(false);
            }
        }
        let mut matches = true;
        for (name, expected) in &subject.claims {
            let actual =
                if name == crate::config::PRINCIPAL_KIND_CLAIM {
                    principal.kind.as_str()
                } else {
                    principal.trusted_claims.get(name).map(String::as_str).ok_or_else(|| {
                        anyhow::anyhow!("verified subject claim {name} is required")
                    })?
                };
            matches &= expected == actual;
        }
        Ok(matches)
    }

    pub(crate) const fn has_data_boundary(&self) -> bool {
        self.project_id.is_some() || self.tenant_id.is_some() || self.region.is_some()
    }
}

impl TimeWindow {
    /// # Errors
    /// Rejects unparsable times or an empty window.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.daily()?.is_none() {
            let (start, end) = self.instants()?;
            anyhow::ensure!(start < end, "time_window start must be earlier than end");
        }
        Ok(())
    }

    #[must_use]
    pub fn contains(&self, now: DateTime<Utc>) -> bool {
        match self.daily() {
            Ok(Some((start, end, timezone))) => {
                let local_time = now.with_timezone(&timezone).time();
                if start < end {
                    (start..end).contains(&local_time)
                } else {
                    local_time >= start || local_time < end
                }
            }
            Ok(None) => self.instants().is_ok_and(|(start, end)| now >= start && now <= end),
            Err(_) => false,
        }
    }

    fn daily(&self) -> anyhow::Result<Option<(NaiveTime, NaiveTime, chrono_tz::Tz)>> {
        let start = NaiveTime::parse_from_str(&self.start, "%H:%M");
        let end = NaiveTime::parse_from_str(&self.end, "%H:%M");
        match (start, end) {
            (Ok(start), Ok(end)) => {
                anyhow::ensure!(start != end, "time_window must be nonempty");
                let timezone =
                    self.timezone.as_deref().and_then(|zone| zone.parse().ok()).ok_or_else(
                        || anyhow::anyhow!("daily time_window requires an IANA timezone"),
                    )?;
                Ok(Some((start, end, timezone)))
            }
            (Err(_), Err(_)) => Ok(None),
            _ => anyhow::bail!("time_window start and end must use the same time format"),
        }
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
    /// Rejects unsafe matchers and excessive numbers of constraints.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.query_params.len() <= MAX_HTTP_MATCHES,
            "invalid http.query_params condition"
        );
        anyhow::ensure!(self.headers.len() <= MAX_HTTP_MATCHES, "invalid http.headers condition");
        anyhow::ensure!(
            self.headers.iter().all(|matcher| {
                axum::http::HeaderName::from_bytes(matcher.name.as_bytes()).is_ok()
            }),
            "invalid HTTP header name"
        );
        for matcher in self.query_params.iter().chain(&self.headers) {
            matcher.validate()?;
        }
        Ok(())
    }

    fn evaluate(&self, context: &PolicyRequestContext<'_>) -> bool {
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
            anyhow::ensure!(self.value.is_none(), "existence matches do not take a value");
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
    /// Rejects unsafe selector and logical field identifiers.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.selector.as_deref().is_none_or(valid_identifier),
            "resource_filter.selector is invalid"
        );
        anyhow::ensure!(self.key_map.len() <= 64, "resource_filter.key_map is too large");
        for (parameter, field) in &self.key_map {
            anyhow::ensure!(
                parameter.len() <= 128 && valid_identifier(parameter) && valid_identifier(field),
                "resource_filter.key_map requires identifiers"
            );
        }
        Ok(())
    }
}

fn valid_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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

fn valid_query_encoding(query: &str) -> bool {
    query.as_bytes().split(|byte| *byte == b'%').skip(1).all(|segment| {
        segment.get(..2).is_some_and(|bytes| bytes.iter().all(u8::is_ascii_hexdigit))
    })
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
    match matcher.op {
        MatchOp::Exists => headers.contains_key(&matcher.name),
        MatchOp::NotExists => !headers.contains_key(&matcher.name),
        _ => headers
            .get_all(&matcher.name)
            .iter()
            .map(axum::http::HeaderValue::to_str)
            .collect::<Result<Vec<_>, _>>()
            .is_ok_and(|values| match_values(matcher, &values)),
    }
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
pub enum PolicyBindingRequestStatus {
    Pending,
    Approved,
    Rejected,
    Cancelled,
}

impl PolicyBindingRequestStatus {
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

impl TryFrom<String> for PolicyBindingRequestStatus {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "PENDING" => Ok(Self::Pending),
            "APPROVED" => Ok(Self::Approved),
            "REJECTED" => Ok(Self::Rejected),
            "CANCELLED" => Ok(Self::Cancelled),
            _ => Err("invalid policy_access request status"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBindingRequest {
    pub id: String,
    pub principal_id: String,
    pub service: Option<String>,
    pub role_id: Option<String>,
    pub policy_id: Option<String>,
    pub policy_urn: Option<String>,
    pub scope: String,
    pub reason: String,
    pub duration_seconds: Option<u32>,
    #[serde(flatten)]
    pub restriction: BindingRestriction,
    pub status: PolicyBindingRequestStatus,
    pub reviewer_id: Option<String>,
    pub review_note: String,
    pub created_at: i64,
    pub decided_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBinding {
    pub id: String,
    pub principal_id: String,
    pub service: Option<String>,
    pub role_id: Option<String>,
    pub scope: String,
    pub granted_by: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    #[serde(flatten)]
    pub restriction: BindingRestriction,
    pub revoked_by: Option<String>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRestriction {
    pub resource_urn: Option<String>,
    #[serde(default)]
    pub conditions: PolicyConditions,
}

impl BindingRestriction {
    /// # Errors
    /// Rejects constraints broader than the bound policy or invalid condition values.
    pub fn validate(&self, policy: &str) -> anyhow::Result<()> {
        self.conditions.validate()?;
        if let Some(resource) = &self.resource_urn {
            anyhow::ensure!(
                covers_resource(policy, resource),
                "binding resource exceeds the policy boundary"
            );
        }
        Ok(())
    }
}

/// A revocable delegation to approve requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyApprover {
    pub id: String,
    pub principal_id: String,
    pub policy_id: Option<String>,
    pub role_id: Option<String>,
    pub resource_urn: Option<String>,
    pub granted_by: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

impl PolicyApprover {
    #[must_use]
    pub fn covers(&self, request: &PolicyBindingRequest) -> bool {
        request.principal_id != self.principal_id
            && self.policy_id.as_ref().is_none_or(|id| request.policy_id.as_ref() == Some(id))
            && self.role_id.as_ref().is_none_or(|id| request.role_id.as_ref() == Some(id))
            && self.resource_urn.as_ref().is_none_or(|bound| {
                request
                    .restriction
                    .resource_urn
                    .as_ref()
                    .or(request.policy_urn.as_ref())
                    .is_some_and(|resource| covers_resource(bound, resource))
            })
    }
}

#[must_use]
pub fn covers_resource(ceiling: &str, resource: &str) -> bool {
    let (Ok(ceiling), Ok(resource)) =
        (ceiling.parse::<UrnPattern>(), resource.parse::<UrnPattern>())
    else {
        return false;
    };
    ceiling.intersection(&resource).as_ref() == Some(&resource)
}

/// Active granted record fields used to mint canonical token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedPolicy {
    pub scope: String,
    pub partition: String,
    pub service: String,
    pub conditions: PolicyConditions,
}
