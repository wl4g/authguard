//! Resource URN parsing and pattern matching.
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UrnError {
    #[error("URN must use format urn:iam:<partition>:<service>:<resource_type>:<resource-path>")]
    InvalidFormat,
    #[error("URN segment `{0}` must not be empty")]
    EmptySegment(&'static str),
    #[error("exact Resource URN must not contain wildcard `{0}`")]
    WildcardInExactUrn(String),
    #[error("wildcard `{0}` is not allowed in this segment")]
    InvalidWildcard(String),
    #[error("resource path contains a non-canonical segment")]
    InvalidPath,
    #[error("globstar ** is only allowed as the final resource path segment")]
    InvalidGlobStar,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceUrn {
    pub partition: String,
    pub service: String,
    pub resource_type: String,
    pub path: Vec<String>,
}

impl ResourceUrn {
    #[must_use]
    pub fn path_string(&self) -> String {
        self.path.join("/")
    }
}

impl fmt::Display for ResourceUrn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "urn:iam:{}:{}:{}:{}",
            self.partition,
            self.service,
            self.resource_type,
            self.path.join("/")
        )
    }
}

impl FromStr for ResourceUrn {
    type Err = UrnError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let parts = split_urn(input)?;
        validate_exact_segment("partition", parts.partition)?;
        validate_exact_segment("service", parts.service)?;
        validate_exact_segment("resource_type", parts.resource_type)?;
        let path = split_path(parts.path)?;
        for segment in &path {
            if segment.contains(['*', '{', '}']) {
                return Err(UrnError::WildcardInExactUrn(segment.clone()));
            }
        }
        Ok(Self {
            partition: parts.partition.to_string(),
            service: parts.service.to_string(),
            resource_type: parts.resource_type.to_string(),
            path,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrnPattern {
    pub partition: SegmentPattern,
    pub service: SegmentPattern,
    pub resource_type: SegmentPattern,
    pub path: Vec<PathPattern>,
}

impl UrnPattern {
    #[must_use]
    pub fn matches(&self, urn: &ResourceUrn) -> bool {
        self.partition.matches(&urn.partition)
            && self.service.matches(&urn.service)
            && self.resource_type.matches(&urn.resource_type)
            && path_matches(&self.path, &urn.path)
    }

    #[must_use]
    pub fn matches_any<'a>(&self, urns: impl IntoIterator<Item = &'a ResourceUrn>) -> bool {
        urns.into_iter().any(|urn| self.matches(urn))
    }

    /// Matches concrete resource path segments without the fixed URN segments.
    #[must_use]
    pub fn matches_path(&self, segments: &[String]) -> bool {
        path_matches(&self.path, segments)
    }

    /// Returns the wildcard specificity of this pattern's resource path.
    /// 0 = exact, 1 = single-segment `*`, 2 = trailing `**`.
    #[must_use]
    pub fn path_specificity(&self) -> u8 {
        if self.path.iter().any(|segment| matches!(segment, PathPattern::GlobStar)) {
            2
        } else {
            u8::from(
                self.path
                    .iter()
                    .any(|segment| matches!(segment, PathPattern::Any | PathPattern::Parameter(_))),
            )
        }
    }

    /// Orders route candidates by their path and then method specificity.
    #[must_use]
    pub fn route_rank(&self, specific_method: bool) -> (std::cmp::Reverse<u8>, usize, usize, bool) {
        let literals =
            self.path.iter().filter(|part| matches!(part, PathPattern::Exact(_))).count();
        (std::cmp::Reverse(self.path_specificity()), literals, self.path.len(), specific_method)
    }

    /// Returns the resource scope shared by both patterns.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        fn segment(left: &SegmentPattern, right: &SegmentPattern) -> Option<SegmentPattern> {
            match (left, right) {
                (SegmentPattern::Any, value) | (value, SegmentPattern::Any) => Some(value.clone()),
                (left, right) if left == right => Some(left.clone()),
                _ => None,
            }
        }
        let mut path = Vec::new();
        let mut index = 0;
        loop {
            match (self.path.get(index), other.path.get(index)) {
                (Some(PathPattern::GlobStar), _) => {
                    path.extend_from_slice(&other.path[index..]);
                    break;
                }
                (_, Some(PathPattern::GlobStar)) => {
                    path.extend_from_slice(&self.path[index..]);
                    break;
                }
                (Some(PathPattern::Any | PathPattern::Parameter(_)), Some(value))
                | (Some(value), Some(PathPattern::Any | PathPattern::Parameter(_))) => {
                    path.push(value.clone());
                }
                (Some(left), Some(right)) if left == right => path.push(left.clone()),
                (None, None) => break,
                _ => return None,
            }
            index += 1;
        }
        Some(Self {
            partition: segment(&self.partition, &other.partition)?,
            service: segment(&self.service, &other.service)?,
            resource_type: segment(&self.resource_type, &other.resource_type)?,
            path,
        })
    }

    #[must_use]
    pub fn contains_pattern(&self, other: &Self) -> bool {
        self.intersection(other).as_ref() == Some(other)
    }
}

impl fmt::Display for UrnPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.iter().map(ToString::to_string).collect::<Vec<_>>().join("/");
        write!(f, "urn:iam:{}:{}:{}:{}", self.partition, self.service, self.resource_type, path)
    }
}

impl FromStr for UrnPattern {
    type Err = UrnError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let parts = split_urn(input)?;
        Ok(Self {
            partition: SegmentPattern::parse(parts.partition)?,
            service: SegmentPattern::parse(parts.service)?,
            resource_type: SegmentPattern::parse(parts.resource_type)?,
            path: parse_path_pattern(parts.path)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SegmentPattern {
    Exact(String),
    Any,
}

impl SegmentPattern {
    fn parse(input: &str) -> Result<Self, UrnError> {
        if input.is_empty() {
            return Err(UrnError::EmptySegment("segment"));
        }
        match input {
            "*" => Ok(Self::Any),
            "**" => Err(UrnError::InvalidWildcard(input.to_string())),
            _ if input.contains('*') => Err(UrnError::InvalidWildcard(input.to_string())),
            _ => Ok(Self::Exact(input.to_string())),
        }
    }

    #[must_use]
    pub fn matches(&self, value: &str) -> bool {
        match self {
            Self::Exact(expected) => expected == value,
            Self::Any => true,
        }
    }
}

impl fmt::Display for SegmentPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(value) => write!(f, "{value}"),
            Self::Any => write!(f, "*"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathPattern {
    Exact(String),
    Parameter(String),
    Any,
    GlobStar,
}

impl fmt::Display for PathPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(value) => write!(f, "{value}"),
            Self::Parameter(name) => write!(f, "{{{name}}}"),
            Self::Any => write!(f, "*"),
            Self::GlobStar => write!(f, "**"),
        }
    }
}

struct UrnParts<'a> {
    partition: &'a str,
    service: &'a str,
    resource_type: &'a str,
    path: &'a str,
}

fn split_urn(input: &str) -> Result<UrnParts<'_>, UrnError> {
    let mut parts = input.splitn(6, ':');
    let scheme = parts.next().ok_or(UrnError::InvalidFormat)?;
    let nid = parts.next().ok_or(UrnError::InvalidFormat)?;
    let partition = parts.next().ok_or(UrnError::InvalidFormat)?;
    let service = parts.next().ok_or(UrnError::InvalidFormat)?;
    let resource_type = parts.next().ok_or(UrnError::InvalidFormat)?;
    let path = parts.next().ok_or(UrnError::InvalidFormat)?;
    if scheme != "urn" || nid != "iam" || path.contains(':') {
        return Err(UrnError::InvalidFormat);
    }
    Ok(UrnParts { partition, service, resource_type, path })
}

fn validate_exact_segment(name: &'static str, input: &str) -> Result<(), UrnError> {
    if input.is_empty() {
        return Err(UrnError::EmptySegment(name));
    }
    if input == "*" || input == "**" || input.contains('*') {
        return Err(UrnError::WildcardInExactUrn(input.to_string()));
    }
    Ok(())
}

fn split_path(input: &str) -> Result<Vec<String>, UrnError> {
    if input.is_empty() {
        return Err(UrnError::EmptySegment("resource-path"));
    }
    let segments = input.split('/').map(str::to_string).collect::<Vec<_>>();
    if segments.iter().any(String::is_empty) {
        return Err(UrnError::EmptySegment("resource-path"));
    }
    if segments.iter().any(|segment| !canonical_path_segment(segment)) {
        return Err(UrnError::InvalidPath);
    }
    Ok(segments)
}

pub(super) fn canonical_path_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment.bytes().all(|byte| {
            !byte.is_ascii_control()
                && !byte.is_ascii_whitespace()
                && !matches!(byte, b'%' | b'\\' | b'?' | b'#' | b':')
        })
}

fn parse_path_pattern(input: &str) -> Result<Vec<PathPattern>, UrnError> {
    let segments = split_path(input)?;
    let mut result = Vec::with_capacity(segments.len());
    let mut parameters = std::collections::BTreeSet::new();
    for (idx, segment) in segments.iter().enumerate() {
        let parsed = match segment.as_str() {
            "*" => PathPattern::Any,
            "**" if idx + 1 == segments.len() => PathPattern::GlobStar,
            "**" => return Err(UrnError::InvalidGlobStar),
            _ if segment.contains('*') => return Err(UrnError::InvalidWildcard(segment.clone())),
            _ if segment.contains(['{', '}']) => {
                let name = segment
                    .strip_prefix('{')
                    .and_then(|value| value.strip_suffix('}'))
                    .filter(|name| {
                        let mut bytes = name.bytes();
                        bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    })
                    .ok_or(UrnError::InvalidPath)?;
                if !parameters.insert(name) {
                    return Err(UrnError::InvalidPath);
                }
                PathPattern::Parameter(name.to_string())
            }
            _ => PathPattern::Exact(segment.clone()),
        };
        result.push(parsed);
    }
    Ok(result)
}

fn path_matches(pattern: &[PathPattern], path: &[String]) -> bool {
    let mut pidx = 0;
    let mut uidx = 0;
    while pidx < pattern.len() {
        match &pattern[pidx] {
            PathPattern::GlobStar => return pidx + 1 == pattern.len(),
            PathPattern::Any | PathPattern::Parameter(_) => {
                if uidx >= path.len() {
                    return false;
                }
                pidx += 1;
                uidx += 1;
            }
            PathPattern::Exact(expected) => {
                if path.get(uidx) != Some(expected) {
                    return false;
                }
                pidx += 1;
                uidx += 1;
            }
        }
    }
    uidx == path.len()
}
