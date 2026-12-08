//! Mobile-number OTP proof used only for explicit account linking.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ClientTlsProperties;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MobileAuthnProperties {
    pub enabled: bool,
    pub otp: MobileOtpProperties,
    pub rate_limit: MobileRateLimitProperties,
    pub sms: MobileSmsProperties,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MobileOtpProperties {
    pub digits: u8,
    #[serde(with = "humantime_serde")]
    pub ttl: Duration,
    pub max_attempts: u8,
}

impl Default for MobileOtpProperties {
    fn default() -> Self {
        Self { digits: 6, ttl: Duration::from_mins(5), max_attempts: 5 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MobileRateLimitProperties {
    pub phone_attempts: u32,
    pub ip_attempts: u32,
    #[serde(with = "humantime_serde")]
    pub window: Duration,
}

impl Default for MobileRateLimitProperties {
    fn default() -> Self {
        Self { phone_attempts: 5, ip_attempts: 20, window: Duration::from_hours(1) }
    }
}

/// A single bounded SMS webhook. Secrets belong in headers or the payload
/// template resolved from the role credential bundle.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MobileSmsProperties {
    pub endpoint: String,
    /// JSON body template with `{{phone}}` and `{{code}}` placeholders.
    pub payload: String,
    pub headers: BTreeMap<String, String>,
    pub tls: ClientTlsProperties,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
}

impl Default for MobileSmsProperties {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            payload: String::new(),
            headers: BTreeMap::new(),
            tls: ClientTlsProperties::default(),
            request_timeout: Duration::from_secs(5),
        }
    }
}

impl std::fmt::Debug for MobileSmsProperties {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MobileSmsProperties")
            .field("endpoint", &self.endpoint)
            .field("payload", &self.payload)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("tls", &self.tls)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl MobileAuthnProperties {
    /// Validates OTP bounds, throttling and the outbound SMS webhook.
    ///
    /// # Errors
    /// Rejects missing webhook settings, invalid bounds, or unsafe endpoints.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            (4..=8).contains(&self.otp.digits),
            "mobile.otp.digits must be within 4 and 8"
        );
        anyhow::ensure!(
            !self.otp.ttl.is_zero()
                && self.otp.ttl <= Duration::from_mins(15)
                && self.otp.max_attempts > 0,
            "mobile.otp requires positive, bounded ttl and attempts"
        );
        let limits = &self.rate_limit;
        anyhow::ensure!(
            limits.phone_attempts > 0 && limits.ip_attempts > 0 && !limits.window.is_zero(),
            "mobile rate limits require positive thresholds and a window"
        );
        let sms = &self.sms;
        let endpoint = reqwest::Url::parse(&sms.endpoint)
            .map_err(|_| anyhow::anyhow!("mobile.sms.endpoint must be an absolute URL"))?;
        anyhow::ensure!(
            endpoint.scheme() == "https"
                || (endpoint.scheme() == "http"
                    && matches!(endpoint.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))),
            "mobile.sms.endpoint requires HTTPS (literal loopback HTTP is allowed for development)"
        );
        anyhow::ensure!(
            endpoint.username().is_empty() && endpoint.password().is_none(),
            "mobile.sms.endpoint must not embed credentials"
        );
        anyhow::ensure!(
            sms.payload.contains("{{phone}}") && sms.payload.contains("{{code}}"),
            "mobile.sms.payload must contain {{phone}} and {{code}} placeholders"
        );
        anyhow::ensure!(
            !sms.request_timeout.is_zero()
                && sms.headers.len() <= 16
                && sms.headers.iter().all(|(name, value)| {
                    !name.is_empty() && name.len() <= 64 && !value.contains(['\r', '\n'])
                }),
            "mobile.sms requires bounded headers and a positive timeout"
        );
        sms.tls.cert_bytes()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/config/mobile.rs"]
mod tests;
