//! Primary-account registration and activation policy.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ClientTlsProperties;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrationProperties {
    pub public: PublicRegistrationProperties,
    pub invitation: InvitationRegistrationProperties,
    #[serde(with = "humantime_serde")]
    pub challenge_ttl: Duration,
    pub rate_limit: RegistrationRateLimitProperties,
    pub smtp: RegistrationSmtpProperties,
}

impl Default for RegistrationProperties {
    fn default() -> Self {
        Self {
            public: PublicRegistrationProperties::default(),
            invitation: InvitationRegistrationProperties::default(),
            challenge_ttl: Duration::from_hours(1),
            rate_limit: RegistrationRateLimitProperties::default(),
            smtp: RegistrationSmtpProperties::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PublicRegistrationProperties {
    pub enabled: bool,
    pub turnstile: TurnstileProperties,
}

impl Default for PublicRegistrationProperties {
    fn default() -> Self {
        Self { enabled: true, turnstile: TurnstileProperties::default() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InvitationRegistrationProperties {
    pub enabled: bool,
}

impl Default for InvitationRegistrationProperties {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TurnstileProperties {
    pub region: TurnstileRegion,
    pub site_key: String,
    pub secret_key: String,
    pub action: String,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
}

impl std::fmt::Debug for TurnstileProperties {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TurnstileProperties")
            .field("region", &self.region)
            .field("site_key", &self.site_key)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

impl Default for TurnstileProperties {
    fn default() -> Self {
        Self {
            region: TurnstileRegion::Global,
            site_key: String::new(),
            secret_key: String::new(),
            action: "registration".into(),
            request_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnstileRegion {
    #[default]
    Global,
    China,
}

impl TurnstileProperties {
    #[must_use]
    pub const fn origin(&self) -> &'static str {
        match self.region {
            TurnstileRegion::Global => "https://challenges.cloudflare.com",
            TurnstileRegion::China => "https://challenges.cloudflare-cn.com",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrationRateLimitProperties {
    pub email_attempts: u32,
    pub ip_attempts: u32,
    #[serde(with = "humantime_serde")]
    pub window: Duration,
    #[serde(with = "humantime_serde")]
    pub lock_ttl: Duration,
}

impl Default for RegistrationRateLimitProperties {
    fn default() -> Self {
        Self {
            email_attempts: 5,
            ip_attempts: 20,
            window: Duration::from_hours(1),
            lock_ttl: Duration::from_hours(72),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrationSmtpProperties {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub sender: String,
    pub auth: SmtpAuthProperties,
    pub tls: ClientTlsProperties,
    #[serde(with = "humantime_serde")]
    pub request_timeout: Duration,
}

impl Default for RegistrationSmtpProperties {
    fn default() -> Self {
        Self {
            enabled: true,
            host: String::new(),
            port: 587,
            security: SmtpSecurity::Starttls,
            sender: String::new(),
            auth: SmtpAuthProperties::default(),
            tls: ClientTlsProperties::default(),
            request_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    #[default]
    Starttls,
    Implicit,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmtpAuthProperties {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for SmtpAuthProperties {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SmtpAuthProperties").finish_non_exhaustive()
    }
}

impl RegistrationProperties {
    /// Validates active registration dependencies without loading unused credentials.
    ///
    /// # Errors
    /// Rejects missing bot/mail settings and invalid policy bounds.
    pub fn validate(&self, linking_enabled: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.challenge_ttl.is_zero() && self.challenge_ttl <= Duration::from_hours(24),
            "registration.challenge_ttl must be within 1 second and 24 hours"
        );
        let limits = &self.rate_limit;
        anyhow::ensure!(
            limits.email_attempts > 0
                && limits.ip_attempts > 0
                && !limits.window.is_zero()
                && !limits.lock_ttl.is_zero()
                && limits.lock_ttl <= Duration::from_hours(24 * 365),
            "registration rate limits require positive thresholds and durations"
        );
        if self.public.enabled {
            let captcha = &self.public.turnstile;
            anyhow::ensure!(
                !captcha.site_key.is_empty()
                    && !captcha.secret_key.is_empty()
                    && !captcha.request_timeout.is_zero()
                    && captcha.action.len() <= 32
                    && captcha
                        .action
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
                "public registration requires valid Turnstile keys, action and timeout"
            );
        }
        if self.public.enabled || linking_enabled {
            let smtp = &self.smtp;
            anyhow::ensure!(
                smtp.enabled
                    && smtp.tls.enabled
                    && !smtp.host.is_empty()
                    && smtp.port > 0
                    && !smtp.sender.is_empty()
                    && !smtp.request_timeout.is_zero(),
                "email verification requires an enabled TLS SMTP sender"
            );
            anyhow::ensure!(
                smtp.auth.username.is_empty() == smtp.auth.password.is_empty(),
                "SMTP username and password must be configured together"
            );
            smtp.tls.cert_bytes()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/config/registration.rs"]
mod tests;
