//! Bounded SMS OTP delivery for explicit mobile-number account linking.

use std::net::IpAddr;
use std::sync::Arc;

use authguard_common::cache::ICache;
use authguard_common::config::MobileAuthnProperties;
use authguard_common::epoch_seconds;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const CHALLENGE_KEY: &str = "authguard:mobile:link:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum MobileError {
    #[error("mobile verification request limit exceeded")]
    RateLimited { retry_after: u64 },
    #[error("invalid mobile number")]
    InvalidPhone,
    #[error("mobile verification code is invalid or expired")]
    InvalidCode,
    #[error("mobile verification is unavailable")]
    Unavailable,
}

#[derive(Serialize, Deserialize)]
struct MobileChallenge {
    principal_id: String,
    phone: String,
    code_digest: String,
}

#[derive(Clone)]
pub(crate) struct MobileProvider {
    config: MobileAuthnProperties,
    cache: Arc<dyn ICache>,
    client: reqwest::Client,
}

impl MobileProvider {
    /// Builds the SMS sender from validated configuration.
    ///
    /// # Errors
    /// Rejects invalid configuration or TLS trust material.
    pub(crate) fn new(
        config: MobileAuthnProperties,
        cache: Arc<dyn ICache>,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        // Validation permits literal loopback HTTP for development; TLS trust
        // applies only to the HTTPS gateway in every other case.
        let builder = if config.sms.endpoint.starts_with("https://") {
            authguard_common::utils::tls::client_trust(
                reqwest::Client::builder(),
                Some(&config.sms.tls),
            )?
        } else {
            reqwest::Client::builder()
        };
        let client = builder
            .timeout(config.sms.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { config, cache, client })
    }

    /// Issues and sends one OTP bound to the authenticated Principal.
    ///
    /// # Errors
    /// Rejects invalid numbers, throttled requests, and delivery failures.
    pub(crate) async fn challenge(
        &self,
        principal_id: &str,
        phone: &str,
        ip: IpAddr,
    ) -> Result<(String, u64), MobileError> {
        let phone = Self::normalize(phone)?;
        self.check_rate("challenge", &phone, ip).await?;
        let code = Self::code(self.config.otp.digits);
        let challenge = MobileChallenge {
            principal_id: principal_id.to_owned(),
            phone,
            code_digest: Self::digest(&code),
        };
        let challenge_id = authguard_common::utils::new_id();
        let key = Self::key(&challenge_id);
        let ttl = self.config.otp.ttl;
        let encoded = serde_json::to_vec(&challenge).map_err(|_| MobileError::Unavailable)?;
        if !self
            .cache
            .put_if_absent(&key, &encoded, ttl)
            .await
            .map_err(|_| MobileError::Unavailable)?
        {
            return Err(MobileError::Unavailable);
        }
        if self.send(&challenge.phone, &code).await.is_err() {
            let _ = self.cache.take(&key).await;
            return Err(MobileError::Unavailable);
        }
        Ok((challenge_id, epoch_seconds().saturating_add(ttl.as_secs())))
    }

    /// Verifies a one-use OTP for the same Principal and returns the number.
    ///
    /// # Errors
    /// Rejects throttled requests, mismatched Principals, and invalid codes.
    pub(crate) async fn verify(
        &self,
        principal_id: &str,
        challenge_id: &str,
        code: &str,
        ip: IpAddr,
    ) -> Result<String, MobileError> {
        let digits = usize::from(self.config.otp.digits);
        if challenge_id.is_empty()
            || challenge_id.len() > 128
            || code.len() != digits
            || !code.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(MobileError::InvalidCode);
        }
        let key = Self::key(challenge_id);
        let challenge: MobileChallenge = match self.cache.get(&key).await {
            Ok(Some(bytes)) => {
                serde_json::from_slice(&bytes).map_err(|_| MobileError::Unavailable)?
            }
            Ok(None) => return Err(MobileError::InvalidCode),
            Err(_) => return Err(MobileError::Unavailable),
        };
        if challenge.principal_id != principal_id {
            return Err(MobileError::InvalidCode);
        }
        self.check_rate("verify", &challenge.phone, ip).await?;
        let attempts = self
            .cache
            .increment(&format!("{key}:attempts"), self.config.otp.ttl)
            .await
            .map_err(|_| MobileError::Unavailable)?;
        if attempts > u64::from(self.config.otp.max_attempts) {
            let _ = self.cache.take(&key).await;
            return Err(MobileError::InvalidCode);
        }
        if Self::digest(code) != challenge.code_digest {
            return Err(MobileError::InvalidCode);
        }
        if self.cache.take(&key).await.map_err(|_| MobileError::Unavailable)?.is_none() {
            return Err(MobileError::InvalidCode);
        }
        Ok(challenge.phone)
    }

    async fn check_rate(
        &self,
        phase: &'static str,
        phone: &str,
        ip: IpAddr,
    ) -> Result<(), MobileError> {
        let limits = &self.config.rate_limit;
        for (kind, value, limit) in [
            ("ip", ip.to_string(), limits.ip_attempts),
            ("phone", phone.to_owned(), limits.phone_attempts),
        ] {
            let key = format!(
                "authguard:mobile:{phase}:{kind}:v1:{:x}",
                Sha256::digest(value.as_bytes())
            );
            let lock = format!("{key}:lock");
            if let Some(bytes) =
                self.cache.get(&lock).await.map_err(|_| MobileError::Unavailable)?
            {
                let until =
                    serde_json::from_slice::<u64>(&bytes).map_err(|_| MobileError::Unavailable)?;
                return Err(MobileError::RateLimited {
                    retry_after: until.saturating_sub(epoch_seconds()).max(1),
                });
            }
            let count = self
                .cache
                .increment(&key, limits.window)
                .await
                .map_err(|_| MobileError::Unavailable)?;
            if count > u64::from(limit) {
                let until = epoch_seconds().saturating_add(limits.window.as_secs());
                let encoded = serde_json::to_vec(&until).map_err(|_| MobileError::Unavailable)?;
                self.cache
                    .put_if_absent(&lock, &encoded, limits.window)
                    .await
                    .map_err(|_| MobileError::Unavailable)?;
                return Err(MobileError::RateLimited { retry_after: limits.window.as_secs() });
            }
        }
        Ok(())
    }

    async fn send(&self, phone: &str, code: &str) -> Result<(), MobileError> {
        // The configured payload template places validated E.164 digits and a
        // numeric code, neither of which needs JSON escaping.
        let payload = self.config.sms.payload.replace("{{phone}}", phone).replace("{{code}}", code);
        let mut request = self
            .client
            .post(&self.config.sms.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload);
        for (name, value) in &self.config.sms.headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|_| MobileError::Unavailable)?;
        if !response.status().is_success() {
            return Err(MobileError::Unavailable);
        }
        Ok(())
    }

    fn normalize(phone: &str) -> Result<String, MobileError> {
        let trimmed = phone.trim();
        let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
        let digits = digits
            .chars()
            .filter(|character| !matches!(character, ' ' | '-' | '(' | ')'))
            .collect::<String>();
        if !(7..=15).contains(&digits.len())
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
            || !matches!(digits.as_bytes().first(), Some(b'1'..=b'9'))
        {
            return Err(MobileError::InvalidPhone);
        }
        Ok(format!("+{digits}"))
    }

    fn code(digits: u8) -> String {
        let width = usize::from(digits);
        let upper = 10u32.pow(u32::from(digits));
        format!("{:0width$}", rand::rng().random_range(0..upper))
    }

    fn digest(code: &str) -> String {
        format!("{:x}", Sha256::digest(code.as_bytes()))
    }

    fn key(challenge_id: &str) -> String {
        format!("{CHALLENGE_KEY}:{challenge_id}")
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    use authguard_common::config::{CacheProperties, MobileAuthnProperties};

    use super::*;

    fn config(endpoint: String) -> MobileAuthnProperties {
        let mut config =
            MobileAuthnProperties { enabled: true, ..MobileAuthnProperties::default() };
        config.sms.endpoint = endpoint;
        config.sms.payload = r#"{"to":"{{phone}}","code":"{{code}}"}"#.into();
        config
    }

    async fn provider(
        rate_limit: impl FnOnce(&mut MobileAuthnProperties),
    ) -> (MobileProvider, Arc<Mutex<Vec<String>>>) {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let state = captured.clone();
        let app = axum::Router::new()
            .route(
                "/send",
                axum::routing::post(
                    |axum::extract::State(state): axum::extract::State<Arc<Mutex<Vec<String>>>>,
                     body: String| async move {
                        state.lock().unwrap().push(body);
                        axum::http::StatusCode::OK
                    },
                ),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let cache = authguard_common::cache::open_protocol_cache(&CacheProperties {
            provider: "Memory".into(),
            ..CacheProperties::default()
        })
        .await
        .unwrap();
        let mut config = config(format!("http://{address}/send"));
        rate_limit(&mut config);
        (MobileProvider::new(config, cache).unwrap(), captured)
    }

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    #[tokio::test]
    async fn sends_one_use_otp_and_rejects_wrong_principal_and_replay() {
        let (service, captured) = provider(|_| {}).await;
        let (challenge_id, _) =
            service.challenge("principal-a", "+86 138 0013 8000", ip()).await.unwrap();
        let body = captured.lock().unwrap().pop().expect("SMS delivered");
        let code = serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .get("code")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .expect("code");
        assert_eq!(code.len(), 6);

        assert_eq!(
            service.verify("principal-b", &challenge_id, &code, ip()).await,
            Err(MobileError::InvalidCode)
        );
        let wrong = if code == "000000" { "000001" } else { "000000" };
        assert_eq!(
            service.verify("principal-a", &challenge_id, wrong, ip()).await,
            Err(MobileError::InvalidCode)
        );
        assert_eq!(
            service.verify("principal-a", &challenge_id, &code, ip()).await,
            Ok("+8613800138000".to_string())
        );
        assert_eq!(
            service.verify("principal-a", &challenge_id, &code, ip()).await,
            Err(MobileError::InvalidCode)
        );
    }

    #[tokio::test]
    async fn rejects_invalid_numbers_and_throttles_sms_sends() {
        let (service, _) = provider(|config| {
            config.rate_limit.phone_attempts = 1;
            config.rate_limit.ip_attempts = 100;
        })
        .await;
        assert_eq!(
            service.challenge("principal-a", "phone", ip()).await,
            Err(MobileError::InvalidPhone)
        );
        service.challenge("principal-a", "+8613800138000", ip()).await.unwrap();
        assert!(matches!(
            service.challenge("principal-a", "+8613800138000", ip()).await,
            Err(MobileError::RateLimited { .. })
        ));
        // The phone lock is per number; a distinct number is still bounded by IP only.
        service.challenge("principal-a", "+8613800138001", ip()).await.unwrap();

        let (ip_limited, _) = provider(|config| {
            config.rate_limit.phone_attempts = 100;
            config.rate_limit.ip_attempts = 1;
        })
        .await;
        ip_limited.challenge("principal-a", "+8613800138002", ip()).await.unwrap();
        assert!(matches!(
            ip_limited.challenge("principal-a", "+8613800138003", ip()).await,
            Err(MobileError::RateLimited { .. })
        ));
    }
}
