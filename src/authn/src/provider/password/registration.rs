//! Registration bot verification, privacy-preserving throttling and email delivery.

use std::{net::IpAddr, sync::Arc};

use authguard_common::{cache::ICache, config::RegistrationProperties, epoch_seconds};
use sha2::{Digest as _, Sha256};

pub(super) mod smtp;
pub(super) mod turnstile;

#[derive(Debug, Clone, Copy, thiserror::Error)]
pub(crate) enum RegistrationError {
    #[error("registration request limit exceeded")]
    RateLimited { retry_after: u64 },
    #[error("bot verification failed")]
    Captcha,
    #[error("registration service is unavailable")]
    Backend,
}

#[derive(Clone)]
pub(crate) struct RegistrationProvider {
    pub(crate) config: RegistrationProperties,
    cache: Arc<dyn ICache>,
    captcha: turnstile::TurnstileVerifier,
    mailer: Option<smtp::ActivationMailer>,
}

impl RegistrationProvider {
    pub(crate) fn new(
        config: &RegistrationProperties,
        cache: Arc<dyn ICache>,
        needs_mailer: bool,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            config: config.clone(),
            cache,
            captcha: turnstile::TurnstileVerifier::new(&config.public.turnstile)?,
            mailer: needs_mailer.then(|| smtp::ActivationMailer::new(&config.smtp)).transpose()?,
        })
    }

    fn key(kind: &str, value: &str) -> String {
        format!("authguard:registration:{kind}:v1:{:x}", Sha256::digest(value.as_bytes()))
    }

    pub(crate) async fn check_rate(
        &self,
        phase: &'static str,
        email: &str,
        ip: IpAddr,
    ) -> Result<(), RegistrationError> {
        for (kind, value, limit) in [
            ("ip", ip.to_string(), self.config.rate_limit.ip_attempts),
            ("email", email.to_owned(), self.config.rate_limit.email_attempts),
        ] {
            let key = Self::key(&format!("{phase}:{kind}"), &value);
            let lock_key = format!("{key}:lock");
            if let Some(bytes) =
                self.cache.get(&lock_key).await.map_err(|_| RegistrationError::Backend)?
            {
                let until = serde_json::from_slice::<u64>(&bytes)
                    .map_err(|_| RegistrationError::Backend)?;
                return Err(RegistrationError::RateLimited {
                    retry_after: until.saturating_sub(epoch_seconds()).max(1),
                });
            }
            let count = self
                .cache
                .increment(&key, self.config.rate_limit.window)
                .await
                .map_err(|_| RegistrationError::Backend)?;
            if count > u64::from(limit) {
                let ttl = self.config.rate_limit.lock_ttl;
                let until = epoch_seconds().saturating_add(ttl.as_secs());
                self.cache
                    .put_if_absent(
                        &lock_key,
                        &serde_json::to_vec(&until).map_err(|_| RegistrationError::Backend)?,
                        ttl,
                    )
                    .await
                    .map_err(|_| RegistrationError::Backend)?;
                return Err(RegistrationError::RateLimited { retry_after: ttl.as_secs() });
            }
        }
        Ok(())
    }

    pub(crate) async fn verify_bot(
        &self,
        token: &str,
        ip: IpAddr,
        hosts: &[String],
    ) -> Result<(), RegistrationError> {
        if token.is_empty() || token.len() > 2048 {
            return Err(RegistrationError::Captcha);
        }
        if !self
            .cache
            .put_if_absent(
                &Self::key("turnstile", token),
                b"used",
                std::time::Duration::from_secs(300),
            )
            .await
            .map_err(|_| RegistrationError::Backend)?
        {
            return Err(RegistrationError::Captcha);
        }
        self.captcha.verify(token, ip, hosts).await
    }

    pub(crate) async fn send_activation(
        &self,
        email: &str,
        link: &str,
    ) -> Result<(), RegistrationError> {
        self.mailer.as_ref().ok_or(RegistrationError::Backend)?.send(email, link).await
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/password/registration.rs"]
mod tests;
