use std::net::IpAddr;

use authguard_common::config::TurnstileProperties;
use serde::Deserialize;

use super::RegistrationError;

#[derive(Clone)]
pub(super) struct TurnstileVerifier {
    config: TurnstileProperties,
    client: reqwest::Client,
}

#[derive(Deserialize)]
struct Verification {
    success: bool,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    action: String,
}

impl TurnstileVerifier {
    pub(super) fn new(config: &TurnstileProperties) -> anyhow::Result<Self> {
        Ok(Self {
            config: config.clone(),
            client: reqwest::Client::builder()
                .https_only(true)
                .timeout(config.request_timeout)
                .build()?,
        })
    }

    pub(super) async fn verify(
        &self,
        token: &str,
        ip: IpAddr,
        hosts: &[String],
    ) -> Result<(), RegistrationError> {
        let response = self
            .client
            .post(format!("{}/turnstile/v0/siteverify", self.config.origin()))
            .form(&[
                ("secret", self.config.secret_key.as_str()),
                ("response", token),
                ("remoteip", ip.to_string().as_str()),
            ])
            .send()
            .await
            .map_err(|_| RegistrationError::Backend)?;
        if !response.status().is_success() {
            return Err(RegistrationError::Backend);
        }
        let result: Verification = response.json().await.map_err(|_| RegistrationError::Backend)?;
        if !result.success
            || !hosts.iter().any(|host| host.eq_ignore_ascii_case(&result.hostname))
            || (!self.config.action.is_empty() && result.action != self.config.action)
        {
            return Err(RegistrationError::Captcha);
        }
        Ok(())
    }
}
