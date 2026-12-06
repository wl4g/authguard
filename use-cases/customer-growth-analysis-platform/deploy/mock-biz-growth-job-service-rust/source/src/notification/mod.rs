use authguard_sdk_rust::sdk::authn::{
    workloadidentity::WorkloadIdentityClient, AuthguardAuthnClient,
};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone)]
pub struct NotificationClient {
    authn: Arc<WorkloadIdentityClient>,
    http: reqwest::Client,
    endpoint: String,
}

impl NotificationClient {
    /// Creates one reusable workload identity and HTTPS notification connection pool.
    ///
    /// # Errors
    /// Rejects invalid credentials, endpoints or trust certificates.
    pub fn from_env() -> anyhow::Result<Self> {
        let ca = std::fs::read(std::env::var("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE")?)?;
        let http = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(&ca)?)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Self {
            authn: AuthguardAuthnClient::from_env()?.for_workload_identity(),
            http,
            endpoint: std::env::var("NOTIFICATION_URL")?,
        })
    }

    /// Sends a growth result using the SDK-managed workload access token.
    ///
    /// # Errors
    /// Returns authentication, transport or notification rejection errors.
    pub async fn send(&self, result: Value) -> anyhow::Result<Value> {
        let token = self.authn.get_access_token().await?;
        let response =
            self.http.post(&self.endpoint).bearer_auth(token).json(&result).send().await?;
        anyhow::ensure!(
            response.status() == reqwest::StatusCode::CREATED,
            "notification rejected: HTTP {}",
            response.status()
        );
        Ok(response.json().await?)
    }
}
