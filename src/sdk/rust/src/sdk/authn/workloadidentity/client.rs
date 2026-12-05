//! OIDC server workload authentication; one identity owns one in-memory token cache.

use std::io::Read as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rsa::{
    pkcs8::DecodePrivateKey,
    signature::{SignatureEncoding, Signer as _},
    traits::PublicKeyParts,
};
use serde::Deserialize;
use sha2::Sha256;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct WorkloadIdentityOptions {
    pub token_endpoint: String,
    pub client_id: String,
    pub key_id: String,
    pub private_key_file: PathBuf,
    pub scope: String,
    pub max_cache_ttl: Duration,
    pub timeout: Duration,
    pub tls_ca_file: Option<PathBuf>,
    pub allow_insecure_loopback: bool,
}

impl WorkloadIdentityOptions {
    #[must_use]
    pub fn new(
        token_endpoint: String,
        client_id: String,
        key_id: String,
        private_key_file: PathBuf,
    ) -> Self {
        Self { token_endpoint, client_id, key_id, private_key_file, ..Self::default() }
    }
}

impl Default for WorkloadIdentityOptions {
    fn default() -> Self {
        Self {
            token_endpoint: String::new(),
            client_id: String::new(),
            key_id: String::new(),
            private_key_file: PathBuf::new(),
            scope: String::new(),
            max_cache_ttl: Duration::from_secs(600),
            timeout: Duration::from_secs(10),
            tls_ca_file: None,
            allow_insecure_loopback: false,
        }
    }
}

impl std::fmt::Debug for WorkloadIdentityOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WorkloadIdentityOptions { credentials: <redacted>, .. }")
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum WorkloadIdentityError {
    #[error("invalid Authguard authentication configuration: {0}")]
    Configuration(&'static str),
    #[error("Authguard credential source is unavailable or invalid")]
    CredentialSource,
    #[error("Authguard token endpoint transport failed")]
    Transport,
    #[error("Authguard token request failed: {code} (HTTP {status})")]
    TokenEndpoint { status: u16, code: String },
    #[error("Authguard token endpoint returned an invalid response")]
    InvalidResponse,
    #[error("Authguard token response has already expired")]
    ExpiredResponse,
}

pub struct WorkloadIdentityClient {
    options: WorkloadIdentityOptions,
    http: reqwest::Client,
    state: Mutex<WorkloadIdentityCache>,
}

#[derive(Default)]
struct WorkloadIdentityCache {
    token: Option<String>,
    refresh_at: Option<Instant>,
    failure: Option<(Instant, WorkloadIdentityError)>,
}

#[derive(Deserialize)]
struct WorkloadIdentityTokenReply {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

impl WorkloadIdentityClient {
    /// Creates one workload token provider. Credentials never enter error messages.
    ///
    /// # Errors
    /// Rejects ambiguous credentials, invalid TLS configuration and insecure endpoints.
    pub fn new(options: WorkloadIdentityOptions) -> Result<Self, WorkloadIdentityError> {
        let url = url::Url::parse(&options.token_endpoint)
            .map_err(|_| WorkloadIdentityError::Configuration("invalid token endpoint"))?;
        let loopback = match url.host() {
            Some(url::Host::Domain("localhost")) => true,
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.scheme() != "https"
                && !(options.allow_insecure_loopback && url.scheme() == "http" && loopback)
        {
            return Err(WorkloadIdentityError::Configuration("token endpoint requires HTTPS"));
        }
        if options.client_id.is_empty()
            || options.client_id.trim() != options.client_id
            || options.client_id.chars().any(char::is_control)
        {
            return Err(WorkloadIdentityError::Configuration("client_id must be canonical"));
        }
        if options.key_id.is_empty()
            || options.key_id.len() > 128
            || options.private_key_file.as_os_str().is_empty()
        {
            return Err(WorkloadIdentityError::Configuration(
                "configure key_id and private_key_file",
            ));
        }
        if options.max_cache_ttl.is_zero() || options.timeout.is_zero() {
            return Err(WorkloadIdentityError::Configuration("durations must be positive"));
        }
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(options.timeout);
        if let Some(path) = &options.tls_ca_file {
            let pem = std::fs::read(path)
                .map_err(|_| WorkloadIdentityError::Configuration("TLS CA file cannot be read"))?;
            let certificates = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|_| WorkloadIdentityError::Configuration("TLS CA file is invalid"))?;
            if certificates.is_empty() {
                return Err(WorkloadIdentityError::Configuration("TLS CA file is empty"));
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let http = builder
            .build()
            .map_err(|_| WorkloadIdentityError::Configuration("HTTP client is unavailable"))?;
        Ok(Self { options, http, state: Mutex::new(WorkloadIdentityCache::default()) })
    }

    /// Reads the shared `AUTHGUARD__SDK__AUTHN__*` SDK configuration contract.
    ///
    /// # Errors
    /// Returns a configuration error without exposing environment values.
    pub fn from_env() -> Result<Self, WorkloadIdentityError> {
        Self::new(WorkloadIdentityOptions {
            token_endpoint: std::env::var("AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT")
                .unwrap_or_default(),
            client_id: std::env::var("AUTHGUARD__SDK__AUTHN__CLIENT_ID").unwrap_or_default(),
            key_id: std::env::var("AUTHGUARD__SDK__AUTHN__KEY_ID").unwrap_or_default(),
            private_key_file: std::env::var_os("AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_default(),
            scope: std::env::var("AUTHGUARD__SDK__AUTHN__SCOPE").unwrap_or_default(),
            tls_ca_file: std::env::var_os("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            ..WorkloadIdentityOptions::default()
        })
    }

    /// Gets a current bearer token; concurrent callers share a refresh before expiry.
    /// Failed refreshes clear the previous token and briefly coalesce failures.
    ///
    /// # Errors
    /// Returns bounded errors, never stale tokens or raw endpoint response bodies.
    pub async fn get_access_token(&self) -> Result<String, WorkloadIdentityError> {
        let mut state = self.state.lock().await;
        let started = Instant::now();
        if state.refresh_at.is_some_and(|at| started < at) {
            if let Some(token) = &state.token {
                return Ok(token.clone());
            }
        }
        if let Some((until, error)) = &state.failure {
            if started < *until {
                return Err(error.clone());
            }
        }
        state.token = None;
        state.failure = None;
        let result = self.request().await.and_then(|reply| {
            let ttl = Duration::from_secs(reply.expires_in).min(self.options.max_cache_ttl);
            let expiry = started.checked_add(ttl).ok_or(WorkloadIdentityError::InvalidResponse)?;
            if Instant::now() >= expiry {
                return Err(WorkloadIdentityError::ExpiredResponse);
            }
            state.refresh_at = Some(
                expiry
                    .checked_sub((ttl / 10).min(Duration::from_secs(60)))
                    .ok_or(WorkloadIdentityError::InvalidResponse)?,
            );
            state.token = Some(reply.access_token.clone());
            Ok(reply.access_token)
        });
        if let Err(error) = &result {
            state.failure = Some((Instant::now() + Duration::from_secs(1), error.clone()));
            tracing::warn!(
                event = "authguard.authn.token.failed",
                outcome = "failure",
                duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "Workload token refresh failed"
            );
        } else {
            tracing::debug!(
                event = "authguard.authn.token.succeeded",
                outcome = "success",
                duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "Workload token refreshed"
            );
        }
        result
    }

    /// A delayed 401 for an old token cannot evict a newer token. None clears explicitly.
    pub async fn invalidate_access_token(&self, used: Option<&str>) {
        let mut state = self.state.lock().await;
        if used.is_none() || state.token.as_deref() == used {
            *state = WorkloadIdentityCache::default();
        }
    }

    async fn request(&self) -> Result<WorkloadIdentityTokenReply, WorkloadIdentityError> {
        let mut pem = String::new();
        std::fs::File::open(&self.options.private_key_file)
            .and_then(|file| file.take(65_537).read_to_string(&mut pem))
            .map_err(|_| WorkloadIdentityError::CredentialSource)?;
        if pem.len() > 65_536 {
            return Err(WorkloadIdentityError::CredentialSource);
        }
        let key = rsa::RsaPrivateKey::from_pkcs8_pem(&pem)
            .map_err(|_| WorkloadIdentityError::CredentialSource)?;
        if key.n().bits() < 2048 {
            return Err(WorkloadIdentityError::CredentialSource);
        }
        key.validate().map_err(|_| WorkloadIdentityError::CredentialSource)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WorkloadIdentityError::CredentialSource)?
            .as_secs();
        let claims = serde_json::json!({"iss": self.options.client_id, "sub": self.options.client_id,
            "aud": self.options.token_endpoint, "iat": now, "exp": now + 60, "jti": uuid::Uuid::now_v7().to_string()});
        let header = serde_json::json!({"alg":"RS256", "typ":"JWT", "kid": self.options.key_id});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = rsa::pkcs1v15::SigningKey::<Sha256>::new(key).sign(input.as_bytes());
        let assertion = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));
        let mut fields = vec![
            ("grant_type", "client_credentials"),
            ("client_id", self.options.client_id.as_str()),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", assertion.as_str()),
        ];
        if !self.options.scope.is_empty() {
            fields.push(("scope", &self.options.scope));
        }
        let mut response = self
            .http
            .post(&self.options.token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&fields)
            .send()
            .await
            .map_err(|_| WorkloadIdentityError::Transport)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) =
            response.chunk().await.map_err(|_| WorkloadIdentityError::Transport)?
        {
            if body.len() + chunk.len() > 1_048_576 {
                return Err(WorkloadIdentityError::InvalidResponse);
            }
            body.extend_from_slice(&chunk);
        }
        if status != 200 {
            let code = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|value| {
                    value.get("error").and_then(serde_json::Value::as_str).map(str::to_string)
                })
                .filter(|value| {
                    matches!(
                        value.as_str(),
                        "invalid_request"
                            | "invalid_client"
                            | "invalid_grant"
                            | "unauthorized_client"
                            | "unsupported_grant_type"
                            | "invalid_scope"
                            | "server_error"
                            | "temporarily_unavailable"
                            | "invalid_target"
                    )
                })
                .unwrap_or_else(|| "token_endpoint_error".to_string());
            return Err(WorkloadIdentityError::TokenEndpoint { status, code });
        }
        let reply: WorkloadIdentityTokenReply =
            serde_json::from_slice(&body).map_err(|_| WorkloadIdentityError::InvalidResponse)?;
        if reply.access_token.is_empty()
            || reply.access_token.len() > 262_144
            || !reply.access_token.bytes().all(|byte| byte.is_ascii_graphic())
            || !reply.token_type.eq_ignore_ascii_case("bearer")
            || reply.expires_in == 0
        {
            return Err(WorkloadIdentityError::InvalidResponse);
        }
        Ok(reply)
    }
}
