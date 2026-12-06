use authguard_common::config::{RegistrationSmtpProperties, SmtpSecurity};
use lettre::{
    message::Mailbox,
    transport::smtp::{
        authentication::Credentials,
        client::{Certificate, Tls, TlsParameters},
    },
    AsyncSmtpTransport, AsyncTransport as _, Message, Tokio1Executor,
};

use super::RegistrationError;

#[derive(Clone)]
pub(super) struct ActivationMailer {
    sender: Mailbox,
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl ActivationMailer {
    pub(super) fn new(config: &RegistrationSmtpProperties) -> anyhow::Result<Self> {
        anyhow::ensure!(
            config.enabled && config.tls.enabled,
            "SMTP email verification requires TLS"
        );
        let mut tls = TlsParameters::builder(config.host.clone());
        if let Some(ca) = config.tls.cert_bytes()? {
            tls = tls.add_root_certificate(Certificate::from_pem(&ca)?);
        }
        let tls = tls.build_rustls()?;
        let mode = match config.security {
            SmtpSecurity::Starttls => Tls::Required(tls),
            SmtpSecurity::Implicit => Tls::Wrapper(tls),
        };
        let mut transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            .port(config.port)
            .tls(mode)
            .timeout(Some(config.request_timeout));
        if !config.auth.username.is_empty() {
            transport = transport.credentials(Credentials::new(
                config.auth.username.clone(),
                config.auth.password.clone(),
            ));
        }
        Ok(Self { sender: config.sender.parse()?, transport: transport.build() })
    }

    pub(super) async fn send(&self, email: &str, link: &str) -> Result<(), RegistrationError> {
        let message = Message::builder().from(self.sender.clone())
            .to(email.parse().map_err(|_| RegistrationError::Backend)?)
            .subject("Activate your AuthGuard account")
            .body(format!("Verify your email and finish account activation:\n\n{link}\n\nIf you did not request this, ignore this message.\n"))
            .map_err(|_| RegistrationError::Backend)?;
        self.transport.send(message).await.map_err(|_| RegistrationError::Backend)?;
        Ok(())
    }
}
