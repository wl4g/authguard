use super::*;

#[test]
fn active_public_flow_requires_tls_mail_but_invitation_only_does_not() {
    let mut config = RegistrationProperties::default();
    assert!(config.validate().is_err());
    config.public.turnstile.site_key = "public-site-key".into();
    config.public.turnstile.secret_key = "private-bot-secret".into();
    assert!(config.validate().is_err());
    config.smtp.host = "smtp.example.test".into();
    config.smtp.sender = "Authguard <no-reply@example.test>".into();
    config.validate().unwrap();
    config.smtp.tls.enabled = false;
    assert!(config.validate().is_err());
    config.smtp.tls.enabled = true;
    config.smtp.auth.username = "smtp-user".into();
    assert!(config.validate().is_err());
    config.smtp.auth.password = "private-mail-secret".into();
    config.validate().unwrap();
    assert!(!format!("{config:?}").contains("private-bot-secret"));
    assert!(!format!("{config:?}").contains("private-mail-secret"));
    config.public.enabled = false;
    config.smtp.enabled = false;
    config.validate().unwrap();
}

#[test]
fn activation_deadlines_and_rate_limits_are_positive_and_bounded() {
    let mut config = RegistrationProperties::default();
    config.public.enabled = false;
    config.smtp.enabled = false;
    config.validate().unwrap();
    config.challenge_ttl = Duration::ZERO;
    assert!(config.validate().is_err());
    config.challenge_ttl = Duration::from_hours(25);
    assert!(config.validate().is_err());
    config.challenge_ttl = Duration::from_hours(1);
    config.rate_limit.email_attempts = 0;
    assert!(config.validate().is_err());
    config.rate_limit.email_attempts = 5;
    config.rate_limit.ip_attempts = 0;
    assert!(config.validate().is_err());
    config.rate_limit.ip_attempts = 20;
    config.rate_limit.window = Duration::ZERO;
    assert!(config.validate().is_err());
    config.rate_limit.window = Duration::from_hours(1);
    config.rate_limit.lock_ttl = Duration::ZERO;
    assert!(config.validate().is_err());
    config.rate_limit.lock_ttl = Duration::from_hours(72);
    config.validate().unwrap();
}
