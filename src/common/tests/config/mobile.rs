use super::*;

#[test]
fn disabled_mobile_linking_skips_webhook_validation() {
    assert!(MobileAuthnProperties::default().validate().is_ok());
}

#[test]
fn enabled_mobile_linking_requires_https_webhook_and_placeholders() {
    let mut config = MobileAuthnProperties { enabled: true, ..MobileAuthnProperties::default() };
    assert!(config.validate().is_err());

    config.sms.endpoint = "https://sms.example.com/send".into();
    config.sms.payload = r#"{"to":"{{phone}}","text":"{{code}}"}"#.into();
    assert!(config.validate().is_ok());

    config.sms.endpoint = "http://sms.example.com/send".into();
    assert!(config.validate().is_err());

    config.sms.endpoint = "http://127.0.0.1:8080/send".into();
    assert!(config.validate().is_ok());

    config.sms.payload = r#"{"to":"{{phone}}"}"#.into();
    assert!(config.validate().is_err());
}

#[test]
fn mobile_otp_bounds_are_validated() {
    let mut config = MobileAuthnProperties { enabled: true, ..MobileAuthnProperties::default() };
    config.sms.endpoint = "https://sms.example.com/send".into();
    config.sms.payload = r#"{"to":"{{phone}}","text":"{{code}}"}"#.into();
    config.otp.digits = 3;
    assert!(config.validate().is_err());
    config.otp.digits = 6;
    config.otp.max_attempts = 0;
    assert!(config.validate().is_err());
    config.otp.max_attempts = 5;
    config.rate_limit.phone_attempts = 0;
    assert!(config.validate().is_err());
}
