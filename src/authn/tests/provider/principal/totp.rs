use super::*;
use crate::provider::password::totp::TotpService;
use authguard_common::config::{SqliteProperties, TotpAuthnProperties};
use authguard_common::model::{ExternalIdentity, IamPrincipalInfo};
use authguard_common::storage::AuthnSqliteRepository;
use authguard_common::storage::{CredentialRepository, IdentityBindingRepository};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::BTreeMap;
use std::sync::Arc;
use totp_rs::{Builder, Secret};

const AUTHGUARD_FACTOR: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

fn identity(provider: &str) -> ExternalIdentity {
    ExternalIdentity {
        provider: provider.into(),
        issuer: "urn:authguard:factor-test".into(),
        subject: provider.into(),
        claims: BTreeMap::new(),
    }
}

async fn repository() -> Arc<AuthnSqliteRepository> {
    let repository = Arc::new(
        AuthnSqliteRepository::connect(&SqliteProperties {
            url: "sqlite::memory:".into(),
            max_connections: 1,
            ..SqliteProperties::default()
        })
        .await
        .unwrap(),
    );
    repository
        .create_principal_and_bind(
            &IamPrincipalInfo {
                id: "01a2347d-6769-7065-8ff8-238312529fbf".into(),
                kind: PrincipalKind::User,
                display_name: "factor user".into(),
                status: PrincipalStatus::Active,
                authorization_state: BTreeMap::new(),
            },
            &identity("standalone"),
        )
        .await
        .unwrap();
    repository
        .bind_identity("01a2347d-6769-7065-8ff8-238312529fbf", &identity("corporate-ldap"))
        .await
        .unwrap();
    repository
}

fn code(time: u64) -> String {
    Builder::new()
        .with_secret(Secret::try_from_base32(AUTHGUARD_FACTOR).unwrap())
        .with_account_name("01a2347d-6769-7065-8ff8-238312529fbf")
        .build()
        .unwrap()
        .generate(time)
        .to_string()
}

#[tokio::test]
async fn one_factor_and_replay_counter_follow_the_principal_across_password_authorities() {
    let repository = repository().await;
    let service =
        TotpService::new(TotpAuthnProperties::default(), &STANDARD.encode([7_u8; 32])).unwrap();
    let encrypted =
        service.encrypt(AUTHGUARD_FACTOR, "01a2347d-6767-7a6b-88df-4319bd464a95").unwrap();
    repository
        .set_totp_credential(
            "01a2347d-6769-7065-8ff8-238312529fbf",
            "01a2347d-6767-7a6b-88df-4319bd464a95",
            &encrypted,
            0,
        )
        .await
        .unwrap();
    let totp = PrincipalProvider::new(AccountLinkingProperties::default(), repository.clone());
    let mut local =
        AuthenticationResult::new(identity("standalone"), ["pwd"], None, chrono::Utc::now());
    let mut ldap =
        AuthenticationResult::new(identity("corporate-ldap"), ["pwd"], None, chrono::Utc::now());
    assert!(totp.verify_totp(Some(&service), repository.as_ref(), &mut local, None).await.is_err());
    assert!(totp
        .verify_totp(Some(&service), repository.as_ref(), &mut ldap, Some("wrong"))
        .await
        .is_err());
    let now = authguard_common::epoch_seconds();
    let current = code(now);
    let (local_result, ldap_result) = tokio::join!(
        totp.verify_totp(Some(&service), repository.as_ref(), &mut local, Some(&current)),
        totp.verify_totp(Some(&service), repository.as_ref(), &mut ldap, Some(&current))
    );
    assert_ne!(local_result.is_ok(), ldap_result.is_ok());
    let mut ldap =
        AuthenticationResult::new(identity("corporate-ldap"), ["pwd"], None, chrono::Utc::now());
    let next = code(now + 30);
    totp.verify_totp(Some(&service), repository.as_ref(), &mut ldap, Some(&next)).await.unwrap();
    assert_eq!(ldap.amr, ["pwd", "otp"]);
    assert_eq!(ldap.acr.as_deref(), Some("urn:authguard:acr:mfa"));
    let mut local =
        AuthenticationResult::new(identity("standalone"), ["pwd"], None, chrono::Utc::now());
    assert!(totp
        .verify_totp(Some(&service), repository.as_ref(), &mut local, Some(&next))
        .await
        .is_err());
}
