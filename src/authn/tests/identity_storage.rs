use std::collections::BTreeMap;

use authguard_authn::config::{PostgresProperties, SqliteProperties};
use authguard_authn::model::{
    CredentialKind, ExternalIdentity, IamCredential, IamPrincipalInfo, PrincipalKind,
    PrincipalStatus,
};
use authguard_authn::storage::{
    AccountActivation, AuthnPostgresRepository, AuthnSqliteRepository, CredentialRepository,
    IdentityBindingRepository, IdentityRepositoryError, TotpActivation,
};
use serde_json::json;

#[tokio::test]
async fn sqlite_persists_canonical_principal_identity_bindings() {
    let repository = AuthnSqliteRepository::connect(&SqliteProperties {
        url: "sqlite::memory:".to_string(),
        max_connections: 1,
        ..SqliteProperties::default()
    })
    .await
    .expect("initialize SQLite AuthN repository");
    assert_identity_binding_contract(&repository).await;
    assert_standalone_credential_contract(&repository).await;
    assert_activation_contract(&repository).await;
}

#[tokio::test]
#[ignore = "requires a disposable AUTHGUARD_TEST_POSTGRES_URL database"]
async fn postgres_persists_canonical_principal_identity_bindings() {
    let url = std::env::var("AUTHGUARD_TEST_POSTGRES_URL").expect("test database URL");
    let repository = AuthnPostgresRepository::connect(&PostgresProperties {
        url,
        max_connections: 2,
        ..PostgresProperties::default()
    })
    .await
    .expect("initialize PostgreSQL AuthN repository");
    assert_identity_binding_contract(&repository).await;
    assert_standalone_credential_contract(&repository).await;
    assert_activation_contract(&repository).await;
}

fn activation(email: &str) -> AccountActivation {
    AccountActivation {
        principal_id: authguard_common::utils::new_id(),
        display_name: "Activated Owner".into(),
        create_principal: true,
        identity: ExternalIdentity {
            provider: "standalone".into(),
            issuer: "authguard:standalone".into(),
            subject: authguard_common::utils::new_id(),
            claims: BTreeMap::from([
                ("email".into(), json!(email)),
                ("email_verified".into(), json!(true)),
            ]),
        }
        .with_binding_profile(),
        password_id: authguard_common::utils::new_id(),
        email: email.into(),
        password_hash: "test-password-hash".into(),
        totp: Some(TotpActivation {
            id: authguard_common::utils::new_id(),
            encrypted_secret: "test-encrypted-seed".into(),
            counter: 42,
        }),
        verified_totp_id: None,
    }
}

async fn assert_activation_contract<R: CredentialRepository + IdentityBindingRepository>(
    repository: &R,
) {
    let first = activation("activation-owner@example.test");
    let owner = repository.activate_account(&first).await.unwrap();
    assert_eq!(owner.id, first.principal_id);
    assert_eq!(repository.totp_credentials(&owner.id).await.unwrap().len(), 1);
    let duplicate = activation("activation-owner@example.test");
    assert!(repository.activate_account(&duplicate).await.is_err());
    assert!(repository.find_principal(&duplicate.principal_id).await.unwrap().is_none());
    assert!(repository
        .find_principal_by_identity(&duplicate.identity.key().unwrap())
        .await
        .unwrap()
        .is_none());

    let mut existing = activation("activation-existing@example.test");
    let principal = IamPrincipalInfo {
        id: existing.principal_id.clone(),
        kind: PrincipalKind::User,
        status: PrincipalStatus::Active,
        display_name: "Preauthorized Owner".into(),
        authorization_state: BTreeMap::new(),
    };
    let identity = ExternalIdentity {
        provider: "ldap".into(),
        issuer: "directory".into(),
        subject: authguard_common::utils::new_id(),
        claims: BTreeMap::new(),
    };
    repository.create_principal_and_bind(&principal, &identity).await.unwrap();
    let factor_id = authguard_common::utils::new_id();
    repository
        .set_totp_credential(&principal.id, &factor_id, "existing-encrypted-seed", 12)
        .await
        .unwrap();
    existing.create_principal = false;
    assert!(repository.activate_account(&existing).await.is_err());
    existing.totp = None;
    assert!(repository.activate_account(&existing).await.is_err());
    existing.verified_totp_id = Some(factor_id.clone());
    assert_eq!(repository.activate_account(&existing).await.unwrap().id, principal.id);
    let factors = repository.totp_credentials(&principal.id).await.unwrap();
    assert_eq!(factors.len(), 1);
    assert_eq!(factors[0].id, factor_id);
    assert_eq!(factors[0].secret_data, "existing-encrypted-seed");
    assert!(repository.activate_account(&existing).await.is_err());
}

async fn assert_standalone_credential_contract<R>(repository: &R)
where
    R: IdentityBindingRepository + CredentialRepository,
{
    let principal = IamPrincipalInfo {
        id: "01a2347d-677f-75e9-8393-d925c9406239".to_string(),
        kind: PrincipalKind::User,
        display_name: "Standalone User".to_string(),
        status: PrincipalStatus::Active,
        authorization_state: BTreeMap::new(),
    };
    let identity = ExternalIdentity {
        provider: "standalone".to_string(),
        issuer: "authguard:standalone".to_string(),
        subject: "local_stable_subject".to_string(),
        claims: BTreeMap::new(),
    };
    repository
        .create_principal_and_bind(&principal, &identity)
        .await
        .expect("persist standalone identity");
    let key = identity.key().expect("standalone key");
    repository
        .create_credential(&IamCredential {
            id: "01a2347d-6783-7ce5-8de2-66d3d11060a9".to_string(),
            identity: key.clone(),
            kind: CredentialKind::Password,
            credential_key: Some("alice@example.com".to_string()),
            secret_data: Some("$argon2id$v=19$example".to_string()),
            credential_data: None,
        })
        .await
        .expect("persist password credential");
    let found = repository
        .find_by_key("authguard:standalone", CredentialKind::Password, "alice@example.com")
        .await
        .expect("find password credential")
        .expect("password credential exists");
    assert_eq!(found.external_identity.subject, "local_stable_subject");
    assert_eq!(found.credential.identity, key);

    repository
        .create_credential(&IamCredential {
            id: "01a2347d-6785-7604-ab56-f7d380f1d28f".to_string(),
            identity: key.clone(),
            kind: CredentialKind::Totp,
            credential_key: None,
            secret_data: Some("v1:encrypted".to_string()),
            credential_data: Some(json!({"lastCounter": 40})),
        })
        .await
        .expect("persist TOTP credential");
    assert!(repository
        .advance_totp_counter("01a2347d-6785-7604-ab56-f7d380f1d28f", 41)
        .await
        .expect("advance TOTP counter"));
    assert!(!repository
        .advance_totp_counter("01a2347d-6785-7604-ab56-f7d380f1d28f", 41)
        .await
        .expect("reject replayed TOTP counter"));
    let totp = repository
        .list_by_identity(&key, CredentialKind::Totp)
        .await
        .expect("list TOTP credentials");
    assert_eq!(totp[0].credential_data, Some(json!({"lastCounter": 41})));

    repository
        .create_credential(&IamCredential {
            id: "01a2347d-6786-7dc8-b181-8e55bb21a447".to_string(),
            identity: key,
            kind: CredentialKind::Webauthn,
            credential_key: Some("credential-id".to_string()),
            secret_data: None,
            credential_data: Some(json!({"cred": {"counter": 1}})),
        })
        .await
        .expect("persist WebAuthn credential");
    assert!(repository
        .compare_and_swap_credential_data(
            "01a2347d-6786-7dc8-b181-8e55bb21a447",
            &json!({"cred": {"counter": 1}}),
            &json!({"cred": {"counter": 3}}),
        )
        .await
        .expect("advance WebAuthn credential state"));
    assert!(!repository
        .compare_and_swap_credential_data(
            "01a2347d-6786-7dc8-b181-8e55bb21a447",
            &json!({"cred": {"counter": 1}}),
            &json!({"cred": {"counter": 2}}),
        )
        .await
        .expect("reject stale WebAuthn credential state"));
}

async fn assert_identity_binding_contract<R>(repository: &R)
where
    R: IdentityBindingRepository,
{
    let principal = IamPrincipalInfo {
        id: "01a2347d-6780-70b7-a90c-ac91481c1570".to_string(),
        kind: PrincipalKind::User,
        display_name: "Storage Contract User".to_string(),
        status: PrincipalStatus::Active,
        authorization_state: BTreeMap::from([("department".to_string(), json!("growth"))]),
    };
    let corporate = identity("corporate-dsp", "EMP00123");
    let github = identity("github", "987654");

    assert_eq!(
        repository
            .create_principal_and_bind(&principal, &corporate)
            .await
            .expect("persist Principal and authoritative identity"),
        principal
    );
    assert_eq!(
        repository
            .find_principal_by_identity(&corporate.key().expect("identity key"))
            .await
            .expect("resolve authoritative identity"),
        Some(principal.clone())
    );
    assert!(repository
        .principal_has_provider(&principal.id, "corporate-dsp")
        .await
        .expect("check authoritative provider"));

    assert_eq!(
        repository.bind_identity(&principal.id, &github).await.expect("bind secondary identity"),
        principal
    );
    assert_eq!(
        repository
            .find_principal_by_identity(&github.key().expect("identity key"))
            .await
            .expect("resolve secondary identity"),
        Some(principal.clone())
    );
    assert_eq!(
        repository.bind_identity(&principal.id, &github).await,
        Err(IdentityRepositoryError::IdentityAlreadyBound)
    );
}

fn identity(provider: &str, subject: &str) -> ExternalIdentity {
    ExternalIdentity {
        provider: provider.to_string(),
        issuer: format!("https://{provider}.example"),
        subject: subject.to_string(),
        claims: BTreeMap::from([("username".to_string(), json!(subject))]),
    }
}
