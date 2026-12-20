use crate::storage::IdentityBindingRepository as _;
use crate::utils::parse_id;
use async_trait::async_trait;
use sqlx::postgres::PgRow;
use sqlx::Row as _;

use super::{
    AccountActivation, AuthnPostgresRepository, CredentialRepository, CredentialRepositoryError,
    TotpCredential,
};
use crate::model::{
    CredentialIdentity, CredentialKind, ExternalIdentity, ExternalIdentityKey, IamCredential,
    IamPrincipalInfo, PrincipalKind, PrincipalStatus,
};

#[async_trait]
impl CredentialRepository for AuthnPostgresRepository {
    async fn activate_account(
        &self,
        activation: &AccountActivation,
    ) -> Result<IamPrincipalInfo, CredentialRepositoryError> {
        let mut transaction = self.pool.begin().await.map_err(map_error)?;
        let principal = self.activation_owner(activation, &mut transaction).await?;
        let principal_id = parse_id(&principal.id)?;
        let password_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM iam_authn_credential WHERE principal_id = $1 AND kind = 'password' AND revoked_at IS NULL)"
        ).bind(principal_id).fetch_one(&mut *transaction).await.map_err(map_error)?;
        if password_exists {
            return Err(CredentialRepositoryError::KeyConflict);
        }
        let factors: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM iam_authn_credential WHERE principal_id = $1 AND kind = 'totp' AND revoked_at IS NULL"
        ).bind(principal_id).fetch_one(&mut *transaction).await.map_err(map_error)?;
        if activation.totp.is_some() {
            if factors != 0 {
                return Err(CredentialRepositoryError::ActivationRejected);
            }
        } else {
            let factor = activation
                .verified_totp_id
                .as_deref()
                .ok_or(CredentialRepositoryError::ActivationRejected)?;
            let active: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM iam_authn_credential WHERE id = $1 AND principal_id = $2 AND kind = 'totp' AND revoked_at IS NULL)"
            ).bind(parse_id(factor)?).bind(principal_id).fetch_one(&mut *transaction).await.map_err(map_error)?;
            if !active {
                return Err(CredentialRepositoryError::ActivationRejected);
            }
        }
        let claims = serde_json::to_value(&activation.identity.claims)
            .map_err(|error| CredentialRepositoryError::Backend(error.to_string()))?;
        sqlx::query("INSERT INTO iam_authn_principal_link(id, principal_id, provider, issuer, subject, claims, last_authenticated_at) VALUES ($1, $2, $3, $4, $5, $6, (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT))")
            .bind(crate::utils::new_uuid()).bind(principal_id)
            .bind(&activation.identity.provider).bind(&activation.identity.issuer).bind(&activation.identity.subject).bind(claims)
            .execute(&mut *transaction).await.map_err(map_error)?;
        sqlx::query("INSERT INTO iam_authn_credential(id, principal_id, identity_provider, identity_issuer, identity_subject, kind, credential_key, secret_data) VALUES ($1, $2, $3, $4, $5, 'password', $6, $7)")
            .bind(parse_id(&activation.password_id)?).bind(principal_id)
            .bind(&activation.identity.provider).bind(&activation.identity.issuer).bind(&activation.identity.subject)
            .bind(&activation.email).bind(&activation.password_hash)
            .execute(&mut *transaction).await.map_err(map_error)?;
        if let Some(totp) = &activation.totp {
            let counter = i64::try_from(totp.counter)
                .map_err(|_| CredentialRepositoryError::ActivationRejected)?;
            let data = serde_json::json!({"lastCounter": counter});
            sqlx::query("INSERT INTO iam_authn_credential(id, principal_id, kind, secret_data, credential_data) VALUES ($1, $2, 'totp', $3, $4)")
                .bind(parse_id(&totp.id)?).bind(principal_id).bind(&totp.encrypted_secret).bind(data)
                .execute(&mut *transaction).await.map_err(map_error)?;
        }
        transaction.commit().await.map_err(map_error)?;
        Ok(principal)
    }

    async fn find_by_key(
        &self,
        issuer: &str,
        kind: CredentialKind,
        credential_key: &str,
    ) -> Result<Option<CredentialIdentity>, CredentialRepositoryError> {
        let row = sqlx::query(
            "SELECT i.provider, i.issuer, i.subject, i.claims, c.id, c.kind, \
                    c.credential_key, c.secret_data, c.credential_data \
             FROM iam_authn_credential c \
             JOIN iam_authn_principal_link i \
               ON i.provider = c.identity_provider \
              AND i.issuer = c.identity_issuer \
              AND i.subject = c.identity_subject \
             WHERE c.identity_provider = 'standalone' AND c.identity_issuer = $1 \
               AND c.kind = $2 AND c.credential_key = $3 AND c.revoked_at IS NULL",
        )
        .bind(issuer)
        .bind(kind.as_str())
        .bind(credential_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_error)?;
        row.as_ref().map(decode_identity_credential).transpose()
    }

    async fn list_by_identity(
        &self,
        identity: &ExternalIdentityKey,
        kind: CredentialKind,
    ) -> Result<Vec<IamCredential>, CredentialRepositoryError> {
        let rows = sqlx::query(
            "SELECT id, identity_provider, identity_issuer, identity_subject, kind, \
                    credential_key, secret_data, credential_data \
             FROM iam_authn_credential \
             WHERE identity_provider = $1 AND identity_issuer = $2 AND identity_subject = $3 \
               AND kind = $4 AND revoked_at IS NULL ORDER BY created_at, id",
        )
        .bind(&identity.provider)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(kind.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(map_error)?;
        rows.iter().map(decode_credential).collect()
    }

    async fn create_credential(
        &self,
        credential: &IamCredential,
    ) -> Result<(), CredentialRepositoryError> {
        let principal = self
            .find_principal_by_identity(&credential.identity)
            .await
            .map_err(|error| CredentialRepositoryError::Backend(error.to_string()))?
            .ok_or_else(|| {
                CredentialRepositoryError::Backend("credential owner does not exist".into())
            })?;
        sqlx::query(
            "INSERT INTO iam_authn_credential(\
                id, principal_id, identity_provider, identity_issuer, identity_subject, kind, \
                credential_key, secret_data, credential_data\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(parse_id(&credential.id)?)
        .bind(parse_id(&principal.id)?)
        .bind(&credential.identity.provider)
        .bind(&credential.identity.issuer)
        .bind(&credential.identity.subject)
        .bind(credential.kind.as_str())
        .bind(&credential.credential_key)
        .bind(&credential.secret_data)
        .bind(&credential.credential_data)
        .execute(&self.pool)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn compare_and_swap_credential_data(
        &self,
        credential_id: &str,
        current_data: &serde_json::Value,
        credential_data: &serde_json::Value,
    ) -> Result<bool, CredentialRepositoryError> {
        let result = sqlx::query(
            "UPDATE iam_authn_credential \
             SET credential_data = $1, updated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             WHERE id = $3 AND revoked_at IS NULL \
               AND credential_data::jsonb = $2::jsonb",
        )
        .bind(credential_data)
        .bind(current_data)
        .bind(parse_id(credential_id)?)
        .execute(&self.pool)
        .await
        .map_err(map_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn advance_totp_counter(
        &self,
        credential_id: &str,
        counter: u64,
    ) -> Result<bool, CredentialRepositoryError> {
        let counter = i64::try_from(counter).map_err(|_| {
            CredentialRepositoryError::Backend("TOTP counter is out of range".into())
        })?;
        let result = sqlx::query(
            "UPDATE iam_authn_credential \
             SET credential_data = JSONB_SET(COALESCE(credential_data, '{}')::jsonb, \
                                              '{lastCounter}', TO_JSONB($1::bigint))::json, \
                 updated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             WHERE id = $2 AND kind = 'totp' AND revoked_at IS NULL \
               AND COALESCE((credential_data->>'lastCounter')::bigint, -1) < $1",
        )
        .bind(counter)
        .bind(parse_id(credential_id)?)
        .execute(&self.pool)
        .await
        .map_err(map_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn totp_credentials(
        &self,
        principal_id: &str,
    ) -> Result<Vec<TotpCredential>, CredentialRepositoryError> {
        sqlx::query_as(
            "SELECT id, secret_data FROM iam_authn_credential \
             WHERE kind = 'totp' AND principal_id = $1 AND revoked_at IS NULL \
             ORDER BY created_at, id LIMIT 8",
        )
        .bind(parse_id(principal_id)?)
        .fetch_all(&self.pool)
        .await
        .map_err(map_error)
    }

    async fn set_totp_credential(
        &self,
        principal_id: &str,
        id: &str,
        secret: &str,
        counter: u64,
    ) -> Result<(), CredentialRepositoryError> {
        let counter = i64::try_from(counter).map_err(|_| {
            CredentialRepositoryError::Backend("TOTP counter is out of range".into())
        })?;
        let data = serde_json::json!({"lastCounter": counter});
        sqlx::query(
            "INSERT INTO iam_authn_credential(id, kind, principal_id, secret_data, credential_data) \
             VALUES ($1, 'totp', $2, $3, $4)",
        )
        .bind(parse_id(id)?)
        .bind(parse_id(principal_id)?)
        .bind(secret)
        .bind(data)
        .execute(&self.pool)
        .await
        .map_err(map_error)?;
        Ok(())
    }
}

fn decode_identity_credential(
    row: &PgRow,
) -> Result<CredentialIdentity, CredentialRepositoryError> {
    let external_identity = ExternalIdentity {
        provider: row.try_get("provider").map_err(map_error)?,
        issuer: row.try_get("issuer").map_err(map_error)?,
        subject: row.try_get("subject").map_err(map_error)?,
        claims: serde_json::from_value(row.try_get("claims").map_err(map_error)?)
            .map_err(|error| CredentialRepositoryError::Backend(error.to_string()))?,
    };
    let credential = decode_credential_with_identity(
        row,
        external_identity
            .key()
            .map_err(|error| CredentialRepositoryError::Backend(error.to_string()))?,
    )?;
    Ok(CredentialIdentity { external_identity, credential })
}

fn decode_credential(row: &PgRow) -> Result<IamCredential, CredentialRepositoryError> {
    let identity = ExternalIdentityKey::new(
        row.try_get::<String, _>("identity_provider").map_err(map_error)?,
        row.try_get::<String, _>("identity_issuer").map_err(map_error)?,
        row.try_get::<String, _>("identity_subject").map_err(map_error)?,
    )
    .map_err(|error| CredentialRepositoryError::Backend(error.to_string()))?;
    decode_credential_with_identity(row, identity)
}

fn decode_credential_with_identity(
    row: &PgRow,
    identity: ExternalIdentityKey,
) -> Result<IamCredential, CredentialRepositoryError> {
    let kind = CredentialKind::try_from(row.try_get::<String, _>("kind").map_err(map_error)?)
        .map_err(|error| CredentialRepositoryError::Backend(error.to_string()))?;
    Ok(IamCredential {
        id: row.try_get::<uuid::Uuid, _>("id").map_err(map_error)?.to_string(),
        identity,
        kind,
        credential_key: row.try_get("credential_key").map_err(map_error)?,
        secret_data: row.try_get("secret_data").map_err(map_error)?,
        credential_data: row.try_get("credential_data").map_err(map_error)?,
    })
}

fn map_error(error: sqlx::Error) -> CredentialRepositoryError {
    let unique =
        error.as_database_error().is_some_and(sqlx::error::DatabaseError::is_unique_violation);
    let message = error.to_string();
    drop(error);
    if unique {
        CredentialRepositoryError::KeyConflict
    } else {
        CredentialRepositoryError::Backend(message)
    }
}

impl AuthnPostgresRepository {
    async fn activation_owner(
        &self,
        activation: &AccountActivation,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<IamPrincipalInfo, CredentialRepositoryError> {
        let id = parse_id(&activation.principal_id)?;
        if activation.create_principal {
            sqlx::query("INSERT INTO iam_principal(id, kind, display_name, status, authorization_state) VALUES ($1, 'USER', $2, 'ACTIVE', '{}')")
                .bind(id).bind(&activation.display_name).execute(&mut **transaction).await.map_err(map_error)?;
        }
        let principal: IamPrincipalInfo = sqlx::query_as(
            "SELECT id, kind, display_name, status, authorization_state FROM iam_principal WHERE id = $1 FOR UPDATE"
        ).bind(id).fetch_optional(&mut **transaction).await.map_err(map_error)?
            .ok_or(CredentialRepositoryError::ActivationRejected)?;
        if principal.kind != PrincipalKind::User || principal.status != PrincipalStatus::Active {
            return Err(CredentialRepositoryError::ActivationRejected);
        }
        Ok(principal)
    }
}
