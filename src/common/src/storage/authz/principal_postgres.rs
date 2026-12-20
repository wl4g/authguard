//! `Postgres` principal persistence for `AuthZ`.

use anyhow::{bail, Context as _};
use async_trait::async_trait;

use super::{
    AuthzPostgresRepository, PrincipalIdentityConflict, PrincipalReferenced, PrincipalRepository,
};
use crate::model::{
    AuthenticatedPrincipalContext, ExternalIdentityKey, IamPrincipalIdentityInfo, IamPrincipalInfo,
    PrincipalStatus,
};
use crate::storage::base_postgres::{
    postgres_delete, postgres_select, postgres_update, postgres_upsert,
};
use crate::utils::{new_uuid, parse_id};

#[async_trait]
impl PrincipalRepository for AuthzPostgresRepository {
    async fn upsert(&self, principal: &IamPrincipalInfo) -> anyhow::Result<IamPrincipalInfo> {
        validate_principal(principal)?;
        postgres_upsert!(
            &self.pool,
            IamPrincipalInfo,
            "INSERT INTO iam_principal(\
                id, kind, display_name, status, authorization_state, last_seen_at\
             ) VALUES ($1, $2, $3, $4, $5, (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT)) \
             ON CONFLICT(id) DO UPDATE SET \
                kind = EXCLUDED.kind, display_name = EXCLUDED.display_name, \
                status = EXCLUDED.status, authorization_state = EXCLUDED.authorization_state, \
                last_seen_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT), updated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             RETURNING id, kind, display_name, status, authorization_state",
            parse_id(&principal.id)?,
            principal.kind.as_str(),
            &principal.display_name,
            principal.status.as_str(),
            serde_json::to_value(&principal.authorization_state)?,
        )
        .context("upsert IAM principal projection")
    }

    async fn upsert_with_identity(
        &self,
        principal: &IamPrincipalInfo,
        identity: &IamPrincipalIdentityInfo,
    ) -> anyhow::Result<IamPrincipalInfo> {
        validate_principal(principal)?;
        let mut transaction = self.pool.begin().await?;
        let projected = sqlx::query_as::<_, IamPrincipalInfo>(
            "INSERT INTO iam_principal(\
                id, kind, display_name, status, authorization_state, last_seen_at\
             ) VALUES ($1, $2, $3, $4, $5, (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT)) \
             ON CONFLICT(id) DO UPDATE SET \
                kind = EXCLUDED.kind, display_name = EXCLUDED.display_name, \
                status = EXCLUDED.status, authorization_state = EXCLUDED.authorization_state, \
                last_seen_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT), updated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             RETURNING id, kind, display_name, status, authorization_state",
        )
        .bind(parse_id(&principal.id)?)
        .bind(principal.kind.as_str())
        .bind(&principal.display_name)
        .bind(principal.status.as_str())
        .bind(serde_json::to_value(&principal.authorization_state)?)
        .fetch_one(&mut *transaction)
        .await?;
        let bound = sqlx::query(
            "INSERT INTO iam_authn_principal_link(\
                id, principal_id, provider, issuer, subject, claims, last_authenticated_at\
             ) VALUES ($1, $2, $3, $4, $5, $6, (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT)) \
             ON CONFLICT(provider, issuer, subject) DO UPDATE SET \
                claims = EXCLUDED.claims, last_authenticated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             WHERE iam_authn_principal_link.principal_id = EXCLUDED.principal_id",
        )
        .bind(new_uuid())
        .bind(parse_id(&identity.principal_id)?)
        .bind(&identity.provider)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(&identity.claims)
        .execute(&mut *transaction)
        .await?;
        if bound.rows_affected() != 1 {
            return Err(PrincipalIdentityConflict.into());
        }
        transaction.commit().await?;
        Ok(projected)
    }

    async fn get(&self, id: &str) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(postgres_select!(
            optional & self.pool,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, authorization_state \
             FROM iam_principal WHERE id = $1",
            parse_id(id)?,
        )?)
    }

    async fn find_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(postgres_select!(
            optional & self.pool,
            IamPrincipalInfo,
            "SELECT p.id, p.kind, p.display_name, p.status, p.authorization_state \
             FROM iam_principal p \
             JOIN iam_authn_principal_link i ON i.principal_id = p.id \
             WHERE i.provider = $1 AND i.issuer = $2 AND i.subject = $3",
            &identity.provider,
            &identity.issuer,
            &identity.subject,
        )?)
    }

    async fn get_identity(
        &self,
        principal_id: &str,
        provider: &str,
    ) -> anyhow::Result<Option<IamPrincipalIdentityInfo>> {
        Ok(postgres_select!(
            optional & self.pool,
            IamPrincipalIdentityInfo,
            "SELECT principal_id, provider, issuer, subject, claims \
             FROM iam_authn_principal_link \
             WHERE principal_id = $1 AND provider = $2",
            parse_id(principal_id)?,
            provider,
        )?)
    }

    async fn find_by_ids(&self, ids: &[String]) -> anyhow::Result<Vec<IamPrincipalInfo>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(sqlx::query_as::<_, IamPrincipalInfo>(
            "SELECT id, kind, display_name, status, authorization_state \
             FROM iam_principal WHERE id = ANY($1) ORDER BY id",
        )
        .bind(ids.iter().map(|id| parse_id(id)).collect::<Result<Vec<_>, _>>()?)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn request_principals(
        &self,
        identity: &AuthenticatedPrincipalContext,
    ) -> anyhow::Result<Vec<IamPrincipalInfo>> {
        let (kind, tenants) = super::membership_context(identity);
        // Persisted group memberships take precedence over legacy signed group claims.
        Ok(sqlx::query_as::<_, IamPrincipalInfo>(
            "SELECT p.id, p.kind, p.display_name, p.status, p.authorization_state
             FROM iam_principal p
             WHERE p.id = $1 OR (p.kind = 'GROUP' AND (
                EXISTS (SELECT 1 FROM iam_group_member m JOIN iam_group g ON g.id = m.group_id
                        WHERE m.member_id = $1 AND m.member_type = $3 AND g.id = p.id
                          AND (g.tenant_id IS NULL OR g.tenant_id = ANY($4)))
                OR (p.id = ANY($2) AND NOT EXISTS (SELECT 1 FROM iam_group g WHERE g.id = p.id))
             )) ORDER BY p.id",
        )
        .bind(parse_id(&identity.principal_id)?)
        .bind(
            identity
                .stable_group_ids
                .iter()
                .map(|id| parse_id(id))
                .collect::<Result<Vec<_>, _>>()?,
        )
        .bind(kind)
        .bind(tenants)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn list(
        &self,
        query: &str,
        after_id: Option<&str>,
        limit: u32,
    ) -> anyhow::Result<Vec<IamPrincipalInfo>> {
        let pattern = principal_prefix_pattern(query);
        postgres_select!(
            all & self.pool,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, authorization_state \
             FROM iam_principal \
             WHERE ($1::uuid IS NULL OR id > $1) \
               AND ($2 = '%' OR LOWER(display_name) LIKE LOWER($2) ESCAPE '\\' \
                            OR LOWER(id::text) LIKE LOWER($2) ESCAPE '\\') \
             ORDER BY id LIMIT $3",
            after_id.map(parse_id).transpose()?,
            pattern,
            i64::from(limit.clamp(1, 100)),
        )
        .context("list IAM principal projections")
    }

    async fn update_status(
        &self,
        id: &str,
        status: PrincipalStatus,
    ) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(postgres_update!(
            &self.pool,
            IamPrincipalInfo,
            "UPDATE iam_principal SET status = $1, updated_at = (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) \
             WHERE id = $2 \
             RETURNING id, kind, display_name, status, authorization_state",
            status.as_str(),
            parse_id(id)?,
        )?)
    }

    async fn delete(&self, id: &str) -> anyhow::Result<bool> {
        match postgres_delete!(&self.pool, "DELETE FROM iam_principal WHERE id = $1", parse_id(id)?)
        {
            Ok(result) => Ok(result.rows_affected() == 1),
            Err(sqlx::Error::Database(error))
                if error.is_foreign_key_violation() || error.code().as_deref() == Some("23001") =>
            {
                Err(PrincipalReferenced { id: id.to_string() }.into())
            }
            Err(error) => Err(error).context("delete IAM principal projection"),
        }
    }
}

fn validate_principal(principal: &IamPrincipalInfo) -> anyhow::Result<()> {
    if principal.id.trim().is_empty() || principal.display_name.trim().is_empty() {
        bail!("IAM principal ID and display name must not be empty");
    }
    Ok(())
}

fn principal_prefix_pattern(input: &str) -> String {
    if input.is_empty() {
        return "%".to_string();
    }
    let escaped = input.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    format!("{escaped}%")
}
