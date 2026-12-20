//! `Sqlite` principal persistence for `AuthZ`.

use anyhow::{bail, Context as _};
use async_trait::async_trait;
use sqlx::QueryBuilder;

use super::{
    AuthzSqliteRepository, PrincipalIdentityConflict, PrincipalReferenced, PrincipalRepository,
};
use crate::model::{
    AuthenticatedPrincipalContext, ExternalIdentityKey, IamPrincipalIdentityInfo, IamPrincipalInfo,
    PrincipalStatus,
};
use crate::storage::base_sqlite::{sqlite_delete, sqlite_select, sqlite_update, sqlite_upsert};
use crate::utils::{new_uuid, parse_id};

#[async_trait]
impl PrincipalRepository for AuthzSqliteRepository {
    async fn upsert(&self, principal: &IamPrincipalInfo) -> anyhow::Result<IamPrincipalInfo> {
        validate_principal(principal)?;
        sqlite_upsert!(
            &self.pool,
            "INSERT INTO iam_principal(\
                id, kind, display_name, status, authorization_state, last_seen_at\
             ) VALUES (?, ?, ?, ?, JSON(?), (CAST(unixepoch('subsec') * 1000 AS INTEGER))) \
             ON CONFLICT(id) DO UPDATE SET \
                kind = excluded.kind, display_name = excluded.display_name, \
                status = excluded.status, authorization_state = excluded.authorization_state, \
                last_seen_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER)), updated_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER))",
            parse_id(&principal.id)?,
            principal.kind.as_str(),
            &principal.display_name,
            principal.status.as_str(),
            serde_json::to_string(&principal.authorization_state)?,
        )
        .context("upsert IAM principal")?;
        self.get(&principal.id).await?.context("upserted IAM principal is missing")
    }

    async fn upsert_with_identity(
        &self,
        principal: &IamPrincipalInfo,
        identity: &IamPrincipalIdentityInfo,
    ) -> anyhow::Result<IamPrincipalInfo> {
        validate_principal(principal)?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO iam_principal(\
                id, kind, display_name, status, authorization_state, last_seen_at\
             ) VALUES (?, ?, ?, ?, JSON(?), (CAST(unixepoch('subsec') * 1000 AS INTEGER))) \
             ON CONFLICT(id) DO UPDATE SET \
                kind = excluded.kind, display_name = excluded.display_name, \
                status = excluded.status, authorization_state = excluded.authorization_state, \
                last_seen_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER)), updated_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER))",
        )
        .bind(parse_id(&principal.id)?)
        .bind(principal.kind.as_str())
        .bind(&principal.display_name)
        .bind(principal.status.as_str())
        .bind(serde_json::to_string(&principal.authorization_state)?)
        .execute(&mut *transaction)
        .await?;
        let bound = sqlx::query(
            "INSERT INTO iam_authn_principal_link(\
                id, principal_id, provider, issuer, subject, claims, last_authenticated_at\
             ) VALUES (?, ?, ?, ?, ?, JSON(?), (CAST(unixepoch('subsec') * 1000 AS INTEGER))) \
             ON CONFLICT(provider, issuer, subject) DO UPDATE SET \
                claims = excluded.claims, last_authenticated_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER)) \
             WHERE iam_authn_principal_link.principal_id = excluded.principal_id",
        )
        .bind(new_uuid())
        .bind(parse_id(&identity.principal_id)?)
        .bind(&identity.provider)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(serde_json::to_string(&identity.claims)?)
        .execute(&mut *transaction)
        .await?;
        if bound.rows_affected() != 1 {
            return Err(PrincipalIdentityConflict.into());
        }
        transaction.commit().await?;
        self.get(&principal.id).await?.context("upserted IAM principal is missing")
    }

    async fn get(&self, id: &str) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(sqlite_select!(
            optional & self.pool,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, \
                    JSON(authorization_state) AS authorization_state \
             FROM iam_principal WHERE id = ?",
            parse_id(id)?,
        )?)
    }

    async fn find_by_identity(
        &self,
        identity: &ExternalIdentityKey,
    ) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(sqlite_select!(
            optional & self.pool,
            IamPrincipalInfo,
            "SELECT p.id, p.kind, p.display_name, p.status, \
                    JSON(p.authorization_state) AS authorization_state \
             FROM iam_principal p \
             JOIN iam_authn_principal_link i ON i.principal_id = p.id \
             WHERE i.provider = ? AND i.issuer = ? AND i.subject = ?",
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
        Ok(sqlite_select!(
            optional & self.pool,
            IamPrincipalIdentityInfo,
            "SELECT principal_id, provider, issuer, subject, JSON(claims) AS claims \
             FROM iam_authn_principal_link \
             WHERE principal_id = ? AND provider = ?",
            parse_id(principal_id)?,
            provider,
        )?)
    }

    async fn find_by_ids(&self, ids: &[String]) -> anyhow::Result<Vec<IamPrincipalInfo>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut query = QueryBuilder::new(
            "SELECT id, kind, display_name, status, \
                    JSON(authorization_state) AS authorization_state \
             FROM iam_principal WHERE id IN (",
        );
        let mut values = query.separated(", ");
        for id in ids {
            values.push_bind(parse_id(id)?);
        }
        values.push_unseparated(") ORDER BY id");
        Ok(query.build_query_as::<IamPrincipalInfo>().fetch_all(&self.pool).await?)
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
                          AND (g.tenant_id IS NULL OR g.tenant_id IN (SELECT value FROM json_each($4))))
                OR (lower(hex(p.id)) IN (SELECT value FROM json_each($2)) AND NOT EXISTS (SELECT 1 FROM iam_group g WHERE g.id = p.id))
             )) ORDER BY p.id",
        )
        .bind(parse_id(&identity.principal_id)?)
        .bind(serde_json::to_value(identity.stable_group_ids.iter().map(|id| parse_id(id).map(|id| id.simple().to_string())).collect::<Result<Vec<_>, _>>()?)?)
        .bind(kind)
        .bind(serde_json::to_value(tenants)?)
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
        sqlite_select!(
            all & self.pool,
            IamPrincipalInfo,
            "SELECT id, kind, display_name, status, \
                    JSON(authorization_state) AS authorization_state \
             FROM iam_principal \
             WHERE (? IS NULL OR id > ?) \
               AND (? = '%' OR LOWER(display_name) LIKE LOWER(?) ESCAPE '\\' \
                             OR LOWER(hex(id)) LIKE REPLACE(LOWER(?), '-', '') ESCAPE '\\') \
             ORDER BY id LIMIT ?",
            after_id.map(parse_id).transpose()?,
            after_id.map(parse_id).transpose()?,
            &pattern,
            &pattern,
            &pattern,
            i64::from(limit.clamp(1, 100)),
        )
        .context("list IAM principal projections")
    }

    async fn update_status(
        &self,
        id: &str,
        status: PrincipalStatus,
    ) -> anyhow::Result<Option<IamPrincipalInfo>> {
        Ok(sqlite_update!(
            &self.pool,
            IamPrincipalInfo,
            "UPDATE iam_principal SET status = ?, updated_at = (CAST(unixepoch('subsec') * 1000 AS INTEGER)) \
             WHERE id = ? \
             RETURNING id, kind, display_name, status, \
                       JSON(authorization_state) AS authorization_state",
            status.as_str(),
            parse_id(id)?,
        )?)
    }

    async fn delete(&self, id: &str) -> anyhow::Result<bool> {
        match sqlite_delete!(&self.pool, "DELETE FROM iam_principal WHERE id = ?", parse_id(id)?) {
            Ok(result) => Ok(result.rows_affected() == 1),
            Err(sqlx::Error::Database(error))
                if error.is_foreign_key_violation()
                    || error.message() == "FOREIGN KEY constraint failed" =>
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
