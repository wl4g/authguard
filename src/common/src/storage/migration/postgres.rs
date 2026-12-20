use anyhow::Context as _;
use sqlx::PgPool;

use super::{checksum, pending, Script, LEDGER_DDL};

const MIGRATIONS: &[Script] = include!(concat!(env!("OUT_DIR"), "/postgres_migrations.rs"));
const MIGRATION_LOCK: i64 = 0x4155_5448_4755_4152;

pub(in crate::storage) struct PostgresMigrator;

impl PostgresMigrator {
    pub(in crate::storage) async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
        let mut transaction = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_LOCK)
            .execute(&mut *transaction)
            .await
            .context("acquire PostgreSQL IAM migration lock")?;
        sqlx::query(LEDGER_DDL).execute(&mut *transaction).await?;
        let applied = sqlx::query_as("SELECT version, checksum FROM _migration ORDER BY version")
            .fetch_all(&mut *transaction)
            .await?;
        for &(version, ddl, dml) in pending(MIGRATIONS, &applied)? {
            sqlx::raw_sql(ddl)
                .execute(&mut *transaction)
                .await
                .with_context(|| format!("apply PostgreSQL DDL migration {version}"))?;
            sqlx::raw_sql(dml)
                .execute(&mut *transaction)
                .await
                .with_context(|| format!("apply PostgreSQL DML migration {version}"))?;
            sqlx::query(
                "INSERT INTO _migration (version, checksum, applied_at) VALUES ($1, $2, $3)",
            )
            .bind(version)
            .bind(checksum(ddl, dml))
            .bind(chrono::Utc::now().timestamp_millis())
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await.context("commit PostgreSQL IAM migrations")
    }
}
