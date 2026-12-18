use anyhow::Context as _;
use sqlx::SqlitePool;

use super::{checksum, pending, Script, LEDGER_DDL};

const MIGRATIONS: &[Script] = include!(concat!(env!("OUT_DIR"), "/sqlite_migrations.rs"));

pub(in crate::storage) struct SqliteMigrator;

impl SqliteMigrator {
    pub(in crate::storage) async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
        Self::apply(pool, MIGRATIONS).await
    }

    async fn apply(pool: &SqlitePool, scripts: &[Script]) -> anyhow::Result<()> {
        let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = async {
            sqlx::query(LEDGER_DDL).execute(&mut *transaction).await?;
            let applied =
                sqlx::query_as("SELECT version, checksum FROM _migration ORDER BY version")
                    .fetch_all(&mut *transaction)
                    .await?;
            for &(version, ddl, dml) in pending(scripts, &applied)? {
                sqlx::raw_sql(ddl)
                    .execute(&mut *transaction)
                    .await
                    .with_context(|| format!("apply SQLite DDL migration {version}"))?;
                sqlx::raw_sql(dml)
                    .execute(&mut *transaction)
                    .await
                    .with_context(|| format!("apply SQLite DML migration {version}"))?;
                sqlx::query(
                    "INSERT INTO _migration (version, checksum, applied_at) VALUES (?, ?, ?)",
                )
                .bind(version)
                .bind(checksum(ddl, dml))
                .bind(chrono::Utc::now().timestamp_millis())
                .execute(&mut *transaction)
                .await?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        match result {
            Ok(()) => transaction.commit().await.context("commit SQLite IAM migrations"),
            Err(error) => match transaction.rollback().await {
                Ok(()) => Err(error),
                Err(rollback) => {
                    Err(error.context(format!("rollback SQLite IAM migrations: {rollback}")))
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: Script = (
        20_261_217_000_000,
        "CREATE TABLE example (id INTEGER PRIMARY KEY)",
        "INSERT INTO example VALUES (1)",
    );

    #[tokio::test]
    async fn applies_only_pending_versions() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let next = (
            20_261_217_000_100,
            "ALTER TABLE example ADD COLUMN label TEXT",
            "INSERT INTO example VALUES (2, 'next')",
        );
        SqliteMigrator::apply(&pool, &[INITIAL]).await.unwrap();
        SqliteMigrator::apply(&pool, &[INITIAL, next]).await.unwrap();
        SqliteMigrator::apply(&pool, &[INITIAL, next]).await.unwrap();
        let rows: Vec<i64> = sqlx::query_scalar("SELECT id FROM example ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows, [1, 2]);
    }

    #[tokio::test]
    async fn rolls_back_ddl_and_ledger_on_dml_failure() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        SqliteMigrator::apply(&pool, &[INITIAL]).await.unwrap();
        let mut reader = pool.acquire().await.unwrap();
        let broken = (
            20_261_217_000_100,
            "CREATE TABLE broken (id INTEGER PRIMARY KEY)",
            "INSERT INTO example VALUES (1)",
        );
        assert!(SqliteMigrator::apply(&pool, &[INITIAL, broken]).await.is_err());
        let tables: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE name = 'broken'")
                .fetch_one(&mut *reader)
                .await
                .unwrap();
        let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM _migration")
            .fetch_all(&mut *reader)
            .await
            .unwrap();
        assert_eq!(tables, 0);
        assert_eq!(versions, [INITIAL.0]);
    }

    #[tokio::test]
    async fn rejects_changes_to_applied_scripts() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        SqliteMigrator::apply(&pool, &[INITIAL]).await.unwrap();
        let edited = (INITIAL.0, INITIAL.1, "INSERT INTO example VALUES (2)");
        assert!(SqliteMigrator::apply(&pool, &[edited]).await.is_err());
    }
}
