//! Migrations ship with the executable in version order.

mod postgres;
mod sqlite;

use anyhow::{ensure, Context as _};
use sha2::{Digest as _, Sha256};

pub(super) use postgres::PostgresMigrator;
pub(super) use sqlite::SqliteMigrator;

type Script = (i64, &'static str, &'static str);

const LEDGER_DDL: &str = "CREATE TABLE IF NOT EXISTS _migration (
    version BIGINT PRIMARY KEY NOT NULL,
    checksum TEXT NOT NULL,
    applied_at BIGINT NOT NULL
)";

fn checksum(ddl: &str, dml: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(Sha256::digest(ddl));
    digest.update(dml);
    format!("{:x}", digest.finalize())
}

fn pending<'a>(scripts: &'a [Script], applied: &[(i64, String)]) -> anyhow::Result<&'a [Script]> {
    for (index, (version, digest)) in applied.iter().enumerate() {
        let (available, ddl, dml) =
            scripts.get(index).with_context(|| format!("unknown migration version {version}"))?;
        ensure!(version == available, "migration history diverged at version {version}");
        ensure!(
            *digest == checksum(ddl, dml),
            "migration {version} was modified after application"
        );
    }
    Ok(&scripts[applied.len()..])
}
