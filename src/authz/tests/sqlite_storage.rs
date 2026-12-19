mod support;

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use authguard_authz::config::SqliteProperties;
use authguard_authz::storage::{AuthzSqliteRepository, PolicyRepository};
use authguard_common::storage::{IAsyncRepository, SqliteRepository};

use support::storage_contract::{
    assert_repository_contract, assert_shared_policy_contract, MARK_POLICY_SHARED,
};

#[tokio::test]
async fn sqlite_implements_the_normalized_authorization_repository_contract() {
    let repository = AuthzSqliteRepository::connect(&SqliteProperties {
        url: "sqlite::memory:".to_string(),
        max_connections: 1,
        connect_timeout: Duration::from_secs(2),
    })
    .await
    .expect("connect SQLite authorization repository");

    assert_repository_contract(&repository).await;
    assert_shared_policy_contract(&repository, async {
        assert_eq!(
            sqlx::query(MARK_POLICY_SHARED)
                .execute(repository.pool())
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    })
    .await;
}

#[tokio::test]
async fn concurrent_sqlite_connections_serialize_initialization() {
    let unique = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("authguard-storage-{unique}.db"));
    let config = SqliteProperties {
        url: format!("sqlite://{}", path.display()),
        max_connections: 1,
        connect_timeout: Duration::from_secs(2),
    };

    let (first, second) = tokio::join!(
        AuthzSqliteRepository::connect(&config),
        AuthzSqliteRepository::connect(&config),
    );
    let first = first.expect("initialize first SQLite repository concurrently");
    let second = second.expect("initialize second SQLite repository concurrently");
    assert_eq!(first.published_definitions().await.expect("first catalog"), []);
    assert_eq!(second.published_definitions().await.expect("second catalog"), []);

    let repository = SqliteRepository::connect(&config).await.expect("reopen migrated database");
    let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM _migration ORDER BY version")
        .fetch_all(repository.pool())
        .await
        .expect("read migration history");
    assert_eq!(versions, [20_261_217_000_000]);
    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(repository.pool())
        .await
        .expect("read SQLite foreign key enforcement");
    assert_eq!(foreign_keys, 1);

    drop(repository);
    drop((first, second));
    for suffix in ["", "-shm", "-wal"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn sqlite_schema_contains_the_unified_iam_tables() {
    let repository = SqliteRepository::connect(&SqliteProperties {
        url: "sqlite::memory:".into(),
        max_connections: 1,
        connect_timeout: Duration::from_secs(2),
    })
    .await
    .expect("migrate SQLite");
    let tables: BTreeSet<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'iam_%'",
    )
    .fetch_all(repository.pool())
    .await
    .expect("list IAM tables")
    .into_iter()
    .collect();

    assert_eq!(
        tables,
        BTreeSet::from([
            "iam_authn_credential".to_string(),
            "iam_authz_approver".to_string(),
            "iam_authz_policy".to_string(),
            "iam_authz_binding".to_string(),
            "iam_authz_binding_request".to_string(),
            "iam_principal".to_string(),
            "iam_project".to_string(),
            "iam_authn_principal_link".to_string(),
            "iam_authz_role".to_string(),
            "iam_authz_role_policy".to_string(),
            "iam_authn_federation_provider".to_string(),
        ])
    );
}
