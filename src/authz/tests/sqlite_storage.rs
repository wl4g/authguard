mod support;

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime};

use authguard_authz::config::SqliteProperties;
use authguard_authz::storage::{AuthzSqliteRepository, PolicyRepository, PrincipalRepository};
use authguard_common::model::{AuthenticatedPrincipalContext, PrincipalKind};
use authguard_common::storage::{IAsyncRepository, SqliteRepository};

use support::storage_contract::assert_repository_contract;

#[tokio::test]
async fn registered_groups_use_database_membership_even_when_an_old_token_lists_the_group() {
    let repository = AuthzSqliteRepository::connect(&SqliteProperties {
        url: "sqlite::memory:".into(),
        max_connections: 1,
        connect_timeout: Duration::from_secs(2),
    })
    .await
    .unwrap();
    let principal = authguard_common::utils::new_uuid();
    let group = authguard_common::utils::new_uuid();
    sqlx::query("INSERT INTO iam_principal (id, kind, display_name) VALUES (?, 'USER', 'Employee'), (?, 'GROUP', 'Data Analysts')")
        .bind(principal).bind(group).execute(repository.pool()).await.unwrap();
    let context = AuthenticatedPrincipalContext {
        principal_id: principal.to_string(),
        kind: PrincipalKind::User,
        stable_group_ids: vec![group.to_string()],
        trusted_claims: HashMap::new(),
        acr: None,
        amr: vec![],
        audiences: vec![],
        partitions: vec![],
        tenants: vec![],
        regions: vec![],
    };
    assert_eq!(repository.request_principals(&context).await.unwrap().len(), 2);
    sqlx::query("INSERT INTO iam_group(id, name, display_name, source, external_id, created_at, updated_at) VALUES (?, 'data-analysts@example.com', 'Data Analysts', 'local', 'data-analysts', 0, 0)")
        .bind(group).execute(repository.pool()).await.unwrap();
    assert_eq!(repository.request_principals(&context).await.unwrap().len(), 1);
    sqlx::query("INSERT INTO iam_group_member(group_id, member_type, member_id, created_at) VALUES (?, 'user', ?, 0)")
        .bind(group).bind(principal).execute(repository.pool()).await.unwrap();
    assert_eq!(repository.request_principals(&context).await.unwrap().len(), 2);
    sqlx::query("DELETE FROM iam_group_member WHERE group_id = ? AND member_id = ?")
        .bind(group)
        .bind(principal)
        .execute(repository.pool())
        .await
        .unwrap();
    assert_eq!(repository.request_principals(&context).await.unwrap().len(), 1);
}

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
            "iam_group".to_string(),
            "iam_group_member".to_string(),
            "iam_principal".to_string(),
            "iam_authn_principal_link".to_string(),
            "iam_authz_role".to_string(),
            "iam_authz_role_policy".to_string(),
            "iam_authn_federation_provider".to_string(),
        ])
    );
}
