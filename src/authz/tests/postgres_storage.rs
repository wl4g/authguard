use authguard_authz::config::PostgresProperties;
use authguard_authz::storage::{AuthzPostgresRepository, PolicyRepository};
use sqlx::PgPool;

mod support;

use support::storage_contract::{
    assert_repository_contract, assert_shared_policy_contract, MARK_POLICY_SHARED,
};

#[tokio::test]
#[ignore = "requires a disposable AUTHGUARD_TEST_POSTGRES_URL database"]
async fn postgres_implements_the_normalized_authorization_repository_contract() {
    let url = std::env::var("AUTHGUARD_TEST_POSTGRES_URL").expect("test database URL");
    let config = PostgresProperties {
        url: url.clone(),
        max_connections: 2,
        connect_timeout: std::time::Duration::from_secs(5),
        ..PostgresProperties::default()
    };
    let pool = PgPool::connect(&url).await.expect("connect PostgreSQL schema inspector");
    sqlx::raw_sql(
        "DROP TABLE IF EXISTS _migration, iam_authn_federation_provider, iam_authz_binding, \
         iam_authz_binding_request, iam_authz_policy, iam_authz_approver, \
         iam_authn_credential, iam_authn_principal_link, \
         iam_authz_role_policy, iam_authz_role, iam_principal, iam_project CASCADE",
    )
    .execute(&pool)
    .await
    .expect("reset disposable PostgreSQL test database");

    let (first, second) = tokio::join!(
        AuthzPostgresRepository::connect(&config),
        AuthzPostgresRepository::connect(&config),
    );
    let repository = first.expect("initialize first repository concurrently");
    let second = second.expect("initialize second repository concurrently");
    second.ping().await.expect("ping second initialized repository");

    let tables = sqlx::query_scalar::<_, String>(
        "SELECT table_name FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_name LIKE 'iam_%' \
         ORDER BY table_name",
    )
    .fetch_all(&pool)
    .await
    .expect("list PostgreSQL IAM tables");
    assert_eq!(
        tables,
        vec![
            "iam_authn_credential",
            "iam_authn_federation_provider",
            "iam_authn_principal_link",
            "iam_authz_approver",
            "iam_authz_binding",
            "iam_authz_binding_request",
            "iam_authz_policy",
            "iam_authz_role",
            "iam_authz_role_policy",
            "iam_principal",
            "iam_project",
        ]
    );

    assert_repository_contract(&repository).await;
    assert_shared_policy_contract(&repository, async {
        assert_eq!(
            sqlx::query(MARK_POLICY_SHARED).execute(&pool).await.unwrap().rows_affected(),
            1
        );
    })
    .await;
}
