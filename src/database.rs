use anyhow::{Result, anyhow, ensure};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{ConnectOptions, PgPool};
use std::{path::Path, time::Duration};
use url::Url;

pub async fn open(dsn_file: &Path, development: bool) -> Result<PgPool> {
    let dsn = crate::secure_file::read_private_string(
        dsn_file,
        "Node database DSN",
        crate::secure_file::MAX_CREDENTIAL_BYTES,
    )?;
    connect(dsn.trim(), development).await
}

fn validate_dsn(dsn: &str) -> Result<()> {
    let url = Url::parse(dsn).map_err(|_| anyhow!("Node PostgreSQL DSN is invalid"))?;
    ensure!(
        matches!(url.scheme(), "postgres" | "postgresql")
            && !url.username().is_empty()
            && url.password().is_some_and(|value| !value.is_empty())
            && url.host_str().is_some()
            && url.path().starts_with('/')
            && url.path().len() > 1
            && !url.path()[1..].contains('/')
            && url.fragment().is_none(),
        "Node PostgreSQL DSN requires an explicit database, host, and dedicated role"
    );
    for (key, _) in url.query_pairs() {
        ensure!(
            matches!(
                key.as_ref(),
                "sslmode" | "sslrootcert" | "sslcert" | "sslkey" | "application_name"
            ),
            "Node PostgreSQL DSN contains an unsupported option"
        );
    }
    Ok(())
}

async fn connect(dsn: &str, development: bool) -> Result<PgPool> {
    validate_dsn(dsn)?;
    let options: PgConnectOptions = dsn
        .parse()
        .map_err(|_| anyhow!("Node PostgreSQL DSN is invalid"))?;
    let options = options
        .ssl_mode(if development {
            PgSslMode::Prefer
        } else {
            PgSslMode::VerifyFull
        })
        .disable_statement_logging();
    PgPoolOptions::new()
        .min_connections(1)
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
        .map_err(|_| anyhow!("Node PostgreSQL database is unavailable"))
}

#[cfg(test)]
pub async fn test_pool() -> Option<PgPool> {
    let dsn = std::env::var("PRAXIS_NODE_TEST_POSTGRES_DSN").ok()?;
    let pool = connect(&dsn, true)
        .await
        .expect("test PostgreSQL is unavailable");
    let schema = format!("node_test_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .expect("test schema setup failed");
    pool.close().await;

    let options: PgConnectOptions = dsn.parse().expect("test PostgreSQL URL is invalid");
    let options = options.options([("search_path", schema.as_str())]);
    Some(
        PgPoolOptions::new()
            .max_connections(3)
            .connect_with(options)
            .await
            .expect("test PostgreSQL is unavailable"),
    )
}

#[cfg(test)]
pub async fn close_test_pool(pool: PgPool) {
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&pool)
        .await
        .expect("test schema is unavailable");
    assert!(
        schema.starts_with("node_test_")
            && schema
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    );
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .expect("test schema cleanup failed");
    pool.close().await;
}

#[cfg(test)]
mod tests {
    use super::validate_dsn;

    #[test]
    fn rejects_non_postgres_and_malformed_dsns() {
        for invalid in [
            "sqlite:///tmp/praxis-node.db",
            "sqlite://:memory:",
            "mysql://user:pass@127.0.0.1:3306/praxis_node",
            "mariadb://user:pass@127.0.0.1:3306/praxis_node",
            "tidb://user:pass@127.0.0.1:4000/praxis_node",
            "file:///tmp/praxis-node.db",
            "postgres://127.0.0.1:5432/praxis_node",
            "postgres://user@127.0.0.1:5432/praxis_node",
            "postgres://user:pass@127.0.0.1:5432/",
            "postgres://user:pass@127.0.0.1:5432/a/b",
            "postgres://user:pass@127.0.0.1:5432/praxis_node#frag",
            "postgres://user:pass@127.0.0.1:5432/praxis_node?options=-csearch_path=public",
        ] {
            assert!(
                validate_dsn(invalid).is_err(),
                "expected non-PG or unsafe DSN to be rejected: {invalid}"
            );
        }
        assert!(
            validate_dsn("postgres://node_role:secret-placeholder@127.0.0.1:5432/praxis_node")
                .is_ok()
        );
        assert!(
            validate_dsn(
                "postgresql://node_role:secret-placeholder@127.0.0.1:5432/praxis_node?sslmode=verify-full"
            )
            .is_ok()
        );
    }
}
