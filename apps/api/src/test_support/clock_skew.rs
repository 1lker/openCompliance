//! A pool with a shifted database clock, for tests of the second half that need time to have passed.

/// Serialises the creation of the shared `clock_skew` schema. Tests of one database run in
/// parallel, and concurrent `CREATE SCHEMA IF NOT EXISTS` and `CREATE OR REPLACE FUNCTION`
/// statements fail on each other's catalog rows.
const CLOCK_SKEW_SETUP_LOCK: &str = "clock_skew-setup";

/// A pool whose database clock is shifted by `offset` (a Postgres interval, for example
/// `'-1 hour'`). Only connections of this pool see the shifted `statement_timestamp()`.
pub(crate) async fn skewed_pool(variable: &str, offset: &str) -> sqlx::PgPool {
    let admin = crate::test_support::connect_and_migrate_env(variable).await;
    let mut setup = admin.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(CLOCK_SKEW_SETUP_LOCK)
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query("CREATE SCHEMA IF NOT EXISTS clock_skew")
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query(
        "CREATE OR REPLACE FUNCTION clock_skew.statement_timestamp() RETURNS timestamptz
         LANGUAGE sql STABLE AS $$
             SELECT pg_catalog.statement_timestamp()
                    + COALESCE(NULLIF(current_setting('clock_skew.offset', true), ''), '0')::interval
         $$",
    )
    .execute(&mut *setup)
    .await
    .unwrap();
    setup.commit().await.unwrap();
    let offset = offset.to_owned();
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let offset = offset.clone();
            Box::pin(async move {
                sqlx::query(
                    "SELECT set_config('search_path', 'clock_skew, pg_catalog, public', false)",
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query("SELECT set_config('clock_skew.offset', $1, false)")
                    .bind(offset)
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(crate::test_support::test_connect_options(
            &std::env::var(variable).unwrap(),
        ))
        .await
        .unwrap()
}
