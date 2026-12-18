use open_compliance_core::scratch_database::ScratchDatabase;

/// The migration replaces the function of migration 0056 on a database that already holds an entry
/// retired on its first day, and can be applied again.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_same_day_retirement_migration_fixes_a_stored_entry_and_runs_twice() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_scope_migration", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let migration_sql = include_str!("../../../migrations/0135_scope_same_day_retirement.sql");
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = std::borrow::Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < 135)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();
        // Three entries first in scope on 10 Feb 2026: retired that day, retired on the next, and not retired.
        sqlx::raw_sql(
            "INSERT INTO workspaces (id) VALUES ('legacy');
             INSERT INTO program_scope_entries (workspace_id, kind, name, description, created_by_member_id, request_id)
             VALUES ('legacy', 'system', 'Same-day sandbox', 'Added in error.', 'operator', 'same-day'),
                    ('legacy', 'system', 'One-day trial', 'Retired the next day.', 'operator', 'one-day'),
                    ('legacy', 'system', 'Payments API', 'In scope.', 'operator', 'open');
             UPDATE program_scope_periods SET in_scope_from = '2026-02-10' WHERE workspace_id = 'legacy';
             UPDATE program_scope_periods period
             SET retired_on = CASE entry.request_id WHEN 'same-day' THEN DATE '2026-02-10' ELSE DATE '2026-02-11' END,
                 retired_at = statement_timestamp(), retired_by_member_id = 'operator',
                 retirement_reason = 'Fixture.', retirement_request_id = 'retire-' || entry.request_id
             FROM program_scope_entries entry
             WHERE (entry.workspace_id, entry.id) = (period.workspace_id, period.scope_entry_id)
               AND entry.workspace_id = 'legacy' AND entry.request_id IN ('same-day', 'one-day');",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Whether each entry is in scope for: all of 2026 up to June, the day before it began and the day,
        // the day alone, the day and the next, and the days after.
        let windows = |request: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Vec<bool>>(
                    "SELECT array_agg(program_scope_entry_in_scope(entry.workspace_id, entry.id, span.first_day, span.last_day)
                                      ORDER BY span.n)
                     FROM program_scope_entries entry
                     CROSS JOIN (VALUES (1, DATE '2026-01-01', DATE '2026-06-30'),
                                        (2, DATE '2026-02-09', DATE '2026-02-10'),
                                        (3, DATE '2026-02-10', DATE '2026-02-10'),
                                        (4, DATE '2026-02-10', DATE '2026-02-11'),
                                        (5, DATE '2026-02-11', DATE '2026-06-30')) AS span(n, first_day, last_day)
                     WHERE entry.workspace_id = 'legacy' AND entry.request_id = $1",
                )
                .bind(request)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        assert_eq!(
            windows("same-day").await,
            [true, true, false, false, false],
            "migration 0056 counts the day in scope for a window that encloses it"
        );

        full.run(&pool).await.unwrap();
        for applied in 0..3 {
            if applied > 0 {
                sqlx::raw_sql(migration_sql).execute(&pool).await.unwrap();
            }
            assert_eq!(
                windows("same-day").await,
                [false; 5],
                "after {applied} further runs"
            );
            assert_eq!(
                windows("one-day").await,
                [true, true, true, true, false],
                "after {applied} further runs"
            );
            assert_eq!(
                windows("open").await,
                [true; 5],
                "after {applied} further runs"
            );
        }
    })
    .await;
}
