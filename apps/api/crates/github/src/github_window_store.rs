use std::{num::NonZeroU64, ops::Range};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{Acquire, PgPool, Postgres, Transaction, types::Json};

use crate::{
    access::DEMO_WORKSPACE,
    evidence_store::EvidenceStore,
    github_emergency::EmergencyRule,
    github_store,
    github_transport::{Repository, SourceError, WindowCaptures},
};

pub struct CollectionWindow {
    pub(crate) range: Range<DateTime<Utc>>,
    pub(crate) first_start: Option<DateTime<Utc>>,
}

impl From<Range<DateTime<Utc>>> for CollectionWindow {
    fn from(range: Range<DateTime<Utc>>) -> Self {
        Self {
            range,
            first_start: None,
        }
    }
}

#[derive(Debug)]
pub struct WindowOutcome {
    pub complete: bool,
    pub(crate) checkpoint: Option<DateTime<Utc>>,
    pub(crate) captured: usize,
    pub check_ids: Vec<String>,
    pub(crate) failure: Option<SourceError>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WindowStoreError {
    NonContiguous(DateTime<Utc>),
    Storage,
}

impl From<sqlx::Error> for WindowStoreError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

fn validate_window(
    workspace: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<(), WindowStoreError> {
    if workspace == DEMO_WORKSPACE
        || from >= until
        || !from.timestamp_subsec_nanos().is_multiple_of(1_000)
        || !until.timestamp_subsec_nanos().is_multiple_of(1_000)
    {
        return Err(WindowStoreError::Storage);
    }
    Ok(())
}

async fn inspect_window(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    installation_id: &str,
    repository_id: &str,
    window: &CollectionWindow,
) -> Result<(Option<DateTime<Utc>>, Option<WindowOutcome>), WindowStoreError> {
    let (checkpoint, check_ids): (Option<DateTime<Utc>>, Option<Vec<String>>) = sqlx::query_as(
        "SELECT scope.checkpoint, completed.check_ids
         FROM github_collection_checkpoints scope
         LEFT JOIN github_collection_runs completed
           ON completed.workspace_id = scope.workspace_id
           AND completed.installation_id = scope.installation_id
           AND completed.repository_id = scope.repository_id
           AND completed.window_from = $4 AND completed.window_until = $5 AND completed.failure IS NULL
         WHERE scope.workspace_id = $1 AND scope.installation_id = $2::text::numeric
           AND scope.repository_id = $3::text::numeric",
    )
    .bind(workspace)
    .bind(installation_id)
    .bind(repository_id)
    .bind(window.range.start)
    .bind(window.range.end)
    .fetch_optional(&mut **transaction)
    .await?
    .unwrap_or_default();
    if let Some(check_ids) = check_ids {
        return Ok((
            checkpoint,
            Some(WindowOutcome {
                complete: true,
                checkpoint,
                captured: check_ids.len(),
                check_ids,
                failure: None,
            }),
        ));
    }
    // A window that Run now recorded in parts has no run of its own range: asking for it again
    // replays the parts, so a person who retries after a lost answer sees what was recorded.
    if checkpoint.is_some_and(|checkpoint| window.range.end <= checkpoint) {
        let (covered, check_ids): (bool, Vec<String>) = sqlx::query_as(
            "WITH parts AS (
                SELECT window_from, window_until, check_ids FROM github_collection_runs
                WHERE workspace_id = $1 AND installation_id = $2::text::numeric
                  AND repository_id = $3::text::numeric AND failure IS NULL
                  AND window_from >= $4 AND window_until <= $5
             )
             SELECT
                coalesce(EXISTS (SELECT FROM parts WHERE window_from = $4)
                    AND EXISTS (SELECT FROM parts WHERE window_until = $5)
                    AND (SELECT sum(window_until - window_from) FROM parts) = $5 - $4, false),
                coalesce((SELECT array_agg(id ORDER BY window_from, position)
                          FROM parts, unnest(check_ids) WITH ORDINALITY AS part(id, position)),
                         '{}')",
        )
        .bind(workspace)
        .bind(installation_id)
        .bind(repository_id)
        .bind(window.range.start)
        .bind(window.range.end)
        .fetch_one(&mut **transaction)
        .await?;
        if covered {
            return Ok((
                checkpoint,
                Some(WindowOutcome {
                    complete: true,
                    checkpoint,
                    captured: check_ids.len(),
                    check_ids,
                    failure: None,
                }),
            ));
        }
    }
    if let Some(required_start) = checkpoint.or(window.first_start)
        && window.range.start != required_start
    {
        return Err(WindowStoreError::NonContiguous(required_start));
    }
    Ok((checkpoint, None))
}

/// Whether the window has ended. The database clock decides every time rule, so a
/// window that ends in the future there is never collected, whatever the application
/// host's clock says.
pub(crate) async fn has_ended(
    executor: impl sqlx::PgExecutor<'_>,
    until: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT $1::timestamptz <= statement_timestamp()")
        .bind(until)
        .fetch_one(executor)
        .await
}

pub async fn checkpoint(
    pool: &PgPool,
    workspace: &str,
    installation_id: NonZeroU64,
    repository_id: NonZeroU64,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT checkpoint FROM github_collection_checkpoints
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric
           AND repository_id = $3::text::numeric",
    )
    .bind(workspace)
    .bind(installation_id.to_string())
    .bind(repository_id.to_string())
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
}

#[derive(Deserialize)]
pub(crate) struct RecordedWindow {
    pub(crate) from: DateTime<Utc>,
    pub(crate) until: DateTime<Utc>,
    pub(crate) recorded_at: DateTime<Utc>,
    pub(crate) failure: Option<String>,
    pub(crate) captured: i64,
}

pub(crate) const RECORDED_COVERAGE_FIELDS: &str = "scope.checkpoint, (
             SELECT jsonb_build_object(
                 'from', run.window_from, 'until', run.window_until,
                 'recorded_at', run.recorded_at, 'failure', run.failure, 'captured', run.captured
             )
             FROM github_collection_runs run
             WHERE (run.workspace_id, run.installation_id, run.repository_id) =
                   (scope.workspace_id, scope.installation_id, scope.repository_id)
             ORDER BY run.id DESC LIMIT 1
         ) AS last_window";

pub(crate) async fn preflight(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
    installation_id: NonZeroU64,
    repository_id: NonZeroU64,
    window: &CollectionWindow,
) -> Result<Option<WindowOutcome>, WindowStoreError> {
    validate_window(workspace, window.range.start, window.range.end)?;
    let (_, replay) = inspect_window(
        transaction,
        workspace,
        &installation_id.to_string(),
        &repository_id.to_string(),
        window,
    )
    .await?;
    Ok(replay)
}

pub async fn record(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    installation_id: NonZeroU64,
    repository: &Repository<'_>,
    window: impl Into<CollectionWindow>,
    result: WindowCaptures,
) -> Result<WindowOutcome, WindowStoreError> {
    record_with_batch_key(
        transaction,
        evidence_store,
        workspace,
        installation_id,
        repository,
        window,
        result,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_with_batch_key(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    installation_id: NonZeroU64,
    repository: &Repository<'_>,
    window: impl Into<CollectionWindow>,
    result: WindowCaptures,
    alert_batch_key: Option<&str>,
) -> Result<WindowOutcome, WindowStoreError> {
    let window = window.into();
    let from = window.range.start;
    let until = window.range.end;
    validate_window(workspace, from, until)?;
    let installation_id = installation_id.to_string();
    let repository_id = result.repository_id.to_string();
    let mut write = transaction.begin().await?;

    // Collection finishes before this transaction. Serialize only the writes
    // for this installation and immutable repository identity.
    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id)
         VALUES ($1, $2::text::numeric, $3::text::numeric)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(&installation_id)
    .bind(&repository_id)
    .execute(&mut *write)
    .await?;
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM github_collection_checkpoints
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND repository_id = $3::text::numeric
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(&installation_id)
    .bind(&repository_id)
    .fetch_one(&mut *write)
    .await?;

    // Read after acquiring the lock so we can see a concurrent writer's completed run.
    let (checkpoint, replay) = inspect_window(
        &mut write,
        workspace,
        &installation_id,
        &repository_id,
        &window,
    )
    .await?;
    if let Some(replay) = replay {
        write.commit().await?;
        return Ok(replay);
    }

    let captured = result.captures.len();
    let count = i64::try_from(captured).map_err(|_| WindowStoreError::Storage)?;
    let mut failure = result.failure;
    let mut prepared_captures = Vec::with_capacity(captured);
    let emergency = EmergencyRule::load(&mut write, workspace).await?;
    for (orig_idx, (number, mut capture)) in result.captures.into_iter().enumerate() {
        if capture.repository_id != Some(result.repository_id) {
            return Err(WindowStoreError::Storage);
        }
        failure = failure
            .or(capture.review_failure)
            .or(capture.dismissal_failure);
        github_store::judge_emergency(&mut write, &emergency, workspace, number, &mut capture)
            .await?;
        let prepared =
            github_store::prepare_latest(&mut write, workspace, repository, number, capture)
                .await
                .map_err(|_| WindowStoreError::Storage)?;
        prepared_captures.push((orig_idx, prepared));
    }

    let mut check_ids = vec![String::new(); captured];
    if !prepared_captures.is_empty() {
        // Follow canonical evidence-retention lock order (`open_compliance_audit::evidence_retention::engine`):
        // acquire L2(S, CR), pre-lock any existing target `checks` in `id COLLATE "C" ASC` order,
        // and write captures in ascending `check_id` order while preserving original PR-number
        // order in `github_collection_runs.check_ids`.
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
             )",
        )
        .bind(workspace)
        .execute(&mut *write)
        .await?;

        prepared_captures.sort_by(|(idx_a, a), (idx_b, b)| {
            a.check_id()
                .cmp(b.check_id())
                .then_with(|| idx_a.cmp(idx_b))
        });
        let mut target_ids: Vec<String> = prepared_captures
            .iter()
            .map(|(_, prepared)| prepared.check_id().to_owned())
            .collect();
        target_ids.dedup();
        sqlx::query(
            "SELECT id FROM checks
             WHERE workspace_id = $1 AND id = ANY($2::text[])
             ORDER BY id COLLATE \"C\" ASC
             FOR SHARE",
        )
        .bind(workspace)
        .bind(&target_ids)
        .execute(&mut *write)
        .await?;

        for (orig_idx, prepared) in prepared_captures {
            let stored = github_store::store_prepared(
                &mut write,
                evidence_store,
                workspace,
                prepared,
                alert_batch_key,
            )
            .await
            .map_err(|_| WindowStoreError::Storage)?;
            check_ids[orig_idx] = stored.check_id;
        }
    }
    let complete = failure.is_none();
    sqlx::query(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids, failure)
         VALUES ($1, $2::text::numeric, $3::text::numeric, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(&installation_id)
    .bind(&repository_id)
    .bind(from)
    .bind(until)
    .bind(count)
    .bind(&check_ids)
    .bind(failure.map(Json))
    .execute(&mut *write)
    .await?;

    if complete {
        sqlx::query(
            "UPDATE github_collection_checkpoints SET checkpoint = $4
             WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND repository_id = $3::text::numeric",
        )
        .bind(workspace)
        .bind(&installation_id)
        .bind(&repository_id)
        .bind(until)
        .execute(&mut *write)
        .await?;
    }
    write.commit().await?;
    Ok(WindowOutcome {
        complete,
        checkpoint: if complete { Some(until) } else { checkpoint },
        captured,
        check_ids,
        failure,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use serde_json::json;

    use crate::{
        access::{Member, Role},
        connector_contract,
        github_approval::{ApprovalSnapshot, CommitSha, Outcome, Review, ReviewState},
        github_emergency,
        github_transport::{Capture, GitHubAccount},
    };

    fn day(offset: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_767_225_600 + offset * 86_400, 0).unwrap()
    }

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn window(repository_id: u64, failure: Option<SourceError>) -> WindowCaptures {
        WindowCaptures {
            repository_id: id(repository_id),
            captures: vec![],
            failure,
            fits_before: None,
        }
    }

    fn capture(
        repository_id: u64,
        merged_at: DateTime<Utc>,
        review_failure: Option<SourceError>,
    ) -> Capture {
        Capture {
            server: None,
            repository_id: Some(id(repository_id)),
            snapshot: ApprovalSnapshot {
                author_id: Some(id(1)),
                merged_at: Some(merged_at),
                head_sha: None,
                reviews_complete: true,
                dismissal_history_complete: true,
                reviews: Some(vec![]),
                dismissals: Some(vec![]),
                labels: None,
                emergency: None,
            },
            review_failure,
            dismissal_failure: None,
        }
    }

    /// An unapproved merge passes only as a marked emergency change that someone other than its
    /// author approved in time; until then it waits, and it never passes by default.
    async fn emergency_changes_wait_pass_and_expire(
        tx: &mut Transaction<'_, Postgres>,
        workspace: &str,
        repo: &Repository<'_>,
    ) {
        const REPOSITORY: u64 = 40;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT date_trunc('second', now())")
            .fetch_one(&mut **tx)
            .await
            .unwrap();
        let merged = |days_ago, labels: Option<&[&str]>| {
            let mut capture = capture(REPOSITORY, now - TimeDelta::days(days_ago), None);
            capture.snapshot.head_sha = Some(CommitSha::try_from("a".repeat(40)).unwrap());
            capture.snapshot.labels =
                labels.map(|labels| labels.iter().map(|label| (*label).to_owned()).collect());
            capture
        };
        let set = async |tx: &mut Transaction<'_, Postgres>, parameter: &str, value| {
            sqlx::query(
                "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
                 VALUES ($1, 'github.change-approval', $2, $3, 'operator')",
            )
            .bind(workspace)
            .bind(parameter)
            .bind(Json::<serde_json::Value>(value))
            .execute(&mut **tx)
            .await
            .unwrap();
        };
        let judged = async |tx: &mut Transaction<'_, Postgres>, number, capture| {
            github_store::store_judged(tx, None, workspace, repo, id(number), capture, None)
                .await
                .unwrap()
                .outcome
        };
        let latest = async |tx: &mut Transaction<'_, Postgres>, number| -> String {
            sqlx::query_scalar(
                "SELECT checks.status::text FROM connector_check_records record
                 JOIN checks ON (checks.workspace_id, checks.id)
                                = (record.workspace_id, record.check_id)
                 WHERE record.workspace_id = $1 AND record.target_id = $2
                 ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
            )
            .bind(workspace)
            .bind(connector_contract::github::target_id(
                Some(id(REPOSITORY)),
                "",
                id(number),
            ))
            .fetch_one(&mut **tx)
            .await
            .unwrap()
        };
        let marked = Some(["Emergency"].as_slice());

        // With neither setting an unapproved merge fails, whatever its labels say.
        for number in [1, 5] {
            assert_eq!(judged(tx, number, merged(1, marked)).await, Outcome::Failed);
        }
        set(
            tx,
            "emergency_label",
            json!({"kind": "label", "label": "emergency"}),
        )
        .await;
        assert_eq!(
            judged(tx, 1, merged(1, marked)).await,
            Outcome::InsufficientEvidence
        );
        set(
            tx,
            "retrospective_approval_days",
            json!({"kind": "days", "days": 5}),
        )
        .await;
        for (number, capture, expected) in [
            (1, merged(1, marked), Outcome::InsufficientEvidence),
            (2, merged(1, Some(&["feature"])), Outcome::Failed),
            (3, merged(1, None), Outcome::InsufficientEvidence),
            (4, merged(10, marked), Outcome::Failed),
            (5, merged(1, marked), Outcome::InsufficientEvidence),
        ] {
            assert_eq!(judged(tx, number, capture).await, expected, "{number}");
        }
        let open = github_emergency::open_changes(tx, workspace, id(REPOSITORY))
            .await
            .unwrap();
        assert_eq!(open, [id(1), id(3), id(5)]);

        let member = Member::new(workspace, "operator", Role::Operator, &[]);
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "INSERT INTO system_account_sources (workspace_id, provider, attempted_connection, next_read_at)
             VALUES ('{workspace}', 'github', repeat('a', 64), now());
             INSERT INTO system_accounts (workspace_id, provider, account_key, account, reach,
                                          linked_members, first_listed_at, last_listed_at)
             VALUES ('{workspace}', 'github', '1', 'author', 'usual', '{{operator}}', now(), now())"
        )))
        .execute(&mut **tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO workspace_member_profiles
                 (workspace_id, member_id, display_name, contact_email, created_at)
             VALUES ($1, 'operator', 'Operator Example', 'operator@example.com', now())
             ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
        )
        .bind(workspace)
        .execute(&mut **tx)
        .await
        .unwrap();
        // The author's own approval does not count, and one after the deadline comes too late.
        for (number, days_ago, approver, expected) in [
            (1, 1, 1, Outcome::InsufficientEvidence),
            (4, 10, 2, Outcome::Failed),
            (1, 1, 2, Outcome::Passed),
        ] {
            let approver = GitHubAccount {
                id: id(approver),
                login: "reviewer".to_owned(),
            };
            sqlx::query("DELETE FROM github_retrospective_approvals WHERE workspace_id = $1")
                .bind(workspace)
                .execute(&mut **tx)
                .await
                .unwrap();
            // The first approval of a change stands; another one is refused.
            for (approver, expected) in [
                (&approver, true),
                (
                    &GitHubAccount {
                        id: id(8),
                        login: "second".to_owned(),
                    },
                    false,
                ),
            ] {
                let recorded = github_emergency::record_approval(
                    tx,
                    &member,
                    id(REPOSITORY),
                    id(number),
                    approver,
                    "Emergency production fix",
                    Some("https://tracker.example/CHG-1#comment-2"),
                )
                .await
                .unwrap();
                assert_eq!(recorded, expected);
            }
            assert_eq!(
                judged(tx, number, merged(days_ago, marked)).await,
                expected,
                "{number}"
            );
        }
        // The evidence says who gave the approval, who recorded it, and that the recorder's own
        // account opened the pull request. It holds the recorder's member ID, not their name.
        let explained: String = sqlx::query_scalar(
            "SELECT description FROM checks
             WHERE workspace_id = $1 AND status = 'passed' AND description LIKE '%recorded by%'",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .unwrap();
        assert!(
            explained.ends_with(
                "approval by reviewer, recorded by member operator, whose linked GitHub account \
                 opened the pull request. Approval given at \
                 https://tracker.example/CHG-1#comment-2."
            ),
            "{explained}"
        );
        // An account link that ends afterwards does not make a new check of the same change.
        let checks = async |tx: &mut Transaction<'_, Postgres>| -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id = $1")
                .bind(workspace)
                .fetch_one(&mut **tx)
                .await
                .unwrap()
        };
        let before = checks(tx).await;
        sqlx::query("UPDATE system_accounts SET linked_members = '{}' WHERE workspace_id = $1")
            .bind(workspace)
            .execute(&mut **tx)
            .await
            .unwrap();
        assert_eq!(judged(tx, 1, merged(1, marked)).await, Outcome::Passed);
        assert_eq!(checks(tx).await, before);
        for link in [
            "javascript:alert(1)",
            "http://tracker.example/1",
            "https://a:b@c.example",
        ] {
            assert!(
                crate::validation::approval_link(Some(link)).is_err(),
                "{link}"
            );
        }
        // A reviewer who asked for changes before the merge is not overruled afterwards.
        let mut refused = merged(1, marked);
        refused.snapshot.reviews = Some(vec![Review {
            id: Some(id(9)),
            reviewer_id: Some(id(3)),
            reviewer_login: None,
            submitted_at: Some(now - TimeDelta::days(2)),
            state: Some(ReviewState::ChangesRequested),
            commit_sha: refused.snapshot.head_sha.clone(),
        }]);
        assert_eq!(judged(tx, 1, refused).await, Outcome::Failed);

        // Content that comes back is a new record, so the pass in between is not the latest.
        for (labels, expected) in [
            (marked, Outcome::Passed),
            (None, Outcome::InsufficientEvidence),
            (marked, Outcome::Passed),
            (None, Outcome::InsufficientEvidence),
            (None, Outcome::InsufficientEvidence),
            (marked, Outcome::Passed),
        ] {
            assert_eq!(judged(tx, 1, merged(1, labels)).await, expected);
            let latest = latest(tx, 1).await;
            assert_eq!(latest == "passed", expected == Outcome::Passed, "{latest}");
        }
        // With both settings cleared the first failure is the latest result again, after a pass and
        // after a wait, and nothing waits any longer.
        sqlx::query("DELETE FROM test_settings WHERE workspace_id = $1")
            .bind(workspace)
            .execute(&mut **tx)
            .await
            .unwrap();
        for number in [1, 5] {
            assert_eq!(judged(tx, number, merged(1, marked)).await, Outcome::Failed);
            assert_eq!(latest(tx, number).await, "failed", "{number}");
        }
        // An incomplete read that comes back does not hide the failure read in full after it.
        for read_in_full in [false, true, false, true] {
            let mut capture = merged(1, marked);
            capture.review_failure = (!read_in_full).then_some(SourceError::Unavailable);
            judged(tx, 6, capture).await;
        }
        assert_eq!(latest(tx, 6).await, "failed");
        let open = github_emergency::open_changes(tx, workspace, id(REPOSITORY))
            .await
            .unwrap();
        assert_eq!(open, [id(3)]);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_partial_attempts_contiguous_windows_and_replays() {
        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ('window-a'), ('window-b')")
            .execute(&mut *tx)
            .await
            .unwrap();
        let repo = Repository {
            owner: "sample",
            name: "synthetic",
        };
        let renamed = Repository {
            owner: "sample",
            name: "renamed",
        };
        let installation = id(u64::MAX);
        let repository_id = u64::MAX - 1;

        assert!(
            preflight(
                &mut tx,
                "window-a",
                installation,
                id(repository_id),
                &(day(0)..day(2)).into(),
            )
            .await
            .unwrap()
            .is_none()
        );
        let skipped_start = CollectionWindow {
            range: day(1)..day(2),
            first_start: Some(day(0)),
        };
        let error = preflight(
            &mut tx,
            "window-a",
            installation,
            id(repository_id),
            &skipped_start,
        )
        .await
        .unwrap_err();
        assert_eq!(error, WindowStoreError::NonContiguous(day(0)));
        let error = record(
            &mut tx,
            None,
            "window-a",
            installation,
            &repo,
            skipped_start,
            window(repository_id, None),
        )
        .await
        .unwrap_err();
        assert_eq!(error, WindowStoreError::NonContiguous(day(0)));

        let scope_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM github_collection_checkpoints WHERE workspace_id = 'window-a'",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(scope_count, 0);

        let partial = record(
            &mut tx,
            None,
            "window-a",
            installation,
            &repo,
            day(0)..day(2),
            window(repository_id, Some(SourceError::RateLimited)),
        )
        .await
        .unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.checkpoint, None);
        assert_eq!(partial.failure, Some(SourceError::RateLimited));

        let mut first = window(repository_id, None);
        first
            .captures
            .push((id(7), capture(repository_id, day(0), None)));
        let complete = record(
            &mut tx,
            None,
            "window-a",
            installation,
            &repo,
            day(0)..day(1),
            first,
        )
        .await
        .unwrap();
        assert!(complete.complete);
        assert_eq!(complete.checkpoint, Some(day(1)));
        assert_eq!(complete.captured, 1);

        for from in [day(0), day(2)] {
            let error = preflight(
                &mut tx,
                "window-a",
                installation,
                id(repository_id),
                &(from..day(3)).into(),
            )
            .await
            .unwrap_err();
            assert_eq!(error, WindowStoreError::NonContiguous(day(1)));
            let error = record(
                &mut tx,
                None,
                "window-a",
                installation,
                &renamed,
                from..day(3),
                window(repository_id, None),
            )
            .await
            .unwrap_err();
            assert_eq!(error, WindowStoreError::NonContiguous(day(1)));
        }

        let mut partial = window(repository_id, None);
        partial.captures.push((
            id(8),
            capture(repository_id, day(1), Some(SourceError::Unavailable)),
        ));
        let result = record(
            &mut tx,
            None,
            "window-a",
            installation,
            &renamed,
            day(1)..day(2),
            partial,
        )
        .await
        .unwrap();
        assert!(!result.complete);
        assert_eq!(result.checkpoint, Some(day(1)));
        assert_eq!(result.captured, 1);
        assert_eq!(result.failure, Some(SourceError::Unavailable));

        let next = record(
            &mut tx,
            None,
            "window-a",
            installation,
            &renamed,
            day(1)..day(3),
            window(repository_id, None),
        )
        .await
        .unwrap();
        assert_eq!(next.checkpoint, Some(day(3)));

        let replay = preflight(
            &mut tx,
            "window-a",
            installation,
            id(repository_id),
            &(day(0)..day(1)).into(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(replay.complete);
        assert_eq!(replay.captured, 1);
        assert_eq!(replay.checkpoint, Some(day(3)));

        let replay = record(
            &mut tx,
            None,
            "window-a",
            installation,
            &renamed,
            day(0)..day(1),
            window(repository_id, Some(SourceError::Unavailable)),
        )
        .await
        .unwrap();
        assert!(replay.complete);
        assert_eq!(replay.checkpoint, Some(day(3)));
        assert_eq!(replay.captured, 1);
        assert_eq!(replay.failure, None);
        let linked_pull_request: String = sqlx::query_scalar(
            "SELECT capture.record->>'pullRequest' FROM github_collection_runs run
             JOIN github_change_captures capture ON capture.workspace_id = run.workspace_id
               AND capture.check_id = ANY(run.check_ids)
             WHERE run.workspace_id = 'window-a' AND run.failure IS NULL",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(linked_pull_request, "7");
        let attempts: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT failure #>> '{}' FROM github_collection_runs WHERE workspace_id = 'window-a' ORDER BY id",
        ).fetch_all(&mut *tx).await.unwrap();
        assert_eq!(
            attempts,
            vec![
                Some("rate_limited".into()),
                None,
                Some("unavailable".into()),
                None
            ]
        );

        for (workspace, installation, repository_id) in [
            ("window-b", installation, repository_id),
            ("window-a", id(20), repository_id),
            ("window-a", installation, 30),
        ] {
            let result = record(
                &mut tx,
                None,
                workspace,
                installation,
                &repo,
                day(0)..day(1),
                window(repository_id, None),
            )
            .await
            .unwrap();
            assert_eq!(result.checkpoint, Some(day(1)));
        }
        emergency_changes_wait_pass_and_expire(&mut tx, "window-b", &repo).await;
        assert_eq!(
            record(
                &mut tx,
                None,
                DEMO_WORKSPACE,
                installation,
                &repo,
                day(0)..day(1),
                window(repository_id, None),
            )
            .await
            .unwrap_err(),
            WindowStoreError::Storage
        );
        tx.rollback().await.unwrap();
    }
}
