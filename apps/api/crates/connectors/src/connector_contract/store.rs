//! Writes contract results into the shared check record.

use open_compliance_core::canonical_json::hex_lower;
use std::fmt;

use open_compliance_core::notification_events::{
    EVENT_DEDUPE_KEY_MAX, NewNotificationEvent, NotificationEventKind, NotificationTarget,
    RecipientScope, emit_in_connection,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection, types::Json};

use super::{
    CheckResult, Collection, Outcome, Provider, github::pull_request_number_sql,
    health::provider_display_name, untested,
};
use crate::{
    access::DEMO_WORKSPACE,
    checks::{TASK_OPEN, follows_check, left_behind, note_run_targets, on_earlier_failure},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    DemoWorkspace,
    Serialization,
    ConflictingRecord,
    Database,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DemoWorkspace => "connector checks require a private workspace",
            Self::Serialization => "connector check could not be encoded",
            Self::ConflictingRecord => "connector check conflicts with an existing check",
            Self::Database => "connector check could not be stored",
        })
    }
}

impl std::error::Error for StoreError {}

impl From<sqlx::Error> for StoreError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(_: serde_json::Error) -> Self {
        Self::Serialization
    }
}

/// Records one result as a check with its observations and returns the check ID.
/// A repeated delivery of the same run returns the existing check and writes nothing.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    result: &CheckResult,
) -> Result<String, StoreError> {
    record_with_batch_key(connection, workspace, result, None).await
}

/// Like [`record`], attaching an explicit `batch_key` to any emitted `check_failed` notification
/// event instead of deriving one from `collection.run.started_at`.
pub async fn record_with_batch_key(
    connection: &mut PgConnection,
    workspace: &str,
    result: &CheckResult,
    batch_key: Option<&str>,
) -> Result<String, StoreError> {
    write(connection, workspace, result, batch_key, None).await
}

/// A resource a run did not test because a member left it out, with the entry of its history that
/// holds the decision.
#[derive(Clone, Debug)]
pub struct LeftOutAsset {
    pub asset_id: i64,
    pub event_id: i64,
    /// What the test left out along with it and would otherwise fail on, such as a server's volume.
    pub parts: Vec<String>,
    /// Whether the test judged no single resource in this run while this one was in use, so that what
    /// it found is about the service this one uses.
    pub alone: bool,
    /// For a run that had nothing to test: what earlier runs of the test failed on that is this
    /// resource or belongs to it, as those runs name it.
    pub failed: Vec<String>,
}

/// Like [`record`], for a run that can leave resources out of its test. They are written before the
/// run is compared with the ones before it: whether an exception still covers it depends on them. So
/// are the resources earlier runs left out that this one did not meet: `held` is every resource the
/// run would have left out, and the caller has already told the asset inventory what it listed.
pub async fn record_leaving_out(
    connection: &mut PgConnection,
    workspace: &str,
    result: &CheckResult,
    left_out: &[LeftOutAsset],
    held: &[LeftOutAsset],
) -> Result<String, StoreError> {
    write(connection, workspace, result, None, Some((left_out, held))).await
}

/// Notes the resources that earlier runs of the check's test left out and that the run which began
/// at `started_at` did not test either. Those in `held` are still left out, though the run did not
/// meet them, such as a function without findings: they stay left out of the test, so its pass
/// proves nothing about them. The others are gone: deleted, or their Region is no longer read. A
/// run that tried their listing or their account and failed notes none of those, because the
/// resource may still be there, unless an earlier listing already lacked it. Nor does one that
/// didn't list the Region of an S3 bucket: the bucket tests read every Region at once, so it may
/// have tested the bucket.
async fn note_unmet(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    started_at: chrono::DateTime<chrono::Utc>,
    held: &[LeftOutAsset],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO connector_check_left_out (workspace_id, check_id, asset_id, event_id, gone, failed)
         SELECT DISTINCT ON (skipped.asset_id) $1, $2, skipped.asset_id,
                COALESCE(held.event_id, skipped.event_id), held.event_id IS NULL,
                COALESCE(held.failed, '[]')
         FROM connector_check_records run
         JOIN connector_check_records earlier
           ON (earlier.workspace_id, earlier.provider, earlier.rule_id, earlier.target_id)
            = (run.workspace_id, run.provider, run.rule_id, run.target_id)
         JOIN connector_check_left_out skipped
           ON (skipped.workspace_id, skipped.check_id) = (earlier.workspace_id, earlier.check_id)
         JOIN assets asset
           ON (asset.workspace_id, asset.id) = (skipped.workspace_id, skipped.asset_id)
         LEFT JOIN unnest($4::bigint[], $5::bigint[], $6::jsonb[]) AS held (asset_id, event_id, failed)
           ON held.asset_id = skipped.asset_id
         CROSS JOIN LATERAL (
             SELECT COALESCE(bool_or(NOT listing.complete), false) AS failed,
                    COALESCE(bool_or(listing.complete AND listing.source = asset.source), false) AS listed
             FROM asset_syncs listing
             WHERE (listing.workspace_id, listing.provider, listing.kind)
                 = (asset.workspace_id, asset.provider, asset.kind)
               AND listing.source IN (asset.source, split_part(asset.source, '/', 1))
               AND listing.attempted_at >= $3
         ) listing
         WHERE (run.workspace_id, run.check_id) = ($1, $2) AND NOT skipped.gone
           AND (held.asset_id IS NOT NULL
                OR asset.state = 'not_seen'
                OR (asset.last_seen_at < $3 AND NOT listing.failed
                    AND (listing.listed OR asset.details->>'service' IS DISTINCT FROM 'S3')))
         ORDER BY skipped.asset_id, skipped.event_id DESC
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(started_at)
    .bind(held.iter().map(|asset| asset.asset_id).collect::<Vec<_>>())
    .bind(held.iter().map(|asset| asset.event_id).collect::<Vec<_>>())
    .bind(held.iter().map(|asset| Json(&asset.failed)).collect::<Vec<_>>())
    .execute(connection)
    .await?;
    Ok(())
}

async fn write(
    connection: &mut PgConnection,
    workspace: &str,
    result: &CheckResult,
    batch_key: Option<&str>,
    left_out: Option<(&[LeftOutAsset], &[LeftOutAsset])>,
) -> Result<String, StoreError> {
    if workspace == DEMO_WORKSPACE {
        return Err(StoreError::DemoWorkspace);
    }
    let check_id = result.check_id()?;
    let document = result.document()?;
    let collection = result.collection();
    let mut write = connection.begin().await?;
    let created = sqlx::query_scalar::<_, String>(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text::check_status, $8)
         ON CONFLICT (workspace_id, id) DO NOTHING
         RETURNING id",
    )
    .bind(workspace)
    .bind(&check_id)
    .bind(collection.rule.title)
    .bind(result.description())
    .bind(&collection.target.name)
    .bind(collection.run.finished_at)
    .bind(result.outcome().as_str())
    .bind(collection.rule.statement)
    .fetch_optional(&mut *write)
    .await?
    .is_some();
    if created {
        sqlx::query(
            "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
             SELECT $1, $2 || ':' || facts.key, $2, facts.label, facts.detail, facts.\"observedAt\", facts.source
             FROM jsonb_to_recordset($3::jsonb)
                  AS facts(key text, label text, detail text, \"observedAt\" timestamptz, source text)",
        )
        .bind(workspace)
        .bind(&check_id)
        .bind(Json(result.observations()))
        .execute(&mut *write)
        .await?;
        insert(&mut write, workspace, &check_id, collection, &document).await?;
        if let Some((left_out, held)) = left_out {
            sqlx::query(
                "INSERT INTO connector_check_left_out (workspace_id, check_id, asset_id, event_id, parts, alone, failed)
                 SELECT $1, $2, * FROM unnest($3::bigint[], $4::bigint[], $5::jsonb[], $6::bool[], $7::jsonb[])",
            )
            .bind(workspace)
            .bind(&check_id)
            .bind(left_out.iter().map(|asset| asset.asset_id).collect::<Vec<_>>())
            .bind(left_out.iter().map(|asset| asset.event_id).collect::<Vec<_>>())
            .bind(left_out.iter().map(|asset| Json(&asset.parts)).collect::<Vec<_>>())
            .bind(left_out.iter().map(|asset| asset.alone).collect::<Vec<_>>())
            .bind(left_out.iter().map(|asset| Json(&asset.failed)).collect::<Vec<_>>())
            .execute(&mut *write)
            .await?;
            note_unmet(
                &mut write,
                workspace,
                &check_id,
                collection.run.started_at,
                held,
            )
            .await?;
        }
        if let Some(passed_over) = result.passed_over() {
            if result.outcome() == Outcome::Passed {
                untested::record(&mut write, workspace, &check_id, passed_over, None).await?;
            }
            untested::follow(&mut write, workspace, &check_id).await?;
        }
        let provider = collection.rule.provider;
        if provider.reads_one_account() && collection.target.id != provider.as_str() {
            note_run_targets(
                &mut write,
                workspace,
                provider,
                std::slice::from_ref(&collection.target.id),
                collection.run.started_at,
            )
            .await?;
        }
        // A failed run of a rule and target an approved exception covers is recorded as covered now.
        super::exception_coverage::record_run(&mut write, workspace, &check_id).await?;
        let batch_key = batch_key.map(str::to_owned).unwrap_or_else(|| {
            format!(
                "check_failed:{}:{}",
                collection.rule.provider.as_str(),
                collection.run.started_at.timestamp_micros()
            )
        });
        emit_check_failed_if_eligible(
            &mut write,
            workspace,
            &check_id,
            collection.rule.title,
            result.outcome(),
            &batch_key,
            CheckAlertSubject::Connector {
                provider: collection.rule.provider,
                rule_id: collection.rule.id,
                target_id: &collection.target.id,
                target_name: &collection.target.name,
                pull_request: None,
            },
        )
        .await?;
    } else {
        let stored = sqlx::query_scalar::<_, Json<serde_json::Value>>(
            "SELECT record FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(workspace)
        .bind(&check_id)
        .fetch_optional(&mut *write)
        .await?;
        if stored.map(|record| record.0) != Some(document) {
            return Err(StoreError::ConflictingRecord);
        }
    }
    write.commit().await?;
    Ok(check_id)
}

/// Records the contract document of a check a provider store has just created
/// under its own capture identifier.
pub async fn record_capture(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    result: &CheckResult,
) -> Result<(), StoreError> {
    let document = result.document()?;
    insert(
        connection,
        workspace,
        check_id,
        result.collection(),
        &document,
    )
    .await
}

async fn insert(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    collection: &Collection,
    document: &serde_json::Value,
) -> Result<(), StoreError> {
    let reasons: Vec<&str> = collection
        .coverage
        .reasons()
        .iter()
        .map(|reason| reason.as_str())
        .collect();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(collection.rule.provider.as_str())
    .bind(collection.rule.id)
    .bind(collection.rule.version)
    .bind(&collection.target.id)
    .bind(&collection.target.name)
    .bind(collection.coverage.state().as_str())
    .bind(reasons)
    .bind(Json(document))
    .execute(connection)
    .await?;
    Ok(())
}

/// Subject scope used to check whether a newly recorded failed or insufficient-evidence check
/// actually transitioned into that status from its previous run.
pub enum CheckAlertSubject<'a> {
    /// A connector check in `connector_check_records` keyed by `(provider, rule_id, target_id)`.
    /// For `github.change-approval`, also scoped by `pull_request` so distinct pull requests in
    /// the same repository do not suppress each other.
    Connector {
        provider: Provider,
        rule_id: &'a str,
        target_id: &'a str,
        target_name: &'a str,
        pull_request: Option<u64>,
    },
    /// A self-reported custom rule check in `custom_rule_results` keyed by `(rule_id, subject)`.
    CustomRule { rule_id: &'a str, subject: &'a str },
    /// A check without a `connector_check_records` or `custom_rule_results` subject.
    Standalone {
        provider: Option<Provider>,
        target_name: &'a str,
    },
}

/// Canonical outbox dedupe key for a `check_failed` event, bounded to [`EVENT_DEDUPE_KEY_MAX`].
pub fn check_failed_dedupe_key(check_id: &str) -> String {
    let direct = format!("check_failed:{check_id}");
    if direct.len() <= EVENT_DEDUPE_KEY_MAX {
        direct
    } else {
        let digest = Sha256::digest(check_id.as_bytes());
        format!("check_failed:sha256:{}", hex_lower(digest))
    }
}

/// Whether check `$2` of workspace `$1` has a newer result of its test `$4` of provider `$3` on target
/// `$5` (and pull request `$6`, unless null), and the status of the result before it.
///
/// The target's results are found first (`OFFSET 0` keeps that order) and each is then read by its
/// key. On a workspace the database has no statistics of yet, the planner otherwise compares every
/// result of the workspace with every other one, or looks each result up in an index that holds the
/// whole workspace. `BETWEEN id AND id ORDER BY id LIMIT 1` is `= id` written so that only the
/// primary key gives the order without a sort.
fn connector_history_sql() -> String {
    let same_pull_request = format!(
        "($6::text IS NULL OR {} = $6)",
        pull_request_number_sql("other_rec")
    );
    let left = left_behind("$1", "$3", "$5", "other.checked_at");
    // A failure from before its target was gone says nothing of it today, so one that is
    // back and fails is news. A run that began before the target left is none: it is not back.
    format!(
        "WITH current_check AS (
             SELECT checked_at
             FROM checks
             WHERE workspace_id = $1 AND id BETWEEN $2 AND $2 AND tombstoned_at IS NULL
             ORDER BY id LIMIT 1
         ),
         history AS MATERIALIZED (
             SELECT other.id, other.checked_at, other.status
             FROM (
                 SELECT other_rec.check_id
                 FROM connector_check_records other_rec
                 WHERE other_rec.workspace_id = $1
                   AND other_rec.provider = $3
                   AND other_rec.rule_id = $4
                   AND other_rec.target_id = $5
                   AND {same_pull_request}
                 OFFSET 0
             ) same_subject
             CROSS JOIN LATERAL (
                 SELECT checks.id, checks.checked_at, checks.status
                 FROM checks
                 WHERE checks.workspace_id = $1
                   AND checks.id BETWEEN same_subject.check_id AND same_subject.check_id
                   AND checks.tombstoned_at IS NULL
                 ORDER BY checks.id LIMIT 1
             ) other
         )
         SELECT
             EXISTS (
                 SELECT 1
                 FROM current_check cur
                 JOIN history other ON (other.checked_at, other.id) > (cur.checked_at, $2)
             ),
             (
                 SELECT CASE WHEN {left} AND NOT EXISTS (
                            SELECT 1 FROM connector_repositories_left known
                            WHERE (known.workspace_id, known.provider, known.repository_id)
                                  = ($1, $3, split_part($5, '#', 1))
                              AND known.returned_at IS NULL
                              AND known.left_at > (
                                  SELECT (record.record #>> '{{run,startedAt}}')::timestamptz
                                  FROM connector_check_records record
                                  WHERE (record.workspace_id, record.check_id) = ($1, $2)))
                        THEN NULL ELSE other.status::text END
                 FROM current_check cur
                 JOIN history other ON (other.checked_at, other.id) < (cur.checked_at, $2)
                 ORDER BY other.checked_at DESC, other.id DESC
                 LIMIT 1
             )"
    )
}

/// [`connector_history_sql`] for a custom test: check `$2` of workspace `$1`, test `$3`, subject `$4`.
const CUSTOM_RULE_HISTORY_SQL: &str = "WITH current_check AS (
         SELECT checked_at
         FROM checks
         WHERE workspace_id = $1 AND id BETWEEN $2 AND $2 AND tombstoned_at IS NULL
         ORDER BY id LIMIT 1
     ),
     history AS MATERIALIZED (
         SELECT other.id, other.checked_at, other.status
         FROM (
             SELECT other_res.check_id
             FROM custom_rule_results other_res
             WHERE other_res.workspace_id = $1
               AND other_res.rule_id = $3
               AND other_res.subject = $4
             OFFSET 0
         ) same_subject
         CROSS JOIN LATERAL (
             SELECT checks.id, checks.checked_at, checks.status
             FROM checks
             WHERE checks.workspace_id = $1
               AND checks.id BETWEEN same_subject.check_id AND same_subject.check_id
               AND checks.tombstoned_at IS NULL
             ORDER BY checks.id LIMIT 1
         ) other
     )
     SELECT
         EXISTS (
             SELECT 1
             FROM current_check cur
             JOIN history other ON (other.checked_at, other.id) > (cur.checked_at, $2)
         ),
         (
             SELECT other.status::text
             FROM current_check cur
             JOIN history other ON (other.checked_at, other.id) < (cur.checked_at, $2)
             ORDER BY other.checked_at DESC, other.id DESC
             LIMIT 1
         )";

/// Emits one transactional `check_failed` outbox event inside the caller's write transaction when
/// `outcome` is `Failed` or `InsufficientEvidence`, the check moved into that status from its
/// subject's previous non-tombstoned run (and is not a historical backfill), and neither an active
/// approved exception nor an open remediation task already covers it. A task on a failure that was
/// over before this run covers nothing new, also while it stays open.
#[allow(clippy::too_many_arguments)]
pub async fn emit_check_failed_if_eligible(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    title: &str,
    outcome: Outcome,
    batch_key: &str,
    subject: CheckAlertSubject<'_>,
) -> Result<bool, sqlx::Error> {
    if workspace == DEMO_WORKSPACE
        || !matches!(outcome, Outcome::Failed | Outcome::InsufficientEvidence)
    {
        return Ok(false);
    }
    let status = outcome.as_str();

    // A test the workspace does not follow (its active frameworks do not need it) raises no alert.
    if let CheckAlertSubject::Connector {
        provider, rule_id, ..
    } = subject
    {
        let followed: bool = sqlx::query_scalar("SELECT test_rule_needed($1, $2, $3)")
            .bind(workspace)
            .bind(provider.as_str())
            .bind(rule_id)
            .fetch_one(&mut *connection)
            .await?;
        if !followed {
            return Ok(false);
        }
    }

    let suppressed: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT
             EXISTS (
                 SELECT 1
                 FROM check_exception_coverage cov
                 JOIN check_exception_proposals p
                   ON (p.workspace_id, p.check_id, p.id) = (cov.workspace_id, cov.check_id, cov.exception_id)
                 WHERE cov.workspace_id = $1
                   AND cov.covered_check_id = $2
                   AND p.expires_at > statement_timestamp()
             )
             OR EXISTS (
                 SELECT 1
                 FROM check_exception_proposals p
                 JOIN check_exception_decisions d
                   ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
                 WHERE p.workspace_id = $1
                   AND p.check_id = $2
                   AND d.decision = 'approved'
                   AND p.expires_at > statement_timestamp()
                   AND check_exception_accepts_run(p.workspace_id, p.check_id, p.accepted_resources)
             )
             OR EXISTS (
                 SELECT 1
                 FROM remediation_tasks task
                 WHERE task.workspace_id = $1
                   AND {TASK_OPEN}
                   AND {follows}
                   AND NOT {earlier}
             )",
        follows = follows_check("$2"),
        earlier = on_earlier_failure("task", "$2"),
    )))
    .bind(workspace)
    .bind(check_id)
    .fetch_one(&mut *connection)
    .await?;
    if suppressed {
        return Ok(false);
    }

    let (has_newer, previous_status): (bool, Option<String>) = match subject {
        CheckAlertSubject::Connector {
            provider,
            rule_id,
            target_id,
            pull_request,
            ..
        } => {
            let query = connector_history_sql();
            sqlx::query_as(sqlx::AssertSqlSafe(&query[..]))
                .bind(workspace)
                .bind(check_id)
                .bind(provider.as_str())
                .bind(rule_id)
                .bind(target_id)
                .bind(pull_request.map(|number| number.to_string()))
                .fetch_one(&mut *connection)
                .await?
        }
        CheckAlertSubject::CustomRule { rule_id, subject } => {
            sqlx::query_as(CUSTOM_RULE_HISTORY_SQL)
                .bind(workspace)
                .bind(check_id)
                .bind(rule_id)
                .bind(subject)
                .fetch_one(&mut *connection)
                .await?
        }
        CheckAlertSubject::Standalone { .. } => (false, None),
    };

    if has_newer || previous_status.as_deref() == Some(status) {
        return Ok(false);
    }

    let mut payload = Map::new();
    payload.insert("checkId".to_owned(), Value::String(check_id.to_owned()));
    payload.insert("status".to_owned(), Value::String(status.to_owned()));
    if let Some(previous) = previous_status {
        payload.insert("previousStatus".to_owned(), Value::String(previous));
    }
    match subject {
        CheckAlertSubject::Connector {
            provider,
            rule_id,
            target_name,
            ..
        } => {
            payload.insert(
                "provider".to_owned(),
                Value::String(provider.as_str().to_owned()),
            );
            payload.insert(
                "providerName".to_owned(),
                Value::String(provider_display_name(provider).to_owned()),
            );
            payload.insert("ruleId".to_owned(), Value::String(rule_id.to_owned()));
            payload.insert(
                "targetName".to_owned(),
                Value::String(target_name.to_owned()),
            );
        }
        CheckAlertSubject::CustomRule { rule_id, subject } => {
            payload.insert("source".to_owned(), Value::String("custom_rule".to_owned()));
            payload.insert("ruleId".to_owned(), Value::String(rule_id.to_owned()));
            payload.insert("targetName".to_owned(), Value::String(subject.to_owned()));
        }
        CheckAlertSubject::Standalone {
            provider,
            target_name,
        } => {
            if let Some(provider) = provider {
                payload.insert(
                    "provider".to_owned(),
                    Value::String(provider.as_str().to_owned()),
                );
                payload.insert(
                    "providerName".to_owned(),
                    Value::String(provider_display_name(provider).to_owned()),
                );
            }
            payload.insert(
                "targetName".to_owned(),
                Value::String(target_name.to_owned()),
            );
        }
    }

    let event = NewNotificationEvent::new(
        workspace,
        NotificationEventKind::CheckFailed,
        check_failed_dedupe_key(check_id),
        NotificationTarget::new(
            "check",
            check_id,
            title,
            format!("/evidence?check={check_id}"),
        ),
        RecipientScope::Workspace,
    )
    // A run's failed checks and the ones it could not decide are two notices, so neither reads as the other.
    .with_batch_key(if outcome == Outcome::Failed {
        batch_key.to_owned()
    } else {
        format!("{batch_key}:{status}")
    })
    .with_payload(payload);
    let inserted = emit_in_connection(connection, event).await?;
    Ok(inserted.is_some())
}
