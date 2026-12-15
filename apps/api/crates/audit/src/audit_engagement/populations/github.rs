//! The pull requests merged in one repository during the period, from the GitHub collection
//! windows and scheduled check runs that cover it. Complete only when a window without a failure
//! covers every moment of the period and every capture in it can still be read.

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::{FromRow, PgConnection};

use super::{Built, GapState, NewRow, PopulationCompleteness, PopulationGap};
use crate::{
    AppError,
    audit_engagement::continuity::{self, ContinuityState, Health, Window},
    canonical_json::sha256_prefixed,
    errors,
    evidence_store::EvidenceStore,
    github_approval,
    github_store::{self, CaptureLocation},
};

/// Health states in which the connector reaches its source (as the continuity view reads them).
const CONNECTED_STATES: &str = "('configured', 'verified', 'degraded')";

#[derive(FromRow)]
struct CaptureRow {
    check_id: String,
    tombstoned: bool,
    checked_at: DateTime<Utc>,
    #[sqlx(flatten)]
    location: CaptureLocation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaptureRecord {
    repository_id: Option<u64>,
    pull_request: u64,
    snapshot: github_approval::ApprovalSnapshot,
}

/// The repositories the operator can build a population from: any repository GitHub reported
/// to this workspace, or that a window collected, named as most recently observed, else by the
/// name the newest capture its windows recorded carries, else by its ID.
pub(super) async fn sources(
    connection: &mut PgConnection,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
) -> Result<Vec<(String, String)>, AppError> {
    let listed = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT r.repository_id::text,
                (SELECT known.full_name FROM github_repositories known
                 WHERE (known.workspace_id, known.repository_id) = ($1, r.repository_id)
                 ORDER BY known.observed_at DESC NULLS LAST, known.installation_id DESC
                 LIMIT 1)
         FROM (
             SELECT repository_id FROM github_repositories WHERE workspace_id = $1
             UNION
             SELECT repository_id FROM github_collection_runs WHERE workspace_id = $1
             UNION
             SELECT repository_id FROM github_scheduled_check_runs WHERE workspace_id = $1
         ) r",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut sources = Vec::with_capacity(listed.len());
    for (repository_id, known) in listed {
        let label = match known {
            Some(name) => name,
            None => captured_name(&mut *connection, evidence_store, workspace, &repository_id)
                .await?
                .unwrap_or_else(|| format!("Repository {repository_id}")),
        };
        sources.push((repository_id, label));
    }
    sources.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
    Ok(sources)
}

/// The `owner/name` the newest capture of a repository's collection windows records, for a
/// repository the workspace never listed by name.
async fn captured_name(
    connection: &mut PgConnection,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    repository_id: &str,
) -> Result<Option<String>, AppError> {
    let newest = sqlx::query_as::<_, CaptureLocation>(
        "SELECT g.record, g.artifact_digest
         FROM github_change_captures g
         WHERE g.workspace_id = $1 AND g.tombstoned_at IS NULL
           AND g.check_id IN (
               SELECT unnest(run.check_ids) FROM github_collection_runs run
               WHERE run.workspace_id = $1 AND run.repository_id = $2::numeric
               UNION
               SELECT rc.check_id FROM github_scheduled_check_run_checks rc
               JOIN github_scheduled_check_runs run
                 ON (run.workspace_id, run.id) = (rc.workspace_id, rc.run_id)
               WHERE run.workspace_id = $1 AND run.repository_id = $2::numeric
           )
         ORDER BY g.check_id COLLATE \"C\" DESC
         LIMIT 1",
    )
    .bind(workspace)
    .bind(repository_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(location) = newest else {
        return Ok(None);
    };
    let Ok(document) = location.read(evidence_store).await else {
        return Ok(None);
    };
    Ok(document
        .get("repository")
        .and_then(serde_json::Value::as_str)
        .filter(|name| {
            name.len() <= 256
                && name.split('/').count() == 2
                && name.split('/').all(|part| {
                    !part.is_empty()
                        && part
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
                })
        })
        .map(str::to_owned))
}

pub(super) async fn build(
    connection: &mut PgConnection,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    repository_id: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    in_progress: bool,
) -> Result<Option<Built>, AppError> {
    let Some((_, source_label)) = sources(&mut *connection, evidence_store, workspace)
        .await?
        .into_iter()
        .find(|(id, _)| id == repository_id)
    else {
        return Ok(None);
    };

    let windows = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>, bool, Option<String>)>(
        "SELECT window_from, window_until, failure IS NULL, failure #>> '{}'
         FROM github_collection_runs
         WHERE workspace_id = $1 AND repository_id = $2::numeric
           AND window_from < $4 AND window_until > $3
         UNION ALL
         SELECT window_from, due_at, complete, reason FROM github_scheduled_check_runs
         WHERE workspace_id = $1 AND repository_id = $2::numeric
           AND window_from < $4 AND due_at > $3 AND window_from < due_at",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(from)
    .bind(until)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(from, until, complete, reason)| Window {
        from,
        until,
        complete,
        reason,
    })
    .collect::<Vec<_>>();
    // While the period is in progress, GitHub has been read up to its latest collection; what
    // merged since then arrives with the next run. The population ends there instead of
    // reporting the time since as a gap.
    let until = if in_progress {
        windows
            .iter()
            .filter(|window| window.complete)
            .map(|window| window.until)
            .max()
            .filter(|latest| *latest > from)
            .map_or(until, |latest| latest.min(until))
    } else {
        until
    };
    // Before its first health event GitHub was never set up: not connected.
    let health = sqlx::query_as::<_, (DateTime<Utc>, bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT recorded_at, state IN {CONNECTED_STATES} FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'github' AND recorded_at < $2
           AND recorded_at >= COALESCE((
               SELECT max(recorded_at) FROM connector_health_events
               WHERE workspace_id = $1 AND provider = 'github' AND recorded_at <= $3
           ), '-infinity')
         ORDER BY recorded_at, id"
    )))
    .bind(workspace)
    .bind(until)
    .bind(from)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(at, connected)| Health { at, connected })
    .collect::<Vec<_>>();
    let mut gaps: Vec<PopulationGap> = continuity::timeline(from, until, &windows, &health, false)
        .into_iter()
        // A gap shorter than a minute is the moment between the last collection and now, which
        // no reader can act on and every date shows as nothing.
        .filter(|interval| {
            interval.state() != ContinuityState::Complete
                && interval.until() - interval.from() >= chrono::Duration::minutes(1)
        })
        .map(|interval| PopulationGap {
            from: interval.from(),
            until: interval.until(),
            state: match interval.state() {
                ContinuityState::Incomplete => GapState::Incomplete,
                ContinuityState::NotConnected => GapState::NotConnected,
                ContinuityState::NotCollected | ContinuityState::Complete => GapState::NotCollected,
            },
            reason: interval.reason(),
        })
        .collect();

    // Every capture any covering run recorded, failed runs included: what a failed run did
    // collect still belongs to the population, which says it is incomplete.
    let captures = sqlx::query_as::<_, CaptureRow>(
        "SELECT ids.check_id,
                (g.check_id IS NULL OR g.tombstoned_at IS NOT NULL OR c.id IS NULL) AS tombstoned,
                COALESCE(c.checked_at, '-infinity') AS checked_at,
                g.record, g.artifact_digest
         FROM (
             SELECT unnest(run.check_ids) AS check_id FROM github_collection_runs run
             WHERE run.workspace_id = $1 AND run.repository_id = $2::numeric
               AND run.window_from < $4 AND run.window_until > $3
             UNION
             SELECT rc.check_id FROM github_scheduled_check_run_checks rc
             JOIN github_scheduled_check_runs run
               ON (run.workspace_id, run.id) = (rc.workspace_id, rc.run_id)
             WHERE run.workspace_id = $1 AND run.repository_id = $2::numeric
               AND run.window_from < $4 AND run.due_at > $3
         ) ids
         LEFT JOIN github_change_captures g ON (g.workspace_id, g.check_id) = ($1, ids.check_id)
         LEFT JOIN checks c ON (c.workspace_id, c.id) = ($1, ids.check_id)
         WHERE ids.check_id LIKE 'github-approval-%'
         ORDER BY ids.check_id COLLATE \"C\"",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(from)
    .bind(until)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut unavailable = 0usize;
    // The latest capture of each pull request merged in the period.
    let mut merged: BTreeMap<u64, (DateTime<Utc>, String, DateTime<Utc>, serde_json::Value)> =
        BTreeMap::new();
    for row in captures {
        if row.tombstoned {
            unavailable += 1;
            continue;
        }
        let Ok(document) = row.location.read(evidence_store).await else {
            unavailable += 1;
            continue;
        };
        let Ok((identity, _)) = github_store::capture_identity(document.clone()) else {
            unavailable += 1;
            continue;
        };
        let mut sorted = document.clone();
        sorted.sort_all_objects();
        let capture_digest = sha256_prefixed(&serde_json::to_vec(&sorted).unwrap_or_default());
        let Ok(record) = serde_json::from_value::<CaptureRecord>(document) else {
            unavailable += 1;
            continue;
        };
        if identity != row.check_id
            || record
                .repository_id
                .is_some_and(|id| id.to_string() != repository_id)
        {
            unavailable += 1;
            continue;
        }
        let Some(merged_at) = record
            .snapshot
            .merged_at
            .filter(|at| *at >= from && *at < until)
        else {
            continue;
        };
        let outcome = github_approval::evaluate(&record.snapshot).outcome;
        let facts = json!({
            "pullRequest": record.pull_request,
            "mergedAt": merged_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            "outcome": outcome,
            "checkId": row.check_id,
            "captureDigest": capture_digest,
        });
        let newer = merged
            .get(&record.pull_request)
            .is_none_or(|(checked_at, check_id, _, _)| {
                (row.checked_at, &row.check_id) > (*checked_at, check_id)
            });
        if newer {
            merged.insert(
                record.pull_request,
                (row.checked_at, row.check_id, merged_at, facts),
            );
        }
    }
    if unavailable > 0 {
        gaps.push(PopulationGap {
            from,
            until,
            state: GapState::EvidenceUnavailable,
            reason: None,
        });
    }
    let mut rows: Vec<NewRow> = merged
        .into_iter()
        .map(|(pull_request, (_, _, merged_at, facts))| NewRow {
            item_key: format!("pull_request:{pull_request}"),
            label: format!("{source_label} #{pull_request}"),
            occurred_at: merged_at,
            facts,
        })
        .collect();
    rows.sort_by(|a, b| (a.occurred_at, &a.item_key).cmp(&(b.occurred_at, &b.item_key)));
    let completeness = if gaps.is_empty() {
        PopulationCompleteness::Complete
    } else {
        PopulationCompleteness::Incomplete
    };
    Ok(Some(Built {
        until,
        source_key: format!("repository:{repository_id}"),
        source_label,
        rule: "Every pull request merged into this repository during the period, from the GitHub \
               collection windows that cover it. Each pull request appears once, with its latest \
               capture."
            .to_owned(),
        rows,
        completeness,
        gaps,
    }))
}
