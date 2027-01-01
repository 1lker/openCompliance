//! PostgreSQL persistence for people-joins screening/training imports, evaluation runs, and
//! deterministic workspace activity/health checks.
//!
//! Only strictly sanitized records (never raw CSV bytes, report contents, or personal PII) are
//! stored in PostgreSQL.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    PROVIDER,
    parser::{ScreeningRecord, ScreeningSourceKind, TrainingImportRecord, TrainingSourceKind},
    rules::{
        BACKGROUND_CHECK_BEFORE_START, Receipt, RunOutcomes, RunSettings,
        TRAINING_COMPLETED_ANNUALLY, TRAINING_COMPLETED_ON_HIRE, evaluate_run,
    },
};
use crate::{
    connector_contract::{
        Outcome, Provider,
        health::{self, HealthState},
    },
    hr_roster::Recorded,
    training_roster::TrainingSnapshot,
};

/// Sanitized metadata summary of one persisted pre-employment screening import (no raw CSV/rows).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsScreeningImportSummary)]
pub struct ScreeningImportSummary {
    pub id: String,
    pub source_kind: ScreeningSourceKind,
    pub source_name: String,
    #[schema(required = true)]
    pub file_name: Option<String>,
    pub source_sha256: String,
    pub complete: bool,
    pub record_count: i32,
    pub imported_by_member_id: String,
    pub imported_at: DateTime<Utc>,
}

/// Sanitized metadata summary of one persisted training completion import (no raw CSV/rows).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsTrainingImportSummary)]
pub struct TrainingImportSummary {
    pub id: String,
    pub source_kind: TrainingSourceKind,
    pub source_name: String,
    #[schema(required = true)]
    pub file_name: Option<String>,
    pub source_sha256: String,
    pub complete: bool,
    pub record_count: i32,
    pub imported_by_member_id: String,
    pub imported_at: DateTime<Utc>,
}

/// Metadata summary of one active API training snapshot (for example KnowBe4 Reporting API).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsApiTrainingSnapshotSummary)]
pub struct ApiTrainingSnapshotSummary {
    pub provider: Provider,
    pub as_of: DateTime<Utc>,
    pub complete: bool,
    pub record_count: usize,
}

impl ApiTrainingSnapshotSummary {
    pub fn from_snapshot(provider: Provider, snapshot: &TrainingSnapshot) -> Self {
        Self {
            provider,
            as_of: snapshot.as_of,
            complete: snapshot.complete,
            record_count: snapshot.records.len(),
        }
    }
}

/// Summary of the workspace's active composed HR roster sources (bounded by the fixed HR provider set).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsHrRosterSourcesSummary)]
pub struct HrRosterSourcesSummary {
    pub providers: Vec<Provider>,
    pub source_label: String,
    pub as_of: DateTime<Utc>,
    pub complete: bool,
    pub people_count: usize,
    pub conflict_count: usize,
}

impl HrRosterSourcesSummary {
    pub fn from_recorded(recorded: &Recorded) -> Self {
        Self {
            providers: recorded.providers(),
            source_label: recorded.source_label(),
            as_of: recorded.roster.as_of,
            complete: recorded.roster.complete,
            people_count: recorded.roster.people.len(),
            conflict_count: recorded.roster.conflicts.len(),
        }
    }
}

/// Summary of one persisted people-joins evaluation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PeopleJoinsRunSummary)]
pub struct RunSummary {
    pub id: String,
    pub requested_by_member_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub background_check_id: Option<String>,
    #[schema(required = true)]
    pub training_on_hire_check_id: Option<String>,
    #[schema(required = true)]
    pub training_annual_check_id: Option<String>,
    pub outcomes: RunOutcomes,
}

/// Stored run summary together with its sanitized offline-replayable receipt.
#[derive(Clone, Debug)]
pub struct StoredRun {
    pub summary: RunSummary,
    pub receipt: Receipt,
}

/// Parameters for inserting a sanitized pre-employment screening import.
pub struct NewScreeningImport<'a> {
    pub workspace_id: &'a str,
    pub source_kind: ScreeningSourceKind,
    pub source_name: &'a str,
    pub file_name: Option<&'a str>,
    pub source_sha256: &'a str,
    pub complete: bool,
    pub records: &'a [ScreeningRecord],
    pub imported_by_member_id: &'a str,
}

/// Parameters for inserting a sanitized training completion import.
pub struct NewTrainingImport<'a> {
    pub workspace_id: &'a str,
    pub source_kind: TrainingSourceKind,
    pub source_name: &'a str,
    pub file_name: Option<&'a str>,
    pub source_sha256: &'a str,
    pub complete: bool,
    pub records: &'a [TrainingImportRecord],
    pub imported_by_member_id: &'a str,
}

/// Parameters for inserting a people-joins evaluation run.
pub struct NewRun<'a> {
    pub workspace_id: &'a str,
    pub requested_by_member_id: &'a str,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    pub background_check_id: &'a str,
    pub training_on_hire_check_id: &'a str,
    pub training_annual_check_id: &'a str,
    pub receipt: &'a Receipt,
}

/// Acquires `L2(X, people_records)` in the canonical evidence-retention lock order before
/// inserting and pruning superseded people-joins import rows.
async fn lock_people_records_lifecycle_exclusive(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':people_records', 0)
         )",
    )
    .bind(workspace_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Persists a sanitized pre-employment screening import, prunes superseded unheld imports in
/// canonical ascending primary-key order under `L2(X, people_records)`, and returns its summary
/// metadata.
pub async fn insert_screening_import(
    connection: &mut PgConnection,
    new: NewScreeningImport<'_>,
) -> Result<ScreeningImportSummary, sqlx::Error> {
    let record_count = i32::try_from(new.records.len()).unwrap_or(i32::MAX);
    lock_people_records_lifecycle_exclusive(&mut *connection, new.workspace_id).await?;

    let (id, imported_at): (i64, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO people_joins_screening_imports
             (workspace_id, source_kind, source_name, file_name, source_sha256, complete,
              record_count, records, imported_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, imported_at",
    )
    .bind(new.workspace_id)
    .bind(new.source_kind.as_str())
    .bind(new.source_name)
    .bind(new.file_name)
    .bind(new.source_sha256)
    .bind(new.complete)
    .bind(record_count)
    .bind(Json(new.records))
    .bind(new.imported_by_member_id)
    .fetch_one(&mut *connection)
    .await?;

    sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT p.id
             FROM people_joins_screening_imports p
             WHERE p.workspace_id = $1
               AND p.id < $2
               AND NOT EXISTS (
                   SELECT 1 FROM evidence_legal_holds h
                   WHERE h.workspace_id = p.workspace_id
                     AND h.evidence_class = 'people_records'
                     AND h.released_at IS NULL
                     AND (h.record_id IS NULL
                          OR h.record_id = 'people_joins_screening_import:' || p.id::text)
               )
             ORDER BY p.id ASC
             FOR UPDATE
         )
         DELETE FROM people_joins_screening_imports p
         USING doomed d
         WHERE p.workspace_id = $1 AND p.id = d.id",
    )
    .bind(new.workspace_id)
    .bind(id)
    .execute(connection)
    .await?;

    Ok(ScreeningImportSummary {
        id: id.to_string(),
        source_kind: new.source_kind,
        source_name: new.source_name.to_owned(),
        file_name: new.file_name.map(str::to_owned),
        source_sha256: new.source_sha256.to_owned(),
        complete: new.complete,
        record_count,
        imported_by_member_id: new.imported_by_member_id.to_owned(),
        imported_at,
    })
}

/// Reads the latest pre-employment screening import metadata (without loading rows).
pub async fn latest_screening_import_summary(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ScreeningImportSummary>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        String,
        Option<String>,
        String,
        bool,
        i32,
        String,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, source_kind, source_name, file_name, source_sha256, complete,
                record_count, imported_by_member_id, imported_at
         FROM people_joins_screening_imports
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;

    let Some((
        id,
        source_kind,
        source_name,
        file_name,
        source_sha256,
        complete,
        record_count,
        imported_by_member_id,
        imported_at,
    )) = row
    else {
        return Ok(None);
    };
    let source_kind = ScreeningSourceKind::parse(&source_kind)
        .ok_or_else(|| sqlx::Error::Decode("unknown screening source_kind".into()))?;
    Ok(Some(ScreeningImportSummary {
        id: id.to_string(),
        source_kind,
        source_name,
        file_name,
        source_sha256,
        complete,
        record_count,
        imported_by_member_id,
        imported_at,
    }))
}

/// Reads the latest pre-employment screening import summary together with its sanitized rows.
pub async fn latest_screening_import(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<(ScreeningImportSummary, Vec<ScreeningRecord>)>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        String,
        Option<String>,
        String,
        bool,
        i32,
        Json<Vec<ScreeningRecord>>,
        String,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, source_kind, source_name, file_name, source_sha256, complete,
                record_count, records, imported_by_member_id, imported_at
         FROM people_joins_screening_imports
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;

    let Some((
        id,
        source_kind,
        source_name,
        file_name,
        source_sha256,
        complete,
        record_count,
        Json(records),
        imported_by_member_id,
        imported_at,
    )) = row
    else {
        return Ok(None);
    };
    let source_kind = ScreeningSourceKind::parse(&source_kind)
        .ok_or_else(|| sqlx::Error::Decode("unknown screening source_kind".into()))?;
    Ok(Some((
        ScreeningImportSummary {
            id: id.to_string(),
            source_kind,
            source_name,
            file_name,
            source_sha256,
            complete,
            record_count,
            imported_by_member_id,
            imported_at,
        },
        records,
    )))
}

/// Persists a sanitized training completion import, prunes superseded unheld imports in canonical
/// ascending primary-key order under `L2(X, people_records)`, and returns its summary metadata.
pub async fn insert_training_import(
    connection: &mut PgConnection,
    new: NewTrainingImport<'_>,
) -> Result<TrainingImportSummary, sqlx::Error> {
    let record_count = i32::try_from(new.records.len()).unwrap_or(i32::MAX);
    lock_people_records_lifecycle_exclusive(&mut *connection, new.workspace_id).await?;

    let (id, imported_at): (i64, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO people_joins_training_imports
             (workspace_id, source_kind, source_name, file_name, source_sha256, complete,
              record_count, records, imported_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, imported_at",
    )
    .bind(new.workspace_id)
    .bind(new.source_kind.as_str())
    .bind(new.source_name)
    .bind(new.file_name)
    .bind(new.source_sha256)
    .bind(new.complete)
    .bind(record_count)
    .bind(Json(new.records))
    .bind(new.imported_by_member_id)
    .fetch_one(&mut *connection)
    .await?;

    sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT p.id
             FROM people_joins_training_imports p
             WHERE p.workspace_id = $1
               AND p.id < $2
               AND NOT EXISTS (
                   SELECT 1 FROM evidence_legal_holds h
                   WHERE h.workspace_id = p.workspace_id
                     AND h.evidence_class = 'people_records'
                     AND h.released_at IS NULL
                     AND (h.record_id IS NULL
                          OR h.record_id = 'people_joins_training_import:' || p.id::text)
               )
             ORDER BY p.id ASC
             FOR UPDATE
         )
         DELETE FROM people_joins_training_imports p
         USING doomed d
         WHERE p.workspace_id = $1 AND p.id = d.id",
    )
    .bind(new.workspace_id)
    .bind(id)
    .execute(connection)
    .await?;

    Ok(TrainingImportSummary {
        id: id.to_string(),
        source_kind: new.source_kind,
        source_name: new.source_name.to_owned(),
        file_name: new.file_name.map(str::to_owned),
        source_sha256: new.source_sha256.to_owned(),
        complete: new.complete,
        record_count,
        imported_by_member_id: new.imported_by_member_id.to_owned(),
        imported_at,
    })
}

/// Reads the latest training completion import metadata (without loading rows).
pub async fn latest_training_import_summary(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<TrainingImportSummary>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        String,
        Option<String>,
        String,
        bool,
        i32,
        String,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, source_kind, source_name, file_name, source_sha256, complete,
                record_count, imported_by_member_id, imported_at
         FROM people_joins_training_imports
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;

    let Some((
        id,
        source_kind,
        source_name,
        file_name,
        source_sha256,
        complete,
        record_count,
        imported_by_member_id,
        imported_at,
    )) = row
    else {
        return Ok(None);
    };
    let source_kind = TrainingSourceKind::parse(&source_kind)
        .ok_or_else(|| sqlx::Error::Decode("unknown training source_kind".into()))?;
    Ok(Some(TrainingImportSummary {
        id: id.to_string(),
        source_kind,
        source_name,
        file_name,
        source_sha256,
        complete,
        record_count,
        imported_by_member_id,
        imported_at,
    }))
}

/// Reads the latest training completion import summary together with its sanitized rows.
pub async fn latest_training_import(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<(TrainingImportSummary, Vec<TrainingImportRecord>)>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        String,
        Option<String>,
        String,
        bool,
        i32,
        Json<Vec<TrainingImportRecord>>,
        String,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, source_kind, source_name, file_name, source_sha256, complete,
                record_count, records, imported_by_member_id, imported_at
         FROM people_joins_training_imports
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;

    let Some((
        id,
        source_kind,
        source_name,
        file_name,
        source_sha256,
        complete,
        record_count,
        Json(records),
        imported_by_member_id,
        imported_at,
    )) = row
    else {
        return Ok(None);
    };
    let source_kind = TrainingSourceKind::parse(&source_kind)
        .ok_or_else(|| sqlx::Error::Decode("unknown training source_kind".into()))?;
    Ok(Some((
        TrainingImportSummary {
            id: id.to_string(),
            source_kind,
            source_name,
            file_name,
            source_sha256,
            complete,
            record_count,
            imported_by_member_id,
            imported_at,
        },
        records,
    )))
}

/// Persists a people-joins evaluation run and returns its summary.
pub async fn insert_run(
    connection: &mut PgConnection,
    new: NewRun<'_>,
) -> Result<RunSummary, sqlx::Error> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO people_joins_runs
             (workspace_id, requested_by_member_id, started_at, finished_at, complete,
              background_check_id, training_on_hire_check_id, training_annual_check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(new.workspace_id)
    .bind(new.requested_by_member_id)
    .bind(new.started_at)
    .bind(new.finished_at)
    .bind(new.complete)
    .bind(new.background_check_id)
    .bind(new.training_on_hire_check_id)
    .bind(new.training_annual_check_id)
    .bind(Json(new.receipt))
    .fetch_one(connection)
    .await?;

    Ok(RunSummary {
        id: id.to_string(),
        requested_by_member_id: new.requested_by_member_id.to_owned(),
        started_at: new.started_at,
        finished_at: new.finished_at,
        complete: new.complete,
        background_check_id: Some(new.background_check_id.to_owned()),
        training_on_hire_check_id: Some(new.training_on_hire_check_id.to_owned()),
        training_annual_check_id: Some(new.training_annual_check_id.to_owned()),
        outcomes: new.receipt.outcomes,
    })
}

/// Reads one people-joins evaluation run scoped strictly to `workspace`.
pub async fn read_run(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<StoredRun>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        Json<Receipt>,
    )> = sqlx::query_as(
        "SELECT id, requested_by_member_id, started_at, finished_at, complete,
                background_check_id, training_on_hire_check_id, training_annual_check_id, receipt
         FROM people_joins_runs
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await?;

    Ok(row.map(
        |(
            id,
            requested_by_member_id,
            started_at,
            finished_at,
            complete,
            background_check_id,
            training_on_hire_check_id,
            training_annual_check_id,
            Json(receipt),
        )| StoredRun {
            summary: RunSummary {
                id: id.to_string(),
                requested_by_member_id,
                started_at,
                finished_at,
                complete,
                background_check_id,
                training_on_hire_check_id,
                training_annual_check_id,
                outcomes: receipt.outcomes,
            },
            receipt,
        },
    ))
}

/// Reads the latest people-joins evaluation run for `workspace`, with the receipt of what it read.
pub async fn latest_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<StoredRun>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        i64,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        Json<Receipt>,
    )> = sqlx::query_as(
        "SELECT id, requested_by_member_id, started_at, finished_at, complete,
                background_check_id, training_on_hire_check_id, training_annual_check_id, receipt
         FROM people_joins_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;

    Ok(row.map(
        |(
            id,
            requested_by_member_id,
            started_at,
            finished_at,
            complete,
            background_check_id,
            training_on_hire_check_id,
            training_annual_check_id,
            Json(receipt),
        )| StoredRun {
            summary: RunSummary {
                id: id.to_string(),
                requested_by_member_id,
                started_at,
                finished_at,
                complete,
                background_check_id,
                training_on_hire_check_id,
                training_annual_check_id,
                outcomes: receipt.outcomes,
            },
            receipt,
        },
    ))
}

fn outcome_is_decided(outcome: Outcome) -> bool {
    matches!(outcome, Outcome::Passed | Outcome::Failed)
}

/// Returns the set of `people-joins` rule IDs whose latest run recorded a decided outcome
/// (`Passed` or `Failed`) AND whose stored receipt still evaluates to a decided outcome under
/// current resolved `settings`.
pub async fn latest_decided_rules(
    connection: &mut PgConnection,
    workspace: &str,
    settings: RunSettings<'_>,
) -> Result<BTreeSet<&'static str>, sqlx::Error> {
    let row: Option<Json<serde_json::Value>> = sqlx::query_scalar(
        "SELECT receipt
         FROM people_joins_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;

    let Some(Json(raw_receipt)) = row else {
        return Ok(BTreeSet::new());
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(BTreeSet::new());
    };
    if receipt.workspace_id != workspace {
        return Ok(BTreeSet::new());
    }
    if !outcome_is_decided(receipt.outcomes.background_check)
        && !outcome_is_decided(receipt.outcomes.training_on_hire)
        && !outcome_is_decided(receipt.outcomes.training_annual)
    {
        return Ok(BTreeSet::new());
    }

    let replayed = evaluate_run(
        workspace,
        &receipt.inputs,
        settings,
        receipt.started_at,
        receipt.finished_at,
    );

    let mut decided = BTreeSet::new();
    if outcome_is_decided(receipt.outcomes.background_check)
        && outcome_is_decided(replayed.outcomes.background_check)
    {
        decided.insert(BACKGROUND_CHECK_BEFORE_START.id);
    }
    if outcome_is_decided(receipt.outcomes.training_on_hire)
        && outcome_is_decided(replayed.outcomes.training_on_hire)
    {
        decided.insert(TRAINING_COMPLETED_ON_HIRE.id);
    }
    if outcome_is_decided(receipt.outcomes.training_annual)
        && outcome_is_decided(replayed.outcomes.training_annual)
    {
        decided.insert(TRAINING_COMPLETED_ANNUALLY.id);
    }
    Ok(decided)
}

/// Whether `workspace` has any active (non-disconnected, current-generation) HR people roster or
/// any people-joins screening/training import or evaluation run.
pub async fn has_workspace_activity(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM hr_rosters r
             LEFT JOIN connector_inventory ci
               ON ci.workspace_id = r.workspace_id
              AND ci.provider = r.provider
             WHERE r.workspace_id = $1
               AND ci.disconnected_at IS NULL
               AND r.connection_generation = COALESCE(ci.connection_generation, 0)
               AND NOT connector_source_gone(
                   r.workspace_id, r.provider, r.as_of, statement_timestamp()
               )
         ) OR EXISTS (
             SELECT 1 FROM people_joins_screening_imports WHERE workspace_id = $1
         ) OR EXISTS (
             SELECT 1 FROM people_joins_training_imports WHERE workspace_id = $1
         ) OR EXISTS (
             SELECT 1 FROM people_joins_runs WHERE workspace_id = $1
         ) OR EXISTS (
             SELECT 1 FROM people_sources WHERE workspace_id = $1 AND read_at IS NOT NULL
         )",
    )
    .bind(workspace)
    .fetch_one(connection)
    .await
}

/// Deterministic health state for `Provider::PeopleJoins`:
/// - returns the recorded `connector_health_events` state when present (`Verified` after clean runs),
/// - returns `Configured` when an active HR roster or people-joins import/run exists,
/// - returns `NotConfigured` on a fresh workspace with neither.
pub async fn health_state(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HealthState, sqlx::Error> {
    let recorded = health::current(connection, workspace, PROVIDER).await?;
    if recorded != HealthState::NotConfigured {
        return Ok(recorded);
    }
    if has_workspace_activity(connection, workspace).await? {
        Ok(HealthState::Configured)
    } else {
        Ok(HealthState::NotConfigured)
    }
}
