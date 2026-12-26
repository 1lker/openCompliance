//! Per-class evidence retention rule overview and updates.
//!
//! Retention periods start unset (`NULL`, no default periods). Updating a class's rule updates
//! `retention_due_at` across all existing non-tombstoned rows of that class in the same
//! transaction and emits `retention_rule_updated` in Activity.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Datelike, Utc};
use serde_json::json;
use sqlx::{FromRow, PgConnection};

use super::{
    activity::{
        EVENT_RETENTION_RULE_UPDATED, LifecycleEvent, TARGET_RETENTION_RULE, record_lifecycle_event,
    },
    engine::{AUDIT_FIGURE_CLASSES, audit_figure_blocker},
    types::{
        DeletionTrigger, EvidenceRetentionClass, MIN_RETENTION_DAYS, RetentionOverviewResponse,
        RetentionRuleResponse, RetentionRuleSummary, RetentionRunSummary,
        UpdateRetentionRuleRequest, bind_actor,
    },
};
use crate::{
    ApiError, AppError, AppState, access,
    config::DueSoonWindow,
    errors::{database_input, database_unavailable, invalid},
    limits::TEXT_MAX,
    people::{PersonRef, person_sql},
    validation::optional_text,
};

#[derive(FromRow)]
struct RuleRow {
    retention_days: Option<i32>,
    #[sqlx(json(nullable))]
    updated_by: Option<PersonRef>,
    updated_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct ClassStatsRow {
    record_count: i64,
    next_due_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
pub(crate) struct RunRow {
    pub id: String,
    #[sqlx(try_from = "String")]
    pub trigger: DeletionTrigger,
    #[sqlx(json)]
    pub actor: PersonRef,
    pub reason: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
    pub deleted_count: i32,
    pub held_count: i32,
    pub summary: serde_json::Value,
}

impl From<RunRow> for RetentionRunSummary {
    fn from(row: RunRow) -> Self {
        Self {
            id: row.id,
            trigger: row.trigger,
            actor: row.actor,
            reason: row.reason,
            started_at: row.started_at,
            completed_at: row.completed_at,
            deleted_count: row.deleted_count,
            held_count: row.held_count,
            summary: row.summary,
        }
    }
}

async fn class_stats(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
) -> Result<ClassStatsRow, sqlx::Error> {
    let sql = match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => {
            concat!(
                "SELECT count(*)::bigint AS record_count, min(retention_due_at) AS next_due_at
             FROM checks
             WHERE workspace_id = $1 AND ",
                check_has_evidence!()
            )
        }
        EvidenceRetentionClass::UploadedDocuments => {
            "SELECT count(*)::bigint AS record_count, min(retention_due_at) AS next_due_at
             FROM evidence_document_versions
             WHERE workspace_id = $1 AND tombstoned_at IS NULL"
        }
        EvidenceRetentionClass::PeopleRecords => {
            "SELECT (
                 (SELECT count(*) FROM workspace_member_profiles
                  WHERE workspace_id = $1 AND deactivated_at IS NOT NULL AND tombstoned_at IS NULL)
                 + (SELECT count(*) FROM google_admin_accounts WHERE workspace_id = $1)
                 + (SELECT count(*) FROM hr_rosters WHERE workspace_id = $1)
                 + (SELECT count(*) FROM azure_devops_identities WHERE workspace_id = $1)
                 + (SELECT count(*) FROM azure_devops_pr_authors WHERE workspace_id = $1)
                 + (SELECT count(*) FROM bitbucket_workspace_identities WHERE workspace_id = $1)
                 + (SELECT count(*) FROM gitlab_project_identities WHERE workspace_id = $1)
                 + (SELECT count(*) FROM gitlab_observed_mrs WHERE workspace_id = $1)
                 + (SELECT count(*) FROM gitlab_retrospective_approvals WHERE workspace_id = $1)
                 + (SELECT count(*) FROM training_completion_snapshots WHERE workspace_id = $1)
                 + (SELECT count(*) FROM people_joins_screening_imports WHERE workspace_id = $1)
                 + (SELECT count(*) FROM people_joins_training_imports WHERE workspace_id = $1)
                 + (SELECT count(*) FROM vendor_contacts WHERE workspace_id = $1)
                 + (SELECT count(*) FROM assets WHERE workspace_id = $1 AND kind = 'account')
                 + (SELECT count(*) FROM custom_list_records WHERE workspace_id = $1)
             )::bigint AS record_count,
             (SELECT min(due_at) FROM (
                 SELECT retention_due_at AS due_at FROM workspace_member_profiles
                 WHERE workspace_id = $1 AND deactivated_at IS NOT NULL AND tombstoned_at IS NULL
                   AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM google_admin_accounts
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM hr_rosters
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM azure_devops_identities
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM azure_devops_pr_authors
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM bitbucket_workspace_identities
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM gitlab_project_identities
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM gitlab_observed_mrs
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM gitlab_retrospective_approvals
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM training_completion_snapshots
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM people_joins_screening_imports
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM people_joins_training_imports
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM vendor_contacts
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM assets
                 WHERE workspace_id = $1 AND kind = 'account' AND retention_due_at IS NOT NULL
                 UNION ALL
                 SELECT retention_due_at AS due_at FROM custom_list_records
                 WHERE workspace_id = $1 AND retention_due_at IS NOT NULL
             ) combined) AS next_due_at"
        }
        EvidenceRetentionClass::ActivityLog => {
            "SELECT count(*)::bigint AS record_count, min(retention_due_at) AS next_due_at
             FROM access_events
             WHERE workspace_id = $1"
        }
    };
    sqlx::query_as(sql)
        .bind(workspace_id)
        .fetch_one(connection)
        .await
}

pub(crate) async fn read_rule_summary(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
) -> Result<RetentionRuleSummary, sqlx::Error> {
    let rule: Option<RuleRow> = sqlx::query_as(concat!(
        "SELECT r.retention_days, ",
        person_sql!("r.workspace_id", "r.updated_by_member_id"),
        " AS updated_by, r.updated_at
         FROM evidence_retention_rules r
         WHERE r.workspace_id = $1 AND r.evidence_class = $2"
    ))
    .bind(workspace_id)
    .bind(evidence_class)
    .fetch_optional(&mut *connection)
    .await?;
    let stats = class_stats(connection, workspace_id, evidence_class).await?;
    Ok(RetentionRuleSummary {
        evidence_class,
        retention_days: rule.as_ref().and_then(|r| r.retention_days),
        record_count: stats.record_count,
        next_due_at: stats.next_due_at,
        updated_by: rule.as_ref().and_then(|r| r.updated_by.clone()),
        updated_at: rule.and_then(|r| r.updated_at),
    })
}

fn map_probe_error(error: sqlx::Error) -> AppError {
    match &error {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("22008") => invalid(),
        sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. } => invalid(),
        _ => database_unavailable(error),
    }
}

async fn max_class_anchor(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let sql = match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => {
            concat!(
                "SELECT max(checked_at) FROM checks
             WHERE workspace_id = $1 AND ",
                check_has_evidence!()
            )
        }
        EvidenceRetentionClass::UploadedDocuments => {
            "SELECT max(uploaded_at) FROM evidence_document_versions
             WHERE workspace_id = $1 AND tombstoned_at IS NULL"
        }
        EvidenceRetentionClass::PeopleRecords => {
            "SELECT max(anchor) FROM (
                 SELECT max(deactivated_at) AS anchor FROM workspace_member_profiles
                 WHERE workspace_id = $1 AND deactivated_at IS NOT NULL AND tombstoned_at IS NULL
                 UNION ALL
                 SELECT max(read_at) AS anchor FROM google_admin_accounts
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(as_of) AS anchor FROM hr_rosters
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(last_seen_at) AS anchor FROM azure_devops_identities
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(updated_at) AS anchor FROM azure_devops_pr_authors
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(last_seen_at) AS anchor FROM bitbucket_workspace_identities
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(last_seen_at) AS anchor FROM gitlab_project_identities
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(updated_at) AS anchor FROM gitlab_observed_mrs
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(approved_at) AS anchor FROM gitlab_retrospective_approvals
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(as_of) AS anchor FROM training_completion_snapshots
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(imported_at) AS anchor FROM people_joins_screening_imports
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(imported_at) AS anchor FROM people_joins_training_imports
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(inactive_at) AS anchor FROM vendor_contacts
                 WHERE workspace_id = $1
                 UNION ALL
                 SELECT max(last_seen_at) AS anchor FROM assets
                 WHERE workspace_id = $1 AND kind = 'account'
                 UNION ALL
                 SELECT max(read_at) AS anchor FROM custom_list_records
                 WHERE workspace_id = $1
             ) anchors"
        }
        EvidenceRetentionClass::ActivityLog => {
            "SELECT max(occurred_at) FROM access_events WHERE workspace_id = $1"
        }
    };
    sqlx::query_scalar(sql)
        .bind(workspace_id)
        .fetch_one(connection)
        .await
}

async fn validate_retention_days_representable(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    days: i32,
) -> Result<(), AppError> {
    let probe_due: DateTime<Utc> =
        sqlx::query_scalar("SELECT statement_timestamp() + make_interval(days => $1)")
            .bind(days)
            .fetch_one(&mut *connection)
            .await
            .map_err(map_probe_error)?;
    if !(1..=9999).contains(&probe_due.year()) {
        return Err(invalid());
    }

    if let Some(max_anchor) = max_class_anchor(connection, workspace_id, evidence_class)
        .await
        .map_err(database_unavailable)?
    {
        let max_due: DateTime<Utc> =
            sqlx::query_scalar("SELECT $1::timestamptz + make_interval(days => $2)")
                .bind(max_anchor)
                .bind(days)
                .fetch_one(&mut *connection)
                .await
                .map_err(map_probe_error)?;
        if !(1..=9999).contains(&max_due.year()) {
            return Err(invalid());
        }
    }

    Ok(())
}

/// Bulk-recomputes `retention_due_at` across all guarded tables for `evidence_class`, locking rows
/// strictly in canonical ascending PK order (`COLLATE "C" ASC`, `FOR NO KEY UPDATE`) per the
/// lock order documented in `evidence_retention::engine`.
async fn bulk_update_retention_due_at(
    connection: &mut PgConnection,
    workspace_id: &str,
    evidence_class: EvidenceRetentionClass,
    retention_days: Option<i32>,
) -> Result<i64, sqlx::Error> {
    match evidence_class {
        EvidenceRetentionClass::ConnectorReceipts => {
            let checks = sqlx::query(concat!(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM checks
                     WHERE workspace_id = $1 AND ",
                check_has_evidence!(),
                "
                     ORDER BY id COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE checks c
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE c.checked_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE c.workspace_id = $1 AND c.id = locked.id"
            ))
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            Ok(checks as i64)
        }
        EvidenceRetentionClass::UploadedDocuments => {
            let result = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT document_id, version
                     FROM evidence_document_versions
                     WHERE workspace_id = $1 AND tombstoned_at IS NULL
                     ORDER BY document_id ASC, version ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE evidence_document_versions v
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE v.uploaded_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE v.workspace_id = $1
                   AND v.document_id = locked.document_id
                   AND v.version = locked.version",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(connection)
            .await?;
            Ok(result.rows_affected() as i64)
        }
        EvidenceRetentionClass::PeopleRecords => {
            let profiles = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT member_id
                     FROM workspace_member_profiles
                     WHERE workspace_id = $1
                       AND deactivated_at IS NOT NULL
                       AND tombstoned_at IS NULL
                     ORDER BY member_id COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE workspace_member_profiles p
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE p.deactivated_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE p.workspace_id = $1 AND p.member_id = locked.member_id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let google = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT user_id
                     FROM google_admin_accounts
                     WHERE workspace_id = $1
                     ORDER BY user_id COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE google_admin_accounts g
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE g.read_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE g.workspace_id = $1 AND g.user_id = locked.user_id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let hr = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT provider
                     FROM hr_rosters
                     WHERE workspace_id = $1
                     ORDER BY provider COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE hr_rosters h
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE h.as_of + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE h.workspace_id = $1 AND h.provider = locked.provider",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let ado_identities = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT identity_key
                     FROM azure_devops_identities
                     WHERE workspace_id = $1
                     ORDER BY identity_key COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE azure_devops_identities t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.last_seen_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.identity_key = locked.identity_key",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let ado_authors = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT repository_id, pull_request_id
                     FROM azure_devops_pr_authors
                     WHERE workspace_id = $1
                     ORDER BY repository_id COLLATE \"C\" ASC, pull_request_id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE azure_devops_pr_authors t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.updated_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1
                   AND t.repository_id = locked.repository_id
                   AND t.pull_request_id = locked.pull_request_id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let bb_identities = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT user_uuid
                     FROM bitbucket_workspace_identities
                     WHERE workspace_id = $1
                     ORDER BY user_uuid COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE bitbucket_workspace_identities t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.last_seen_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.user_uuid = locked.user_uuid",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let gl_identities = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT project_id, username_lower
                     FROM gitlab_project_identities
                     WHERE workspace_id = $1
                     ORDER BY project_id ASC, username_lower COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE gitlab_project_identities t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.last_seen_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1
                   AND t.project_id = locked.project_id
                   AND t.username_lower = locked.username_lower",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let gl_mrs = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT project_id, merge_request_iid
                     FROM gitlab_observed_mrs
                     WHERE workspace_id = $1
                     ORDER BY project_id ASC, merge_request_iid ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE gitlab_observed_mrs t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.updated_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1
                   AND t.project_id = locked.project_id
                   AND t.merge_request_iid = locked.merge_request_iid",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let gl_approvals = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT project_id, merge_request_iid
                     FROM gitlab_retrospective_approvals
                     WHERE workspace_id = $1
                     ORDER BY project_id ASC, merge_request_iid ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE gitlab_retrospective_approvals t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.approved_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1
                   AND t.project_id = locked.project_id
                   AND t.merge_request_iid = locked.merge_request_iid",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let training_snapshots = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT provider
                     FROM training_completion_snapshots
                     WHERE workspace_id = $1
                     ORDER BY provider COLLATE \"C\" ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE training_completion_snapshots t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.as_of + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.provider = locked.provider",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let pj_screening = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM people_joins_screening_imports
                     WHERE workspace_id = $1
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE people_joins_screening_imports t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.imported_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.id = locked.id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let pj_training = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM people_joins_training_imports
                     WHERE workspace_id = $1
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE people_joins_training_imports t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.imported_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.id = locked.id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let contacts = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM vendor_contacts
                     WHERE workspace_id = $1 AND inactive_at IS NOT NULL
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE vendor_contacts t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.inactive_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.id = locked.id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let account_assets = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM assets
                     WHERE workspace_id = $1 AND kind = 'account'
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE assets t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.last_seen_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.id = locked.id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            let own_records = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM custom_list_records
                     WHERE workspace_id = $1
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE custom_list_records t
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE t.read_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE t.workspace_id = $1 AND t.id = locked.id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(&mut *connection)
            .await?
            .rows_affected();

            Ok((profiles
                + google
                + hr
                + ado_identities
                + ado_authors
                + bb_identities
                + gl_identities
                + gl_mrs
                + gl_approvals
                + training_snapshots
                + pj_screening
                + pj_training
                + contacts
                + account_assets
                + own_records) as i64)
        }
        EvidenceRetentionClass::ActivityLog => {
            let result = sqlx::query(
                "WITH locked AS MATERIALIZED (
                     SELECT id
                     FROM access_events
                     WHERE workspace_id = $1
                     ORDER BY id ASC
                     FOR NO KEY UPDATE
                 )
                 UPDATE access_events a
                 SET retention_due_at = CASE
                     WHEN $2::integer IS NULL THEN NULL
                     ELSE a.occurred_at + make_interval(days => $2)
                 END
                 FROM locked
                 WHERE a.workspace_id = $1 AND a.id = locked.id",
            )
            .bind(workspace_id)
            .bind(retention_days)
            .execute(connection)
            .await?;
            Ok(result.rows_affected() as i64)
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/retention/overview",
    operation_id = "getRetentionOverview",
    responses(
        (status = 200, description = "Per-class evidence retention rules, hold/tombstone totals, and latest run", body = RetentionOverviewResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot read evidence retention settings", body = ApiError),
        (status = 500, description = "Retention overview could not be read", body = ApiError)
    )
)]
pub async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<Json<RetentionOverviewResponse>, AppError> {
    let paused = open_compliance_core::installation_identity::is_paused(&state.pool)
        .await
        .map_err(database_unavailable)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;

    let mut rules = Vec::with_capacity(EvidenceRetentionClass::ALL.len());
    for class in EvidenceRetentionClass::ALL {
        rules.push(
            read_rule_summary(&mut tx, &member.workspace_id, class)
                .await
                .map_err(database_unavailable)?,
        );
    }

    let active_hold_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM evidence_legal_holds
         WHERE workspace_id = $1 AND released_at IS NULL",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let tombstone_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM evidence_retention_tombstones
         WHERE workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let last_run: Option<RunRow> = sqlx::query_as(concat!(
        "SELECT r.id::text AS id, r.trigger, ",
        person_sql!("r.workspace_id", "r.actor_member_id"),
        " AS actor, r.reason, r.started_at, r.completed_at,
                r.deleted_count, r.held_count, r.summary
         FROM evidence_retention_runs r
         WHERE r.workspace_id = $1
         ORDER BY r.id DESC
         LIMIT 1"
    ))
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let notices = super::kept_records::notices(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    let cookie_consents = super::kept_records::cookie_consents(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    let audit_figure_not_stored = !paused
        && rules.iter().any(|rule| {
            AUDIT_FIGURE_CLASSES.contains(&rule.evidence_class) && rule.retention_days.is_some()
        })
        && audit_figure_blocker(
            &mut tx,
            &member.workspace_id,
            window.map(|Extension(window)| window),
        )
        .await?
        .is_some();
    tx.commit().await.map_err(database_unavailable)?;

    let can_configure_retention = member.has_privacy();
    let can_manage_legal_holds = member.has_legal_hold();
    Ok(Json(RetentionOverviewResponse {
        access: member,
        can_configure_retention,
        can_manage_legal_holds,
        rules,
        notices,
        cookie_consents,
        active_hold_count,
        tombstone_count,
        last_run: last_run.map(Into::into),
        audit_figure_not_stored,
    }))
}

#[utoipa::path(
    put,
    path = "/api/retention/rules/{evidence_class}",
    operation_id = "updateRetentionRule",
    params(
        ("evidence_class" = EvidenceRetentionClass, Path, description = "Evidence retention class to configure")
    ),
    request_body = UpdateRetentionRuleRequest,
    responses(
        (status = 200, description = "Retention rule updated and scheduled dates recalculated on existing records", body = RetentionRuleResponse),
        (status = 400, description = "Invalid evidence class, retention days, or reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability is required, and the member must also read every record of the evidence class (connector receipts need an operator, uploaded documents need program management and contribution reaching own controls or the workspace, and people records and the Activity log need workspace administration)", body = ApiError),
        (status = 404, description = "Workspace does not match session", body = ApiError),
        (status = 500, description = "Retention rule could not be saved", body = ApiError)
    )
)]
pub async fn update_rule(
    State(state): State<AppState>,
    Path(evidence_class): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateRetentionRuleRequest>, JsonRejection>,
) -> Result<Json<RetentionRuleResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let evidence_class = EvidenceRetentionClass::parse(&evidence_class).ok_or_else(invalid)?;
    super::require_class_read_access(&member, evidence_class)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if let Some(days) = input.retention_days
        && days < MIN_RETENTION_DAYS
    {
        return Err(invalid());
    }
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;

    // Acquire L2(X, class) before L3(X, class) so rule updates follow the same global L2 -> L3
    // lock hierarchy as retention runs and DSR erasure.
    super::engine::lock_lifecycle_exclusive(&mut tx, &member.workspace_id, &[evidence_class])
        .await
        .map_err(database_unavailable)?;

    sqlx::query(
        "SELECT pg_advisory_xact_lock(
             hashtextextended('evidence-retention-rule:' || $1 || ':' || $2, 0)
         )",
    )
    .bind(&member.workspace_id)
    .bind(evidence_class.as_str())
    .execute(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if let Some(days) = input.retention_days {
        validate_retention_days_representable(&mut tx, &member.workspace_id, evidence_class, days)
            .await?;
    }

    sqlx::query(
        "INSERT INTO evidence_retention_rules
             (workspace_id, evidence_class, retention_days, updated_by_member_id, updated_at)
         VALUES ($1, $2, $3, $4, statement_timestamp())
         ON CONFLICT (workspace_id, evidence_class) DO UPDATE SET
             retention_days = EXCLUDED.retention_days,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(evidence_class)
    .bind(input.retention_days)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;

    let updated_record_count = bulk_update_retention_due_at(
        &mut tx,
        &member.workspace_id,
        evidence_class,
        input.retention_days,
    )
    .await
    .map_err(database_input)?;

    record_lifecycle_event(
        &mut tx,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_RETENTION_RULE_UPDATED,
            evidence_class: Some(evidence_class),
            target_kind: Some(TARGET_RETENTION_RULE),
            target_ref: Some(evidence_class.as_str()),
            reason: reason.as_deref(),
            audit_engagement_id: None,
            metadata: json!({
                "retentionDays": input.retention_days,
                "updatedRecordCount": updated_record_count,
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    let rule = read_rule_summary(&mut tx, &member.workspace_id, evidence_class)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(RetentionRuleResponse {
        access: member,
        rule,
        updated_record_count,
    }))
}
