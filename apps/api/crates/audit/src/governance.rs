//! Governance records for ISO/IEC 27001:2022 clauses 9.2 (internal audits), 9.3 (management
//! reviews) and 10.2 (nonconformities and corrective actions).
//!
//! Every record is workspace-scoped, dated, attributed, append-only revisioned and selectable for
//! an audit engagement. Operators with program management read and write workspace records;
//! external reviewers read only records selected in their active open engagements, pinned at the
//! revision selected for the engagement.

use axum::{Extension, http::HeaderMap};
use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};

use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    audit_engagement::{MAX_SELECTIONS, team_open},
    capabilities::Capability,
    config::DueSoonWindow,
    control_register::TODAY_UTC,
    errors::{self, invalid, not_found},
    limits::EXTERNAL_CODE_MAX,
    route_guard::wrong_role_error,
    valid_id,
    validation::{positive_id, text},
};

pub mod cadence;
pub mod constants;
pub mod internal_audits;
pub mod management_reviews;
pub mod nonconformities;

#[cfg(test)]
mod tests;

/// Optional revision and engagement scope parameters on governance detail reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadRecordQuery {
    /// Optional revision number to read; defaults to the latest (or engagement-pinned) revision.
    pub revision: Option<i32>,
    /// Optional audit engagement ID to read the exact snapshot pinned to that engagement.
    pub engagement_id: Option<String>,
}

/// Optional pagination cursor and pinned scope parameters on governance revision list reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionQuery {
    pub before: Option<String>,
    pub revision: Option<i32>,
    pub engagement_id: Option<String>,
}

impl RevisionQuery {
    pub(crate) fn read_scope(&self) -> ReadRecordQuery {
        ReadRecordQuery {
            revision: self.revision,
            engagement_id: self.engagement_id.clone(),
        }
    }
}

impl ReadRecordQuery {
    pub(crate) fn validate(&self) -> Result<(Option<i32>, Option<&str>), AppError> {
        if self.revision.is_some_and(|rev| rev < 1) {
            return Err(invalid());
        }
        let engagement_id = match self.engagement_id.as_deref() {
            None => None,
            Some(id) if valid_id(id) => Some(id),
            Some(_) => return Err(invalid()),
        };
        Ok((self.revision, engagement_id))
    }
}

/// Engagement pin table metadata for one governance record type.
#[derive(Clone, Copy)]
pub(crate) struct PinTarget {
    pub(crate) table: &'static str,
    pub(crate) id_column: &'static str,
    pub(crate) rev_column: &'static str,
    pub(crate) read_event_kind: &'static str,
}

/// How the signed-in member may use governance registers.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Reader {
    Operator,
    /// Reads only records pinned in one of their active open audit engagements.
    Reviewer,
}

/// Scope governing which linked and source records are visible to a read.
#[derive(Clone, Copy)]
pub(crate) enum ReadScope<'a> {
    /// Operator with program management: reads every workspace record at its latest revision.
    Operator,
    /// External reviewer on standalone governance routes: sees only linked/source records
    /// selected in their active open engagements, at the maximum pinned revision.
    Reviewer(&'a Member),
    /// Snapshot for a single audit engagement (detail or handoff): sees only linked/source
    /// records selected in this engagement, at this engagement's pinned revision.
    Engagement(&'a str),
}

/// Authorizes the signed-in member inside a transaction using the route's declared guard.
/// Operators read and write; reviewers read only selected engagement snapshots.
pub(crate) async fn governance_member(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member, Reader), AppError> {
    let (tx, member) = access::guard(state, headers).await?;
    let reader = if member.reach(Capability::ProgramManagement).is_some() {
        Reader::Operator
    } else if member.is_reviewer() {
        Reader::Reviewer
    } else {
        return Err(wrong_role_error());
    };
    Ok((tx, member, reader))
}

/// Binds a write request to the signed-in member and carries an idempotency key.
#[derive(Clone, Debug)]
pub(crate) struct WriteBinding {
    pub(crate) workspace_id: String,
    pub(crate) member_id: String,
    pub(crate) request_id: String,
}

impl WriteBinding {
    pub(crate) fn bind(&self, member: &Member) -> Result<(), AppError> {
        bind_session(member, &self.workspace_id, &self.member_id)?;
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(crate) fn bind_session(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

pub(crate) fn request_digest<T: Serialize>(value: &T) -> [u8; 32] {
    let bytes = serde_json::to_vec(value).expect("governance request serializes");
    Sha256::digest(bytes).into()
}

pub(crate) fn valid_date(date: NaiveDate) -> bool {
    (1..=9999).contains(&date.year())
}

pub(crate) fn valid_opt_date(date: Option<NaiveDate>) -> bool {
    date.is_none_or(valid_date)
}

/// Parses, sorts and deduplicates a list of positive record IDs up to `max`.
pub(crate) fn normalize_id_list(ids: &[String], max: usize) -> Result<Vec<i64>, AppError> {
    let mut parsed = Vec::with_capacity(ids.len());
    for raw in ids {
        parsed.push(positive_id(raw)?);
    }
    parsed.sort_unstable();
    parsed.dedup();
    if parsed.len() > max {
        return Err(invalid());
    }
    Ok(parsed)
}

/// Trims, validates, sorts and deduplicates framework identifiers (e.g. `iso-iec-27001:2022`).
pub(crate) fn normalize_framework_codes(codes: &[String]) -> Result<Vec<String>, AppError> {
    let mut normalized = Vec::with_capacity(codes.len());
    for code in codes {
        let cleaned = text(code, EXTERNAL_CODE_MAX)?;
        normalized.push(cleaned);
    }
    normalized.sort();
    normalized.dedup();
    if normalized.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    Ok(normalized)
}

pub(crate) fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<i32> {
    window.map(|Extension(window)| i32::from(window.days()))
}

pub(crate) async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar::<_, NaiveDate>(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Refuses `date`, the day something was done, when that day is still to come: recorded early, it
/// would end the reminder and move the next due date before the work is done.
pub(crate) async fn require_done_by_today(
    connection: &mut PgConnection,
    date: NaiveDate,
    code: ErrorCode,
) -> Result<(), AppError> {
    if date > today_utc(connection).await? {
        return Err(errors::invalid_code(code));
    }
    Ok(())
}

/// SQL predicate: the engagement of row `source` (its `workspace_id` and `engagement_id`) is open
/// to its audit team and the member at `reviewer` is an active reviewer on that team.
pub(crate) fn reviewed_by(source: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagements engagement
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id)
            WHERE (engagement.workspace_id, engagement.id) = ({source}.workspace_id, {source}.engagement_id)
              AND {open}
              AND reviewer.member_id = {reviewer}
              AND reviewer.removed_at IS NULL
        )",
        open = team_open!(engagement),
    )
}

/// Records an operator governance write event in `access_events`.
pub(crate) async fn record_event(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    kind: &str,
    item_id: Option<i64>,
) -> Result<(), AppError> {
    let item = item_id.map(|id| id.to_string());
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(kind)
    .bind(item.as_deref())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

pub(crate) async fn pinned_revision_for_reviewer(
    connection: &mut PgConnection,
    member: &Member,
    target: PinTarget,
    record_id: i64,
) -> Result<Option<i32>, AppError> {
    sqlx::query_scalar::<_, Option<i32>>(sqlx::AssertSqlSafe(format!(
        "SELECT max(selected.{rev_col})
         FROM {table} selected
         WHERE selected.workspace_id = $1 AND selected.{id_col} = $2
           AND {reviewed}",
        rev_col = target.rev_column,
        table = target.table,
        id_col = target.id_column,
        reviewed = reviewed_by("selected", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(record_id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn pinned_revision_for_engagement(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    target: PinTarget,
    engagement_id: &str,
    record_id: i64,
) -> Result<Option<i32>, AppError> {
    if reader == Reader::Reviewer {
        sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(format!(
            "SELECT selected.{rev_col}
             FROM {table} selected
             WHERE selected.workspace_id = $1
               AND selected.engagement_id = $2
               AND selected.{id_col} = $3
               AND {reviewed}",
            rev_col = target.rev_column,
            table = target.table,
            id_col = target.id_column,
            reviewed = reviewed_by("selected", "$4"),
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(record_id)
        .bind(&member.member_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)
    } else {
        sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(format!(
            "SELECT selected.{rev_col}
             FROM {table} selected
             WHERE selected.workspace_id = $1
               AND selected.engagement_id = $2
               AND selected.{id_col} = $3",
            rev_col = target.rev_column,
            table = target.table,
            id_col = target.id_column,
        )))
        .bind(&member.workspace_id)
        .bind(engagement_id)
        .bind(record_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)
    }
}

/// Records a reviewer read against the active open engagement(s) selecting `record_id`.
/// When `engagement_id` is given, records against that engagement only.
/// Returns 404 when no open engagement grants access so no read goes unrecorded.
pub(crate) async fn record_reviewer_read(
    connection: &mut PgConnection,
    member: &Member,
    target: PinTarget,
    record_id: i64,
    engagement_id: Option<&str>,
) -> Result<(), AppError> {
    let recorded = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         SELECT selected.workspace_id, $3::text, $4::text, selected.engagement_id, selected.{id_col}::text
         FROM {table} selected
         WHERE (selected.workspace_id, selected.{id_col}) = ($1, $2)
           AND ($5::text IS NULL OR selected.engagement_id = $5)
           AND {reviewed}
         ORDER BY selected.engagement_id",
        id_col = target.id_column,
        table = target.table,
        reviewed = reviewed_by("selected", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(record_id)
    .bind(&member.member_id)
    .bind(target.read_event_kind)
    .bind(engagement_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    if recorded == 0 {
        return Err(not_found());
    }
    Ok(())
}

/// Resolves `(target_revision, max_revision, ReadScope)` for a program manager or reviewer
/// detail read, recording reviewer read events against the matching open engagement(s).
pub(crate) async fn resolve_detail_read<'a>(
    connection: &mut PgConnection,
    member: &'a Member,
    reader: Reader,
    target: PinTarget,
    record_id: i64,
    query: &'a ReadRecordQuery,
) -> Result<(Option<i32>, Option<i32>, ReadScope<'a>), AppError> {
    let (requested_rev, engagement_id) = query.validate()?;
    match reader {
        Reader::Operator => {
            if let Some(eid) = engagement_id {
                let Some(pinned_rev) = pinned_revision_for_engagement(
                    connection,
                    member,
                    Reader::Operator,
                    target,
                    eid,
                    record_id,
                )
                .await?
                else {
                    return Err(not_found());
                };
                if requested_rev.is_some_and(|rev| rev != pinned_rev) {
                    return Err(not_found());
                }
                Ok((
                    Some(pinned_rev),
                    Some(pinned_rev),
                    ReadScope::Engagement(eid),
                ))
            } else {
                Ok((requested_rev, requested_rev, ReadScope::Operator))
            }
        }
        Reader::Reviewer => {
            if let Some(eid) = engagement_id {
                let Some(pinned_rev) = pinned_revision_for_engagement(
                    connection,
                    member,
                    Reader::Reviewer,
                    target,
                    eid,
                    record_id,
                )
                .await?
                else {
                    return Err(not_found());
                };
                if requested_rev.is_some_and(|rev| rev != pinned_rev) {
                    return Err(not_found());
                }
                record_reviewer_read(connection, member, target, record_id, Some(eid)).await?;
                Ok((
                    Some(pinned_rev),
                    Some(pinned_rev),
                    ReadScope::Engagement(eid),
                ))
            } else {
                let Some(max_pinned) =
                    pinned_revision_for_reviewer(connection, member, target, record_id).await?
                else {
                    return Err(not_found());
                };
                let target_rev = match requested_rev {
                    Some(rev) if rev > max_pinned => return Err(not_found()),
                    Some(rev) => rev,
                    None => max_pinned,
                };
                record_reviewer_read(connection, member, target, record_id, None).await?;
                Ok((
                    Some(target_rev),
                    Some(target_rev),
                    ReadScope::Reviewer(member),
                ))
            }
        }
    }
}
