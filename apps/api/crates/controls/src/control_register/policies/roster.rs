//! Point-in-time policy acknowledgement rosters and deterministic CSV/JSON exports
//! (IAN-63, IAN-110).
//!
//! No volatile server generation timestamp is written into hashed or exported roster bytes,
//! so identical roster state produces byte-identical CSV, JSON, and `rosterDigest`.

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, header},
};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{
    acknowledgements::revision_digest, revision_number,
    timeline::load_published_revision_lifecycle, validate_calendar_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{invalid, not_found, positive_id},
    errors,
};

const LEFT_WORKSPACE_REASON: &str = "Person left the workspace";

/// Per-person acknowledgement status within a distribution round or point-in-time roster.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PolicyRecipientState {
    Pending,
    Acknowledged,
    Overdue,
    Excluded,
    NotRequired,
}

impl PolicyRecipientState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Acknowledged => "acknowledged",
            Self::Overdue => "overdue",
            Self::Excluded => "excluded",
            Self::NotRequired => "not_required",
        }
    }
}

/// How a person entered a policy distribution round.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PolicyRosterSourceKind {
    Group,
    Direct,
}

impl PolicyRosterSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Group => "group",
            Self::Direct => "direct",
        }
    }
}

/// Export file format for policy distribution rounds and dated acknowledgement rosters.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExportFormat {
    Csv,
    Json,
}

/// Summary counts for a round or dated acknowledgement roster.
///
/// `required_total == acknowledged + pending + overdue`, and
/// `total == required_total + excluded + not_required`.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PolicyRosterCounts)]
pub struct RosterCounts {
    pub total: i64,
    pub required_total: i64,
    pub acknowledged: i64,
    pub pending: i64,
    pub overdue: i64,
    pub excluded: i64,
    pub not_required: i64,
}

/// One person's status in a point-in-time or exported acknowledgement roster.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PolicyRosterRow)]
pub struct RosterRow {
    pub person_id: String,
    #[schema(required = true)]
    pub member_id: Option<String>,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    pub source_kind: PolicyRosterSourceKind,
    #[schema(required = true)]
    pub source_group_name: Option<String>,
    pub added_at: DateTime<Utc>,
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    pub state: PolicyRecipientState,
    #[schema(required = true)]
    pub acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub revision_digest: Option<String>,
    #[schema(required = true)]
    pub reason: Option<String>,
}

/// Complete deterministic snapshot of an acknowledgement roster for one published policy version.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PolicyRosterSnapshot)]
pub struct RosterSnapshot {
    pub policy_id: String,
    pub policy_title: String,
    pub revision: i32,
    pub revision_digest: String,
    pub effective_from: NaiveDate,
    #[schema(required = true)]
    pub superseded_on: Option<NaiveDate>,
    pub as_of_on: NaiveDate,
    #[schema(required = true)]
    pub round_id: Option<String>,
    #[schema(required = true)]
    pub round_number: Option<i32>,
    pub roster_digest: String,
    pub counts: RosterCounts,
    pub rows: Vec<RosterRow>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PolicyRosterQuery {
    /// UTC calendar date (`YYYY-MM-DD`); defaults to today UTC. Refused if earlier than `effectiveFrom`.
    pub as_of: Option<NaiveDate>,
    /// Optional explicit distribution round ID belonging to this policy revision.
    pub round_id: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PolicyRosterExportQuery {
    /// UTC calendar date (`YYYY-MM-DD`); defaults to today UTC. Refused if earlier than `effectiveFrom`.
    pub as_of: Option<NaiveDate>,
    /// Optional explicit distribution round ID belonging to this policy revision.
    pub round_id: Option<String>,
    /// Output format (`csv` or `json`).
    #[param(inline)]
    pub format: PolicyExportFormat,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRosterResponse {
    pub access: Member,
    pub policy_id: String,
    pub policy_title: String,
    pub revision: i32,
    pub revision_digest: String,
    pub effective_from: NaiveDate,
    #[schema(required = true)]
    pub superseded_on: Option<NaiveDate>,
    pub as_of_on: NaiveDate,
    #[schema(required = true)]
    pub round_id: Option<String>,
    #[schema(required = true)]
    pub round_number: Option<i32>,
    pub roster_digest: String,
    pub counts: RosterCounts,
    pub rows: Vec<RosterRow>,
}

impl PolicyRosterResponse {
    fn from_snapshot(access: Member, snapshot: RosterSnapshot) -> Self {
        Self {
            access,
            policy_id: snapshot.policy_id,
            policy_title: snapshot.policy_title,
            revision: snapshot.revision,
            revision_digest: snapshot.revision_digest,
            effective_from: snapshot.effective_from,
            superseded_on: snapshot.superseded_on,
            as_of_on: snapshot.as_of_on,
            round_id: snapshot.round_id,
            round_number: snapshot.round_number,
            roster_digest: snapshot.roster_digest,
            counts: snapshot.counts,
            rows: snapshot.rows,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RosterDigestPayload<'a> {
    policy_id: &'a str,
    policy_title: &'a str,
    revision: i32,
    revision_digest: &'a str,
    effective_from: NaiveDate,
    superseded_on: Option<NaiveDate>,
    as_of_on: NaiveDate,
    round_id: Option<&'a str>,
    round_number: Option<i32>,
    counts: RosterCounts,
    rows: &'a [RosterRow],
}

/// Resolved distribution round governing a policy revision at a point-in-time cutoff.
#[derive(FromRow)]
pub struct GoverningRound {
    pub id: i64,
    pub revision: i32,
    pub round_number: i32,
    pub revision_digest: String,
    pub issued_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct LiveRoundHeaderRow {
    id: i64,
    revision: i32,
    round_number: i32,
    revision_digest: String,
    effective_day: NaiveDate,
}

#[derive(FromRow)]
struct RoundRecipientRecord {
    person_id: i64,
    member_id: Option<String>,
    person_display_name: String,
    person_email: Option<String>,
    source_kind: PolicyRosterSourceKind,
    source_group_name: Option<String>,
    added_at: DateTime<Utc>,
    due_on: NaiveDate,
    acknowledged_at: Option<DateTime<Utc>>,
    acknowledged_revision_digest: Option<String>,
    closed_state: Option<String>,
    closed_reason: Option<String>,
    closed_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct ExclusionIntervalRow {
    person_id: i64,
    reason: String,
}

#[derive(FromRow)]
struct DepartureIntervalRow {
    person_id: i64,
    reason: String,
}

#[derive(FromRow)]
struct LegacyAssignmentRow {
    recipient_member_id: String,
    revision_digest: String,
    assigned_at: DateTime<Utc>,
    acknowledged_at: Option<DateTime<Utc>>,
    person_id: Option<i64>,
    display_name: String,
    email: Option<String>,
    person_left_on: Option<NaiveDate>,
    deactivated_at: Option<DateTime<Utc>>,
}

/// Tallies [`RosterCounts`] from evaluated roster rows.
pub fn counts_from_rows(rows: &[RosterRow]) -> RosterCounts {
    let mut counts = RosterCounts::default();
    for row in rows {
        match row.state {
            PolicyRecipientState::Acknowledged => counts.acknowledged += 1,
            PolicyRecipientState::Pending => counts.pending += 1,
            PolicyRecipientState::Overdue => counts.overdue += 1,
            PolicyRecipientState::Excluded => counts.excluded += 1,
            PolicyRecipientState::NotRequired => counts.not_required += 1,
        }
    }
    counts.required_total = counts.acknowledged + counts.pending + counts.overdue;
    counts.total = counts.required_total + counts.excluded + counts.not_required;
    counts
}

/// Canonically sorts roster rows by `(display_name ASC, email ASC, person_id ASC)`.
pub fn sort_rows_canonically(rows: &mut [RosterRow]) {
    rows.sort_by(|a, b| {
        (
            a.display_name.as_str(),
            a.email.as_deref().unwrap_or(""),
            a.person_id.as_str(),
        )
            .cmp(&(
                b.display_name.as_str(),
                b.email.as_deref().unwrap_or(""),
                b.person_id.as_str(),
            ))
    });
}

/// Computes the deterministic SHA-256 `rosterDigest` for a canonical roster snapshot.
#[allow(clippy::too_many_arguments)]
pub fn compute_roster_digest(
    policy_id: &str,
    policy_title: &str,
    revision: i32,
    revision_digest: &str,
    effective_from: NaiveDate,
    superseded_on: Option<NaiveDate>,
    as_of_on: NaiveDate,
    round_id: Option<&str>,
    round_number: Option<i32>,
    counts: RosterCounts,
    rows: &[RosterRow],
) -> Result<String, AppError> {
    let payload = RosterDigestPayload {
        policy_id,
        policy_title,
        revision,
        revision_digest,
        effective_from,
        superseded_on,
        as_of_on,
        round_id,
        round_number,
        counts,
        rows,
    };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    let mut hasher = Sha256::new();
    hasher.update(b"oc-policy-roster-v1\0");
    hasher.update(bytes);
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

/// Neutralizes spreadsheet formula injection on untrusted free-text CSV cells by prefixing a
/// leading `'`.
pub fn csv_safe_cell(value: &str) -> String {
    if matches!(value.chars().next(), Some('\t' | '\r' | '\n'))
        || matches!(
            value.trim_start().chars().next(),
            Some('=' | '+' | '-' | '@')
        )
    {
        format!("'{value}")
    } else {
        value.to_owned()
    }
}

/// Renders a deterministic UTF-8 CSV (CRLF line endings, fixed header order) via the workspace
/// `csv` crate, neutralizing spreadsheet formula prefixes on free-text fields.
pub fn render_csv(snapshot: &RosterSnapshot) -> Result<Vec<u8>, AppError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(Vec::new());
    writer
        .write_record([
            "policy_id",
            "policy_title",
            "revision",
            "revision_digest",
            "round_number",
            "as_of_on",
            "roster_digest",
            "person_id",
            "member_id",
            "person_name",
            "person_email",
            "source_kind",
            "source_group_name",
            "added_at",
            "due_on",
            "state",
            "acknowledged_at",
            "acknowledged_revision_digest",
            "reason",
        ])
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;

    let safe_title = csv_safe_cell(&snapshot.policy_title);
    let rev_str = snapshot.revision.to_string();
    let round_str = snapshot
        .round_number
        .map(|n| n.to_string())
        .unwrap_or_default();
    let as_of_str = snapshot.as_of_on.format("%Y-%m-%d").to_string();

    for row in &snapshot.rows {
        let added_at = row.added_at.to_rfc3339();
        let due_on = row
            .due_on
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let ack_at = row
            .acknowledged_at
            .map(|ts| ts.to_rfc3339())
            .unwrap_or_default();
        writer
            .write_record([
                snapshot.policy_id.as_str(),
                safe_title.as_str(),
                rev_str.as_str(),
                snapshot.revision_digest.as_str(),
                round_str.as_str(),
                as_of_str.as_str(),
                snapshot.roster_digest.as_str(),
                row.person_id.as_str(),
                csv_safe_cell(row.member_id.as_deref().unwrap_or("")).as_str(),
                csv_safe_cell(&row.display_name).as_str(),
                csv_safe_cell(row.email.as_deref().unwrap_or("")).as_str(),
                row.source_kind.as_str(),
                csv_safe_cell(row.source_group_name.as_deref().unwrap_or("")).as_str(),
                added_at.as_str(),
                due_on.as_str(),
                row.state.as_str(),
                ack_at.as_str(),
                row.revision_digest.as_deref().unwrap_or(""),
                csv_safe_cell(row.reason.as_deref().unwrap_or("")).as_str(),
            ])
            .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    }

    writer
        .into_inner()
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))
}

/// Builds the canonical filename stem (without extension) for HTTP roster exports, appending
/// `-round-{n}` whenever the roster is governed by a distribution round.
pub fn roster_export_filename_stem(snapshot: &RosterSnapshot) -> String {
    match snapshot.round_number {
        Some(round_number) => format!(
            "policy-{}-r{}-roster-{}-round-{round_number}",
            snapshot.policy_id,
            snapshot.revision,
            snapshot.as_of_on.format("%Y-%m-%d")
        ),
        None => format!(
            "policy-{}-r{}-roster-{}",
            snapshot.policy_id,
            snapshot.revision,
            snapshot.as_of_on.format("%Y-%m-%d")
        ),
    }
}

/// Renders a deterministic pretty-printed UTF-8 JSON export for a roster snapshot.
pub fn render_json(snapshot: &RosterSnapshot) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec_pretty(snapshot)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))
}

/// Resolves the distribution round governing `(policy_id, revision)` as of `cutoff`.
///
/// A round governs `revision` if it was issued directly on `revision`, or if it was issued on an
/// earlier revision that remained open when `revision` took effect and every published revision
/// between `round.revision` and `revision` (inclusive) is a `minor` revision.
pub async fn resolve_governing_round_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    revision: i32,
    effective_from: NaiveDate,
    cutoff: DateTime<Utc>,
    explicit_round_id: Option<i64>,
) -> Result<Option<GoverningRound>, AppError> {
    const GOVERNING_PREDICATE: &str = "(
        rd.revision = $3
        OR (
            rd.revision < $3
            AND (rd.closed_at IS NULL OR (rd.closed_at AT TIME ZONE 'UTC')::date >= $4)
            AND NOT EXISTS (
                SELECT 1
                FROM program_policy_publications mp
                JOIN program_policy_revisions md
                  ON (md.workspace_id, md.policy_id, md.revision)
                     = (mp.workspace_id, mp.policy_id, mp.revision)
                WHERE mp.workspace_id = rd.workspace_id
                  AND mp.policy_id = rd.policy_id
                  AND mp.revision > rd.revision
                  AND mp.revision <= $3
                  AND md.change_class IS DISTINCT FROM 'minor'
            )
        )
    )";

    if let Some(round_id) = explicit_round_id {
        let found = sqlx::query_as::<_, GoverningRound>(&format!(
            "SELECT rd.id, rd.revision, rd.round_number, rd.revision_digest, rd.issued_at,
                    rd.closed_at
             FROM policy_distribution_rounds rd
             WHERE rd.workspace_id = $1
               AND rd.policy_id = $2
               AND rd.id = $5
               AND {GOVERNING_PREDICATE}"
        ))
        .bind(workspace_id)
        .bind(policy_id)
        .bind(revision)
        .bind(effective_from)
        .bind(round_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
        if found.issued_at >= cutoff {
            return Err(invalid());
        }
        Ok(Some(found))
    } else {
        sqlx::query_as::<_, GoverningRound>(&format!(
            "SELECT rd.id, rd.revision, rd.round_number, rd.revision_digest, rd.issued_at,
                    rd.closed_at
             FROM policy_distribution_rounds rd
             WHERE rd.workspace_id = $1
               AND rd.policy_id = $2
               AND rd.issued_at < $5
               AND {GOVERNING_PREDICATE}
             ORDER BY rd.round_number DESC
             LIMIT 1"
        ))
        .bind(workspace_id)
        .bind(policy_id)
        .bind(revision)
        .bind(effective_from)
        .bind(cutoff)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)
    }
}

async fn load_exclusions_at_cutoff_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    person_ids: &[i64],
    cutoff: DateTime<Utc>,
) -> Result<HashMap<i64, String>, AppError> {
    let mut exclusions = HashMap::new();
    if person_ids.is_empty() {
        return Ok(exclusions);
    }
    let excl_rows = sqlx::query_as::<_, ExclusionIntervalRow>(
        "SELECT person_id, reason
         FROM policy_directory_exclusions
         WHERE workspace_id = $1
           AND person_id = ANY($2::bigint[])
           AND (policy_id IS NULL OR policy_id = $3)
           AND excluded_at < $4
           AND (ended_at IS NULL OR ended_at >= $4)
         ORDER BY (policy_id IS NULL) ASC, excluded_at DESC, id DESC",
    )
    .bind(workspace_id)
    .bind(person_ids)
    .bind(policy_id)
    .bind(cutoff)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for excl in excl_rows {
        exclusions.entry(excl.person_id).or_insert(excl.reason);
    }
    Ok(exclusions)
}

async fn load_departures_at_cutoff_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_ids: &[i64],
    cutoff: DateTime<Utc>,
    left_on_through: Option<NaiveDate>,
) -> Result<HashMap<i64, String>, AppError> {
    let mut departures = HashMap::new();
    if person_ids.is_empty() {
        return Ok(departures);
    }
    let dep_rows = sqlx::query_as::<_, DepartureIntervalRow>(
        "SELECT person_id, reason
         FROM policy_directory_person_departures
         WHERE workspace_id = $1
           AND person_id = ANY($2::bigint[])
           AND (
               left_at < $3
               OR ($4::date IS NOT NULL AND left_on <= $4)
           )
           AND (rejoined_at IS NULL OR rejoined_at >= $3)
         ORDER BY left_on DESC, left_at DESC, id DESC",
    )
    .bind(workspace_id)
    .bind(person_ids)
    .bind(cutoff)
    .bind(left_on_through)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for dep in dep_rows {
        departures.entry(dep.person_id).or_insert(dep.reason);
    }
    Ok(departures)
}

/// Computes the exact acknowledgement roster for `(policy_id, revision)` as of end-of-day UTC on
/// `as_of_on` (cutoff = next-day `00:00:00Z`).
///
/// - Refuses unpublished/draft and zero-day superseded revisions with
///   `409 policy_revision_not_in_force`, and missing / cross-workspace policies with
///   `404 not_found`.
/// - Refuses `as_of_on < effective_from` with `400 invalid_request`.
/// - Excludes joiners added on or after the evaluation cutoff, renders acknowledgements recorded
///   on or after the cutoff as not yet acknowledged (`pending`/`overdue`), caps closed-round
///   evaluation (`added_at`, acknowledgements, exclusions, departures, reopenings, and overdue)
///   at `rd.closed_at` when `rd.closed_at < cutoff` — evaluating closed-round departures strictly
///   by `left_at < rd.closed_at` so post-closure backdated `left_on` entries never rewrite closed
///   rounds — restores pre-reopen due dates and closure metadata from
///   `policy_distribution_recipient_reopenings`, derives historical exclusions from
///   `policy_directory_exclusions` and historical departures from
///   `policy_directory_person_departures`, and includes legacy `round_id IS NULL` assignments only
///   when no distribution round governs `(policy_id, revision)` as of `as_of_on` (`round.is_none()`).
pub async fn snapshot_as_of(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    revision: i32,
    as_of_on: NaiveDate,
    round_id: Option<i64>,
) -> Result<RosterSnapshot, AppError> {
    let as_of_on = validate_calendar_date(as_of_on)?;
    let lifecycle =
        load_published_revision_lifecycle(connection, workspace_id, policy_id, revision, true)
            .await?;
    let title = lifecycle.title;
    let content = lifecycle.content;
    let effective_from = lifecycle.effective_from;
    let superseded_on = lifecycle.superseded_on;
    if as_of_on < effective_from {
        return Err(invalid());
    }
    let next_day = as_of_on.succ_opt().ok_or_else(invalid)?;
    let cutoff = Utc.from_utc_datetime(&next_day.and_hms_opt(0, 0, 0).ok_or_else(invalid)?);
    let rev_digest = revision_digest(workspace_id, policy_id, revision, &title, &content)?;

    let round = resolve_governing_round_in_tx(
        connection,
        workspace_id,
        policy_id,
        revision,
        effective_from,
        cutoff,
        round_id,
    )
    .await?;

    let mut rows = Vec::new();

    if let Some(ref rd) = round {
        let (eval_cutoff, eval_as_of_on, departure_left_on_through) = match rd.closed_at {
            Some(closed_at) if closed_at < cutoff => {
                (closed_at, as_of_on.min(closed_at.date_naive()), None)
            }
            _ => (cutoff, as_of_on, Some(as_of_on)),
        };
        let recipients = sqlx::query_as::<_, RoundRecipientRecord>(
            "SELECT r.person_id, r.member_id, r.person_display_name, r.person_email,
                    r.source_kind, r.source_group_name, r.added_at,
                    COALESCE(reopen.prior_due_on, r.due_on) AS due_on,
                    r.acknowledged_at, r.acknowledged_revision_digest,
                    COALESCE(reopen.prior_closed_state, r.closed_state) AS closed_state,
                    COALESCE(reopen.prior_closed_reason, r.closed_reason) AS closed_reason,
                    COALESCE(reopen.prior_closed_at, r.closed_at) AS closed_at
             FROM policy_distribution_recipients r
             LEFT JOIN LATERAL (
                 SELECT ro.prior_due_on, ro.prior_closed_state,
                        ro.prior_closed_reason, ro.prior_closed_at
                 FROM policy_distribution_recipient_reopenings ro
                 WHERE (ro.workspace_id, ro.recipient_id) = (r.workspace_id, r.id)
                   AND ro.reopened_at >= $3
                 ORDER BY ro.reopened_at ASC, ro.id ASC
                 LIMIT 1
             ) reopen ON TRUE
             WHERE r.workspace_id = $1 AND r.round_id = $2 AND r.added_at < $3",
        )
        .bind(workspace_id)
        .bind(rd.id)
        .bind(eval_cutoff)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        let person_ids: Vec<i64> = recipients.iter().map(|r| r.person_id).collect();
        let exclusions = load_exclusions_at_cutoff_in_tx(
            connection,
            workspace_id,
            policy_id,
            &person_ids,
            eval_cutoff,
        )
        .await?;
        let departures = load_departures_at_cutoff_in_tx(
            connection,
            workspace_id,
            &person_ids,
            eval_cutoff,
            departure_left_on_through,
        )
        .await?;

        for r in recipients {
            let (state, acknowledged_at, ack_digest, reason) =
                if let Some(ack_at) = r.acknowledged_at.filter(|ts| *ts < eval_cutoff) {
                    (
                        PolicyRecipientState::Acknowledged,
                        Some(ack_at),
                        r.acknowledged_revision_digest
                            .or_else(|| Some(rd.revision_digest.clone())),
                        None,
                    )
                } else if let Some(excl_reason) = exclusions.get(&r.person_id) {
                    (
                        PolicyRecipientState::Excluded,
                        None,
                        None,
                        Some(excl_reason.clone()),
                    )
                } else if r.closed_state.as_deref() == Some("not_required")
                    && r.closed_at.is_some_and(|ts| ts < eval_cutoff)
                {
                    (
                        PolicyRecipientState::NotRequired,
                        None,
                        None,
                        r.closed_reason,
                    )
                } else if let Some(dep_reason) = departures.get(&r.person_id) {
                    (
                        PolicyRecipientState::NotRequired,
                        None,
                        None,
                        Some(dep_reason.clone()),
                    )
                } else if eval_as_of_on > r.due_on {
                    (PolicyRecipientState::Overdue, None, None, None)
                } else {
                    (PolicyRecipientState::Pending, None, None, None)
                };

            rows.push(RosterRow {
                person_id: r.person_id.to_string(),
                member_id: r.member_id,
                display_name: r.person_display_name,
                email: r.person_email,
                source_kind: r.source_kind,
                source_group_name: r.source_group_name,
                added_at: r.added_at,
                due_on: Some(r.due_on),
                state,
                acknowledged_at,
                revision_digest: ack_digest,
                reason,
            });
        }
    } else {
        // Legacy pre-0169 (round_id IS NULL) assignments recorded before cutoff are included only
        // when no distribution round governs `(policy_id, revision)` as of `as_of_on`.
        let mut covered_members = HashSet::new();
        let legacy_rows = sqlx::query_as::<_, LegacyAssignmentRow>(
            "SELECT a.recipient_member_id,
                    a.revision_digest,
                    a.assigned_at,
                    ack.acknowledged_at,
                    dp.id AS person_id,
                    COALESCE(dp.display_name, prof.display_name, a.recipient_member_id) AS display_name,
                    COALESCE(dp.email, prof.contact_email) AS email,
                    dp.left_on AS person_left_on,
                    prof.deactivated_at
             FROM policy_acknowledgement_assignments a
             LEFT JOIN policy_acknowledgements ack
               ON (ack.workspace_id, ack.assignment_id) = (a.workspace_id, a.id)
             LEFT JOIN policy_directory_people dp
               ON (dp.workspace_id, dp.member_id) = (a.workspace_id, a.recipient_member_id)
             LEFT JOIN workspace_member_profiles prof
               ON (prof.workspace_id, prof.member_id) = (a.workspace_id, a.recipient_member_id)
             WHERE a.workspace_id = $1
               AND a.policy_id = $2
               AND a.revision = $3
               AND a.round_id IS NULL
               AND a.assigned_at < $4
             ORDER BY a.id DESC",
        )
        .bind(workspace_id)
        .bind(policy_id)
        .bind(revision)
        .bind(cutoff)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        let legacy_person_ids: Vec<i64> =
            legacy_rows.iter().filter_map(|leg| leg.person_id).collect();
        let legacy_exclusions = load_exclusions_at_cutoff_in_tx(
            connection,
            workspace_id,
            policy_id,
            &legacy_person_ids,
            cutoff,
        )
        .await?;
        let legacy_departures = load_departures_at_cutoff_in_tx(
            connection,
            workspace_id,
            &legacy_person_ids,
            cutoff,
            Some(as_of_on),
        )
        .await?;

        for leg in legacy_rows {
            if !covered_members.insert(leg.recipient_member_id.clone()) {
                continue;
            }
            let (state, acknowledged_at, ack_digest, reason) =
                if let Some(ack_at) = leg.acknowledged_at.filter(|ts| *ts < cutoff) {
                    (
                        PolicyRecipientState::Acknowledged,
                        Some(ack_at),
                        Some(leg.revision_digest),
                        None,
                    )
                } else if let Some(excl_reason) =
                    leg.person_id.and_then(|pid| legacy_exclusions.get(&pid))
                {
                    (
                        PolicyRecipientState::Excluded,
                        None,
                        None,
                        Some(excl_reason.clone()),
                    )
                } else if let Some(dep_reason) =
                    leg.person_id.and_then(|pid| legacy_departures.get(&pid))
                {
                    (
                        PolicyRecipientState::NotRequired,
                        None,
                        None,
                        Some(dep_reason.clone()),
                    )
                } else if leg.person_left_on.is_some_and(|day| day <= as_of_on)
                    || leg.deactivated_at.is_some_and(|ts| ts < cutoff)
                {
                    (
                        PolicyRecipientState::NotRequired,
                        None,
                        None,
                        Some(LEFT_WORKSPACE_REASON.to_owned()),
                    )
                } else {
                    (PolicyRecipientState::Pending, None, None, None)
                };

            rows.push(RosterRow {
                person_id: leg
                    .person_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| format!("member:{}", leg.recipient_member_id)),
                member_id: Some(leg.recipient_member_id),
                display_name: leg.display_name,
                email: leg.email,
                source_kind: PolicyRosterSourceKind::Direct,
                source_group_name: None,
                added_at: leg.assigned_at,
                due_on: None,
                state,
                acknowledged_at,
                revision_digest: ack_digest,
                reason,
            });
        }
    }

    sort_rows_canonically(&mut rows);
    let counts = counts_from_rows(&rows);
    let policy_id_str = policy_id.to_string();
    let round_id_str = round.as_ref().map(|r| r.id.to_string());
    let round_number = round.as_ref().map(|r| r.round_number);
    let roster_digest = compute_roster_digest(
        &policy_id_str,
        &title,
        revision,
        &rev_digest,
        effective_from,
        superseded_on,
        as_of_on,
        round_id_str.as_deref(),
        round_number,
        counts,
        &rows,
    )?;

    Ok(RosterSnapshot {
        policy_id: policy_id_str,
        policy_title: title,
        revision,
        revision_digest: rev_digest,
        effective_from,
        superseded_on,
        as_of_on,
        round_id: round_id_str,
        round_number,
        roster_digest,
        counts,
        rows,
    })
}

/// Builds a live canonical [`RosterSnapshot`] for a specific distribution round, matching
/// on-screen round counts identically for CSV/JSON export.
pub(crate) async fn snapshot_for_round_live(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    round_id: i64,
) -> Result<RosterSnapshot, AppError> {
    let rd = sqlx::query_as::<_, LiveRoundHeaderRow>(
        "SELECT id, revision, round_number, revision_digest,
                COALESCE((closed_at AT TIME ZONE 'UTC')::date,
                         (statement_timestamp() AT TIME ZONE 'UTC')::date) AS effective_day
         FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2 AND id = $3",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(round_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let lifecycle =
        load_published_revision_lifecycle(connection, workspace_id, policy_id, rd.revision, false)
            .await?;
    let title = lifecycle.title;
    let effective_from = lifecycle.effective_from;
    let superseded_on = lifecycle.superseded_on;

    let recipients = sqlx::query_as::<_, RoundRecipientRecord>(
        "SELECT r.person_id, r.member_id, r.person_display_name, r.person_email,
                r.source_kind, r.source_group_name, r.added_at, r.due_on,
                r.acknowledged_at, r.acknowledged_revision_digest,
                r.closed_state, r.closed_reason, r.closed_at
         FROM policy_distribution_recipients r
         WHERE r.workspace_id = $1 AND r.round_id = $2",
    )
    .bind(workspace_id)
    .bind(rd.id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut rows = Vec::with_capacity(recipients.len());
    for r in recipients {
        let (state, acknowledged_at, ack_digest, reason) = if let Some(ack_at) = r.acknowledged_at {
            (
                PolicyRecipientState::Acknowledged,
                Some(ack_at),
                r.acknowledged_revision_digest
                    .or_else(|| Some(rd.revision_digest.clone())),
                None,
            )
        } else if r.closed_state.as_deref() == Some("excluded") {
            (PolicyRecipientState::Excluded, None, None, r.closed_reason)
        } else if r.closed_state.as_deref() == Some("not_required") {
            (
                PolicyRecipientState::NotRequired,
                None,
                None,
                r.closed_reason,
            )
        } else if r.due_on < rd.effective_day {
            (PolicyRecipientState::Overdue, None, None, None)
        } else {
            (PolicyRecipientState::Pending, None, None, None)
        };

        rows.push(RosterRow {
            person_id: r.person_id.to_string(),
            member_id: r.member_id,
            display_name: r.person_display_name,
            email: r.person_email,
            source_kind: r.source_kind,
            source_group_name: r.source_group_name,
            added_at: r.added_at,
            due_on: Some(r.due_on),
            state,
            acknowledged_at,
            revision_digest: ack_digest,
            reason,
        });
    }

    sort_rows_canonically(&mut rows);
    let counts = counts_from_rows(&rows);
    let policy_id_str = policy_id.to_string();
    let round_id_str = rd.id.to_string();
    let roster_digest = compute_roster_digest(
        &policy_id_str,
        &title,
        rd.revision,
        &rd.revision_digest,
        effective_from,
        superseded_on,
        rd.effective_day,
        Some(&round_id_str),
        Some(rd.round_number),
        counts,
        &rows,
    )?;

    Ok(RosterSnapshot {
        policy_id: policy_id_str,
        policy_title: title,
        revision: rd.revision,
        revision_digest: rd.revision_digest,
        effective_from,
        superseded_on,
        as_of_on: rd.effective_day,
        round_id: Some(round_id_str),
        round_number: Some(rd.round_number),
        roster_digest,
        counts,
        rows,
    })
}

/// Downloadable CSV or JSON export response with `Content-Type` and `Content-Disposition`.
pub type PolicyExportResponse = ([(header::HeaderName, HeaderValue); 2], Vec<u8>);

pub(crate) fn export_response(
    format: PolicyExportFormat,
    filename_stem: &str,
    snapshot: &RosterSnapshot,
) -> Result<PolicyExportResponse, AppError> {
    let (content_type, ext, bytes) = match format {
        PolicyExportFormat::Csv => ("text/csv; charset=utf-8", "csv", render_csv(snapshot)?),
        PolicyExportFormat::Json => (
            "application/json; charset=utf-8",
            "json",
            render_json(snapshot)?,
        ),
    };
    let disposition =
        HeaderValue::from_str(&format!("attachment; filename=\"{filename_stem}.{ext}\""))
            .map_err(|_| invalid())?;
    Ok((
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    ))
}

async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/program/policies/{id}/revisions/{revision}/roster",
    operation_id = "getProgramPolicyRevisionRoster",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("revision" = String, Path, description = "Published revision number"),
        PolicyRosterQuery
    ),
    responses(
        (status = 200, description = "Point-in-time acknowledgement roster for the policy revision", body = PolicyRosterResponse),
        (status = 400, description = "Invalid policy ID, revision, round ID, or as-of date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy, revision, or round unavailable in this scope", body = ApiError),
        (status = 409, description = "Revision is not published", body = ApiError),
        (status = 500, description = "Roster could not be read", body = ApiError)
    )
)]
pub async fn get_roster(
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<PolicyRosterQuery>, QueryRejection>,
) -> Result<Json<PolicyRosterResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let revision = revision_number(&revision)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let round_id = query.round_id.as_deref().map(positive_id).transpose()?;
    let as_of_on = match query.as_of {
        Some(day) => day,
        None => today_utc(&mut tx).await?,
    };
    let snapshot = snapshot_as_of(
        &mut tx,
        &member.workspace_id,
        id,
        revision,
        as_of_on,
        round_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyRosterResponse::from_snapshot(member, snapshot)))
}

#[utoipa::path(
    get,
    path = "/api/program/policies/{id}/revisions/{revision}/roster/export",
    operation_id = "exportProgramPolicyRevisionRoster",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("revision" = String, Path, description = "Published revision number"),
        PolicyRosterExportQuery
    ),
    responses(
        (status = 200, description = "Deterministic CSV or JSON acknowledgement roster export", body = String),
        (status = 400, description = "Invalid policy ID, revision, round ID, as-of date, or format", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy, revision, or round unavailable in this scope", body = ApiError),
        (status = 409, description = "Revision is not published", body = ApiError),
        (status = 500, description = "Roster export could not be generated", body = ApiError)
    )
)]
pub async fn export_roster(
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<PolicyRosterExportQuery>, QueryRejection>,
) -> Result<PolicyExportResponse, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let revision = revision_number(&revision)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let round_id = query.round_id.as_deref().map(positive_id).transpose()?;
    let as_of_on = match query.as_of {
        Some(day) => day,
        None => today_utc(&mut tx).await?,
    };
    let snapshot = snapshot_as_of(
        &mut tx,
        &member.workspace_id,
        id,
        revision,
        as_of_on,
        round_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let stem = roster_export_filename_stem(&snapshot);
    export_response(query.format, &stem, &snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> RosterSnapshot {
        let added = Utc.with_ymd_and_hms(2026, 1, 2, 9, 0, 0).unwrap();
        let acked = Utc.with_ymd_and_hms(2026, 1, 5, 14, 30, 0).unwrap();
        let rev_digest = format!("sha256:{}", "a".repeat(64));
        let mut rows = vec![
            RosterRow {
                person_id: "2".to_owned(),
                member_id: Some("bob".to_owned()),
                display_name: "=Bob".to_owned(),
                email: Some("bob@example.test".to_owned()),
                source_kind: PolicyRosterSourceKind::Group,
                source_group_name: Some("+Engineering".to_owned()),
                added_at: added,
                due_on: Some(NaiveDate::from_ymd_opt(2026, 1, 20).unwrap()),
                state: PolicyRecipientState::Pending,
                acknowledged_at: None,
                revision_digest: None,
                reason: None,
            },
            RosterRow {
                person_id: "1".to_owned(),
                member_id: Some("alice".to_owned()),
                display_name: "Alice".to_owned(),
                email: Some("alice@example.test".to_owned()),
                source_kind: PolicyRosterSourceKind::Group,
                source_group_name: Some("Engineering".to_owned()),
                added_at: added,
                due_on: Some(NaiveDate::from_ymd_opt(2026, 1, 20).unwrap()),
                state: PolicyRecipientState::Acknowledged,
                acknowledged_at: Some(acked),
                revision_digest: Some(rev_digest.clone()),
                reason: None,
            },
            RosterRow {
                person_id: "3".to_owned(),
                member_id: None,
                display_name: "Cara".to_owned(),
                email: None,
                source_kind: PolicyRosterSourceKind::Direct,
                source_group_name: None,
                added_at: added,
                due_on: Some(NaiveDate::from_ymd_opt(2026, 1, 20).unwrap()),
                state: PolicyRecipientState::Excluded,
                acknowledged_at: None,
                revision_digest: None,
                reason: Some("@Parental leave".to_owned()),
            },
        ];
        sort_rows_canonically(&mut rows);
        let counts = counts_from_rows(&rows);
        let effective_from = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let as_of_on = NaiveDate::from_ymd_opt(2026, 1, 15).unwrap();
        let digest = compute_roster_digest(
            "7",
            "Access Control Policy",
            1,
            &rev_digest,
            effective_from,
            None,
            as_of_on,
            Some("11"),
            Some(1),
            counts,
            &rows,
        )
        .unwrap();
        RosterSnapshot {
            policy_id: "7".to_owned(),
            policy_title: "Access Control Policy".to_owned(),
            revision: 1,
            revision_digest: rev_digest,
            effective_from,
            superseded_on: None,
            as_of_on,
            round_id: Some("11".to_owned()),
            round_number: Some(1),
            roster_digest: digest,
            counts,
            rows,
        }
    }

    #[test]
    fn csv_safe_cell_neutralizes_spreadsheet_formula_prefixes() {
        assert_eq!(csv_safe_cell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(csv_safe_cell("+1+1"), "'+1+1");
        assert_eq!(csv_safe_cell("-cmd"), "'-cmd");
        assert_eq!(csv_safe_cell("@exec"), "'@exec");
        assert_eq!(csv_safe_cell("\tindented"), "'\tindented");
        assert_eq!(csv_safe_cell("\rlead"), "'\rlead");
        assert_eq!(csv_safe_cell("\n=cmd"), "'\n=cmd");
        assert_eq!(csv_safe_cell(" =SUM(A1:A2)"), "' =SUM(A1:A2)");
        assert_eq!(csv_safe_cell("  +1+1"), "'  +1+1");
        assert_eq!(csv_safe_cell("Normal Name"), "Normal Name");
        assert_eq!(csv_safe_cell(""), "");

        let mut snap = sample_snapshot();
        snap.rows[0].member_id = Some("-1-1".to_owned());
        let csv_text = String::from_utf8(render_csv(&snap).unwrap()).unwrap();
        assert!(csv_text.contains("'-1-1"));
    }

    #[test]
    fn roster_counts_digest_and_exports_are_deterministic() {
        let first = sample_snapshot();
        let second = sample_snapshot();
        assert_eq!(first.counts.total, 3);
        assert_eq!(first.counts.required_total, 2);
        assert_eq!(first.counts.acknowledged, 1);
        assert_eq!(first.counts.pending, 1);
        assert_eq!(first.counts.excluded, 1);
        assert_eq!(first.roster_digest, second.roster_digest);
        assert!(first.roster_digest.starts_with("sha256:"));
        assert_eq!(first.roster_digest.len(), 71);

        let csv_a = render_csv(&first).unwrap();
        let csv_b = render_csv(&second).unwrap();
        assert_eq!(csv_a, csv_b);
        let csv_text = String::from_utf8(csv_a).unwrap();
        assert!(csv_text.contains("\r\n"));
        assert!(csv_text.contains("'=Bob"));
        assert!(csv_text.contains("'+Engineering"));
        assert!(csv_text.contains("'@Parental leave"));

        let json_a = render_json(&first).unwrap();
        let json_b = render_json(&second).unwrap();
        assert_eq!(json_a, json_b);
    }

    #[test]
    fn roster_export_filename_stem_includes_round_number_when_present() {
        let mut snap = sample_snapshot();
        snap.round_number = Some(2);
        assert_eq!(
            roster_export_filename_stem(&snap),
            "policy-7-r1-roster-2026-01-15-round-2"
        );
        snap.round_number = None;
        assert_eq!(
            roster_export_filename_stem(&snap),
            "policy-7-r1-roster-2026-01-15"
        );
    }
}
