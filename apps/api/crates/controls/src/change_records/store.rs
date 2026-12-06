use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::{
    ApiFailure,
    access::{self, Member},
    api_error,
    capabilities::Capability,
    control_register::{PAGE_SIZE, invalid, not_found},
    people::{self, person_sql},
};

use super::model::{
    ChangeEvidenceDocument, ChangeHistoryAction, ChangeHistoryEvent, ChangeRecord, ChangeSettings,
    ChangeState, ChangeType, EMERGENCY_WINDOW_DEFAULT_HOURS, conflict, unprocessable,
};

/// Visibility scope of the authenticated caller, resolved exclusively via `Member` methods
/// (never comparing `member.role` directly).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewerScope<'a> {
    /// Internal member holding `ProgramManagement`: reads all records in the workspace.
    Workspace,
    /// External auditor: reads ONLY change records sampled in an open audit engagement they review.
    Reviewer(&'a str),
    /// Participant: reads and edits only their own requested changes.
    Participant(&'a str),
}

pub fn viewer_scope(member: &Member) -> ViewerScope<'_> {
    if member.reach(Capability::ProgramManagement).is_some() {
        ViewerScope::Workspace
    } else if let Some(reviewer) = member.reviewer_scope() {
        ViewerScope::Reviewer(reviewer)
    } else {
        ViewerScope::Participant(&member.member_id)
    }
}

/// SQL predicate matching whether change record `c` is sampled in an open audit engagement
/// assigned to the reviewer bound at `param` (mirrors `audit_engagement::team_open!`).
pub fn reviewer_sampled_sql(param: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1
            FROM audit_engagement_changes sampled
            JOIN audit_engagements engagement
              ON (engagement.workspace_id, engagement.id) = (sampled.workspace_id, sampled.engagement_id)
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id)
            WHERE (sampled.workspace_id, sampled.change_id) = (c.workspace_id, c.id)
              AND engagement.revoked_at IS NULL
              AND engagement.completed_at IS NULL
              AND engagement.released_at IS NOT NULL
              AND (engagement.access_starts_on IS NULL
                   OR (statement_timestamp() AT TIME ZONE 'UTC')::date
                      BETWEEN engagement.access_starts_on AND engagement.access_ends_on)
              AND reviewer.member_id = {param}
              AND reviewer.removed_at IS NULL
        )"
    )
}

pub const CHANGE_SELECT: &str = concat!(
    "SELECT
        c.id::text AS id,
        c.title,
        c.description,
        c.system_scope_entry_id::text AS system_scope_entry_id,
        scope.name AS system_name,
        scope.kind AS system_kind,
        c.category,
        c.change_type,
        c.state,
        c.implemented_without_approval,
        c.requester_member_id,
        ",
    person_sql!("c.workspace_id", "c.requester_member_id"),
    " AS requester,
        c.planned_at,
        c.actual_at,
        c.risk_impact_note,
        c.testing_note,
        c.rollback_plan,
        c.linked_ticket_ref,
        c.checklist_steps AS checklist,
        c.source,
        c.source_name,
        c.imported_at,
        c.external_ref,
        c.submitted_at,
        ",
    person_sql!("c.workspace_id", "c.submitted_by_member_id"),
    " AS submitted_by,
        c.approved_at,
        ",
    person_sql!("c.workspace_id", "c.approved_by_member_id"),
    " AS approved_by,
        c.approval_note,
        c.rejected_at,
        ",
    person_sql!("c.workspace_id", "c.rejected_by_member_id"),
    " AS rejected_by,
        c.rejection_reason,
        c.implemented_at,
        ",
    person_sql!("c.workspace_id", "c.implemented_by_member_id"),
    " AS implemented_by,
        c.outcome,
        c.implementation_notes,
        c.closed_at,
        ",
    person_sql!("c.workspace_id", "c.closed_by_member_id"),
    " AS closed_by,
        c.closure_note,
        c.emergency_approval_window_hours,
        c.emergency_approval_due_at,
        CASE
            WHEN c.change_type <> 'emergency' THEN 'not_applicable'
            WHEN c.approved_at IS NOT NULL THEN
                CASE
                    WHEN c.emergency_approval_due_at IS NOT NULL
                         AND c.approved_at > c.emergency_approval_due_at
                    THEN 'approved_late'
                    ELSE 'approved_on_time'
                END
            WHEN c.emergency_approval_due_at IS NULL THEN 'not_applicable'
            WHEN statement_timestamp() > c.emergency_approval_due_at THEN 'overdue'
            ELSE 'pending'
        END AS emergency_approval_status,
        (SELECT count(*) FROM change_record_evidence_documents ev
         WHERE (ev.workspace_id, ev.change_id) = (c.workspace_id, c.id)) AS evidence_document_count,
        c.created_at,
        c.updated_at
     FROM change_records c
     LEFT JOIN program_scope_current_entries scope
       ON (scope.workspace_id, scope.id) = (c.workspace_id, c.system_scope_entry_id)"
);

/// Minimal locked row used when applying edits or lifecycle transitions.
#[derive(sqlx::FromRow)]
pub struct LockedChange {
    pub id: i64,
    pub change_type: ChangeType,
    pub state: ChangeState,
    pub requester_member_id: String,
    pub approved_at: Option<DateTime<Utc>>,
}

pub async fn fetch_change(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
) -> Result<Option<ChangeRecord>, ApiFailure> {
    sqlx::query_as::<_, ChangeRecord>(&format!(
        "{CHANGE_SELECT} WHERE c.workspace_id = $1 AND c.id = $2"
    ))
    .bind(workspace_id)
    .bind(change_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

pub async fn fetch_change_for_member(
    connection: &mut PgConnection,
    member: &Member,
    change_id: i64,
) -> Result<ChangeRecord, ApiFailure> {
    let mut record = match viewer_scope(member) {
        ViewerScope::Workspace => fetch_change(connection, &member.workspace_id, change_id)
            .await?
            .ok_or_else(not_found)?,
        ViewerScope::Participant(participant_id) => sqlx::query_as::<_, ChangeRecord>(&format!(
            "{CHANGE_SELECT}
             WHERE c.workspace_id = $1 AND c.id = $2 AND c.requester_member_id = $3"
        ))
        .bind(&member.workspace_id)
        .bind(change_id)
        .bind(participant_id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?,
        ViewerScope::Reviewer(reviewer_id) => sqlx::query_as::<_, ChangeRecord>(&format!(
            "{CHANGE_SELECT}
             WHERE c.workspace_id = $1 AND c.id = $2 AND {}",
            reviewer_sampled_sql("$3")
        ))
        .bind(&member.workspace_id)
        .bind(change_id)
        .bind(reviewer_id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?,
    };
    people::as_seen_by(member.role, std::slice::from_mut(&mut record));
    Ok(record)
}

pub async fn lock_change_workspace(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
) -> Result<LockedChange, ApiFailure> {
    sqlx::query_as::<_, LockedChange>(
        "SELECT id, change_type, state, requester_member_id, approved_at
         FROM change_records
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(change_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)
}

pub async fn lock_change_for_member(
    connection: &mut PgConnection,
    member: &Member,
    change_id: i64,
) -> Result<LockedChange, ApiFailure> {
    let row = match viewer_scope(member) {
        ViewerScope::Workspace => sqlx::query_as::<_, LockedChange>(
            "SELECT id, change_type, state, requester_member_id, approved_at
             FROM change_records
             WHERE workspace_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(change_id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?,
        ViewerScope::Participant(participant_id) => sqlx::query_as::<_, LockedChange>(
            "SELECT id, change_type, state, requester_member_id, approved_at
             FROM change_records
             WHERE workspace_id = $1 AND id = $2 AND requester_member_id = $3
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(change_id)
        .bind(participant_id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?,
        ViewerScope::Reviewer(_) => None,
    };
    row.ok_or_else(not_found)
}

pub async fn fetch_evidence_documents(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    viewer_role: access::Role,
) -> Result<Vec<ChangeEvidenceDocument>, ApiFailure> {
    let mut docs = sqlx::query_as::<_, ChangeEvidenceDocument>(concat!(
        "SELECT
            l.document_id::text AS document_id,
            d.title,
            d.classification::text AS classification,
            v.file_name,
            l.document_version AS version,
            'sha256:' || v.content_digest AS digest,
            l.linked_at,
            ",
        person_sql!("l.workspace_id", "l.linked_by_member_id"),
        " AS linked_by
         FROM change_record_evidence_documents l
         JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (l.workspace_id, l.document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (l.workspace_id, l.document_id, l.document_version)
         WHERE l.workspace_id = $1 AND l.change_id = $2
         ORDER BY l.document_id ASC"
    ))
    .bind(workspace_id)
    .bind(change_id)
    .fetch_all(connection)
    .await
    .map_err(access::unavailable)?;
    people::as_seen_by(viewer_role, &mut docs);
    Ok(docs)
}

pub async fn fetch_history_page(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    before: Option<i64>,
    viewer_role: access::Role,
) -> Result<(Vec<ChangeHistoryEvent>, Option<String>), ApiFailure> {
    let mut events = sqlx::query_as::<_, ChangeHistoryEvent>(concat!(
        "SELECT
            h.id::text AS id,
            h.action,
            ",
        person_sql!("h.workspace_id", "h.actor_member_id"),
        " AS actor,
            h.occurred_at,
            h.from_state,
            h.to_state,
            h.note
         FROM change_record_history h
         WHERE h.workspace_id = $1
           AND h.change_id = $2
           AND ($3::bigint IS NULL OR h.id < $3)
         ORDER BY h.id DESC
         LIMIT $4"
    ))
    .bind(workspace_id)
    .bind(change_id)
    .bind(before)
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(connection)
    .await
    .map_err(access::unavailable)?;
    let next_before = if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        events.last().map(|event| event.id.clone())
    } else {
        None
    };
    people::as_seen_by(viewer_role, &mut events);
    Ok((events, next_before))
}

pub async fn read_workspace_settings(
    connection: &mut PgConnection,
    workspace_id: &str,
    viewer_role: access::Role,
) -> Result<ChangeSettings, ApiFailure> {
    let row = sqlx::query_as::<_, ChangeSettings>(concat!(
        "SELECT
            s.emergency_approval_window_hours,
            false AS is_default,
            s.updated_at,
            ",
        person_sql!("s.workspace_id", "s.updated_by_member_id"),
        " AS updated_by
         FROM change_record_settings s
         WHERE s.workspace_id = $1"
    ))
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?;
    let mut settings = row.unwrap_or(ChangeSettings {
        emergency_approval_window_hours: EMERGENCY_WINDOW_DEFAULT_HOURS,
        is_default: true,
        updated_at: None,
        updated_by: None,
    });
    people::as_seen_by(viewer_role, std::slice::from_mut(&mut settings));
    Ok(settings)
}

pub async fn read_emergency_window_hours(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<i32, ApiFailure> {
    let configured = sqlx::query_scalar::<_, i32>(
        "SELECT emergency_approval_window_hours FROM change_record_settings WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(configured.unwrap_or(EMERGENCY_WINDOW_DEFAULT_HOURS))
}

pub async fn require_system_in_workspace(
    connection: &mut PgConnection,
    workspace_id: &str,
    system_scope_entry_id: Option<i64>,
) -> Result<(), ApiFailure> {
    let Some(entry_id) = system_scope_entry_id else {
        return Ok(());
    };
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM program_scope_entries
            WHERE workspace_id = $1 AND id = $2
        )",
    )
    .bind(workspace_id)
    .bind(entry_id)
    .fetch_one(connection)
    .await
    .map_err(access::unavailable)?;
    if !exists {
        return Err(unprocessable("unknown_system"));
    }
    Ok(())
}

/// Resolves each evidence document ID to its latest version in the workspace, refusing any missing
/// or cross-workspace document with `422 unknown_evidence_document`.
pub async fn resolve_evidence_documents(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_ids: &[i64],
) -> Result<Vec<(i64, i32)>, ApiFailure> {
    if document_ids.is_empty() {
        return Ok(Vec::new());
    }
    let resolved = sqlx::query_as::<_, (i64, i32)>(
        "SELECT v.document_id, max(v.version) AS version
         FROM evidence_document_versions v
         WHERE v.workspace_id = $1 AND v.document_id = ANY($2)
         GROUP BY v.document_id",
    )
    .bind(workspace_id)
    .bind(document_ids)
    .fetch_all(connection)
    .await
    .map_err(access::unavailable)?;
    if resolved.len() != document_ids.len() {
        return Err(unprocessable("unknown_evidence_document"));
    }
    Ok(resolved)
}

#[allow(clippy::too_many_arguments)]
pub async fn append_history(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    action: ChangeHistoryAction,
    actor_member_id: &str,
    from_state: Option<ChangeState>,
    to_state: ChangeState,
    note: Option<&str>,
    request_id: Option<&str>,
    request_digest: Option<&[u8]>,
) -> Result<(), ApiFailure> {
    sqlx::query(
        "INSERT INTO change_record_history
             (workspace_id, change_id, action, actor_member_id, from_state, to_state, note,
              request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(workspace_id)
    .bind(change_id)
    .bind(action.as_str())
    .bind(actor_member_id)
    .bind(from_state)
    .bind(to_state)
    .bind(note)
    .bind(request_id)
    .bind(request_digest)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

/// Checks whether `(workspace, change, actor, request_id)` was already recorded on this change.
/// Returns `Ok(true)` if the exact same request digest was already applied, `Err(409 request_id_reused)`
/// if the same request ID was sent with a different payload/action, or `Ok(false)` if new.
pub async fn check_transition_replay(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    actor_member_id: &str,
    request_id: &str,
    request_digest: &[u8],
) -> Result<bool, ApiFailure> {
    let existing = sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT request_digest FROM change_record_history
         WHERE workspace_id = $1 AND change_id = $2 AND actor_member_id = $3 AND request_id = $4",
    )
    .bind(workspace_id)
    .bind(change_id)
    .bind(actor_member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?;
    match existing {
        None => Ok(false),
        Some(Some(saved)) if saved.as_slice() == request_digest => Ok(true),
        Some(_) => Err(conflict("request_id_reused")),
    }
}

pub async fn record_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    kind: &str,
) -> Result<(), ApiFailure> {
    sqlx::query("INSERT INTO access_events (workspace_id, member_id, kind) VALUES ($1, $2, $3)")
        .bind(workspace_id)
        .bind(member_id)
        .bind(kind)
        .execute(connection)
        .await
        .map_err(access::unavailable)?;
    Ok(())
}

pub async fn record_api_token_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    creator_member_id: &str,
    api_token_id: i64,
) -> Result<(), ApiFailure> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id)
         VALUES ($1, $2, 'api_token_change_recorded', $3)",
    )
    .bind(workspace_id)
    .bind(creator_member_id)
    .bind(api_token_id)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

pub fn parse_path_change_id(raw: &str) -> Result<i64, ApiFailure> {
    raw.parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == raw)
        .ok_or_else(not_found)
}

pub fn parse_cursor_id(raw: &str) -> Result<i64, ApiFailure> {
    raw.parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == raw)
        .ok_or_else(invalid)
}

pub fn self_approval_refused() -> ApiFailure {
    api_error(StatusCode::FORBIDDEN, "self_approval_not_allowed")
}
