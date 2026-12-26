use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::{
    AppError, ErrorCode,
    access::{self, Member},
    capabilities::Capability,
    control_register::PAGE_SIZE,
    errors::{conflict, database_input, database_unavailable, forbidden, not_found, unprocessable},
    evidence_documents::{is_nameable, names_as_seen_by, readable_sql},
    people::{self, person_sql},
    route_guard::READ_CHANGES,
    validation::{parse_positive_id, positive_id},
};

use super::model::{
    ChangeCategory, ChangeEvidenceDocument, ChangeHistoryAction, ChangeHistoryEvent, ChangeRecord,
    ChangeSettings, ChangeState, ChangeType,
};

/// Visibility scope of the authenticated caller, resolved exclusively via `Member` methods
/// (never comparing `member.role` directly).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewerScope<'a> {
    /// Internal member holding `ProgramManagement`: reads all records in the workspace.
    Workspace,
    /// Internal member who approves changes without managing the program: reads ONLY changes that
    /// wait for a decision or carry one.
    Approver(&'a str),
    /// External auditor: reads ONLY change records sampled in an open audit engagement they review.
    Reviewer(&'a str),
    /// Participant: reads and edits only their own requested changes.
    Participant(&'a str),
}

pub(crate) fn viewer_scope(member: &Member) -> ViewerScope<'_> {
    if member.reach(Capability::ProgramManagement).is_some() {
        ViewerScope::Workspace
    } else if let Some(reviewer) = member.reviewer_scope() {
        ViewerScope::Reviewer(reviewer)
    } else if member.has_approval() {
        ViewerScope::Approver(&member.member_id)
    } else {
        ViewerScope::Participant(&member.member_id)
    }
}

/// SQL predicate: change record `c` waits for an approval decision.
const AWAITS_DECISION_SQL: &str = "(c.state = 'awaiting_approval'
    OR (c.change_type = 'emergency' AND c.state = 'implemented' AND c.approved_at IS NULL))";

/// SQL predicate matching whether change record `c` waits for a decision or carries one, for the
/// approver bound at `param`. A draft and a change nobody submitted stay unread.
pub(crate) fn approver_visible_sql(param: &str) -> String {
    format!(
        "({param}::text IS NOT NULL AND ({AWAITS_DECISION_SQL}
          OR c.approved_at IS NOT NULL OR c.rejected_at IS NOT NULL))"
    )
}

/// Whether `member` may open the change `id`, by the rules of its page.
pub async fn change_open_to(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<bool, sqlx::Error> {
    if !READ_CHANGES.admits(member) {
        return Ok(false);
    }
    let visible = match viewer_scope(member) {
        ViewerScope::Workspace => "$3::text IS NOT NULL".to_owned(),
        ViewerScope::Approver(_) => approver_visible_sql("$3"),
        ViewerScope::Reviewer(_) => reviewer_sampled_sql("$3"),
        ViewerScope::Participant(_) => "c.requester_member_id = $3".to_owned(),
    };
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM change_records c
                        WHERE c.workspace_id = $1 AND c.id = $2 AND {visible})"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

/// SQL predicate matching whether change record `c` is sampled in an open audit engagement
/// assigned to the reviewer bound at `param` (mirrors `audit_engagement::team_open!`).
pub(crate) fn reviewer_sampled_sql(param: &str) -> String {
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

/// SQL predicate matching whether linked evidence document row `ev_alias` is visible to the
/// reviewer bound at `reviewer_param`: the exact `(document_id, document_version)` is actively
/// selected (not withdrawn) in an open audit engagement that both has that reviewer on its active
/// team and has sampled the change record, and (when restricted) has an active redacted derivative.
pub(crate) fn reviewer_document_visible_sql(ev_alias: &str, reviewer_param: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1
            FROM audit_engagement_changes sampled
            JOIN audit_engagements engagement
              ON (engagement.workspace_id, engagement.id) = (sampled.workspace_id, sampled.engagement_id)
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id)
            JOIN audit_engagement_document_versions selected
              ON (selected.workspace_id, selected.engagement_id) = (engagement.workspace_id, engagement.id)
            WHERE (sampled.workspace_id, sampled.change_id) = ({ev_alias}.workspace_id, {ev_alias}.change_id)
              AND (selected.document_id, selected.document_version) = ({ev_alias}.document_id, {ev_alias}.document_version)
              AND selected.withdrawn_at IS NULL
              AND engagement.revoked_at IS NULL
              AND engagement.completed_at IS NULL
              AND engagement.released_at IS NOT NULL
              AND (engagement.access_starts_on IS NULL
                   OR (statement_timestamp() AT TIME ZONE 'UTC')::date
                      BETWEEN engagement.access_starts_on AND engagement.access_ends_on)
              AND reviewer.member_id = {reviewer_param}
              AND reviewer.removed_at IS NULL
              AND (
                  NOT ('document_versions' = ANY(engagement.restricted_export_classes)
                       OR selected.redaction_id IS NOT NULL)
                  OR EXISTS (
                      SELECT 1 FROM evidence_redactions red
                      WHERE red.workspace_id = selected.workspace_id
                        AND red.target_kind = 'document_version'
                        AND red.document_id = selected.document_id
                        AND red.document_version = selected.document_version
                        AND red.tombstoned_at IS NULL
                        AND (selected.redaction_id IS NULL OR red.id = selected.redaction_id)
                  )
              )
        )"
    )
}

const CHANGE_SELECT_PREFIX: &str = concat!(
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
        ARRAY[
            (btrim(c.title) <> '' AND btrim(c.description) <> ''
                AND (c.system_scope_entry_id IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1
                        FROM program_scope_current_entries entry
                        WHERE entry.workspace_id = c.workspace_id
                          AND program_scope_entry_in_scope(
                              entry.workspace_id,
                              entry.id,
                              program_scope_today(),
                              'infinity'
                          )
                    ))),
            (btrim(c.risk_impact_note) <> ''),
            (btrim(c.testing_note) <> '' AND btrim(c.rollback_plan) <> ''),
            (c.approved_at IS NOT NULL
                OR (c.change_type = 'standard' AND c.state IN ('approved', 'implemented', 'closed', 'not_carried_out'))),
            (c.implemented_at IS NOT NULL),
            (c.state <> 'not_carried_out' AND (c.closed_at IS NOT NULL OR c.state = 'closed'))
        ] AS checklist,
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
            WHEN c.implemented_at IS NULL THEN 'not_applicable'
            WHEN c.state = 'rejected' THEN 'rejected'
            WHEN c.approved_at IS NOT NULL THEN
                CASE
                    WHEN c.emergency_approval_due_at IS NULL THEN 'approved'
                    WHEN c.approved_at > c.emergency_approval_due_at THEN 'approved_late'
                    ELSE 'approved_on_time'
                END
            WHEN c.state = 'closed' THEN 'not_applicable'
            WHEN c.emergency_approval_due_at IS NULL THEN 'pending'
            WHEN statement_timestamp() > c.emergency_approval_due_at THEN 'overdue'
            ELSE 'pending'
        END AS emergency_approval_status,
        "
);

const CHANGE_SELECT_SUFFIX: &str = " AS evidence_document_count,
        c.created_at,
        c.updated_at
     FROM change_records c
     LEFT JOIN program_scope_current_entries scope
       ON (scope.workspace_id, scope.id) = (c.workspace_id, c.system_scope_entry_id)";

pub(crate) enum ChangeProjection {
    List,
    Detail,
}

/// The list and detail queries bind their viewers at different positions.
/// Only an individual record needs the review action checks.
pub(crate) fn change_select_sql(scope: ViewerScope<'_>, projection: ChangeProjection) -> String {
    let viewer_param = match projection {
        ChangeProjection::List => "$10",
        ChangeProjection::Detail => "$3",
    };
    let count_sql = match scope {
        ViewerScope::Workspace | ViewerScope::Approver(_) => {
            "(SELECT count(*) FROM change_record_evidence_documents ev
             WHERE (ev.workspace_id, ev.change_id) = (c.workspace_id, c.id))"
                .to_owned()
        }
        ViewerScope::Participant(_) => "0::bigint".to_owned(),
        ViewerScope::Reviewer(_) => format!(
            "(SELECT count(*) FROM change_record_evidence_documents ev
             WHERE (ev.workspace_id, ev.change_id) = (c.workspace_id, c.id)
               AND {})",
            reviewer_document_visible_sql("ev", viewer_param)
        ),
    };
    // Avoid disclosing membership or service ownership to automation and external viewers.
    let approval = match (scope, projection) {
        (ViewerScope::Workspace | ViewerScope::Approver(_), ChangeProjection::Detail) => {
            let needs_review = format!("{viewer_param}::text IS NOT NULL AND {AWAITS_DECISION_SQL}");
            let independent = crate::independence::predicate("c.workspace_id", "c.requester_member_id", viewer_param);
            let available = independent_approver_sql("c.workspace_id", "c.requester_member_id");
            format!("CASE WHEN {needs_review} THEN {independent} END AS viewer_is_independent,
                     CASE WHEN {needs_review} THEN {available} END AS independent_approver_available")
        }
        _ => "NULL::boolean AS viewer_is_independent, NULL::boolean AS independent_approver_available".to_owned(),
    };
    format!("{CHANGE_SELECT_PREFIX}{approval}, {count_sql}{CHANGE_SELECT_SUFFIX}")
}

/// SQL: the documents linked to a change (`l`), each with its digest only where the condition
/// `readable` holds.
fn evidence_document_select(readable: &str) -> String {
    format!(
        "SELECT
             l.document_id::text AS document_id,
             d.title,
             d.classification::text AS classification,
             v.file_name,
             l.document_version AS version,
             CASE WHEN {readable} THEN 'sha256:' || v.content_digest END AS digest,
             l.linked_at,
             {linked_by} AS linked_by
         FROM change_record_evidence_documents l
         JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (l.workspace_id, l.document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (l.workspace_id, l.document_id, l.document_version)",
        linked_by = person_sql!("l.workspace_id", "l.linked_by_member_id"),
    )
}

/// SQL condition on a linked document (`l`): the member may open it through `/documents`.
fn document_readable(member: &Member) -> String {
    if member.reads_uploaded_documents() {
        readable_sql(member, "l.workspace_id", "l.document_id")
    } else {
        "FALSE".to_owned()
    }
}

/// Minimal locked row used when applying lifecycle transitions.
#[derive(sqlx::FromRow)]
pub struct LockedChange {
    pub id: i64,
    pub change_type: ChangeType,
    pub state: ChangeState,
    pub requester_member_id: String,
    pub approved_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Locked row with previous editable fields so `PUT /api/changes/{id}` can enforce edit state rules
/// and record changed field names in `change_record_history.note`.
#[derive(sqlx::FromRow)]
pub struct LockedChangeForEdit {
    pub id: i64,
    pub title: String,
    pub description: String,
    pub system_scope_entry_id: Option<i64>,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    pub state: ChangeState,
    pub planned_at: Option<DateTime<Utc>>,
    pub risk_impact_note: String,
    pub testing_note: String,
    pub rollback_plan: String,
    pub linked_ticket_ref: Option<String>,
    pub updated_at: DateTime<Utc>,
}

pub(crate) async fn fetch_change(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    viewer: Option<&str>,
) -> Result<Option<ChangeRecord>, AppError> {
    let select = change_select_sql(ViewerScope::Workspace, ChangeProjection::Detail);
    sqlx::query_as::<_, ChangeRecord>(sqlx::AssertSqlSafe(format!(
        "{select} WHERE c.workspace_id = $1 AND c.id = $2"
    )))
    .bind(workspace_id)
    .bind(change_id)
    .bind(viewer)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

pub(crate) async fn fetch_change_for_member(
    connection: &mut PgConnection,
    member: &Member,
    change_id: i64,
) -> Result<ChangeRecord, AppError> {
    let scope = viewer_scope(member);
    let mut record = match scope {
        ViewerScope::Workspace => fetch_change(
            connection,
            &member.workspace_id,
            change_id,
            Some(&member.member_id),
        )
        .await?
        .ok_or_else(not_found)?,
        ViewerScope::Participant(participant_id) => {
            let select = change_select_sql(scope, ChangeProjection::Detail);
            sqlx::query_as::<_, ChangeRecord>(sqlx::AssertSqlSafe(format!(
                "{select}
                 WHERE c.workspace_id = $1 AND c.id = $2 AND c.requester_member_id = $3"
            )))
            .bind(&member.workspace_id)
            .bind(change_id)
            .bind(participant_id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?
            .ok_or_else(not_found)?
        }
        ViewerScope::Approver(approver_id) => {
            let select = change_select_sql(scope, ChangeProjection::Detail);
            sqlx::query_as::<_, ChangeRecord>(sqlx::AssertSqlSafe(format!(
                "{select}
                 WHERE c.workspace_id = $1 AND c.id = $2 AND {}",
                approver_visible_sql("$3")
            )))
            .bind(&member.workspace_id)
            .bind(change_id)
            .bind(approver_id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?
            .ok_or_else(not_found)?
        }
        ViewerScope::Reviewer(reviewer_id) => {
            let select = change_select_sql(scope, ChangeProjection::Detail);
            sqlx::query_as::<_, ChangeRecord>(sqlx::AssertSqlSafe(format!(
                "{select}
                 WHERE c.workspace_id = $1 AND c.id = $2 AND {}",
                reviewer_sampled_sql("$3")
            )))
            .bind(&member.workspace_id)
            .bind(change_id)
            .bind(reviewer_id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?
            .ok_or_else(not_found)?
        }
    };
    people::as_seen_by(member.role, std::slice::from_mut(&mut record));
    Ok(record)
}

pub(crate) async fn lock_change_workspace(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
) -> Result<LockedChange, AppError> {
    sqlx::query_as::<_, LockedChange>(
        "SELECT id, change_type, state, requester_member_id, approved_at, updated_at
         FROM change_records
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(change_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

pub(crate) async fn lock_change_for_member(
    connection: &mut PgConnection,
    member: &Member,
    change_id: i64,
) -> Result<LockedChange, AppError> {
    let row = match viewer_scope(member) {
        ViewerScope::Workspace => sqlx::query_as::<_, LockedChange>(
            "SELECT id, change_type, state, requester_member_id, approved_at, updated_at
             FROM change_records
             WHERE workspace_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(change_id)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?,
        ViewerScope::Participant(participant_id) => sqlx::query_as::<_, LockedChange>(
            "SELECT id, change_type, state, requester_member_id, approved_at, updated_at
             FROM change_records
             WHERE workspace_id = $1 AND id = $2 AND requester_member_id = $3
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(change_id)
        .bind(participant_id)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable)?,
        ViewerScope::Reviewer(_) | ViewerScope::Approver(_) => None,
    };
    row.ok_or_else(not_found)
}

pub(crate) async fn lock_change_for_edit(
    connection: &mut PgConnection,
    member: &Member,
    change_id: i64,
) -> Result<LockedChangeForEdit, AppError> {
    const EDIT_COLUMNS: &str = "id, title, description, system_scope_entry_id, category,
        change_type, state, planned_at, risk_impact_note, testing_note, rollback_plan,
        linked_ticket_ref, updated_at";
    let row = match viewer_scope(member) {
        ViewerScope::Workspace => {
            sqlx::query_as::<_, LockedChangeForEdit>(sqlx::AssertSqlSafe(format!(
                "SELECT {EDIT_COLUMNS}
             FROM change_records
             WHERE workspace_id = $1 AND id = $2
             FOR UPDATE"
            )))
            .bind(&member.workspace_id)
            .bind(change_id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?
        }
        ViewerScope::Participant(participant_id) => {
            sqlx::query_as::<_, LockedChangeForEdit>(sqlx::AssertSqlSafe(format!(
                "SELECT {EDIT_COLUMNS}
                 FROM change_records
                 WHERE workspace_id = $1 AND id = $2 AND requester_member_id = $3
                 FOR UPDATE"
            )))
            .bind(&member.workspace_id)
            .bind(change_id)
            .bind(participant_id)
            .fetch_optional(connection)
            .await
            .map_err(database_unavailable)?
        }
        ViewerScope::Reviewer(_) | ViewerScope::Approver(_) => None,
    };
    row.ok_or_else(not_found)
}

pub(crate) async fn fetch_evidence_documents(
    connection: &mut PgConnection,
    member: &Member,
    change_id: i64,
) -> Result<Vec<ChangeEvidenceDocument>, AppError> {
    let mut docs = match viewer_scope(member) {
        ViewerScope::Participant(_) => return Ok(Vec::new()),
        // The names an approver sees listed on the decision screen; the files stay with `/documents`.
        ViewerScope::Workspace | ViewerScope::Approver(_) => sqlx::query_as::<_, ChangeEvidenceDocument>(sqlx::AssertSqlSafe(format!(
            "{}
             WHERE l.workspace_id = $1 AND l.change_id = $2
             ORDER BY l.document_id ASC",
            evidence_document_select(&document_readable(member))
        )))
        .bind(&member.workspace_id)
        .bind(change_id)
        .fetch_all(connection)
        .await
        .map_err(database_unavailable)?,
        ViewerScope::Reviewer(reviewer_id) => {
            sqlx::query_as::<_, ChangeEvidenceDocument>(sqlx::AssertSqlSafe(format!(
                concat!(
                    "SELECT
                        l.document_id::text AS document_id,
                        d.title,
                        d.classification::text AS classification,
                        COALESCE(red_meta.redacted_file_name, v.file_name) AS file_name,
                        l.document_version AS version,
                        COALESCE(red_meta.redacted_digest, 'sha256:' || v.content_digest) AS digest,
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
                     LEFT JOIN LATERAL (
                         SELECT red.redacted_file_name, red.redacted_digest
                         FROM audit_engagement_changes sampled
                         JOIN audit_engagements engagement
                           ON (engagement.workspace_id, engagement.id)
                            = (sampled.workspace_id, sampled.engagement_id)
                         JOIN audit_engagement_reviewers reviewer
                           ON (reviewer.workspace_id, reviewer.engagement_id)
                            = (engagement.workspace_id, engagement.id)
                         JOIN audit_engagement_document_versions selected
                           ON (selected.workspace_id, selected.engagement_id)
                            = (engagement.workspace_id, engagement.id)
                         JOIN evidence_redactions red
                           ON red.workspace_id = selected.workspace_id
                          AND red.target_kind = 'document_version'
                          AND red.document_id = selected.document_id
                          AND red.document_version = selected.document_version
                          AND red.tombstoned_at IS NULL
                          AND (selected.redaction_id IS NULL OR red.id = selected.redaction_id)
                         WHERE (sampled.workspace_id, sampled.change_id) = (l.workspace_id, l.change_id)
                           AND (selected.document_id, selected.document_version)
                               = (l.document_id, l.document_version)
                           AND selected.withdrawn_at IS NULL
                           AND engagement.revoked_at IS NULL
                           AND engagement.completed_at IS NULL
                           AND engagement.released_at IS NOT NULL
                           AND (engagement.access_starts_on IS NULL
                                OR (statement_timestamp() AT TIME ZONE 'UTC')::date
                                   BETWEEN engagement.access_starts_on AND engagement.access_ends_on)
                           AND reviewer.member_id = $3
                           AND reviewer.removed_at IS NULL
                           AND ('document_versions' = ANY(engagement.restricted_export_classes)
                                OR selected.redaction_id IS NOT NULL)
                         ORDER BY red.id DESC
                         LIMIT 1
                     ) red_meta ON TRUE
                     WHERE l.workspace_id = $1 AND l.change_id = $2
                       AND {visible}
                     ORDER BY l.document_id ASC"
                ),
                visible = reviewer_document_visible_sql("l", "$3"),
            )))
            .bind(&member.workspace_id)
            .bind(change_id)
            .bind(reviewer_id)
            .fetch_all(connection)
            .await
            .map_err(database_unavailable)?
        }
    };
    people::as_seen_by(member.role, &mut docs);
    names_as_seen_by(member, &mut docs);
    Ok(docs)
}

/// A change record with its linked evidence documents and whole history, as an audit handoff
/// package carries it. People are named without their membership status.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeForHandoff {
    pub change: ChangeRecord,
    pub evidence_documents: Vec<ChangeEvidenceDocument>,
    pub history: Vec<ChangeHistoryEvent>,
}

/// Reads change `change_id` for a handoff package. The caller has checked that the engagement
/// selects it, and leaves out the documents the engagement does not carry.
pub async fn for_handoff(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
) -> Result<ChangeForHandoff, AppError> {
    let mut change = fetch_change(connection, workspace_id, change_id, None)
        .await?
        .ok_or_else(not_found)?;
    let mut evidence_documents =
        sqlx::query_as::<_, ChangeEvidenceDocument>(sqlx::AssertSqlSafe(format!(
            "{}
             WHERE l.workspace_id = $1 AND l.change_id = $2
             ORDER BY l.document_id ASC",
            evidence_document_select("TRUE")
        )))
        .bind(workspace_id)
        .bind(change_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    let mut history = Vec::new();
    let mut before = None;
    loop {
        let (page, next) = fetch_history_page(
            connection,
            workspace_id,
            change_id,
            before,
            access::Role::Reviewer,
        )
        .await?;
        history.extend(page);
        match next {
            Some(next) => before = Some(parse_cursor_id(&next)?),
            None => break,
        }
    }
    people::as_seen_by(access::Role::Reviewer, [&mut change]);
    people::as_seen_by(access::Role::Reviewer, &mut evidence_documents);
    Ok(ChangeForHandoff {
        change,
        evidence_documents,
        history,
    })
}

pub(crate) async fn fetch_history_page(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    before: Option<i64>,
    viewer_role: access::Role,
) -> Result<(Vec<ChangeHistoryEvent>, Option<String>), AppError> {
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
    .map_err(database_unavailable)?;
    let next_before = if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        events.last().map(|event| event.id.clone())
    } else {
        None
    };
    people::as_seen_by(viewer_role, &mut events);
    Ok((events, next_before))
}

pub(crate) async fn read_workspace_settings(
    connection: &mut PgConnection,
    workspace_id: &str,
    viewer_role: access::Role,
) -> Result<ChangeSettings, AppError> {
    let row = sqlx::query_as::<_, ChangeSettings>(concat!(
        "SELECT
            s.emergency_approval_window_hours,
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
    .map_err(database_unavailable)?;
    let mut settings = row.unwrap_or(ChangeSettings {
        emergency_approval_window_hours: None,
        updated_at: None,
        updated_by: None,
    });
    people::as_seen_by(viewer_role, std::slice::from_mut(&mut settings));
    Ok(settings)
}

pub(crate) async fn read_emergency_window_hours(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Option<i32>, AppError> {
    sqlx::query_scalar::<_, i32>(
        "SELECT emergency_approval_window_hours FROM change_record_settings WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

pub(crate) async fn require_system_in_workspace(
    connection: &mut PgConnection,
    workspace_id: &str,
    system_scope_entry_id: Option<i64>,
) -> Result<(), AppError> {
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
    .map_err(database_unavailable)?;
    if !exists {
        return Err(unprocessable(ErrorCode::UnknownSystem));
    }
    Ok(())
}

/// Resolves each evidence document ID to its latest version in the workspace, locking the target
/// versions `FOR SHARE`, refusing tombstoned versions with `409 evidence_tombstoned`, and refusing
/// any missing or cross-workspace document, and one the member may not open, with
/// `422 unknown_evidence_document`.
pub(crate) async fn resolve_evidence_documents(
    connection: &mut PgConnection,
    member: &Member,
    document_ids: &[i64],
) -> Result<Vec<(i64, i32)>, AppError> {
    if document_ids.is_empty() {
        return Ok(Vec::new());
    }
    for &document in document_ids {
        if !is_nameable(&mut *connection, member, document)
            .await
            .map_err(database_unavailable)?
        {
            return Err(unprocessable(ErrorCode::UnknownEvidenceDocument));
        }
    }
    let workspace_id = member.workspace_id.as_str();
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':uploaded_documents', 0)
         )",
    )
    .bind(workspace_id)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let resolved = sqlx::query_as::<_, (i64, i32, bool)>(
        "SELECT v.document_id, v.version, v.tombstoned_at IS NOT NULL AS tombstoned
         FROM evidence_document_versions v
         WHERE v.workspace_id = $1
           AND v.document_id = ANY($2)
           AND NOT EXISTS (
               SELECT 1 FROM evidence_document_versions newer
               WHERE newer.workspace_id = v.workspace_id
                 AND newer.document_id = v.document_id
                 AND newer.version > v.version
           )
         ORDER BY v.document_id ASC, v.version ASC
         FOR SHARE OF v",
    )
    .bind(workspace_id)
    .bind(document_ids)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    if resolved.iter().any(|(_, _, tombstoned)| *tombstoned) {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    if resolved.len() != document_ids.len() {
        return Err(unprocessable(ErrorCode::UnknownEvidenceDocument));
    }
    Ok(resolved
        .into_iter()
        .map(|(doc_id, version, _)| (doc_id, version))
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn append_history(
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
) -> Result<(), AppError> {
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
    .map_err(database_input)?;
    Ok(())
}

/// Ends the locked, approved changes `ids` as not carried out, each with its own history entry and
/// activity event.
pub(crate) async fn end_not_carried_out(
    connection: &mut PgConnection,
    member: &Member,
    ids: &[i64],
    reason: &str,
    request_id: &str,
    request_digest: &[u8],
) -> Result<(), AppError> {
    sqlx::query(
        "WITH ended AS (
             UPDATE change_records
             SET state = 'not_carried_out',
                 closed_at = statement_timestamp(),
                 closed_by_member_id = $3,
                 closure_note = $4,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = ANY($2)
         ), history AS (
             INSERT INTO change_record_history
                 (workspace_id, change_id, action, actor_member_id, from_state, to_state, note,
                  request_id, request_digest)
             SELECT $1, id, $5, $3, 'approved', 'not_carried_out', $4, $6, $7
             FROM unnest($2::bigint[]) id
         )
         INSERT INTO access_events (workspace_id, member_id, kind, change_record_id)
         SELECT $1, $3, 'change_record_not_carried_out', id FROM unnest($2::bigint[]) id",
    )
    .bind(&member.workspace_id)
    .bind(ids)
    .bind(&member.member_id)
    .bind(reason)
    .bind(ChangeHistoryAction::NotCarriedOut.as_str())
    .bind(request_id)
    .bind(request_digest)
    .execute(connection)
    .await
    .map_err(database_input)?;
    Ok(())
}

/// Checks whether `(workspace, change, actor, request_id)` was already recorded on this change.
/// Returns `Ok(true)` if the exact same request digest was already applied, `Err(409 request_id_reused)`
/// if the same request ID was sent with a different payload/action, or `Ok(false)` if new.
pub(crate) async fn check_transition_replay(
    connection: &mut PgConnection,
    workspace_id: &str,
    change_id: i64,
    actor_member_id: &str,
    request_id: &str,
    request_digest: &[u8],
) -> Result<bool, AppError> {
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
    .map_err(database_unavailable)?;
    match existing {
        None => Ok(false),
        Some(Some(saved)) if saved.as_slice() == request_digest => Ok(true),
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

pub async fn record_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    kind: &str,
    change_id: Option<i64>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, change_record_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(kind)
    .bind(change_id)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

pub(crate) async fn record_api_token_activity(
    connection: &mut PgConnection,
    workspace_id: &str,
    creator_member_id: &str,
    api_token_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id)
         VALUES ($1, $2, 'api_token_change_recorded', $3)",
    )
    .bind(workspace_id)
    .bind(creator_member_id)
    .bind(api_token_id)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

pub(crate) fn parse_path_change_id(raw: &str) -> Result<i64, AppError> {
    parse_positive_id(raw).ok_or_else(not_found)
}

pub(crate) fn parse_cursor_id(raw: &str) -> Result<i64, AppError> {
    positive_id(raw)
}

/// The detail view and close transaction must agree on who can decide.
fn independent_approver_sql(workspace: &str, requester: &str) -> String {
    let eligible = crate::route_guard::APPROVE.member_sql("m");
    let independent = crate::independence::predicate(workspace, requester, "m.member_id");
    format!(
        "EXISTS (SELECT 1 FROM workspace_members m
                     WHERE m.workspace_id = {workspace} AND {eligible} AND {independent})"
    )
}

/// Returns true when the workspace has at least one independent active member
/// who holds workspace approval rights (`APPROVE`), so independent review of an emergency change is
/// possible without deadlocking a sole-operator workspace.
pub(crate) async fn has_other_active_approver(
    connection: &mut PgConnection,
    workspace_id: &str,
    requester_member_id: &str,
) -> Result<bool, AppError> {
    let available = independent_approver_sql("$1", "$2::text");
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!("SELECT {available}")))
        .bind(workspace_id)
        .bind(requester_member_id)
        .fetch_one(connection)
        .await
        .map_err(database_unavailable)
}

pub(crate) fn self_approval_refused() -> AppError {
    forbidden(ErrorCode::SelfApprovalNotAllowed)
}

pub(crate) fn self_rejection_refused() -> AppError {
    forbidden(ErrorCode::SelfRejectionNotAllowed)
}
