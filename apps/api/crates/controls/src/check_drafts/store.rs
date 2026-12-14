use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, types::Json};

use super::types::{DraftAction, DraftActor, DraftEvent, DraftSource};
use crate::{access::Member, people::profile_display_name_sql};

pub(crate) struct NewDraft<'a> {
    pub(crate) request_id: &'a str,
    pub(crate) request_digest: &'a [u8],
    pub(crate) evidence_revision_digest: &'a str,
    pub(crate) model: &'a str,
    pub(crate) prompt_version: &'a str,
    pub(crate) sources: &'a [DraftSource],
    pub(crate) citations: &'a [String],
    pub(crate) text: &'a str,
}

pub(crate) struct NewEvent<'a> {
    pub(crate) draft_id: i64,
    pub(crate) version: i32,
    pub(crate) action: DraftAction,
    pub(crate) text: &'a str,
    pub(crate) request_id: &'a str,
    pub(crate) request_digest: &'a [u8],
}

#[derive(FromRow)]
pub(crate) struct DraftRow {
    pub(crate) id: i64,
    pub(crate) evidence_revision_digest: String,
    pub(crate) model: String,
    pub(crate) prompt_version: String,
    pub(crate) sources: Json<Vec<DraftSource>>,
    pub(crate) citations: Json<Vec<String>>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) version: i32,
    pub(crate) action: DraftAction,
    pub(crate) text: String,
}

#[derive(FromRow)]
pub(crate) struct Replay {
    pub(crate) check_id: String,
    pub(crate) request_digest: Vec<u8>,
}

#[derive(FromRow)]
struct EventRow {
    version: i32,
    action: DraftAction,
    actor_member_id: String,
    display_name: Option<String>,
    active: bool,
    recorded_at: DateTime<Utc>,
    text: String,
}

const DRAFT_COLUMNS: &str =
    "d.id, d.evidence_revision_digest, d.model, d.prompt_version, d.sources, d.citations,
    d.created_at, e.version, e.action, e.text
    FROM check_drafts d
    JOIN LATERAL (
        SELECT version, action, text FROM check_draft_events
        WHERE workspace_id = d.workspace_id AND check_id = d.check_id AND draft_id = d.id
        ORDER BY version DESC LIMIT 1
    ) e ON true";

pub(crate) async fn insert(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
    draft: NewDraft<'_>,
) -> Result<i64, sqlx::Error> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
             evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(&member.member_id)
    .bind(draft.request_id)
    .bind(draft.request_digest)
    .bind(draft.evidence_revision_digest)
    .bind(draft.model)
    .bind(draft.prompt_version)
    .bind(Json(draft.sources))
    .bind(Json(draft.citations))
    .fetch_one(&mut *connection)
    .await?;
    append(
        connection,
        member,
        check_id,
        NewEvent {
            draft_id: id,
            version: 1,
            action: DraftAction::Generated,
            text: draft.text,
            request_id: draft.request_id,
            request_digest: draft.request_digest,
        },
    )
    .await?;
    Ok(id)
}

pub(crate) async fn append(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
    event: NewEvent<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO check_draft_events (workspace_id, check_id, draft_id, version, action, text,
             actor_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(event.draft_id)
    .bind(event.version)
    .bind(event.action)
    .bind(event.text)
    .bind(&member.member_id)
    .bind(event.request_id)
    .bind(event.request_digest)
    .execute(connection)
    .await?;
    Ok(())
}

/// The check and payload digest an earlier generation or decision recorded under this request ID.
pub(crate) async fn replay(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<Replay>, sqlx::Error> {
    sqlx::query_as(
        "SELECT check_id, request_digest FROM check_draft_events
         WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn has_pending(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM check_drafts WHERE workspace_id = $1 AND check_id = $2 AND pending)",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .fetch_one(connection)
    .await
}

/// Marks an approved or dismissed draft closed so the check can take a new one.
pub(crate) async fn close(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
    draft_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE check_drafts SET pending = false WHERE workspace_id = $1 AND check_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(draft_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Every draft of the check, newest first.
pub(crate) async fn all(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
) -> Result<Vec<DraftRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DRAFT_COLUMNS} WHERE d.workspace_id = $1 AND d.check_id = $2 ORDER BY d.id DESC"
    )))
    .bind(&member.workspace_id)
    .bind(check_id)
    .fetch_all(connection)
    .await
}

/// Locks the draft row so concurrent decisions on one draft serialize.
pub(crate) async fn lock(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
    draft_id: i64,
) -> Result<Option<DraftRow>, sqlx::Error> {
    let exists = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM check_drafts WHERE workspace_id = $1 AND check_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(draft_id)
    .fetch_optional(&mut *connection)
    .await?;
    if exists.is_none() {
        return Ok(None);
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DRAFT_COLUMNS} WHERE d.workspace_id = $1 AND d.check_id = $2 AND d.id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(draft_id)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn history(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
    draft_id: i64,
) -> Result<Vec<DraftEvent>, sqlx::Error> {
    let rows: Vec<EventRow> = sqlx::query_as(concat!(
        "SELECT e.version, e.action, e.actor_member_id, ",
        profile_display_name_sql!("p"),
        " AS display_name,
                (p.deactivated_at IS NULL) AS active, e.recorded_at, e.text
         FROM check_draft_events e
         LEFT JOIN workspace_member_profiles p
           ON p.workspace_id = e.workspace_id AND p.member_id = e.actor_member_id
         WHERE e.workspace_id = $1 AND e.check_id = $2 AND e.draft_id = $3
         ORDER BY e.version DESC"
    ))
    .bind(&member.workspace_id)
    .bind(check_id)
    .bind(draft_id)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| DraftEvent {
            version: row.version,
            action: row.action,
            actor: DraftActor {
                id: row.actor_member_id,
                display_name: row.display_name.unwrap_or_default(),
                active: row.active,
            },
            recorded_at: row.recorded_at,
            text: row.text,
        })
        .collect())
}

/// Every observation of the check revision the operator read, as the model sees it.
pub(crate) fn sources(evidence: &Value) -> Result<Vec<DraftSource>, serde_json::Error> {
    serde_json::from_value(evidence["observations"].clone())
}
