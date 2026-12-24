//! A member's in-app inbox: the events they chose to see in the app, newest first, with an unread
//! count. It needs no email or webhook set up, so every member of every server can use it.

use axum::{
    Json,
    extract::{Query, State, rejection::JsonRejection, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{message::Message, still_open};
use crate::{
    ApiError, AppError, AppState,
    access::{self, DEMO_WORKSPACE, Member},
    errors, validation,
};

/// Items listed per page, as the SQL `LIMIT` type. A page that would end inside a run of failed
/// checks goes on to the end of that run.
const PAGE_SIZE: i64 = open_compliance_core::limits::PAGE_SIZE as i64;
/// Ids one request may mark as read.
const MARK_LIMIT: usize = 100;

/// Where an item without access leads.
const INBOX_PATH: &str = "/inbox";

/// The event one collection run records once for each source whose checks failed.
const RUN_EVENT: &str = "check_failed";

/// Puts `message` in a member's inbox once per `key`. Returns whether it was added.
pub(crate) async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    key: &str,
    message: &Message,
) -> Result<bool, sqlx::Error> {
    let Some(category) = message.category() else {
        return Ok(false);
    };
    let (target_kind, target_id) = message.target(key);
    let inserted = sqlx::query(
        "INSERT INTO in_app_notifications
             (workspace_id, recipient_member_id, category, event_kind, dedupe_key, title,
              target_kind, target_id, target_title, link_path)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $6, $9)
         ON CONFLICT (workspace_id, recipient_member_id, dedupe_key) DO NOTHING",
    )
    .bind(workspace)
    .bind(member)
    .bind(category.as_str())
    .bind(message.event())
    .bind(key)
    .bind(message.digest_line())
    .bind(target_kind)
    .bind(target_id)
    .bind(message.link_path())
    .execute(connection)
    .await?;
    Ok(inserted.rows_affected() > 0)
}

/// Removes inbox items older than the workspace keeps notices. Without a choice they stay.
pub(crate) async fn prune(connection: &mut PgConnection) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM in_app_notifications item
         USING workspace_notice_retention own
         WHERE own.workspace_id = item.workspace_id
           AND item.created_at < statement_timestamp() - make_interval(days => own.retention_days)",
    )
    .execute(connection)
    .await?
    .rows_affected())
}

fn require_non_demo(member: &Member) -> Result<(), AppError> {
    if member.workspace_id == DEMO_WORKSPACE {
        return Err(errors::not_found());
    }
    Ok(())
}

/// One event in the inbox.
#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct InboxItem {
    id: i64,
    category: String,
    /// The kind of event, as the delivery log names it.
    event: String,
    title: String,
    /// The signed-in page the event is about.
    link_path: String,
    created_at: DateTime<Utc>,
    read_at: Option<DateTime<Utc>>,
    /// The member may no longer open the record: the title is empty and the link is the inbox itself.
    #[sqlx(default)]
    access_ended: bool,
}

/// A page of the member's inbox, newest first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Inbox {
    access: Member,
    items: Vec<InboxItem>,
    /// Items the member has not opened, across all pages.
    unread: i64,
    /// Pass as `before` for the next page; absent on the last.
    next_before: Option<i64>,
}

/// How many inbox items the member has not opened.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InboxUnread {
    access: Member,
    unread: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxQuery {
    before: Option<String>,
}

/// Which items to mark as read: some by id, or every one.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkInboxReadRequest {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    all: bool,
}

async fn unread(connection: &mut PgConnection, member: &Member) -> Result<i64, AppError> {
    sqlx::query_scalar(
        "SELECT count(*) FROM in_app_notifications
         WHERE workspace_id = $1 AND recipient_member_id = $2 AND read_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The items a page still needs after `last` so that it does not end inside a run of failed checks.
/// The inbox shows a run as one row with its number of failed checks, and a run cut by the page
/// end would show too few. An item names no run, so a run is the failed checks recorded in the same
/// minute, as the page groups them; whatever was recorded between them comes along.
async fn rest_of_run(
    connection: &mut PgConnection,
    member: &Member,
    last: &InboxItem,
) -> Result<Vec<InboxItem>, AppError> {
    if last.event != RUN_EVENT {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT id, category, event_kind AS event, title, link_path, created_at, read_at
         FROM in_app_notifications
         WHERE workspace_id = $1 AND recipient_member_id = $2 AND id < $3
           AND id >= (SELECT min(id) FROM in_app_notifications
                      WHERE workspace_id = $1 AND recipient_member_id = $2 AND id < $3
                        AND event_kind = $4
                        AND date_trunc('minute', created_at) = date_trunc('minute', $5::timestamptz))
         ORDER BY id DESC",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(last.id)
    .bind(RUN_EVENT)
    .bind(last.created_at)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The cursor for the page after `last`, when the member has older items.
async fn older_than(
    connection: &mut PgConnection,
    member: &Member,
    last: Option<&InboxItem>,
) -> Result<Option<i64>, AppError> {
    let Some(last) = last else {
        return Ok(None);
    };
    let has_older: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM in_app_notifications
                        WHERE workspace_id = $1 AND recipient_member_id = $2 AND id < $3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(last.id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(has_older.then_some(last.id))
}

#[utoipa::path(
    get, path = "/api/me/inbox", operation_id = "getMyInbox",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "The signed-in member's inbox, newest first, and how many items they have not opened", body = Inbox),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "The inbox could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<InboxQuery>, QueryRejection>,
) -> Result<Json<Inbox>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|before| validation::parse_positive_id(before).ok_or_else(errors::invalid))
        .transpose()?;
    let mut items: Vec<InboxItem> = sqlx::query_as(
        "SELECT id, category, event_kind AS event, title, link_path, created_at, read_at
         FROM in_app_notifications
         WHERE workspace_id = $1 AND recipient_member_id = $2 AND ($3::bigint IS NULL OR id < $3)
         ORDER BY id DESC
         LIMIT $4",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(before)
    .bind(PAGE_SIZE + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut next_before = None;
    if items.len() as i64 > PAGE_SIZE {
        items.truncate(PAGE_SIZE as usize);
        if let Some(last) = items.last() {
            let rest = rest_of_run(&mut tx, &member, last).await?;
            items.extend(rest);
        }
        next_before = older_than(&mut tx, &member, items.last()).await?;
    }
    for item in &mut items {
        let len = super::message::notification_path(&item.link_path).len();
        item.link_path.truncate(len);
        let open = still_open::inbox_item_open(
            &mut tx,
            &member,
            &item.event,
            &item.category,
            &item.link_path,
        )
        .await
        .map_err(errors::database_unavailable)?;
        if !open {
            item.access_ended = true;
            item.title.clear();
            item.link_path = INBOX_PATH.to_owned();
        }
    }
    let unread = unread(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Inbox {
        access: member,
        items,
        unread,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/me/inbox/unread", operation_id = "getMyInboxUnread",
    responses(
        (status = 200, description = "How many inbox items the signed-in member has not opened", body = InboxUnread),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "The inbox could not be read", body = ApiError)
    )
)]
pub async fn count_unread(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<InboxUnread>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let unread = unread(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(InboxUnread {
        access: member,
        unread,
    }))
}

#[utoipa::path(
    post, path = "/api/me/inbox/read", operation_id = "markMyInboxRead",
    request_body = MarkInboxReadRequest,
    responses(
        (status = 200, description = "The items are marked as read; the unread count that remains", body = InboxUnread),
        (status = 400, description = "Neither ids nor all, both, or too many ids", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "The items could not be marked", body = ApiError)
    )
)]
pub async fn mark_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<MarkInboxReadRequest>, JsonRejection>,
) -> Result<Json<InboxUnread>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.all != input.ids.is_empty() || input.ids.len() > MARK_LIMIT {
        return Err(errors::invalid());
    }
    sqlx::query(
        "UPDATE in_app_notifications SET read_at = statement_timestamp()
         WHERE workspace_id = $1 AND recipient_member_id = $2 AND read_at IS NULL
           AND ($3 OR id = ANY($4))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(input.all)
    .bind(&input.ids)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let unread = unread(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(InboxUnread {
        access: member,
        unread,
    }))
}
