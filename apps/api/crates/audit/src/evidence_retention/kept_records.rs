//! How long a workspace keeps two kinds of records that are not evidence classes: the notices of
//! its members, and the cookie choices of its website visitors. Nothing is deleted until the
//! workspace chooses a period. The record of which notices were sent stays either way: it proves a
//! reminder went out and keeps the same notice from being sent again.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgConnection, PgPool};

use super::{
    activity::{
        EVENT_RETENTION_RULE_UPDATED, LifecycleEvent, TARGET_RETENTION_RULE, record_lifecycle_event,
    },
    types::{
        CookieConsentRetentionResponse, KeptRecords, MIN_RETENTION_DAYS, NoticeRetentionResponse,
        UpdateKeptRecordsRequest,
    },
};
use crate::{
    ApiError, AppError, AppState, access,
    errors::{database_unavailable, invalid},
    limits::TEXT_MAX,
    people::{PersonRef, person_sql},
    validation::optional_text,
};

/// The longest period the database accepts (one hundred years).
const LONGEST_DAYS: i32 = 36_500;

/// Cookie choices one statement deletes, so a long first clean-up holds no long lock.
const PRUNE_BATCH: i64 = 5_000;

/// A kind of record with a period of its own.
struct Kind {
    /// What the Activity event of a change names as its rule.
    rule: &'static str,
    read: &'static str,
    save: &'static str,
}

/// The statements for a kind whose period is in `$table`. `$count` counts what workspace `$1` holds.
macro_rules! kind {
    ($rule:literal, $table:literal, $count:literal) => {
        Kind {
            rule: $rule,
            read: concat!(
                "SELECT own.retention_days, own.updated_at,
                        CASE WHEN own.workspace_id IS NOT NULL THEN ",
                person_sql!("own.workspace_id", "own.updated_by_member_id"),
                " END AS updated_by, (",
                $count,
                ") AS record_count
                 FROM (SELECT $1::text AS id) asked
                 LEFT JOIN ",
                $table,
                " own ON own.workspace_id = asked.id"
            ),
            save: concat!(
                "INSERT INTO ",
                $table,
                " AS own (workspace_id, retention_days, updated_by_member_id)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (workspace_id) DO UPDATE SET
                     retention_days = EXCLUDED.retention_days,
                     updated_by_member_id = EXCLUDED.updated_by_member_id,
                     updated_at = statement_timestamp()
                 WHERE own.retention_days IS DISTINCT FROM EXCLUDED.retention_days"
            ),
        }
    };
}

const NOTICES: Kind = kind!(
    "notices",
    "workspace_notice_retention",
    "SELECT count(*) FROM in_app_notifications WHERE workspace_id = $1"
);
const COOKIE_CONSENTS: Kind = kind!(
    "cookie_consents",
    "workspace_cookie_consent_retention",
    "SELECT count(*) FROM cookie_decisions
     WHERE site_key = (SELECT site_key FROM cookie_sites WHERE workspace_id = $1)"
);

#[derive(sqlx::FromRow)]
struct Row {
    retention_days: Option<i32>,
    #[sqlx(json(nullable))]
    updated_by: Option<PersonRef>,
    updated_at: Option<DateTime<Utc>>,
    record_count: i64,
}

async fn read(
    connection: &mut PgConnection,
    kind: &Kind,
    workspace: &str,
) -> Result<KeptRecords, sqlx::Error> {
    let row: Row = sqlx::query_as(kind.read)
        .bind(workspace)
        .fetch_one(connection)
        .await?;
    Ok(KeptRecords {
        retention_days: row.retention_days,
        record_count: row.record_count,
        updated_by: row.updated_by,
        updated_at: row.updated_at,
    })
}

/// The workspace's choice for notices, and how many inbox items it holds.
pub(super) async fn notices(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<KeptRecords, sqlx::Error> {
    read(connection, &NOTICES, workspace).await
}

/// The workspace's choice for cookie consent records, and how many it holds.
pub(super) async fn cookie_consents(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<KeptRecords, sqlx::Error> {
    read(connection, &COOKIE_CONSENTS, workspace).await
}

/// Saves the workspace's choice and returns it as it stands now.
async fn save(
    connection: &mut PgConnection,
    kind: &Kind,
    member: &access::Member,
    input: UpdateKeptRecordsRequest,
) -> Result<KeptRecords, AppError> {
    if input
        .retention_days
        .is_some_and(|days| !(MIN_RETENTION_DAYS..=LONGEST_DAYS).contains(&days))
    {
        return Err(invalid());
    }
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let workspace = &member.workspace_id;
    let changed = sqlx::query(kind.save)
        .bind(workspace)
        .bind(input.retention_days)
        .bind(&member.member_id)
        .execute(&mut *connection)
        .await
        .map_err(database_unavailable)?
        .rows_affected();
    if changed > 0 {
        record_lifecycle_event(
            connection,
            LifecycleEvent {
                workspace_id: workspace,
                actor_member_id: &member.member_id,
                kind: EVENT_RETENTION_RULE_UPDATED,
                evidence_class: None,
                target_kind: Some(TARGET_RETENTION_RULE),
                target_ref: Some(kind.rule),
                reason: reason.as_deref(),
                audit_engagement_id: None,
                metadata: json!({ "retentionDays": input.retention_days }),
            },
        )
        .await
        .map_err(database_unavailable)?;
    }
    read(connection, kind, workspace)
        .await
        .map_err(database_unavailable)
}

/// Removes cookie choices older than their workspace keeps them. Without a choice they stay.
pub async fn prune_cookie_consents(pool: &PgPool) -> Result<(), sqlx::Error> {
    let sites: Vec<String> = sqlx::query_scalar(
        "SELECT site.site_key
         FROM workspace_cookie_consent_retention own JOIN cookie_sites site USING (workspace_id)
         WHERE own.retention_days IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    for site in sites {
        // One site that fails must not hold up the ones after it.
        if let Err(error) = prune_site(pool, &site).await {
            tracing::warn!(%error, %site, "Clean-up of a website's cookie choices failed");
        }
    }
    Ok(())
}

/// Each statement reads the period again, so a change during a long clean-up counts at once. The
/// oldest rows come first in the index, so a pass with nothing due reads one batch.
async fn prune_site(pool: &PgPool, site: &str) -> Result<(), sqlx::Error> {
    while sqlx::query(
        "DELETE FROM cookie_decisions WHERE id IN (
             SELECT oldest.id
             FROM (SELECT id, recorded_at FROM cookie_decisions
                   WHERE site_key = $1 ORDER BY id LIMIT $2) oldest
             JOIN cookie_sites site ON site.site_key = $1
             JOIN workspace_cookie_consent_retention own USING (workspace_id)
             WHERE oldest.recorded_at
                   < statement_timestamp() - make_interval(days => own.retention_days))",
    )
    .bind(site)
    .bind(PRUNE_BATCH)
    .execute(pool)
    .await?
    .rows_affected()
        >= PRUNE_BATCH.unsigned_abs()
    {}
    Ok(())
}

#[utoipa::path(
    put,
    path = "/api/retention/notices",
    operation_id = "updateNoticeRetention",
    request_body = UpdateKeptRecordsRequest,
    responses(
        (status = 200, description = "The saved choice; older notices are removed in the background", body = NoticeRetentionResponse),
        (status = 400, description = "The period is out of range", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability is required", body = ApiError),
        (status = 500, description = "The choice could not be saved", body = ApiError)
    )
)]
pub async fn change_notices(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateKeptRecordsRequest>, JsonRejection>,
) -> Result<Json<NoticeRetentionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let notices = save(&mut tx, &NOTICES, &member, input).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(NoticeRetentionResponse {
        access: member,
        notices,
    }))
}

#[utoipa::path(
    put,
    path = "/api/retention/cookie-consents",
    operation_id = "updateCookieConsentRetention",
    request_body = UpdateKeptRecordsRequest,
    responses(
        (status = 200, description = "The saved choice; older cookie choices are removed in the background", body = CookieConsentRetentionResponse),
        (status = 400, description = "The period is out of range", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "role_not_allowed: the privacy capability is required", body = ApiError),
        (status = 500, description = "The choice could not be saved", body = ApiError)
    )
)]
pub async fn change_cookie_consents(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateKeptRecordsRequest>, JsonRejection>,
) -> Result<Json<CookieConsentRetentionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let cookie_consents = save(&mut tx, &COOKIE_CONSENTS, &member, input).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CookieConsentRetentionResponse {
        access: member,
        cookie_consents,
    }))
}
