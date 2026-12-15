use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use super::{PINNED_REQUEST_JOINS, REQUEST_AWAITING_SUBMISSION, pinned_request_fields};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::{
        PAGE_SIZE, TODAY_UTC, date_overdue,
        evidence_schedule::periods::{PersonRef, person},
    },
    errors::{self, invalid},
    validation::positive_id,
};

#[derive(Clone, Copy, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum OverdueScope {
    #[default]
    Mine,
    All,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OverdueQuery {
    #[serde(default)]
    scope: OverdueScope,
    after_due_on: Option<String>,
    after_id: Option<String>,
    after_control_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct OverdueCursor {
    due_on: NaiveDate,
    id: String,
    control_id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct OverdueEvidenceRequest {
    id: String,
    #[serde(alias = "control_id")]
    control_id: String,
    #[serde(alias = "control_revision")]
    control_revision: i32,
    #[serde(alias = "control_title")]
    control_title: String,
    prompt: String,
    #[serde(alias = "assignee_member_id")]
    assignee_member_id: String,
    #[serde(alias = "assignee_active")]
    assignee_active: bool,
    /// The assignee; `active` is whether they still belong to the workspace.
    assignee: PersonRef,
    #[serde(alias = "due_on")]
    due_on: NaiveDate,
    #[serde(alias = "requested_at")]
    requested_at: DateTime<Utc>,
    #[serde(alias = "requested_by_member_id")]
    requested_by_member_id: String,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: NaiveDate,
    total_overdue: i64,
    requests: DbJson<Vec<OverdueEvidenceRequest>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OverdueEvidenceRequests {
    access: Member,
    scope: OverdueScope,
    as_of: NaiveDate,
    /// Total open and overdue requests in the selected scope, independent of paging.
    total_overdue: i64,
    requests: Vec<OverdueEvidenceRequest>,
    #[schema(required = true)]
    next_after: Option<OverdueCursor>,
}

#[utoipa::path(
    get,path="/api/workspace/readiness/evidence-requests",operation_id="listOverdueEvidenceRequests",
    params(
        ("scope"=Option<OverdueScope>,Query,description="Mine (default) or all assigned operators in this workspace"),
        ("afterDueOn"=Option<String>,Query,description="Due date from nextAfter"),
        ("afterId"=Option<String>,Query,description="Request ID from nextAfter"),
        ("afterControlId"=Option<String>,Query,description="Control ID from nextAfter")
    ),
    responses(
        (status=200,description="UTC snapshot of open, overdue evidence work and up to 30 pinned requests",body=OverdueEvidenceRequests),
        (status=400,description="Invalid scope or cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Overdue evidence work unavailable in this scope",body=ApiError),
        (status=500,description="Overdue evidence work could not be read",body=ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<OverdueQuery>, QueryRejection>,
) -> Result<Json<OverdueEvidenceRequests>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let cursor = match (
        query.after_due_on.as_deref(),
        query.after_id.as_deref(),
        query.after_control_id.as_deref(),
    ) {
        (None, None, None) => None,
        (Some(due), Some(id), Some(control)) => {
            let date = due.parse::<NaiveDate>().map_err(|_| invalid())?;
            if date.to_string() != due || !(1..=9999).contains(&date.year()) {
                return Err(invalid());
            }
            Some((date, positive_id(id)?, positive_id(control)?))
        }
        _ => return Err(invalid()),
    };
    let assignee_filter = match query.scope {
        OverdueScope::Mine => "AND request.assignee_member_id=input.assignee_member_id",
        OverdueScope::All => "",
    };
    let cursor_filter = if cursor.is_some() {
        "WHERE (request.due_on,request.id,request.control_id) > (input.after_due_on,input.after_id,input.after_control_id)"
    } else {
        ""
    };
    let overdue = date_overdue("request.due_on");
    let snapshot:Snapshot=sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH input AS NOT MATERIALIZED (
            SELECT {TODAY_UTC} AS as_of,
                   $2::text AS assignee_member_id,$3::date AS after_due_on,$4::bigint AS after_id,$5::bigint AS after_control_id
         ), matching AS NOT MATERIALIZED (
            SELECT request.workspace_id,request.control_id,request.id,request.control_revision,request.later_control_revision,
                   request.prompt,request.assignee_member_id,request.due_on,request.requested_at,request.requested_by_member_id
            FROM control_evidence_requests request
            JOIN program_controls control
              ON (control.workspace_id,control.id)=(request.workspace_id,request.control_id)
            CROSS JOIN input
            WHERE request.workspace_id=$1
              AND control.retired_at IS NULL
              AND {overdue} {assignee_filter}
              AND {REQUEST_AWAITING_SUBMISSION}
         ), page AS MATERIALIZED (
            SELECT request.* FROM matching request CROSS JOIN input {cursor_filter}
            ORDER BY request.due_on,request.id,request.control_id LIMIT $6
         )
         SELECT input.as_of,(SELECT count(*) FROM matching) AS total_overdue,
            COALESCE((SELECT jsonb_agg(projection ORDER BY projection.due_on,projection.id::bigint,projection.control_id::bigint)
                FROM (SELECT {fields},{assignee} AS assignee FROM page request {PINNED_REQUEST_JOINS}) projection), '[]'::jsonb) AS requests
         FROM input",
        assignee = person("request.assignee_member_id"),
        fields = pinned_request_fields(),
    ))).bind(&member.workspace_id).bind(&member.member_id)
      .bind(cursor.map(|(due,_,_)|due)).bind(cursor.map(|(_,id,_)|id)).bind(cursor.map(|(_,_,control)|control))
      .bind((PAGE_SIZE+1) as i64).fetch_one(&mut *tx).await.map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let DbJson(mut requests) = snapshot.requests;
    let next_after = if requests.len() > PAGE_SIZE {
        requests.truncate(PAGE_SIZE);
        requests.last().map(|request| OverdueCursor {
            due_on: request.due_on,
            id: request.id.clone(),
            control_id: request.control_id.clone(),
        })
    } else {
        None
    };
    Ok(Json(OverdueEvidenceRequests {
        access: member,
        scope: query.scope,
        as_of: snapshot.as_of,
        total_overdue: snapshot.total_overdue,
        requests,
        next_after,
    }))
}
