use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error, check_review,
    people::{PersonRef, person_json},
};

const PAGE_SIZE: usize = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivityQuery {
    before: Option<String>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ActivityEvent {
    id: String,
    recorded_at: DateTime<Utc>,
    kind: String,
    /// Recorded member. For access issuance and revocation this is the affected member.
    member_id: String,
    #[schema(required = true)]
    check_id: Option<String>,
    #[schema(required = true)]
    external_finding_id: Option<String>,
    #[schema(required = true)]
    audit_engagement_id: Option<String>,
    #[schema(required = true)]
    audit_item_id: Option<String>,
    #[schema(required = true)]
    control_id: Option<String>,
    #[schema(required = true)]
    control_revision: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability_statement_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_revision: Option<i32>,
    /// Operator who made a membership change from the app.
    #[serde(skip_serializing_if = "Option::is_none")]
    actor_member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_version: Option<i32>,
    /// Member whose session an example role switch ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_member_id: Option<String>,
    /// The recorded member by display name.
    #[sqlx(json)]
    member: PersonRef,
    /// The operator who made a membership change, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    actor: Option<PersonRef>,
    /// The member whose session an example role switch ended, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    previous_member: Option<PersonRef>,
}

impl ActivityEvent {
    fn retain_target_ids(&mut self) {
        for target in [
            &mut self.check_id,
            &mut self.external_finding_id,
            &mut self.audit_engagement_id,
            &mut self.audit_item_id,
        ] {
            *target = target.take().filter(|id| {
                check_review::valid_revision(id)
                    || (!id.is_empty()
                        && !matches!(id.as_str(), "." | "..")
                        && id.len() <= 256
                        && id
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)))
            });
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityPage {
    access: Member,
    events: Vec<ActivityEvent>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/workspace/activity", operation_id = "listWorkspaceActivity",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 recorded workspace events, newest IDs first", body = ActivityPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Activity unavailable in this scope", body = ApiError),
        (status = 500, description = "Activity could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ActivityQuery>, QueryRejection>,
) -> Result<Json<ActivityPage>, ApiFailure> {
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let cursor = if before.is_some() { "AND id < $3" } else { "" };
    let statement = format!(
        "SELECT id::text AS id, occurred_at AS recorded_at, kind, member_id, check_id,
                {member}, {actor}, {previous_member},
                external_finding_id, audit_engagement_id, audit_item_id,
                control_id::text AS control_id, control_revision,
                applicability_statement_id::text AS applicability_statement_id,
                policy_id::text AS policy_id, policy_revision,
                actor_member_id, previous_role, role, previous_member_id,
                document_id::text AS document_id, document_version
         FROM access_events WHERE workspace_id=$1 {cursor}
         ORDER BY access_events.id DESC LIMIT $2",
        member = format_args!("{} AS member", person_json("$1", "access_events.member_id")),
        actor = format_args!(
            "{} AS actor",
            person_json("$1", "access_events.actor_member_id")
        ),
        previous_member = format_args!(
            "{} AS previous_member",
            person_json("$1", "access_events.previous_member_id")
        ),
    );
    let query = sqlx::query_as::<_, ActivityEvent>(&statement)
        .bind(&member.workspace_id)
        .bind((PAGE_SIZE + 1) as i64);
    let query = if let Some(id) = before {
        query.bind(id)
    } else {
        query
    };
    let mut events = query
        .fetch_all(&mut *tx)
        .await
        .map_err(access::unavailable)?;
    let next_before = if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        events.last().map(|event| event.id.clone())
    } else {
        None
    };
    for event in &mut events {
        event.retain_target_ids();
    }
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ActivityPage {
        access: member,
        events,
        next_before,
    }))
}

fn positive_id(value: &str) -> Result<i64, ApiFailure> {
    value
        .parse()
        .ok()
        .filter(|id: &i64| *id > 0 && id.to_string() == value)
        .ok_or_else(invalid)
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

#[cfg(test)]
mod tests;
