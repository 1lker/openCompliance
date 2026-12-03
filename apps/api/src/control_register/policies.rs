use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{ControlQuery, PAGE_SIZE, invalid, not_found, operator, positive_id, text};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error, valid_id,
};

pub(crate) mod acknowledgements;
pub(crate) mod transitions;

const REVISION_SELECT: &str = "SELECT draft.policy_id::text AS policy_id,draft.revision,draft.title,draft.content,
    draft.created_at,draft.created_by_member_id,
    CASE WHEN review.revision IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'decision',review.decision,'reason',review.reason,'reviewedAt',review.reviewed_at,'reviewedByMemberId',review.reviewed_by_member_id
    ) END AS review,
    CASE WHEN publication.revision IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'publishedAt',publication.published_at,'publishedByMemberId',publication.published_by_member_id
    ) END AS publication
    FROM program_policy_revisions draft
    LEFT JOIN program_policy_reviews review USING (workspace_id,policy_id,revision)
    LEFT JOIN program_policy_publications publication USING (workspace_id,policy_id,revision)
    WHERE draft.workspace_id=$1 AND draft.policy_id=$2";
const SUMMARY_SELECT: &str = "SELECT policy.id::text AS id,head.title,head.revision AS current_revision,
    CASE WHEN publication.revision=head.revision THEN 'published'
         ELSE COALESCE(review.decision::text,'draft') END::policy_revision_state AS current_state,
    publication.revision AS latest_published_revision,publication.published_at AS last_published_at,
    policy.created_at,policy.created_by_member_id
    FROM program_policies policy
    JOIN LATERAL (
        SELECT revision,title FROM program_policy_revisions
        WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
    ) head ON TRUE
    LEFT JOIN program_policy_reviews review
      ON (review.workspace_id,review.policy_id,review.revision)=(policy.workspace_id,policy.id,head.revision)
    LEFT JOIN LATERAL (
        SELECT revision,published_at FROM program_policy_publications
        WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
    ) publication ON TRUE
    WHERE policy.workspace_id=$1";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreatePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    title: String,
    /// Plain text, up to 16,000 Unicode characters.
    content: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevisePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    title: String,
    /// Plain text, up to 16,000 Unicode characters.
    content: String,
}

#[derive(Deserialize, Serialize, PartialEq, sqlx::Type, ToSchema, Clone, Copy)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "policy_review_decision", rename_all = "snake_case")]
enum PolicyReviewDecision {
    Approved,
    ChangesRequested,
}

#[derive(Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "policy_revision_state", rename_all = "snake_case")]
enum PolicyRevisionState {
    Draft,
    Approved,
    ChangesRequested,
    Published,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyReview {
    decision: PolicyReviewDecision,
    reason: String,
    reviewed_at: DateTime<Utc>,
    reviewed_by_member_id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyPublication {
    published_at: DateTime<Utc>,
    published_by_member_id: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyRevision {
    policy_id: String,
    revision: i32,
    title: String,
    content: String,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
    #[sqlx(json)]
    #[schema(required = true)]
    review: Option<PolicyReview>,
    #[sqlx(json)]
    #[schema(required = true)]
    publication: Option<PolicyPublication>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicySummary {
    id: String,
    title: String,
    current_revision: i32,
    current_state: PolicyRevisionState,
    #[schema(required = true)]
    latest_published_revision: Option<i32>,
    #[schema(required = true)]
    last_published_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyPage {
    access: Member,
    policies: Vec<PolicySummary>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyDetail {
    access: Member,
    policy: PolicySummary,
    current_revision: PolicyRevision,
    #[schema(required = true)]
    last_published_revision: Option<PolicyRevision>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyRevisionPage {
    access: Member,
    revisions: Vec<PolicyRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct PolicyRevisionResponse {
    access: Member,
    revision: PolicyRevision,
}

#[utoipa::path(
    get, path="/api/program/policies", operation_id="listProgramPolicies",
    params(("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 policy summaries in the operator workspace",body=PolicyPage),
        (status=400,description="Invalid cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policies unavailable in this scope",body=ApiError),
        (status=500,description="Policies could not be read",body=ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyPage>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut policies = sqlx::query_as::<_, PolicySummary>(&format!(
        "{SUMMARY_SELECT} AND ($2::bigint IS NULL OR policy.id<$2) ORDER BY policy.id DESC LIMIT $3"
    ))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if policies.len() > PAGE_SIZE {
        policies.truncate(PAGE_SIZE);
        policies.last().map(|policy| policy.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(PolicyPage {
        access: member,
        policies,
        next_before,
    }))
}

#[utoipa::path(
    get, path="/api/program/policies/{id}", operation_id="getProgramPolicy",
    params(("id"=String,Path,description="Policy ID")),
    responses(
        (status=200,description="Current draft and retained last published revision, if any",body=PolicyDetail),
        (status=400,description="Invalid policy ID",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=500,description="Policy could not be read",body=ApiError)
    )
)]
pub(crate) async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PolicyDetail>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let id = positive_id(&id)?;
    require_policy(&mut tx, &member, id, false).await?;
    let policy = sqlx::query_as::<_, PolicySummary>(&format!("{SUMMARY_SELECT} AND policy.id=$2"))
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
    let current_revision = revision(&mut tx, &member, id, policy.current_revision).await?;
    let last_published_revision = match policy.latest_published_revision {
        Some(published) => Some(revision(&mut tx, &member, id, published).await?),
        None => None,
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(PolicyDetail {
        access: member,
        policy,
        current_revision,
        last_published_revision,
    }))
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/revisions", operation_id="listProgramPolicyRevisions",
    params(("id"=String,Path,description="Policy ID"),("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 retained revisions, newest first",body=PolicyRevisionPage),
        (status=400,description="Invalid policy ID or revision cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=500,description="Policy revisions could not be read",body=ApiError)
    )
)]
pub(crate) async fn history(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyRevisionPage>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(revision_number).transpose()?;
    require_policy(&mut tx, &member, id, false).await?;
    let mut revisions=sqlx::query_as::<_,PolicyRevision>(&format!("{REVISION_SELECT} AND ($3::integer IS NULL OR draft.revision<$3) ORDER BY draft.revision DESC LIMIT $4"))
        .bind(&member.workspace_id).bind(id).bind(before).bind((PAGE_SIZE+1) as i64).fetch_all(&mut *tx).await.map_err(access::unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions
            .last()
            .map(|revision| revision.revision.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(PolicyRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path="/api/program/policies", operation_id="createProgramPolicy",request_body=CreatePolicy,
    responses(
        (status=200,description="Original revision for an exact request",body=PolicyRevisionResponse),
        (status=201,description="Initial policy draft recorded",body=PolicyRevisionResponse),
        (status=400,description="Invalid policy fields",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy library unavailable in this scope",body=ApiError),
        (status=409,description="Request ID already used for different content",body=ApiError),
        (status=500,description="Policy could not be saved",body=ApiError)
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreatePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (title, content) = normalize(&input.title, &input.content)?;
    let created=sqlx::query_scalar::<_,i64>(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id)
         VALUES ($1,$2,$3) ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING id",
    ).bind(&member.workspace_id).bind(&member.member_id).bind(&input.request_id)
      .fetch_optional(&mut *tx).await.map_err(access::unavailable)?;
    let (status, revision) = if let Some(id) = created {
        (
            StatusCode::CREATED,
            insert_revision(&mut tx, &member, id, 1, &title, &content, None).await?,
        )
    } else {
        let id=sqlx::query_scalar::<_,i64>("SELECT id FROM program_policies WHERE workspace_id=$1 AND created_by_member_id=$2 AND request_id=$3")
            .bind(&member.workspace_id).bind(&member.member_id).bind(&input.request_id).fetch_one(&mut *tx).await.map_err(access::unavailable)?;
        let saved = revision(&mut tx, &member, id, 1).await?;
        if saved.title != title || saved.content != content {
            return Err(conflict("request_id_reused"));
        }
        (StatusCode::OK, saved)
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/revisions", operation_id="appendProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID")),request_body=RevisePolicy,
    responses(
        (status=200,description="Original draft for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="New immutable draft revision",body=PolicyRevisionResponse),
        (status=400,description="Invalid input",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Stale revision or conflicting request ID",body=ApiError),
        (status=500,description="Policy draft could not be saved",body=ApiError)
    )
)]
pub(crate) async fn revise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RevisePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let (title, content) = normalize(&input.title, &input.content)?;
    require_policy(&mut tx, &member, id, true).await?;
    let previous = sqlx::query_as::<_, PolicyRevision>(&format!(
        "{REVISION_SELECT} AND draft.created_by_member_id=$3 AND draft.request_id=$4"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let (status, revision) = if let Some(saved) = previous {
        if saved.revision - 1 != input.expected_revision
            || saved.title != title
            || saved.content != content
        {
            return Err(conflict("request_id_reused"));
        }
        (StatusCode::OK, saved)
    } else {
        require_current(&mut tx, &member, id, input.expected_revision).await?;
        let next = input
            .expected_revision
            .checked_add(1)
            .ok_or_else(|| conflict("revision_limit_reached"))?;
        (
            StatusCode::CREATED,
            insert_revision(
                &mut tx,
                &member,
                id,
                next,
                &title,
                &content,
                Some(&input.request_id),
            )
            .await?,
        )
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

fn normalize(title: &str, content: &str) -> Result<(String, String), ApiFailure> {
    let title = text(title, 160)?;
    let content = content.replace("\r\n", "\n");
    if title.chars().any(char::is_control)
        || content.trim().is_empty()
        || content.chars().count() > 16000
        || content
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return Err(invalid());
    }
    Ok((title, content))
}

fn bind_actor(
    member: &Member,
    workspace: &str,
    actor: &str,
    request_id: &str,
) -> Result<(), ApiFailure> {
    if member.workspace_id != workspace {
        return Err(not_found());
    }
    if member.member_id != actor {
        return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

async fn require_policy(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    write: bool,
) -> Result<(), ApiFailure> {
    let lock = if write { "FOR UPDATE" } else { "FOR SHARE" };
    sqlx::query_scalar::<_, bool>(&format!(
        "SELECT true FROM program_policies WHERE workspace_id=$1 AND id=$2 {lock}"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn require_current(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    expected: i32,
) -> Result<(), ApiFailure> {
    let current=sqlx::query_scalar::<_,i32>(
        "SELECT revision FROM program_policy_revisions WHERE workspace_id=$1 AND policy_id=$2 ORDER BY revision DESC LIMIT 1",
    ).bind(&member.workspace_id).bind(id).fetch_one(connection).await.map_err(access::unavailable)?;
    if current != expected {
        return Err(conflict("revision_changed"));
    }
    Ok(())
}

async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
    title: &str,
    content: &str,
    request_id: Option<&str>,
) -> Result<PolicyRevision, ApiFailure> {
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    ).bind(&member.workspace_id).bind(id).bind(number).bind(title).bind(content).bind(&member.member_id).bind(request_id)
     .execute(&mut *connection).await.map_err(access::unavailable)?;
    record_event(connection, member, id, number, "policy_revision_recorded").await?;
    revision(connection, member, id, number).await
}

async fn revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
) -> Result<PolicyRevision, ApiFailure> {
    sqlx::query_as(&format!("{REVISION_SELECT} AND draft.revision=$3"))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(number)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    kind: &str,
) -> Result<(), ApiFailure> {
    sqlx::query("INSERT INTO access_events (workspace_id,member_id,kind,policy_id,policy_revision) VALUES ($1,$2,$3,$4,$5)")
        .bind(&member.workspace_id).bind(&member.member_id).bind(kind).bind(id).bind(revision)
        .execute(connection).await.map_err(access::unavailable)?;
    Ok(())
}

fn revision_number(value: &str) -> Result<i32, ApiFailure> {
    i32::try_from(positive_id(value)?).map_err(|_| invalid())
}

fn conflict(code: &'static str) -> ApiFailure {
    api_error(StatusCode::CONFLICT, code)
}
