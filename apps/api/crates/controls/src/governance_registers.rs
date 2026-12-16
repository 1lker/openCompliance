use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::{PAGE_SIZE, current_control_definitions_including_retired},
    errors::{conflict, database_unavailable, forbidden, invalid, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};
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
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum GovernanceKind {
    Obligation,
    AiSystem,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema, FromRow)]
pub struct GovernanceLink {
    id: String,
    title: String,
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceRevision {
    id: String,
    revision: i32,
    kind: GovernanceKind,
    title: String,
    source: Option<String>,
    requirement: Option<String>,
    provider: Option<String>,
    purpose: Option<String>,
    risk_category: Option<String>,
    data_used: Option<String>,
    #[sqlx(json)]
    owner: PersonRef,
    #[sqlx(json)]
    links: Vec<GovernanceLink>,
    #[sqlx(json)]
    actor: PersonRef,
    recorded_at: DateTime<Utc>,
}

impl NamesPeople for GovernanceRevision {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner, &mut self.actor]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterQuery {
    kind: GovernanceKind,
    record: Option<String>,
    #[serde(default)]
    page: u32,
    q: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GovernancePage {
    access: Member,
    records: Vec<GovernanceRevision>,
    has_more: bool,
}

#[utoipa::path(
    get,
    path = "/api/governance",
    operation_id = "listGovernance",
    params(
        ("kind" = GovernanceKind, Query),
        ("record" = Option<String>, Query, description = "Record ID"),
        ("page" = Option<u32>, Query, description = "Zero-based page"),
        ("q" = Option<String>, Query)
    ),
    responses(
        (status = 200, description = "Current records", body = GovernancePage),
        (status = 400, description = "Invalid filters", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Record unavailable", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<RegisterQuery>, QueryRejection>,
) -> Result<Json<GovernancePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let record = query.record.as_deref().map(positive_id).transpose()?;
    let search = query
        .q
        .as_deref()
        .map(|q| text(q, limits::TITLE_MAX))
        .transpose()?;
    if record.is_some() && search.is_some() {
        return Err(invalid());
    }
    let mut records = sqlx::query_as::<_, GovernanceRevision>(concat!(
        "WITH latest AS (
            SELECT DISTINCT ON (record_id) * FROM governance_revisions
            WHERE workspace_id = $1 AND kind = $2 AND ($3::bigint IS NULL OR record_id = $3)
            ORDER BY record_id DESC, revision DESC
        )
        SELECT r.record_id::text AS id, r.revision, r.kind, r.title, r.source, r.requirement,
               r.provider, r.purpose, r.risk_category, r.data_used, r.links, r.recorded_at, ",
        person_sql!("r.workspace_id", "r.owner_member_id"),
        " AS owner,",
        person_sql!("r.workspace_id", "r.actor_member_id"),
        " AS actor
        FROM latest r
        WHERE $4::text IS NULL OR strpos(lower(concat_ws(' ', title, source, requirement,
              provider, purpose, risk_category, data_used)), lower($4)) > 0
        ORDER BY r.record_id DESC LIMIT $5 OFFSET $6"
    ))
    .bind(&member.workspace_id)
    .bind(query.kind)
    .bind(record)
    .bind(search)
    .bind(PAGE_SIZE as i64 + 1)
    .bind(i64::from(query.page) * PAGE_SIZE as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if record.is_some() && records.is_empty() {
        return Err(not_found());
    }
    let has_more = records.len() > PAGE_SIZE;
    records.truncate(PAGE_SIZE);
    people::as_seen_by(member.role, &mut records);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(GovernancePage {
        access: member,
        records,
        has_more,
    }))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WriteGovernance {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// Omit for a new record. Required for every subsequent change.
    expected_revision: Option<i32>,
    kind: GovernanceKind,
    title: String,
    /// Obligations require source and requirement. AI systems require provider, purpose, risk category and data used.
    source: Option<String>,
    requirement: Option<String>,
    provider: Option<String>,
    purpose: Option<String>,
    risk_category: Option<String>,
    data_used: Option<String>,
    owner_member_id: String,
    linked_ids: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct GovernanceReceipt {
    access: Member,
    id: String,
    revision: i32,
}

#[utoipa::path(
    post,
    path = "/api/governance",
    operation_id = "createGovernanceRecord",
    request_body = WriteGovernance,
    responses(
        (status = 200, description = "Request replayed", body = GovernanceReceipt),
        (status = 201, description = "Record created", body = GovernanceReceipt),
        (status = 400, description = "Invalid record", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Owner or link unavailable", body = ApiError),
        (status = 409, description = "Request ID reused", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WriteGovernance>, JsonRejection>,
) -> Result<(StatusCode, Json<GovernanceReceipt>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let (id, revision, inserted) = append(&mut tx, &member, None, input).await?;
    tx.commit().await.map_err(database_unavailable)?;
    let status = if inserted {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(GovernanceReceipt {
            access: member,
            id,
            revision,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/governance/{id}",
    operation_id = "reviseGovernanceRecord",
    params(("id" = String, Path, description = "Register record ID")),
    request_body = WriteGovernance,
    responses(
        (status = 200, description = "Edit recorded", body = GovernanceReceipt),
        (status = 400, description = "Invalid revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Record, owner or link unavailable", body = ApiError),
        (status = 409, description = "Revision changed or request ID reused", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<WriteGovernance>, JsonRejection>,
) -> Result<Json<GovernanceReceipt>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let (id, revision, _) = append(&mut tx, &member, Some(positive_id(&id)?), input).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(GovernanceReceipt {
        access: member,
        id,
        revision,
    }))
}

async fn append(
    db: &mut PgConnection,
    member: &Member,
    id: Option<i64>,
    input: WriteGovernance,
) -> Result<(String, i32, bool), AppError> {
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id)
        || !valid_id(&input.owner_member_id)
        || input.linked_ids.len() > PAGE_SIZE
    {
        return Err(invalid());
    }
    let revision = match (id, input.expected_revision) {
        (None, None) => 1,
        (Some(_), Some(n)) if n > 0 => n.checked_add(1).ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let title = text(&input.title, limits::TITLE_MAX)?;
    let field = |value: &Option<String>, required, max| match (value, required) {
        (Some(v), true) => text(v, max).map(Some),
        (None, false) => Ok(None),
        _ => Err(invalid()),
    };
    let ai = input.kind == GovernanceKind::AiSystem;
    let source = field(&input.source, !ai, limits::TITLE_MAX)?;
    let requirement = field(&input.requirement, !ai, limits::TEXT_MAX)?;
    let provider = field(&input.provider, ai, limits::TITLE_MAX)?;
    let purpose = field(&input.purpose, ai, limits::TEXT_MAX)?;
    let category = field(&input.risk_category, ai, limits::TITLE_MAX)?;
    let data = field(&input.data_used, ai, limits::TEXT_MAX)?;
    let digest = Sha256::digest(serde_json::to_vec(&(id, &input)).map_err(|_| invalid())?).to_vec();
    if let Some(id) = id {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM governance_revisions
                           WHERE workspace_id = $1 AND record_id = $2 AND kind = $3)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.kind)
        .fetch_one(&mut *db)
        .await
        .map_err(database_unavailable)?;
        if !exists {
            return Err(not_found());
        }
    }
    // The original owner may have changed roles since the write succeeded.
    if let Some(id) = replay(db, member, &input.request_id, &digest).await? {
        return Ok((id, revision, false));
    }
    access::require_workspace_role(
        db,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    let mut ids = input
        .linked_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    let sql = if ai {
        "SELECT DISTINCT ON (risk_id) risk_id::text AS id, title FROM program_risk_snapshots
         WHERE workspace_id = $1 AND risk_id = ANY($2) ORDER BY risk_id, revision DESC"
            .to_owned()
    } else {
        let definitions = current_control_definitions_including_retired();
        format!(
            "SELECT c.id::text AS id, c.definition->>'title' AS title
             FROM ({definitions}) c WHERE c.id = ANY($2) ORDER BY c.id"
        )
    };
    let links = sqlx::query_as::<_, GovernanceLink>(sqlx::AssertSqlSafe(sql))
        .bind(&member.workspace_id)
        .bind(&ids)
        .fetch_all(&mut *db)
        .await
        .map_err(database_unavailable)?;
    if links.len() != ids.len() {
        return Err(not_found());
    }

    // Require a predecessor for edits. The primary key allows only one successor,
    // even when two editors submit the same expected revision at the same time.
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO governance_revisions (
            workspace_id, record_id, revision, kind, title, source, requirement, owner_member_id,
            provider, purpose, risk_category, data_used, links, actor_member_id, request_id, request_digest
         )
         SELECT $1, COALESCE($2, nextval('governance_record_ids')), $3, $4, $5, $6, $7, $8,
                $9, $10, $11, $12, $13, $14, $15, $16
         WHERE $2::bigint IS NULL OR EXISTS (
             SELECT FROM governance_revisions
             WHERE workspace_id = $1 AND record_id = $2 AND revision = $3 - 1 AND kind = $4
         )
         ON CONFLICT DO NOTHING RETURNING record_id::text",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(input.kind)
    .bind(title)
    .bind(source)
    .bind(requirement)
    .bind(input.owner_member_id)
    .bind(provider)
    .bind(purpose)
    .bind(category)
    .bind(data)
    .bind(sqlx::types::Json(links))
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&digest)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_unavailable)?;
    if let Some(id) = inserted {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
             VALUES ($1, $2, 'governance_recorded', $3)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&id)
        .execute(db)
        .await
        .map_err(database_unavailable)?;
        return Ok((id, revision, true));
    }

    if let Some(id) = replay(db, member, &input.request_id, &digest).await? {
        return Ok((id, revision, false));
    }
    Err(conflict(ErrorCode::RevisionChanged))
}

async fn replay(
    db: &mut PgConnection,
    member: &Member,
    request_id: &str,
    digest: &[u8],
) -> Result<Option<String>, AppError> {
    let replay: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT record_id::text, request_digest FROM governance_revisions
         WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(db)
    .await
    .map_err(database_unavailable)?;
    match replay {
        Some((id, original)) if original == digest => Ok(Some(id)),
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
        None => Ok(None),
    }
}
