use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    config::DueSoonWindow,
    control_register::{PAGE_SIZE, current_control_definitions_including_retired},
    errors::{conflict, database_unavailable, forbidden, invalid, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};
use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use details::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

mod details;

/// Days before its date a review is due soon when neither the workspace nor the server sets a
/// window.
const DEFAULT_DUE_SOON_DAYS: i32 = 30;
/// The latest exercises a process is read with; older ones stay on the Incidents page.
const EXERCISES_SHOWN: i64 = 5;

// Apply the same revision boundary to owner names, searches, and record reads.
macro_rules! visible_revisions {
    () => {
        "WITH latest AS (
          SELECT DISTINCT ON (g.record_id) g.*, (g.details->>'nextReview')::date AS due_on,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date AS today
          FROM governance_revisions g
          WHERE g.workspace_id=$1 AND ($2::text IS NULL OR g.kind=$2)
            AND ($3::bigint IS NULL OR g.record_id=$3)
            AND (($4::text IS NULL AND $5::text IS NULL) OR EXISTS (
              SELECT FROM audit_engagement_governance pin
              JOIN audit_engagements e ON (e.workspace_id,e.id)=(pin.workspace_id,pin.engagement_id)
              WHERE (pin.workspace_id,pin.record_id,pin.revision)=(g.workspace_id,g.record_id,g.revision)
                AND ($5 IS NULL OR e.id=$5)
                AND ($4 IS NULL OR (e.revoked_at IS NULL AND e.completed_at IS NULL AND e.released_at IS NOT NULL
                    AND (e.access_starts_on IS NULL OR (now() AT TIME ZONE 'UTC')::date BETWEEN e.access_starts_on AND e.access_ends_on)
                    AND EXISTS (SELECT FROM audit_engagement_reviewers team
                        WHERE (team.workspace_id,team.engagement_id)=(e.workspace_id,e.id)
                          AND team.member_id=$4 AND team.removed_at IS NULL)))))
          ORDER BY g.record_id DESC,g.revision DESC
        )
        "
    };
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum GovernanceKind {
    Obligation,
    AiSystem,
    /// A business process with what stops with it and how soon it must be back.
    Process,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema, FromRow)]
pub struct GovernanceLink {
    id: String,
    title: String,
}

/// An incident response or recovery exercise that rehearsed a process, with what it measured.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessExercise {
    /// The incident record of the exercise.
    id: String,
    title: String,
    started_at: DateTime<Utc>,
    closed: bool,
    #[schema(required = true)]
    recovery_time_minutes: Option<i32>,
    #[schema(required = true)]
    recovery_point_minutes: Option<i32>,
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
    #[sqlx(json(nullable))]
    details: Option<GovernanceDetails>,
    #[sqlx(json)]
    related: GovernanceRelations,
    /// The latest exercises of a process, newest first. Absent for other kinds and in a shared revision.
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    exercises: Vec<ProcessExercise>,
    review_state: String,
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
    owner: Option<String>,
    status: Option<String>,
    due: Option<String>,
    engagement: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GovernancePage {
    access: Member,
    records: Vec<GovernanceRevision>,
    owners: Vec<PersonRef>,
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
        ("q" = Option<String>, Query),
        ("owner" = Option<String>, Query),
        ("status" = Option<String>, Query),
        ("due" = Option<String>, Query, description="overdue, upcoming (today or due soon), or unscheduled"),
        ("engagement" = Option<String>, Query, description="Read the selected revision in this engagement")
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
    window: Option<Extension<DueSoonWindow>>,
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
    if query
        .status
        .as_deref()
        .is_some_and(|v| !valid_status(query.kind, v))
        || query.owner.as_deref().is_some_and(|v| !valid_id(v))
        || !matches!(
            query.due.as_deref(),
            None | Some("overdue" | "upcoming" | "unscheduled")
        )
    {
        return Err(invalid());
    }
    let mut records = load(
        &mut tx,
        &member.workspace_id,
        member.reviewer_scope(),
        Read {
            kind: Some(query.kind),
            record,
            search,
            owner: query.owner,
            status: query.status,
            due: query.due,
            due_soon_days: window.map_or(DEFAULT_DUE_SOON_DAYS, |Extension(window)| {
                i32::from(window.days())
            }),
            engagement: query.engagement.as_deref(),
            limit: PAGE_SIZE as i64 + 1,
            offset: i64::from(query.page) * PAGE_SIZE as i64,
        },
    )
    .await?;
    if record.is_some() && records.is_empty() {
        return Err(not_found());
    }
    let has_more = records.len() > PAGE_SIZE;
    records.truncate(PAGE_SIZE);
    people::as_seen_by(member.role, &mut records);
    let owners = if record.is_some() {
        vec![]
    } else {
        let sql = concat!(
            visible_revisions!(),
            " SELECT (",
            person_sql!("r.workspace_id", "r.owner_member_id"),
            ") - 'active'
             FROM (SELECT DISTINCT workspace_id, owner_member_id FROM latest) r
             ORDER BY owner_member_id"
        );
        sqlx::query_scalar::<_, sqlx::types::Json<PersonRef>>(sql)
            .bind(&member.workspace_id)
            .bind(query.kind)
            .bind(record)
            .bind(member.reviewer_scope())
            .bind(query.engagement.as_deref())
            .fetch_all(&mut *tx)
            .await
            .map_err(database_unavailable)?
            .into_iter()
            .map(|owner| owner.0)
            .collect()
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(GovernancePage {
        access: member,
        records,
        owners,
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
    /// Processes take none of these: their impact and recovery targets are in `details`.
    source: Option<String>,
    requirement: Option<String>,
    provider: Option<String>,
    purpose: Option<String>,
    risk_category: Option<String>,
    data_used: Option<String>,
    owner_member_id: String,
    /// Controls of an obligation, risks of an AI system, assets a process runs on.
    linked_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<GovernanceDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    targets: Option<GovernanceTargets>,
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
    let obligation = input.kind == GovernanceKind::Obligation;
    let source = field(&input.source, obligation, limits::TITLE_MAX)?;
    let requirement = field(&input.requirement, obligation, limits::TEXT_MAX)?;
    let provider = field(&input.provider, ai, limits::TITLE_MAX)?;
    let purpose = field(&input.purpose, ai, limits::TEXT_MAX)?;
    let category = field(&input.risk_category, ai, limits::TITLE_MAX)?;
    let data = field(&input.data_used, ai, limits::TEXT_MAX)?;
    let digest = Sha256::digest(serde_json::to_vec(&(id, &input)).map_err(|_| invalid())?).to_vec();
    // Validate a free-text category against the version the editor actually read.
    // Revision 1 distinguishes a missing record from an invalid revision number.
    let previous_category = if let (Some(id), Some(expected)) = (id, input.expected_revision) {
        let (base, category): (i32, Option<String>) = sqlx::query_as(
            "SELECT revision, risk_category FROM governance_revisions
             WHERE workspace_id = $1 AND record_id = $2 AND kind = $3
               AND revision IN (1, $4)
             ORDER BY revision DESC LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.kind)
        .bind(expected)
        .fetch_optional(&mut *db)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
        if base != expected {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        category
    } else {
        None
    };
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
    let details = input.details.ok_or_else(invalid)?;
    let targets = input.targets.unwrap_or_default();
    details.validate(
        input.kind,
        category.as_deref(),
        previous_category.as_deref(),
        &targets,
    )?;
    let related = targets.resolve(db, &member.workspace_id).await?;
    let primary = match input.kind {
        GovernanceKind::Obligation => Target::Control,
        GovernanceKind::AiSystem => Target::Risk,
        GovernanceKind::Process => Target::Asset,
    };
    let links = primary
        .resolve(db, &member.workspace_id, &input.linked_ids)
        .await?;

    // Require a predecessor for edits. The primary key allows only one successor,
    // even when two editors submit the same expected revision at the same time.
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO governance_revisions (
            workspace_id, record_id, revision, kind, title, source, requirement, owner_member_id,
            provider, purpose, risk_category, data_used, links, actor_member_id, request_id, request_digest, details, related
         )
         SELECT $1, COALESCE($2, nextval('governance_record_ids')), $3, $4, $5, $6, $7, $8,
                $9, $10, $11, $12, $13, $14, $15, $16, $17, $18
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
    .bind(sqlx::types::Json(details))
    .bind(sqlx::types::Json(related))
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

#[derive(Default)]
struct Read<'a> {
    kind: Option<GovernanceKind>,
    record: Option<i64>,
    search: Option<String>,
    owner: Option<String>,
    status: Option<String>,
    due: Option<String>,
    /// Unused for an engagement, whose pinned revisions carry no review state.
    due_soon_days: i32,
    engagement: Option<&'a str>,
    limit: i64,
    offset: i64,
}

/// For an engagement already authorized by the audit crate. Do not include linked record titles
/// or internal membership state in a shared snapshot.
pub async fn selected_for_engagement(
    db: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    max_selections: usize,
) -> Result<Vec<GovernanceRevision>, AppError> {
    let mut rows = load(
        db,
        workspace,
        None,
        Read {
            engagement: Some(engagement),
            limit: (max_selections + 1) as i64,
            ..Read::default()
        },
    )
    .await?;
    people::as_seen_by(Role::Reviewer, &mut rows);
    Ok(rows)
}

async fn load(
    db: &mut PgConnection,
    workspace: &str,
    reviewer: Option<&str>,
    filter: Read<'_>,
) -> Result<Vec<GovernanceRevision>, AppError> {
    // Restrict revisions before taking the latest or searching. A newer private revision must
    // never change a reviewer's search results. Mirrors audit_engagement::team_open.
    let mut rows = sqlx::query_as::<_, GovernanceRevision>(concat!(
        visible_revisions!(),
        "SELECT r.record_id::text AS id,r.revision,r.kind,r.title,r.source,r.requirement,r.details,
          r.provider,r.purpose,r.risk_category,r.data_used,r.links,r.related,r.recorded_at,
          CASE WHEN due_on<today THEN 'overdue' WHEN due_on=today THEN 'due_today'
               WHEN due_on<=today+$12::integer THEN 'due_soon' ELSE 'none' END AS review_state,
          CASE WHEN r.kind='process' THEN (
            SELECT COALESCE(jsonb_agg(jsonb_build_object('id',x.id::text,'title',x.title,'startedAt',x.started_at,
                     'closed',x.closed,'recoveryTimeMinutes',x.rto_measured_minutes,
                     'recoveryPointMinutes',x.rpo_measured_minutes) ORDER BY x.started_at DESC,x.id DESC),'[]')
            FROM (SELECT i.id,i.title,i.state='closed' AS closed,e.started_at,e.rto_measured_minutes,e.rpo_measured_minutes
                  FROM incident_exercises e
                  JOIN incidents i ON (i.workspace_id,i.id)=(e.workspace_id,e.incident_id)
                  WHERE (e.workspace_id,e.process_record_id)=(r.workspace_id,r.record_id) AND i.is_exercise
                  ORDER BY e.started_at DESC,i.id DESC LIMIT $13) x) ELSE '[]' END AS exercises, ",
        person_sql!("r.workspace_id","r.owner_member_id")," AS owner,",
        person_sql!("r.workspace_id","r.actor_member_id")," AS actor
        FROM latest r
        WHERE ($6::text IS NULL OR strpos(lower(concat_ws(' ',title,source,requirement,provider,purpose,risk_category,data_used,
                details->>'model',details->>'owedTo',details->>'impact')),lower($6))>0)
          AND ($7::text IS NULL OR owner_member_id=$7)
          AND ($8::text IS NULL OR details->>'status'=$8)
          AND ($9::text IS NULL OR ($4 IS NULL AND $5 IS NULL AND (
            ($9='overdue' AND due_on<today) OR ($9='upcoming' AND due_on BETWEEN today AND today+$12::integer)
            OR ($9='unscheduled' AND due_on IS NULL AND details->>'status' IS DISTINCT FROM 'retired'))))
        ORDER BY (kind='process' AND details->>'status'='retired') IS TRUE,
          (details->>'tolerableMinutes')::int NULLS LAST,record_id DESC LIMIT $10 OFFSET $11"
    ))
    .bind(workspace)
    .bind(filter.kind)
    .bind(filter.record)
    .bind(reviewer)
    .bind(filter.engagement)
    .bind(filter.search)
    .bind(filter.owner)
    .bind(filter.status)
    .bind(filter.due)
    .bind(filter.limit)
    .bind(filter.offset)
    .bind(filter.due_soon_days)
    .bind(EXERCISES_SHOWN)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)?;
    if reviewer.is_some() || filter.engagement.is_some() {
        for row in &mut rows {
            row.links.clear();
            row.related = GovernanceRelations::default();
            row.exercises.clear();
            // The pinned date is historical. A later private revision may have satisfied it.
            row.review_state = "none".into();
        }
    }
    Ok(rows)
}
