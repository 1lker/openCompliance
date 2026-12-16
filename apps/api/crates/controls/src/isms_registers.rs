//! Workspace registers for 4.1, 4.2, 5.3/7.2 and 9.1, approved software (5.9, 5.23, 8.19) and
//! continuity dependencies (5.29, 5.30).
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
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

pub mod approvals;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum IsmsRegisterKind {
    Context,
    Parties,
    Roles,
    Metrics,
    Software,
    Continuity,
}

impl IsmsRegisterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Parties => "parties",
            Self::Roles => "roles",
            Self::Metrics => "metrics",
            Self::Software => "software",
            Self::Continuity => "continuity",
        }
    }
}

/// Whether a register takes suggestions from this kind of source: the company profile suggests
/// context issues and interested parties, the vendor register interested parties, approved
/// software and continuity dependencies.
pub fn source_fits(kind: IsmsRegisterKind, source: &str) -> bool {
    use IsmsRegisterKind::*;
    valid_source(source)
        && match kind {
            Context => source.starts_with("profile:"),
            Parties => true,
            Software | Continuity => source.starts_with("vendor:"),
            Roles | Metrics => false,
        }
}

/// The suggestion a record was created from: `profile:<answer>` or `vendor:<id>`.
pub fn valid_source(source: &str) -> bool {
    fn word(part: &str) -> bool {
        (1..=41).contains(&part.len())
            && part.starts_with(|c: char| c.is_ascii_lowercase())
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }
    match source.split_once(':') {
        Some(("profile", rest)) => match rest.split_once(':') {
            Some((first, second)) => word(first) && word(second),
            None => word(rest),
        },
        Some(("vendor", id)) => vendor_id(id).is_some(),
        _ => false,
    }
}

fn vendor_id(id: &str) -> Option<i64> {
    (!id.starts_with('0') && id.len() <= 19 && id.bytes().all(|b| b.is_ascii_digit()))
        .then(|| id.parse().ok())
        .flatten()
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum IsmsRegisterStatus {
    Draft,
    Active,
    Retired,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema, FromRow)]
pub struct IsmsRegisterControl {
    id: String,
    title: String,
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterRevision {
    id: String,
    revision: i32,
    kind: IsmsRegisterKind,
    title: String,
    details: String,
    response: String,
    #[sqlx(json)]
    owner: PersonRef,
    review_on: NaiveDate,
    status: IsmsRegisterStatus,
    #[sqlx(json)]
    controls: Vec<IsmsRegisterControl>,
    overdue: bool,
    /// The suggestion the record was created from, kept on every revision of the record.
    #[schema(required = true)]
    source: Option<String>,
    #[schema(required = true)]
    review_note: Option<String>,
    #[sqlx(json)]
    actor: PersonRef,
    recorded_at: DateTime<Utc>,
}

impl NamesPeople for IsmsRegisterRevision {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner, &mut self.actor]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterQuery {
    kind: IsmsRegisterKind,
    history: Option<String>,
    #[serde(default)]
    page: u32,
    q: Option<String>,
    status: Option<IsmsRegisterStatus>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterPage {
    access: Member,
    records: Vec<IsmsRegisterRevision>,
    has_more: bool,
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/registers",
    operation_id = "listIsmsRegister",
    params(
        ("kind" = IsmsRegisterKind, Query),
        ("history" = Option<String>, Query, description = "Record ID for revision history"),
        ("page" = Option<u32>, Query, description = "Zero-based page"),
        ("q" = Option<String>, Query),
        ("status" = Option<IsmsRegisterStatus>, Query)
    ),
    responses(
        (status = 200, description = "Current records or a record's revisions", body = IsmsRegisterPage),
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
) -> Result<Json<IsmsRegisterPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let history = query.history.as_deref().map(positive_id).transpose()?;
    let search = query
        .q
        .as_deref()
        .map(|q| text(q, limits::TITLE_MAX))
        .transpose()?;
    if history.is_some() && (search.is_some() || query.status.is_some()) {
        return Err(invalid());
    }
    // Filter only after selecting the current revision. An old title must never resurrect a record.
    let mut records = sqlx::query_as::<_, IsmsRegisterRevision>(concat!(
        "WITH revisions AS (
            SELECT *, row_number() OVER (PARTITION BY record_id ORDER BY revision DESC) AS position
            FROM isms_register_revisions
            WHERE workspace_id = $1 AND kind = $2 AND ($3::bigint IS NULL OR record_id = $3)
        )
        SELECT r.record_id::text AS id, r.revision, r.kind, r.title, r.details, r.response,
               r.review_on, r.status, r.controls, r.review_note, r.recorded_at,
               (SELECT f.source FROM isms_register_revisions f
                WHERE (f.workspace_id, f.record_id, f.revision) = (r.workspace_id, r.record_id, 1))
                   AS source,
               (r.position = 1 AND r.status <> 'retired'
                AND r.review_on < (statement_timestamp() AT TIME ZONE 'UTC')::date) AS overdue, ",
        person_sql!("r.workspace_id", "r.owner_member_id"),
        " AS owner,",
        person_sql!("r.workspace_id", "r.actor_member_id"),
        " AS actor
        FROM revisions r
        WHERE ($3 IS NOT NULL OR r.position = 1)
          AND ($4::text IS NULL OR strpos(lower(r.title), lower($4)) > 0)
          AND ($5::text IS NULL OR r.status = $5)
        ORDER BY CASE WHEN $3 IS NULL THEN r.review_on END, r.record_id DESC, r.revision DESC
        LIMIT $6 OFFSET $7"
    ))
    .bind(&member.workspace_id)
    .bind(query.kind)
    .bind(history)
    .bind(search)
    .bind(query.status)
    .bind(PAGE_SIZE as i64 + 1)
    .bind(i64::from(query.page) * PAGE_SIZE as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if history.is_some() && records.is_empty() {
        return Err(not_found());
    }
    let has_more = records.len() > PAGE_SIZE;
    records.truncate(PAGE_SIZE);
    people::as_seen_by(member.role, &mut records);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(IsmsRegisterPage {
        access: member,
        records,
        has_more,
    }))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WriteIsmsRegister {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// Omit for a new record. Required for every subsequent change.
    expected_revision: Option<i32>,
    kind: IsmsRegisterKind,
    title: String,
    /// Business impact, requirements, responsibilities or measurement method.
    details: String,
    /// Planned response, commitments, competence or target and frequency.
    response: String,
    owner_member_id: String,
    review_on: NaiveDate,
    status: IsmsRegisterStatus,
    #[schema(max_items = 30)]
    linked_control_ids: Vec<String>,
    /// Supply on a review to record a decision alongside the new snapshot.
    review_note: Option<String>,
    /// Only on a new record accepted from a suggestion: `profile:<answer>` or `vendor:<id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct IsmsRegisterReceipt {
    access: Member,
    id: String,
    revision: i32,
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/registers",
    operation_id = "createIsmsRegisterRecord",
    request_body = WriteIsmsRegister,
    responses(
        (status = 200, description = "Request replayed", body = IsmsRegisterReceipt),
        (status = 201, description = "Record created", body = IsmsRegisterReceipt),
        (status = 400, description = "Invalid record", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Owner, control or suggested vendor unavailable", body = ApiError),
        (status = 409, description = "Request ID reused or suggestion already accepted", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WriteIsmsRegister>, JsonRejection>,
) -> Result<(StatusCode, Json<IsmsRegisterReceipt>), AppError> {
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
        Json(IsmsRegisterReceipt {
            access: member,
            id,
            revision,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/iso-27001/registers/{id}",
    operation_id = "reviseIsmsRegisterRecord",
    params(("id" = String, Path, description = "Register record ID")),
    request_body = WriteIsmsRegister,
    responses(
        (status = 200, description = "Edit or review recorded", body = IsmsRegisterReceipt),
        (status = 400, description = "Invalid revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Record, owner or control unavailable", body = ApiError),
        (status = 409, description = "Revision changed or request ID reused", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<WriteIsmsRegister>, JsonRejection>,
) -> Result<Json<IsmsRegisterReceipt>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let (id, revision, _) = append(&mut tx, &member, Some(positive_id(&id)?), input).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(IsmsRegisterReceipt {
        access: member,
        id,
        revision,
    }))
}

fn next_revision(id: Option<i64>, expected: Option<i32>, review: bool) -> Result<i32, AppError> {
    match (id, expected) {
        (None, None) if !review => Ok(1),
        (Some(_), Some(n)) if n > 0 => n
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached)),
        _ => Err(invalid()),
    }
}

async fn append(
    db: &mut PgConnection,
    member: &Member,
    id: Option<i64>,
    input: WriteIsmsRegister,
) -> Result<(String, i32, bool), AppError> {
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id)
        || !valid_id(&input.owner_member_id)
        || !(1..=9999).contains(&input.review_on.year())
        || input.linked_control_ids.len() > PAGE_SIZE
        || input
            .source
            .as_deref()
            .is_some_and(|s| id.is_some() || !source_fits(input.kind, s))
    {
        return Err(invalid());
    }
    let revision = next_revision(id, input.expected_revision, input.review_note.is_some())?;
    let title = text(&input.title, limits::TITLE_MAX)?;
    let details = text(&input.details, limits::TEXT_MAX)?;
    let response = text(&input.response, limits::TEXT_MAX)?;
    let note = input
        .review_note
        .as_deref()
        .map(|s| text(s, limits::TEXT_MAX))
        .transpose()?;
    let digest = Sha256::digest(serde_json::to_vec(&(id, &input)).map_err(|_| invalid())?).to_vec();
    if let Some(id) = id {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM isms_register_revisions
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
    if let Some(source) = &input.source {
        accepted_source(db, member, input.kind, source).await?;
    }
    access::require_workspace_role(
        db,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    let mut ids = input
        .linked_control_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    let definitions = current_control_definitions_including_retired();
    let controls = sqlx::query_as::<_, IsmsRegisterControl>(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS id, c.definition->>'title' AS title
         FROM ({definitions}) c WHERE c.id = ANY($2) ORDER BY c.id"
    )))
    .bind(&member.workspace_id)
    .bind(&ids)
    .fetch_all(&mut *db)
    .await
    .map_err(database_unavailable)?;
    if controls.len() != ids.len() {
        return Err(not_found());
    }

    // Require a predecessor for edits. The primary key allows only one successor,
    // even when two editors submit the same expected revision at the same time.
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO isms_register_revisions (
            workspace_id, record_id, revision, kind, title, details, response, owner_member_id,
            review_on, status, controls, review_note, actor_member_id, request_id, request_digest,
            source
         )
         SELECT $1, COALESCE($2, nextval('isms_register_record_ids')), $3, $4, $5, $6, $7, $8,
                $9, $10, $11, $12, $13, $14, $15, $16
         WHERE $2::bigint IS NULL OR EXISTS (
             SELECT FROM isms_register_revisions
             WHERE workspace_id = $1 AND record_id = $2 AND revision = $3 - 1 AND kind = $4
         )
         ON CONFLICT DO NOTHING RETURNING record_id::text",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(input.kind)
    .bind(title)
    .bind(details)
    .bind(response)
    .bind(input.owner_member_id)
    .bind(input.review_on)
    .bind(input.status)
    .bind(sqlx::types::Json(controls))
    .bind(note)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&digest)
    .bind(&input.source)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_unavailable)?;
    if let Some(id) = inserted {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
             VALUES ($1, $2, 'isms_register_recorded', $3)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&id)
        .execute(db)
        .await
        .map_err(database_unavailable)?;
        return Ok((id, revision, true));
    }

    // Another transaction may have committed the same request or suggestion during the insert.
    if let Some(id) = replay(db, member, &input.request_id, &digest).await? {
        return Ok((id, revision, false));
    }
    if let Some(source) = &input.source {
        accepted_source(db, member, input.kind, source).await?;
    }
    Err(conflict(ErrorCode::RevisionChanged))
}

/// Refuse a suggestion that is already a record of this register, and a vendor this workspace
/// does not have, which reads exactly like a missing vendor.
async fn accepted_source(
    db: &mut PgConnection,
    member: &Member,
    kind: IsmsRegisterKind,
    source: &str,
) -> Result<(), AppError> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM isms_register_revisions
                       WHERE workspace_id = $1 AND kind = $2 AND source = $3)",
    )
    .bind(&member.workspace_id)
    .bind(kind)
    .bind(source)
    .fetch_one(&mut *db)
    .await
    .map_err(database_unavailable)?;
    if taken {
        return Err(conflict(ErrorCode::AlreadyAccepted));
    }
    if let Some(vendor) = source.strip_prefix("vendor:").and_then(vendor_id) {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM vendors WHERE workspace_id = $1 AND id = $2)",
        )
        .bind(&member.workspace_id)
        .bind(vendor)
        .fetch_one(db)
        .await
        .map_err(database_unavailable)?;
        if !exists {
            return Err(not_found());
        }
    }
    Ok(())
}

async fn replay(
    db: &mut PgConnection,
    member: &Member,
    request_id: &str,
    digest: &[u8],
) -> Result<Option<String>, AppError> {
    let replay: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT record_id::text, request_digest FROM isms_register_revisions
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_known_registers_and_lifecycle_states() {
        for kind in [
            "context",
            "parties",
            "roles",
            "metrics",
            "software",
            "continuity",
        ] {
            let query = serde_json::json!({"kind":kind, "status":"active"});
            let parsed: RegisterQuery = serde_json::from_value(query).unwrap();
            assert_eq!(parsed.page, 0);
            assert_eq!(serde_json::to_value(parsed.kind).unwrap(), kind);
        }
        for query in [
            serde_json::json!({"kind":"unknown"}),
            serde_json::json!({"kind":"roles", "status":"passed"}),
            serde_json::json!({"kind":"metrics", "page":-1}),
            serde_json::json!({"kind":"parties", "workspaceId":"other"}),
        ] {
            assert!(serde_json::from_value::<RegisterQuery>(query).is_err());
        }
    }

    #[test]
    fn accepts_only_profile_answers_and_vendor_ids_as_sources() {
        for source in [
            "profile:market:eu",
            "profile:remote_work",
            "vendor:1",
            "vendor:9223372036854775807",
        ] {
            assert!(valid_source(source), "{source}");
        }
        for source in [
            "",
            "profile:",
            "profile:Market",
            "profile:a:b:c",
            "profile:1a",
            "vendor:0",
            "vendor:01",
            "vendor:-1",
            "vendor:9223372036854775808",
            "vendor:1:2",
            "risk:1",
            "vendor",
        ] {
            assert!(!valid_source(source), "{source}");
        }
        use IsmsRegisterKind::*;
        assert!(source_fits(Context, "profile:market:eu"));
        assert!(!source_fits(Context, "vendor:1"));
        assert!(source_fits(Parties, "vendor:1") && source_fits(Parties, "profile:customers"));
        assert!(
            source_fits(Software, "vendor:1") && !source_fits(Continuity, "profile:remote_work")
        );
        assert!(!source_fits(Roles, "profile:customers") && !source_fits(Metrics, "vendor:1"));
    }

    #[test]
    fn reviews_need_an_existing_revision() {
        assert_eq!(next_revision(None, None, false).ok(), Some(1));
        assert!(next_revision(None, None, true).is_err());
        assert!(next_revision(Some(1), None, false).is_err());
        assert!(next_revision(Some(1), Some(0), true).is_err());
        assert!(next_revision(Some(1), Some(i32::MAX), false).is_err());
        assert_eq!(next_revision(Some(1), Some(2), true).ok(), Some(3));
    }
}
