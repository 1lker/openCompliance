//! Approval of one ISMS register as a whole, what changed in it since, and the register as a PDF
//! or DOCX document.
//!
//! An approval freezes the current revision of every record of the register that is not retired,
//! with the SHA-256 digest of their canonical JSON. What changed since is worked out on every read
//! from the approval and the register's current records; nothing about it is stored.

use std::collections::{BTreeMap, HashMap};

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{IsmsRegisterControl, IsmsRegisterKind, IsmsRegisterStatus};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::PAGE_SIZE,
    document_files::{self, Block, Document},
    errors::{conflict, database_input, database_unavailable, forbidden, invalid, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{optional_text, positive_id},
};

const CONTENT_DIGEST_HEADER: HeaderName = HeaderName::from_static("x-content-digest");
const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const OPINION: &str = "An approval records the organisation's own sign-off of this register. The \
    audit opinion or certification decision belongs to the independent auditor or certification \
    body.";

/// One record as an approval froze it: the record's revision when the register was approved.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct FrozenRecord {
    id: String,
    revision: i32,
    title: String,
    details: String,
    response: String,
    owner_member_id: String,
    status: IsmsRegisterStatus,
    review_on: NaiveDate,
    #[sqlx(json)]
    controls: Vec<IsmsRegisterControl>,
}

/// The canonical form the digest is taken over: object keys sorted, records by record ID.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Canonical<'a> {
    format_version: u8,
    kind: IsmsRegisterKind,
    records: &'a [FrozenRecord],
}

fn content_digest(kind: IsmsRegisterKind, records: &[FrozenRecord]) -> Result<String, AppError> {
    let mut value = serde_json::to_value(Canonical {
        format_version: 1,
        kind,
        records,
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    value.sort_all_objects();
    let bytes =
        serde_json::to_vec(&value).map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok(sha256_hex(&bytes))
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterApproval {
    id: String,
    kind: IsmsRegisterKind,
    /// 1 for the register's first approval, one more for each approval after it.
    sequence: i32,
    /// Records the approval froze: every record of the register that was not retired.
    record_count: i32,
    /// SHA-256 of the approved register's canonical JSON, as 64 lowercase hex digits.
    content_digest: String,
    #[schema(required = true)]
    note: Option<String>,
    approved_by: PersonRef,
    /// The approver recorded the current revision of a record the approval froze, so no
    /// independent approver signed the register off.
    single_operator: bool,
    approved_at: DateTime<Utc>,
}

impl NamesPeople for IsmsRegisterApproval {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.approved_by]
    }
}

#[derive(FromRow)]
struct ApprovalRow {
    id: i64,
    sequence: i32,
    records: DbJson<Vec<FrozenRecord>>,
    content_digest: String,
    note: Option<String>,
    approved_by: DbJson<PersonRef>,
    single_operator: bool,
    approved_at: DateTime<Utc>,
}

impl ApprovalRow {
    fn split(self, kind: IsmsRegisterKind) -> (IsmsRegisterApproval, Vec<FrozenRecord>) {
        let records = self.records.0;
        let approval = IsmsRegisterApproval {
            id: self.id.to_string(),
            kind,
            sequence: self.sequence,
            record_count: i32::try_from(records.len()).unwrap_or(i32::MAX),
            content_digest: self.content_digest,
            note: self.note,
            approved_by: self.approved_by.0,
            single_operator: self.single_operator,
            approved_at: self.approved_at,
        };
        (approval, records)
    }
}

/// Whether the register changed since its latest approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsRegisterDrift {
    NotApproved,
    Unchanged,
    ChangedSinceApproval,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsRegisterChangeKind {
    /// A record the approval does not hold.
    Added,
    /// An approved record whose current revision differs in at least one field.
    Edited,
    /// An approved record that is retired now.
    Retired,
}

/// A field of a register record, in the order the record form shows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsRegisterField {
    Title,
    Details,
    Response,
    Owner,
    Status,
    ReviewOn,
    Controls,
}

#[derive(Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterChange {
    record_id: String,
    /// The record's title now.
    title: String,
    change: IsmsRegisterChangeKind,
    /// The fields of an edited record that differ from its approved revision; empty otherwise.
    fields: Vec<IsmsRegisterField>,
}

fn changed_fields(approved: &FrozenRecord, current: &FrozenRecord) -> Vec<IsmsRegisterField> {
    let control_ids = |record: &FrozenRecord| -> Vec<String> {
        record
            .controls
            .iter()
            .map(|control| control.id.clone())
            .collect()
    };
    [
        (IsmsRegisterField::Title, approved.title != current.title),
        (
            IsmsRegisterField::Details,
            approved.details != current.details,
        ),
        (
            IsmsRegisterField::Response,
            approved.response != current.response,
        ),
        (
            IsmsRegisterField::Owner,
            approved.owner_member_id != current.owner_member_id,
        ),
        (IsmsRegisterField::Status, approved.status != current.status),
        (
            IsmsRegisterField::ReviewOn,
            approved.review_on != current.review_on,
        ),
        (
            IsmsRegisterField::Controls,
            control_ids(approved) != control_ids(current),
        ),
    ]
    .into_iter()
    .filter_map(|(field, changed)| changed.then_some(field))
    .collect()
}

/// Where a record falls in record order: record IDs are positive integers.
fn record_order(id: &str) -> i64 {
    id.parse::<i64>().unwrap_or(i64::MAX)
}

/// The page of changes after the record `after`, and the record to read the next page after.
fn page_of(
    changes: Vec<IsmsRegisterChange>,
    after: Option<i64>,
) -> (Vec<IsmsRegisterChange>, Option<String>) {
    let mut page: Vec<IsmsRegisterChange> = changes
        .into_iter()
        .filter(|change| after.is_none_or(|after| record_order(&change.record_id) > after))
        .collect();
    let next_after = (page.len() > PAGE_SIZE).then(|| page[PAGE_SIZE - 1].record_id.clone());
    page.truncate(PAGE_SIZE);
    (page, next_after)
}

/// What changed between the approved records and the register's current records (retired ones
/// included), in record order.
fn changes_since(approved: &[FrozenRecord], current: &[FrozenRecord]) -> Vec<IsmsRegisterChange> {
    let approved: HashMap<&str, &FrozenRecord> = approved
        .iter()
        .map(|record| (record.id.as_str(), record))
        .collect();
    let mut found: BTreeMap<i64, IsmsRegisterChange> = BTreeMap::new();
    let change = |record: &FrozenRecord, kind, fields| IsmsRegisterChange {
        record_id: record.id.clone(),
        title: record.title.clone(),
        change: kind,
        fields,
    };
    for record in current {
        let retired = record.status == IsmsRegisterStatus::Retired;
        let entry = match approved.get(record.id.as_str()) {
            None if retired => continue,
            None => change(record, IsmsRegisterChangeKind::Added, Vec::new()),
            Some(_) if retired => change(record, IsmsRegisterChangeKind::Retired, Vec::new()),
            Some(before) => {
                let fields = changed_fields(before, record);
                if fields.is_empty() {
                    continue;
                }
                change(record, IsmsRegisterChangeKind::Edited, fields)
            }
        };
        found.insert(record_order(&record.id), entry);
    }
    // Records are never deleted, so an approved record is always still there; one that is not
    // has left the register like a retired one.
    for (id, before) in approved {
        if !current.iter().any(|record| record.id == id) {
            found.insert(
                record_order(id),
                change(before, IsmsRegisterChangeKind::Retired, Vec::new()),
            );
        }
    }
    found.into_values().collect()
}

/// A record's current revision and the member who recorded it.
#[derive(FromRow)]
struct CurrentRecord {
    #[sqlx(flatten)]
    record: FrozenRecord,
    actor_member_id: String,
}

/// The current revision of every record of the register, retired ones included, by record ID.
async fn current_records(
    db: &mut PgConnection,
    workspace: &str,
    kind: IsmsRegisterKind,
) -> Result<Vec<CurrentRecord>, AppError> {
    sqlx::query_as::<_, CurrentRecord>(
        "SELECT DISTINCT ON (record_id)
                record_id::text AS id, revision, title, details, response, owner_member_id,
                status, review_on, controls, actor_member_id
         FROM isms_register_revisions
         WHERE workspace_id = $1 AND kind = $2
         ORDER BY record_id, revision DESC",
    )
    .bind(workspace)
    .bind(kind)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)
}

fn in_register(records: &[CurrentRecord]) -> Vec<FrozenRecord> {
    records
        .iter()
        .filter(|current| current.record.status != IsmsRegisterStatus::Retired)
        .map(|current| current.record.clone())
        .collect()
}

/// Whether `member_id` recorded the current revision of a record the register holds: the member
/// made its latest edit, so their approval is not independent.
fn edited_by(records: &[CurrentRecord], member_id: &str) -> bool {
    records.iter().any(|current| {
        current.record.status != IsmsRegisterStatus::Retired && current.actor_member_id == member_id
    })
}

/// The register's latest approval, or the approval `id` of this register.
async fn read_approval(
    db: &mut PgConnection,
    member: &Member,
    kind: IsmsRegisterKind,
    id: Option<i64>,
) -> Result<Option<(IsmsRegisterApproval, Vec<FrozenRecord>)>, AppError> {
    let row = sqlx::query_as::<_, ApprovalRow>(concat!(
        "SELECT a.id, a.sequence, a.records, a.content_digest, a.note, a.single_operator,
                a.approved_at, ",
        person_sql!("a.workspace_id", "a.approved_by_member_id"),
        " AS approved_by
        FROM isms_register_approvals a
        WHERE a.workspace_id = $1 AND a.kind = $2 AND ($3::bigint IS NULL OR a.id = $3)
        ORDER BY a.sequence DESC
        LIMIT 1"
    ))
    .bind(&member.workspace_id)
    .bind(kind)
    .bind(id)
    .fetch_optional(db)
    .await
    .map_err(database_unavailable)?;
    Ok(row.map(|row| {
        let (mut approval, records) = row.split(kind);
        people::as_seen_by(member.role, [&mut approval]);
        (approval, records)
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalQuery {
    kind: IsmsRegisterKind,
    after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterApprovalState {
    access: Member,
    kind: IsmsRegisterKind,
    state: IsmsRegisterDrift,
    /// The register's latest approval.
    #[schema(required = true)]
    approval: Option<IsmsRegisterApproval>,
    /// What changed since the latest approval, in record order: one entry per record added,
    /// edited or retired, a page at a time after the record `after`.
    changes: Vec<IsmsRegisterChange>,
    /// Every change since the latest approval, on this page and the others.
    change_count: i32,
    /// The record to read the next page of changes after; null on the last page.
    #[schema(required = true)]
    next_after: Option<String>,
    /// Records the register holds now, retired ones left out. An approval needs at least one.
    record_count: i32,
    /// You recorded the current revision of a record the register holds, so you made its latest
    /// edit: your approval then needs `singleOperator`.
    edited_by_you: bool,
    /// SHA-256 of the register's canonical JSON as it is now. An approval sends it back as
    /// `expectedDigest`, so it approves exactly what was read.
    current_digest: String,
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/registers/approvals",
    operation_id = "readIsmsRegisterApproval",
    params(
        ("kind" = IsmsRegisterKind, Query),
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "The register's latest approval and a page of what changed since", body = IsmsRegisterApprovalState),
        (status = 400, description = "Unknown register or invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ApprovalQuery>, QueryRejection>,
) -> Result<Json<IsmsRegisterApprovalState>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let after = query.after.as_deref().map(positive_id).transpose()?;
    let kind = query.kind;
    let current = current_records(&mut tx, &member.workspace_id, kind).await?;
    let in_force = in_register(&current);
    let current_digest = content_digest(kind, &in_force)?;
    let edited_by_you = edited_by(&current, &member.member_id);
    let (drift, approval, changes) = match read_approval(&mut tx, &member, kind, None).await? {
        None => (IsmsRegisterDrift::NotApproved, None, Vec::new()),
        Some((approval, approved)) => {
            let current: Vec<FrozenRecord> =
                current.into_iter().map(|current| current.record).collect();
            let changes = changes_since(&approved, &current);
            let drift = if changes.is_empty() {
                IsmsRegisterDrift::Unchanged
            } else {
                IsmsRegisterDrift::ChangedSinceApproval
            };
            (drift, Some(approval), changes)
        }
    };
    tx.commit().await.map_err(database_unavailable)?;
    let change_count = i32::try_from(changes.len()).unwrap_or(i32::MAX);
    let (changes, next_after) = page_of(changes, after);
    Ok(Json(IsmsRegisterApprovalState {
        access: member,
        kind,
        state: drift,
        approval,
        changes,
        change_count,
        next_after,
        record_count: i32::try_from(in_force.len()).unwrap_or(i32::MAX),
        edited_by_you,
        current_digest,
    }))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveIsmsRegister {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    kind: IsmsRegisterKind,
    /// `currentDigest` of the register as read. The approval is refused when the register changed
    /// since.
    #[schema(pattern = "^[0-9a-f]{64}$")]
    expected_digest: String,
    note: Option<String>,
    /// Required when you made the latest edit to a record the register holds (`editedByYou`);
    /// rejected when the approver is independent.
    #[serde(default)]
    single_operator: bool,
}

#[derive(Serialize, ToSchema)]
pub struct IsmsRegisterApprovalReceipt {
    access: Member,
    approval: IsmsRegisterApproval,
}

fn bind(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/registers/approvals",
    operation_id = "approveIsmsRegister",
    request_body = ApproveIsmsRegister,
    responses(
        (status = 200, description = "Request replayed", body = IsmsRegisterApprovalReceipt),
        (status = 201, description = "Register approved", body = IsmsRegisterApprovalReceipt),
        (status = 400, description = "Invalid approval, or a singleOperator mark from an independent approver", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied, or an approver who made the latest edit to a record of the register without singleOperator (independent_approver_required)", body = ApiError),
        (status = 404, description = "Workspace unavailable", body = ApiError),
        (status = 409, description = "The register changed since it was read (revision_changed), holds no record (isms_register_empty), or the request ID was reused", body = ApiError),
        (status = 500, description = "Register unavailable", body = ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApproveIsmsRegister>, JsonRejection>,
) -> Result<(StatusCode, Json<IsmsRegisterApprovalReceipt>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) || !is_digest(&input.expected_digest) {
        return Err(invalid());
    }
    let note = optional_text(input.note.as_deref(), limits::TEXT_MAX)?;
    let request_digest =
        Sha256::digest(serde_json::to_vec(&input).map_err(|_| invalid())?).to_vec();
    let kind = input.kind;

    // The approver may have lost the approval capability since the first request succeeded.
    if let Some(id) = replayed(&mut tx, &member, &input.request_id, &request_digest).await? {
        let (approval, _) = read_approval(&mut tx, &member, kind, Some(id))
            .await?
            .ok_or_else(not_found)?;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(IsmsRegisterApprovalReceipt {
                access: member,
                approval,
            }),
        ));
    }

    let current = current_records(&mut tx, &member.workspace_id, kind).await?;
    let records = in_register(&current);
    if records.is_empty() {
        return Err(conflict(ErrorCode::IsmsRegisterEmpty));
    }
    let digest = content_digest(kind, &records)?;
    if digest != input.expected_digest {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let own = edited_by(&current, &member.member_id);
    if own && !input.single_operator {
        return Err(forbidden(ErrorCode::IndependentApproverRequired));
    }
    if !own && input.single_operator {
        return Err(invalid());
    }
    // The unique sequence lets one of two approvals of the same register state succeed.
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO isms_register_approvals (
            workspace_id, kind, sequence, records, content_digest, note, approved_by_member_id,
            single_operator, request_id, request_digest
         )
         SELECT $1, $2, COALESCE(max(sequence), 0) + 1, $3, $4, $5, $6, $7, $8, $9
         FROM isms_register_approvals
         WHERE workspace_id = $1 AND kind = $2
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(kind)
    .bind(DbJson(&records))
    .bind(&digest)
    .bind(note)
    .bind(&member.member_id)
    .bind(input.single_operator)
    .bind(&input.request_id)
    .bind(&request_digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;
    let Some(id) = inserted else {
        // Another transaction may have committed the same request during the insert.
        return match replayed(&mut tx, &member, &input.request_id, &request_digest).await? {
            Some(id) => {
                let (approval, _) = read_approval(&mut tx, &member, kind, Some(id))
                    .await?
                    .ok_or_else(not_found)?;
                tx.commit().await.map_err(database_unavailable)?;
                Ok((
                    StatusCode::OK,
                    Json(IsmsRegisterApprovalReceipt {
                        access: member,
                        approval,
                    }),
                ))
            }
            None => Err(conflict(ErrorCode::RevisionChanged)),
        };
    };
    record_event(&mut tx, &member, "isms_register_approved", &id.to_string()).await?;
    let (approval, _) = read_approval(&mut tx, &member, kind, Some(id))
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(IsmsRegisterApprovalReceipt {
            access: member,
            approval,
        }),
    ))
}

async fn replayed(
    db: &mut PgConnection,
    member: &Member,
    request_id: &str,
    digest: &[u8],
) -> Result<Option<i64>, AppError> {
    let replay: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT id, request_digest FROM isms_register_approvals
         WHERE workspace_id = $1 AND approved_by_member_id = $2 AND request_id = $3",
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

async fn record_event(
    db: &mut PgConnection,
    member: &Member,
    kind: &str,
    item: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(item)
    .execute(db)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IsmsRegisterExportFormat {
    Pdf,
    Docx,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportIsmsRegister {
    workspace_id: String,
    member_id: String,
    kind: IsmsRegisterKind,
    format: IsmsRegisterExportFormat,
    /// An approval of this register, to export the register as it was approved. Leave it out to
    /// export the register's records as they are now.
    #[serde(default)]
    approval_id: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/registers/exports",
    operation_id = "exportIsmsRegister",
    request_body = ExportIsmsRegister,
    responses(
        (status = 200, description = "The register as a PDF or DOCX attachment: as approved, with who approved it, when and its content fingerprint, or as its records are now",
         content(
             (Vec<u8> = "application/pdf"),
             (Vec<u8> = "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
         ),
         headers(
             ("Content-Disposition" = String, description = "Attachment filename naming the register and the approval or the date"),
             ("X-Content-Digest" = String, description = "On an approved register only: SHA-256 hex digest of the approved content")
         )),
        (status = 400, description = "Invalid export", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Approval unavailable in this register", body = ApiError),
        (status = 500, description = "Export unavailable", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ExportIsmsRegister>, JsonRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    let approval_id = input.approval_id.as_deref().map(positive_id).transpose()?;
    let kind = input.kind;
    let (approval, records) = match approval_id {
        Some(id) => {
            let (approval, records) = read_approval(&mut tx, &member, kind, Some(id))
                .await?
                .ok_or_else(not_found)?;
            (Some(approval), records)
        }
        None => (
            None,
            in_register(&current_records(&mut tx, &member.workspace_id, kind).await?),
        ),
    };
    let as_of: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    let mut members: Vec<&str> = records
        .iter()
        .map(|record| record.owner_member_id.as_str())
        .collect();
    if let Some(approval) = &approval {
        members.push(&approval.approved_by.id);
    }
    let named = names(&mut tx, &member.workspace_id, &members).await?;
    // The document is written with no transaction open: the sign-in policy row is held again
    // only to record the export once the file exists.
    tx.commit().await.map_err(database_unavailable)?;
    let document = register_document(kind, &records, &named, approval.as_ref(), as_of);
    let format = input.format;
    let bytes = tokio::task::spawn_blocking(move || match format {
        IsmsRegisterExportFormat::Pdf => document_files::pdf::render(&document),
        IsmsRegisterExportFormat::Docx => document_files::docx::render(&document),
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    let (content_type, extension) = match format {
        IsmsRegisterExportFormat::Pdf => ("application/pdf", "pdf"),
        IsmsRegisterExportFormat::Docx => (DOCX, "docx"),
    };
    let (file_name, item, digest) = match &approval {
        Some(approval) => (
            format!(
                "isms-register-{}-approval-{}.{extension}",
                kind.as_str(),
                approval.sequence
            ),
            format!("{}:{}", kind.as_str(), approval.id),
            Some(
                HeaderValue::from_str(&approval.content_digest)
                    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?,
            ),
        ),
        None => (
            format!(
                "isms-register-{}-{}.{extension}",
                kind.as_str(),
                as_of.format("%Y-%m-%d")
            ),
            format!("{}:current", kind.as_str()),
            None,
        ),
    };
    let mut tx = state.pool.begin().await.map_err(database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    record_event(&mut tx, &member, "isms_register_exported", &item).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(open_compliance_core::attachment::response_with_headers(
        content_type,
        &file_name,
        bytes,
        digest.map(|digest| (CONTENT_DIGEST_HEADER, digest)),
    ))
}

/// Each member's display name in the workspace, with a note when they left it.
async fn names(
    db: &mut PgConnection,
    workspace: &str,
    members: &[&str],
) -> Result<HashMap<String, String>, AppError> {
    let people: Vec<DbJson<PersonRef>> = sqlx::query_scalar(concat!(
        "SELECT ",
        person_sql!("$1", "ids.id"),
        " FROM (SELECT DISTINCT unnest($2::text[]) AS id) ids"
    ))
    .bind(workspace)
    .bind(members)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)?;
    Ok(people
        .into_iter()
        .map(|DbJson(person)| {
            let name = if person.display_name.trim().is_empty() {
                "Name not set".to_owned()
            } else {
                person.display_name.clone()
            };
            let name = if person.active == Some(false) {
                format!("{name} (left the workspace)")
            } else {
                name
            };
            (person.id, name)
        })
        .collect())
}

/// What a register's records are called, as the register screen names them.
struct Labels {
    register: &'static str,
    details: &'static str,
    response: &'static str,
}

fn labels(kind: IsmsRegisterKind) -> Labels {
    let (register, details, response) = match kind {
        IsmsRegisterKind::Context => (
            "Context issues (4.1)",
            "How it affects the business",
            "How we plan to respond",
        ),
        IsmsRegisterKind::Parties => (
            "Interested parties (4.2)",
            "What they require",
            "Commitments we will meet and how",
        ),
        IsmsRegisterKind::Roles => (
            "Roles and competence (5.3 and 7.2)",
            "Responsibilities and decision authority",
            "Skills needed and how we verify them",
        ),
        IsmsRegisterKind::Metrics => (
            "Measurement metrics (9.1)",
            "Data source, calculation and frequency",
            "Target and how results are evaluated",
        ),
        IsmsRegisterKind::Software => (
            "Approved software (Annex A 5.9, 5.23 and 8.19)",
            "What it is used for",
            "Approval conditions and the data it holds",
        ),
        IsmsRegisterKind::Continuity => (
            "Continuity dependencies (Annex A 5.29 and 5.30)",
            "What stops when it is unavailable",
            "Fallback and recovery target",
        ),
    };
    Labels {
        register,
        details,
        response,
    }
}

fn day(date: NaiveDate) -> String {
    date.format("%-d %b %Y").to_string()
}

fn instant(at: DateTime<Utc>) -> String {
    at.format("%-d %b %Y, %H:%M UTC").to_string()
}

fn register_document(
    kind: IsmsRegisterKind,
    records: &[FrozenRecord],
    names: &HashMap<String, String>,
    approval: Option<&IsmsRegisterApproval>,
    as_of: DateTime<Utc>,
) -> Document {
    let labels = labels(kind);
    let field = |label: &str, value: String| Block::Field {
        label: label.to_owned(),
        value,
    };
    let name = |id: &str| {
        names
            .get(id)
            .cloned()
            .unwrap_or_else(|| "Unknown member".to_owned())
    };
    let mut blocks = vec![Block::Note("ISO/IEC 27001 ISMS register".to_owned())];
    match approval {
        Some(approval) => {
            blocks.push(Block::Heading("Approval".to_owned()));
            blocks.push(field("Approved by", name(&approval.approved_by.id)));
            if approval.single_operator {
                blocks.push(field(
                    "Independent approver",
                    "None: the approver made the latest edit to a record of this register"
                        .to_owned(),
                ));
            }
            blocks.push(field("Approved on", instant(approval.approved_at)));
            blocks.push(field(
                "Approval",
                format!("Approval {} of this register", approval.sequence),
            ));
            if let Some(note) = &approval.note {
                blocks.push(field("Approval note", note.clone()));
            }
            blocks.push(field(
                "Content fingerprint (SHA-256)",
                approval.content_digest.clone(),
            ));
        }
        None => {
            blocks.push(Block::Heading("Records as of".to_owned()));
            blocks.push(Block::Paragraph(instant(as_of)));
            blocks.push(Block::Note(
                "The register's records as they were on this date, not an approved version."
                    .to_owned(),
            ));
        }
    }
    blocks.push(Block::Note(OPINION.to_owned()));
    blocks.push(Block::Heading(format!("Records ({})", records.len())));
    if records.is_empty() {
        blocks.push(Block::Paragraph("The register holds no record.".to_owned()));
    }
    for record in records {
        blocks.push(Block::Subheading(record.title.clone()));
        blocks.push(field(labels.details, record.details.clone()));
        blocks.push(field(labels.response, record.response.clone()));
        blocks.push(field("Owner", name(&record.owner_member_id)));
        blocks.push(field(
            "Status",
            match record.status {
                IsmsRegisterStatus::Draft => "Draft",
                IsmsRegisterStatus::Active => "Active",
                IsmsRegisterStatus::Retired => "Retired",
            }
            .to_owned(),
        ));
        blocks.push(field("Next review", day(record.review_on)));
        blocks.push(field(
            "Linked controls",
            if record.controls.is_empty() {
                "No linked controls".to_owned()
            } else {
                record
                    .controls
                    .iter()
                    .map(|control| control.title.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            },
        ));
        blocks.push(Block::Note(format!(
            "Record {}, revision {}",
            record.id, record.revision
        )));
    }
    Document {
        title: labels.register.to_owned(),
        blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, title: &str) -> FrozenRecord {
        FrozenRecord {
            id: id.to_owned(),
            revision: 1,
            title: title.to_owned(),
            details: "Details".to_owned(),
            response: "Response".to_owned(),
            owner_member_id: "priya".to_owned(),
            status: IsmsRegisterStatus::Active,
            review_on: NaiveDate::from_ymd_opt(2027, 3, 20).unwrap(),
            controls: vec![IsmsRegisterControl {
                id: "7".to_owned(),
                title: "Change checks".to_owned(),
            }],
        }
    }

    #[test]
    fn lists_added_edited_and_retired_records_in_record_order() {
        let approved = vec![
            record("2", "Growth"),
            record("10", "Supplier"),
            record("11", "Office"),
        ];
        let mut edited = record("10", "Supplier");
        edited.revision = 4;
        edited.owner_member_id = "alex".to_owned();
        edited.review_on = NaiveDate::from_ymd_opt(2028, 1, 1).unwrap();
        edited.controls[0].title = "Renamed control".to_owned();
        let mut retired = record("11", "Office");
        retired.status = IsmsRegisterStatus::Retired;
        let mut retired_new = record("12", "Never approved");
        retired_new.status = IsmsRegisterStatus::Retired;
        // A new revision with every field as approved is no change.
        let mut reviewed = record("2", "Growth");
        reviewed.revision = 3;
        let current = vec![
            reviewed,
            edited,
            retired,
            retired_new,
            record("13", "Remote work"),
        ];
        let found = changes_since(&approved, &current);
        assert_eq!(
            found,
            vec![
                IsmsRegisterChange {
                    record_id: "10".to_owned(),
                    title: "Supplier".to_owned(),
                    change: IsmsRegisterChangeKind::Edited,
                    fields: vec![IsmsRegisterField::Owner, IsmsRegisterField::ReviewOn],
                },
                IsmsRegisterChange {
                    record_id: "11".to_owned(),
                    title: "Office".to_owned(),
                    change: IsmsRegisterChangeKind::Retired,
                    fields: vec![],
                },
                IsmsRegisterChange {
                    record_id: "13".to_owned(),
                    title: "Remote work".to_owned(),
                    change: IsmsRegisterChangeKind::Added,
                    fields: vec![],
                },
            ]
        );
        assert!(changes_since(&approved, &approved).is_empty());
        let mut other = record("2", "Growth");
        other.controls.clear();
        other.status = IsmsRegisterStatus::Draft;
        other.title = "Expansion".to_owned();
        assert_eq!(
            changes_since(&[record("2", "Growth")], &[other])[0].fields,
            vec![
                IsmsRegisterField::Title,
                IsmsRegisterField::Status,
                IsmsRegisterField::Controls
            ]
        );
    }

    #[test]
    fn the_digest_covers_the_register_and_its_records_whatever_the_key_order() {
        let records = vec![record("2", "Growth")];
        let digest = content_digest(IsmsRegisterKind::Context, &records).unwrap();
        assert!(is_digest(&digest));
        assert_ne!(
            digest,
            content_digest(IsmsRegisterKind::Parties, &records).unwrap()
        );
        let mut value = serde_json::json!({
            "records": serde_json::to_value(&records).unwrap(),
            "kind": "context",
            "formatVersion": 1,
        });
        value.sort_all_objects();
        assert_eq!(digest, sha256_hex(&serde_json::to_vec(&value).unwrap()));
        assert!(!is_digest(&digest.to_uppercase()));
        assert!(!is_digest(&digest[1..]));
    }

    #[test]
    fn the_approved_document_names_who_approved_it_and_its_fingerprint() {
        let approval = IsmsRegisterApproval {
            id: "5".to_owned(),
            kind: IsmsRegisterKind::Roles,
            sequence: 2,
            record_count: 1,
            content_digest: "a".repeat(64),
            note: Some("Signed off".to_owned()),
            approved_by: PersonRef {
                id: "alex".to_owned(),
                display_name: "Alex Chen".to_owned(),
                active: Some(true),
            },
            single_operator: true,
            approved_at: DateTime::parse_from_rfc3339("2026-12-03T09:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        };
        let names = HashMap::from([
            ("alex".to_owned(), "Alex Chen".to_owned()),
            ("priya".to_owned(), "Priya Shah".to_owned()),
        ]);
        let document = register_document(
            IsmsRegisterKind::Roles,
            &[record("2", "Coordinator")],
            &names,
            Some(&approval),
            approval.approved_at,
        );
        assert_eq!(document.title, "Roles and competence (5.3 and 7.2)");
        let fields: Vec<(&str, &str)> = document
            .blocks
            .iter()
            .filter_map(|block| match block {
                Block::Field { label, value } => Some((label.as_str(), value.as_str())),
                _ => None,
            })
            .collect();
        for expected in [
            ("Approved by", "Alex Chen"),
            ("Approved on", "3 Dec 2026, 09:00 UTC"),
            ("Approval note", "Signed off"),
            ("Owner", "Priya Shah"),
            ("Next review", "20 Mar 2027"),
            ("Linked controls", "Change checks"),
        ] {
            assert!(fields.contains(&expected), "{expected:?} in {fields:?}");
        }
        assert!(fields.contains(&(
            "Content fingerprint (SHA-256)",
            approval.content_digest.as_str()
        )));
        assert!(fields.contains(&(
            "Independent approver",
            "None: the approver made the latest edit to a record of this register"
        )));
        let independent = IsmsRegisterApproval {
            single_operator: false,
            ..approval
        };
        let document = register_document(
            IsmsRegisterKind::Roles,
            &[record("2", "Coordinator")],
            &names,
            Some(&independent),
            independent.approved_at,
        );
        assert!(!document.blocks.iter().any(|block| matches!(
            block,
            Block::Field { label, .. } if label == "Independent approver"
        )));
    }

    #[test]
    fn changes_page_in_record_order_after_the_cursor() {
        let total = PAGE_SIZE as i64 + 2;
        let changes = || -> Vec<IsmsRegisterChange> {
            (1..=total)
                .map(|id| IsmsRegisterChange {
                    record_id: (id * 10).to_string(),
                    title: format!("Record {id}"),
                    change: IsmsRegisterChangeKind::Added,
                    fields: Vec::new(),
                })
                .collect()
        };
        let (first, next) = page_of(changes(), None);
        assert_eq!(first.len(), PAGE_SIZE);
        assert_eq!(first[0].record_id, "10");
        let last_on_first = PAGE_SIZE as i64 * 10;
        assert_eq!(next, Some(last_on_first.to_string()));
        let (second, next) = page_of(changes(), Some(last_on_first));
        let ids: Vec<String> = second.into_iter().map(|change| change.record_id).collect();
        assert_eq!(
            ids,
            vec![((total - 1) * 10).to_string(), (total * 10).to_string()]
        );
        assert_eq!(next, None);
    }
}
