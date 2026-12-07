//! Restore-drill records stored as workspace activity and attachable as evidence on a control.
//!
//! Administrators record restore drills (who ran the drill, when, source backup digest,
//! `verify-recovery` output, duration, and optional notes). Each recorded drill writes a
//! `restore_drill_recorded` event into `access_events` (Workspace Activity). Control owners and
//! compliance managers can read drills and attach them to controls as evidence; passing attached
//! drills count toward control evidence freshness and readiness. External reviewers are refused
//! on every restore-drill route.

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
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{
        ControlActivity, ControlQuery, PAGE_SIZE, TEXT_MAX, invalid, not_found, positive_id,
        record_activity,
        revisions::{current_revision, require_control, require_own_control},
    },
    installation_identity::{
        RecoveryVerificationReport, format_sha256_digest, normalize_sha256_digest,
    },
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
};

/// `access_events.kind` recorded when an administrator logs a restore drill.
pub const RESTORE_DRILL_RECORDED_EVENT_KIND: &str = "restore_drill_recorded";

/// A recorded workspace restore drill.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDrill {
    pub id: String,
    pub performed_at: DateTime<Utc>,
    pub performed_by_member_id: String,
    #[sqlx(json)]
    pub performed_by: PersonRef,
    pub source_backup_digest: String,
    pub verify_recovery_passed: bool,
    #[sqlx(json)]
    pub verify_recovery_report: RecoveryVerificationReport,
    pub duration_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub notes: Option<String>,
    pub recorded_at: DateTime<Utc>,
}

impl NamesPeople for RestoreDrill {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.performed_by]
    }
}

/// Request body to record a restore drill.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordRestoreDrill {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub performed_at: DateTime<Utc>,
    pub source_backup_digest: String,
    pub verify_recovery_result: RecoveryVerificationReport,
    pub duration_seconds: i32,
    #[serde(default)]
    #[schema(required = false)]
    pub notes: Option<String>,
}

struct ValidatedDrill {
    request_id: String,
    performed_at: DateTime<Utc>,
    source_backup_digest_hex: String,
    verify_recovery_passed: bool,
    verify_recovery_report: RecoveryVerificationReport,
    duration_seconds: i32,
    notes: Option<String>,
}

impl RecordRestoreDrill {
    fn validate(&self, member: &Member) -> Result<ValidatedDrill, ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) || self.duration_seconds < 0 {
            return Err(invalid());
        }
        let source_backup_digest_hex =
            normalize_sha256_digest(&self.source_backup_digest).ok_or_else(invalid)?;
        let notes = match &self.notes {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.contains('\0') || trimmed.chars().count() > TEXT_MAX {
                    return Err(invalid());
                } else {
                    Some(trimmed.to_owned())
                }
            }
        };
        Ok(ValidatedDrill {
            request_id: self.request_id.clone(),
            performed_at: self.performed_at,
            source_backup_digest_hex,
            verify_recovery_passed: self.verify_recovery_result.ready(),
            verify_recovery_report: self.verify_recovery_result,
            duration_seconds: self.duration_seconds,
            notes,
        })
    }
}

/// API response containing one restore drill.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDrillResponse {
    pub access: Member,
    pub drill: RestoreDrill,
}

/// Cursor-paged list of restore drills for a workspace.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDrillPage {
    pub access: Member,
    pub drills: Vec<RestoreDrill>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// A restore drill attached to a control as evidence.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlRestoreDrillLink {
    pub id: String,
    pub control_revision: i32,
    pub restore_drill_id: String,
    pub attached_at: DateTime<Utc>,
    pub attached_by_member_id: String,
    #[sqlx(json)]
    pub attached_by: PersonRef,
    pub performed_at: DateTime<Utc>,
    pub performed_by_member_id: String,
    #[sqlx(json)]
    pub performed_by: PersonRef,
    pub source_backup_digest: String,
    pub verify_recovery_passed: bool,
    #[sqlx(json)]
    pub verify_recovery_report: RecoveryVerificationReport,
    pub duration_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub notes: Option<String>,
    pub recorded_at: DateTime<Utc>,
}

impl NamesPeople for ControlRestoreDrillLink {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.attached_by, &mut self.performed_by]
    }
}

/// Request body to attach an existing restore drill to a control.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachRestoreDrill {
    pub workspace_id: String,
    pub member_id: String,
    pub restore_drill_id: String,
}

impl AttachRestoreDrill {
    fn validate(&self, member: &Member) -> Result<i64, ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        positive_id(&self.restore_drill_id)
    }
}

/// API response containing one control restore-drill attachment.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlRestoreDrillResponse {
    pub access: Member,
    pub link: ControlRestoreDrillLink,
}

/// Cursor-paged list of restore drills attached to a control.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlRestoreDrillPage {
    pub access: Member,
    pub links: Vec<ControlRestoreDrillLink>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

const DRILL_SELECT: &str = concat!(
    "SELECT restore_drills.id::text AS id,
            restore_drills.performed_at,
            restore_drills.performed_by_member_id, ",
    person_sql!(
        "restore_drills.workspace_id",
        "restore_drills.performed_by_member_id"
    ),
    " AS performed_by,
            'sha256:' || restore_drills.source_backup_digest AS source_backup_digest,
            restore_drills.verify_recovery_passed,
            restore_drills.verify_recovery_report,
            restore_drills.duration_seconds,
            restore_drills.notes,
            restore_drills.recorded_at
     FROM restore_drills
     WHERE restore_drills.workspace_id = $1"
);

const CONTROL_LINK_SELECT: &str = concat!(
    "SELECT link.id::text AS id,
            link.control_revision,
            link.restore_drill_id::text AS restore_drill_id,
            link.attached_at,
            link.attached_by_member_id, ",
    person_sql!("link.workspace_id", "link.attached_by_member_id"),
    " AS attached_by,
            drill.performed_at,
            drill.performed_by_member_id, ",
    person_sql!("drill.workspace_id", "drill.performed_by_member_id"),
    " AS performed_by,
            'sha256:' || drill.source_backup_digest AS source_backup_digest,
            drill.verify_recovery_passed,
            drill.verify_recovery_report,
            drill.duration_seconds,
            drill.notes,
            drill.recorded_at
     FROM control_restore_drill_links link
     JOIN restore_drills drill
       ON (drill.workspace_id, drill.id) = (link.workspace_id, link.restore_drill_id)
     WHERE link.workspace_id = $1 AND link.control_id = $2"
);

fn matches_validated(existing: &RestoreDrill, input: &ValidatedDrill) -> bool {
    existing.performed_at.timestamp_micros() == input.performed_at.timestamp_micros()
        && existing.source_backup_digest == format_sha256_digest(&input.source_backup_digest_hex)
        && existing.verify_recovery_passed == input.verify_recovery_passed
        && existing.verify_recovery_report == input.verify_recovery_report
        && existing.duration_seconds == input.duration_seconds
        && existing.notes == input.notes
}

async fn existing_drill_by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<RestoreDrill>, ApiFailure> {
    sqlx::query_as::<_, RestoreDrill>(&format!(
        "{DRILL_SELECT} AND restore_drills.performed_by_member_id = $2 AND restore_drills.request_id = $3"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

async fn existing_control_link(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: i64,
    restore_drill_id: i64,
) -> Result<Option<ControlRestoreDrillLink>, ApiFailure> {
    sqlx::query_as::<_, ControlRestoreDrillLink>(&format!(
        "{CONTROL_LINK_SELECT} AND link.restore_drill_id = $3"
    ))
    .bind(workspace_id)
    .bind(control_id)
    .bind(restore_drill_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

#[utoipa::path(
    get,
    path = "/api/recovery/drills",
    operation_id = "listRestoreDrills",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 restore-drill records in this workspace, newest first", body = RestoreDrillPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed (reviewers cannot read restore drills)", body = ApiError),
        (status = 500, description = "Restore drills could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<RestoreDrillPage>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut drills = sqlx::query_as::<_, RestoreDrill>(&format!(
        "{DRILL_SELECT} AND ($2::bigint IS NULL OR restore_drills.id < $2)
         ORDER BY restore_drills.id DESC LIMIT $3"
    ))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if drills.len() > PAGE_SIZE {
        drills.truncate(PAGE_SIZE);
        drills.last().map(|drill| drill.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut drills);
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(RestoreDrillPage {
        access: member,
        drills,
        next_before,
    }))
}

#[utoipa::path(
    get,
    path = "/api/recovery/drills/{id}",
    operation_id = "readRestoreDrill",
    params(("id" = String, Path, description = "Restore drill ID")),
    responses(
        (status = 200, description = "Recorded restore drill", body = RestoreDrillResponse),
        (status = 400, description = "Invalid restore drill ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed (reviewers cannot read restore drills)", body = ApiError),
        (status = 404, description = "Restore drill unavailable in this scope", body = ApiError),
        (status = 500, description = "Restore drill could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RestoreDrillResponse>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let mut drill =
        sqlx::query_as::<_, RestoreDrill>(&format!("{DRILL_SELECT} AND restore_drills.id = $2"))
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut drill]);
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(RestoreDrillResponse {
        access: member,
        drill,
    }))
}

#[utoipa::path(
    post,
    path = "/api/recovery/drills",
    operation_id = "recordRestoreDrill",
    request_body = RecordRestoreDrill,
    responses(
        (status = 200, description = "Matching restore drill already recorded for this requestId", body = RestoreDrillResponse),
        (status = 201, description = "Restore drill recorded in workspace activity", body = RestoreDrillResponse),
        (status = 400, description = "Invalid restore drill payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administrator or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId was already used for a different restore drill", body = ApiError),
        (status = 500, description = "Restore drill could not be stored", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RecordRestoreDrill>, JsonRejection>,
) -> Result<(StatusCode, Json<RestoreDrillResponse>), ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let validated = input.validate(&member)?;

    if let Some(mut existing) =
        existing_drill_by_request(&mut tx, &member, &validated.request_id).await?
    {
        if !matches_validated(&existing, &validated) {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        people::as_seen_by(member.role, [&mut existing]);
        tx.commit().await.map_err(access::unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(RestoreDrillResponse {
                access: member,
                drill: existing,
            }),
        ));
    }

    let inserted = sqlx::query_as::<_, RestoreDrill>(concat!(
        "INSERT INTO restore_drills (
             workspace_id, request_id, performed_by_member_id, performed_at,
             source_backup_digest, verify_recovery_passed, verify_recovery_report,
             duration_seconds, notes
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id, performed_by_member_id, request_id) DO NOTHING
         RETURNING id::text AS id,
                   performed_at,
                   performed_by_member_id, ",
        person_sql!(
            "restore_drills.workspace_id",
            "restore_drills.performed_by_member_id"
        ),
        " AS performed_by,
                   'sha256:' || source_backup_digest AS source_backup_digest,
                   verify_recovery_passed,
                   verify_recovery_report,
                   duration_seconds,
                   notes,
                   recorded_at"
    ))
    .bind(&member.workspace_id)
    .bind(&validated.request_id)
    .bind(&member.member_id)
    .bind(validated.performed_at)
    .bind(&validated.source_backup_digest_hex)
    .bind(validated.verify_recovery_passed)
    .bind(SqlJson(validated.verify_recovery_report))
    .bind(validated.duration_seconds)
    .bind(&validated.notes)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;

    let Some(mut drill) = inserted else {
        let mut existing = existing_drill_by_request(&mut tx, &member, &validated.request_id)
            .await?
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "request_id_reused"))?;
        if !matches_validated(&existing, &validated) {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        people::as_seen_by(member.role, [&mut existing]);
        tx.commit().await.map_err(access::unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(RestoreDrillResponse {
                access: member,
                drill: existing,
            }),
        ));
    };

    let drill_id = positive_id(&drill.id)?;
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, restore_drill_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(RESTORE_DRILL_RECORDED_EVENT_KIND)
    .bind(drill_id)
    .execute(&mut *tx)
    .await
    .map_err(access::unavailable)?;

    people::as_seen_by(member.role, [&mut drill]);
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(RestoreDrillResponse {
            access: member,
            drill,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/controls/{id}/restore-drills",
    operation_id = "listControlRestoreDrills",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 restore drills attached to this control, newest attachments first", body = ControlRestoreDrillPage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed (reviewers cannot read restore drills)", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Attached restore drills could not be read", body = ApiError)
    )
)]
pub async fn list_for_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ControlRestoreDrillPage>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let control_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, control_id, false).await?;
    let mut links = sqlx::query_as::<_, ControlRestoreDrillLink>(&format!(
        "{CONTROL_LINK_SELECT} AND ($3::bigint IS NULL OR link.id < $3)
         ORDER BY link.id DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if links.len() > PAGE_SIZE {
        links.truncate(PAGE_SIZE);
        links.last().map(|link| link.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut links);
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ControlRestoreDrillPage {
        access: member,
        links,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/controls/{id}/restore-drills",
    operation_id = "attachControlRestoreDrill",
    params(("id" = String, Path, description = "Control ID")),
    request_body = AttachRestoreDrill,
    responses(
        (status = 200, description = "This restore drill is already attached to the control", body = ControlRestoreDrillResponse),
        (status = 201, description = "Restore drill attached as evidence to the current control revision", body = ControlRestoreDrillResponse),
        (status = 400, description = "Invalid control or restore drill ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or control ownership refused", body = ApiError),
        (status = 404, description = "Control or restore drill unavailable in this scope", body = ApiError),
        (status = 500, description = "Restore drill link could not be stored", body = ApiError)
    )
)]
pub async fn attach_to_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AttachRestoreDrill>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlRestoreDrillResponse>), ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let control_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let restore_drill_id = input.validate(&member)?;

    require_control(&mut tx, &member, control_id, true).await?;
    require_own_control(&mut tx, &member, control_id).await?;

    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM restore_drills WHERE workspace_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(restore_drill_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;

    if let Some(mut existing) =
        existing_control_link(&mut tx, &member.workspace_id, control_id, restore_drill_id).await?
    {
        people::as_seen_by(member.role, [&mut existing]);
        tx.commit().await.map_err(access::unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(ControlRestoreDrillResponse {
                access: member,
                link: existing,
            }),
        ));
    }

    let revision = current_revision(&mut tx, &member, control_id).await?;
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO control_restore_drill_links (
             workspace_id, control_id, control_revision, restore_drill_id, attached_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, control_id, restore_drill_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(revision)
    .bind(restore_drill_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;

    let status = if inserted.is_some() {
        record_activity(
            &mut tx,
            &member,
            control_id,
            revision,
            ControlActivity::EvidenceAttached,
        )
        .await?;
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };

    let mut link =
        existing_control_link(&mut tx, &member.workspace_id, control_id, restore_drill_id)
            .await?
            .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut link]);
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(ControlRestoreDrillResponse {
            access: member,
            link,
        }),
    ))
}
