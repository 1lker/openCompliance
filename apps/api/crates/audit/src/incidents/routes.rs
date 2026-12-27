//! HTTP handlers for the security incidents and personal data breaches register (IAN-98).
//!
//! Every route is registered via `route_guard` and opens its transaction with `access::guard`
//! (holding the sign-in policy lock on every write). Handlers never compare roles directly.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, invalid, invalid_code, not_found},
    notices::{self, Change},
    people,
    route_guard::ANY_INTERNAL_MEMBER,
    valid_id,
    validation::{page_start, positive_id, text},
};

use super::{
    clock::notification_deadline,
    constants::{MAX_SELECTIONS, PAGE_SIZE, TEXT_MAX, TITLE_MAX},
    exercise::{normalize_schedule, require_closable, schedule_status, withdraw_approval},
    store::{
        Idempotency, ListFilters, Reader, append_system_timeline_entry, check_readable,
        compute_summary, db_now, list_activity, list_follow_ups, list_incidents, load_follow_up,
        load_incident_detail, load_settings, load_timeline_entry, load_timeline_page,
        next_reference, owner_changed, owner_of, parse_follow_up_status, record_idempotency,
        record_incident_event, replace_links, save_settings, tell_owner,
    },
    types::{
        AppendTimelineEntry, BreachProcessingRole, BreachStatusFilter, ChangeIncidentOwner,
        ChangeIncidentSeverity, ChangeIncidentState, CloseIncident, CompleteFollowUp,
        CreateIncident, ExerciseFilter, IncidentActivityPage, IncidentDetailResponse,
        IncidentFollowUpPage, IncidentFollowUpResponse, IncidentKind, IncidentPage,
        IncidentSettingsResponse, IncidentSeverity, IncidentSort, IncidentState,
        IncidentTimelineEntryResponse, IncidentTimelinePage, NotificationDecision,
        PinIncidentEngagement, TimelineEntryKind, UpdateIncident, UpdateIncidentSettings,
        UpsertBreachAssessment,
    },
    validation::{
        bind_request, normalize_art33_checklist, normalize_art34_checklist, normalize_breach_types,
        normalize_ids, normalize_severity_tiers, normalize_string_list, optional_text,
        parse_csv_filter, request_digest, valid_day, valid_timestamp, validate_count,
    },
};

pub(super) async fn incident_member(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member, Reader), AppError> {
    let (tx, member) = access::guard(state, headers).await?;
    let reader = if member.is_operator() {
        Reader::Operator
    } else if member.is_reviewer() {
        Reader::Reviewer
    } else {
        return Err(crate::route_guard::wrong_role_error());
    };
    Ok((tx, member, reader))
}

/// Records that the incident changed when a record under it did, so whoever decides on it reads that change first.
/// `updated_by` keeps naming who last changed the incident's own fields.
async fn touch_incident(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    incident_id: i64,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    sqlx::query("UPDATE incidents SET updated_at = $3 WHERE workspace_id = $1 AND id = $2")
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListIncidentsQuery {
    pub before: Option<String>,
    pub search: Option<String>,
    pub kind: Option<String>,
    pub severity: Option<String>,
    pub state: Option<String>,
    pub exercises: Option<ExerciseFilter>,
    pub breach_status: Option<String>,
    pub owner: Option<String>,
    pub engagement_id: Option<String>,
    pub sort: Option<IncidentSort>,
    pub page: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorQuery {
    pub before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowUpListQuery {
    pub before: Option<String>,
    pub page: Option<String>,
    pub owner: Option<String>,
    pub status: Option<String>,
    pub incident_id: Option<String>,
}

#[utoipa::path(
    get, path = "/api/incidents", operation_id = "listIncidents",
    params(
        ("before" = Option<String>, Query, description = "Cursor from nextBefore on the preceding page (default newest order only; cannot be combined with page)"),
        ("search" = Option<String>, Query, description = "Case-insensitive substring search (title and reference for reviewers; also description for operators)"),
        ("kind" = Option<String>, Query, description = "Comma-separated incident kinds: security, personal_data_breach, both"),
        ("severity" = Option<String>, Query, description = "Comma-separated severities: critical, high, medium, low"),
        ("state" = Option<String>, Query, description = "Comma-separated states: open, investigating, contained, resolved, closed"),
        ("exercises" = Option<ExerciseFilter>, Query, description = "exclude (default, real incidents only), only (drills only), or include"),
        ("breachStatus" = Option<String>, Query, description = "Comma-separated breach filters: open_breach, decision_pending, due_soon, past_deadline, notified_on_time, notified_late, not_required"),
        ("owner" = Option<String>, Query, description = "Filter by owner member ID"),
        ("engagementId" = Option<String>, Query, description = "Filter to incidents pinned to this audit engagement"),
        ("sort" = inline(Option<IncidentSort>), Query, description = "Order of the page: newest (default), severity_desc, severity_asc or deadline_asc"),
        ("page" = Option<String>, Query, description = "1-based page number; cannot be combined with before")
    ),
    responses(
        (status = 200, description = "Up to 30 incidents ordered by sort (newest first by default) with real-incident summary counts and workspace settings; reviewers see only incidents pinned to their open engagements", body = IncidentPage),
        (status = 400, description = "Invalid filter, page cursor, sort or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Incidents unavailable in this scope", body = ApiError),
        (status = 500, description = "Incidents could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<ListIncidentsQuery>, QueryRejection>,
) -> Result<Json<IncidentPage>, AppError> {
    let (mut tx, member, reader) = incident_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let now = db_now(&mut tx).await?;
    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let filters = list_filters(&query, PAGE_SIZE)?;
    let due_soon_hours = settings.breach_due_soon_hours;
    let summary = compute_summary(&mut tx, &member, reader, now, due_soon_hours).await?;
    let (mut incidents, total, next_before, has_more) =
        list_incidents(&mut tx, &member, reader, &filters, now, due_soon_hours).await?;
    // The schedule reads every closed exercise of the workspace, so it is the operator's alone.
    let exercise_schedule = if reader == Reader::Operator {
        schedule_status(
            &mut tx,
            &member.workspace_id,
            &settings.exercise_schedule,
            now,
            window.map(|Extension(window)| window),
        )
        .await?
    } else {
        Vec::new()
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut incidents);

    Ok(Json(IncidentPage {
        access: member,
        as_of: now,
        total,
        next_before,
        has_more,
        summary,
        settings,
        exercise_schedule,
        incidents,
    }))
}

/// The list's filters, checked.
pub(super) fn list_filters(
    query: &ListIncidentsQuery,
    page_size: usize,
) -> Result<ListFilters<'_>, AppError> {
    let sort = query.sort.unwrap_or_default();
    let (before, offset) = page_start(query.before.as_deref(), query.page.as_deref())?;
    if before.is_some() && sort != IncidentSort::Newest {
        return Err(invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if search.is_some_and(|s| s.chars().count() > TITLE_MAX) {
        return Err(invalid());
    }
    let kinds = parse_csv_filter(query.kind.as_deref(), IncidentKind::parse)?;
    let severities = parse_csv_filter(query.severity.as_deref(), IncidentSeverity::parse)?;
    let states = parse_csv_filter(query.state.as_deref(), IncidentState::parse)?;
    let breach_statuses =
        parse_csv_filter(query.breach_status.as_deref(), BreachStatusFilter::parse)?;
    let owner = query
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if owner.is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }
    let engagement_id = query
        .engagement_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if engagement_id.is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }

    Ok(ListFilters {
        before,
        sort,
        offset,
        page_size,
        search,
        kinds,
        severities,
        states,
        exercises: query.exercises.unwrap_or_default(),
        breach_statuses,
        owner,
        engagement_id,
    })
}

#[utoipa::path(
    post, path = "/api/incidents", operation_id = "createIncident",
    request_body = CreateIncident,
    responses(
        (status = 200, description = "Original incident returned for an identical idempotent request", body = IncidentDetailResponse),
        (status = 201, description = "Incident recorded", body = IncidentDetailResponse),
        (status = 400, description = "Invalid incident fields or breach fields provided on a security-only incident", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Workspace, owner, reporter, or linked record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused with different inputs", body = ApiError),
        (status = 500, description = "Incident could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateIncident>, JsonRejection>,
) -> Result<(StatusCode, Json<IncidentDetailResponse>), AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    input.title = text(&input.title, TITLE_MAX)?;
    input.description = text(&input.description, TEXT_MAX)?;
    let detected_at = valid_timestamp(input.detected_at)?;
    let now = db_now(&mut tx).await?;
    let reported_at = match input.reported_at {
        Some(ts) => valid_timestamp(ts)?,
        None => now,
    };
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let reporter_member_id = match input.reporter_member_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if !valid_id(trimmed) {
                return Err(invalid());
            }
            trimmed.to_owned()
        }
        _ => member.member_id.clone(),
    };
    if !input.kind.involves_personal_data()
        && (input.aware_at.is_some() || input.processing_role.is_some())
    {
        return Err(invalid_code(ErrorCode::BreachNotApplicable));
    }
    let aware_at = input.aware_at.map(valid_timestamp).transpose()?;
    let scope_ids = normalize_ids(&input.affected_system_ids)?;
    let control_ids = normalize_ids(&input.linked_control_ids)?;
    let risk_ids = normalize_ids(&input.linked_risk_ids)?;
    let document_ids = normalize_ids(&input.linked_document_ids)?;

    // Canonicalize input before digesting so replays match deterministically.
    input.reporter_member_id = Some(reporter_member_id.clone());
    input.affected_system_ids = scope_ids.iter().map(i64::to_string).collect();
    input.linked_control_ids = control_ids.iter().map(i64::to_string).collect();
    input.linked_risk_ids = risk_ids.iter().map(i64::to_string).collect();
    input.linked_document_ids = document_ids.iter().map(i64::to_string).collect();
    let digest = request_digest("create_incident", &input)?;

    // Check shared mutation idempotency before validating references or generating a new reference number.
    if record_idempotency(
        &mut tx,
        &member,
        "create_incident",
        "create",
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let existing_id = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM incidents
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| conflict(ErrorCode::RequestIdConflict))?;

        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            existing_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok((
            StatusCode::OK,
            Json(IncidentDetailResponse {
                access: member,
                as_of: now,
                settings,
                incident,
            }),
        ));
    }

    access::require_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &ANY_INTERNAL_MEMBER,
    )
    .await?;
    if reporter_member_id != member.member_id {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM workspace_members
             WHERE workspace_id = $1 AND member_id = $2 FOR SHARE",
        )
        .bind(&member.workspace_id)
        .bind(&reporter_member_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }

    let reference = next_reference(&mut tx, &member.workspace_id, input.is_exercise).await?;
    let incident_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO incidents (
            workspace_id, reference, kind, is_exercise, title, description, severity, state,
            csf_function, detected_at, reported_at, reporter_member_id, owner_member_id,
            created_by_member_id, updated_by_member_id, request_id, request_digest
         ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, 'open',
            $8, $9, $10, $11, $12,
            $13, $13, $14, $15
         )
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&reference)
    .bind(input.kind)
    .bind(input.is_exercise)
    .bind(&input.title)
    .bind(&input.description)
    .bind(input.severity)
    .bind(input.csf_function)
    .bind(detected_at)
    .bind(reported_at)
    .bind(&reporter_member_id)
    .bind(&input.owner_member_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    replace_links(
        &mut tx,
        &member,
        incident_id,
        &scope_ids,
        &control_ids,
        &risk_ids,
        &document_ids,
    )
    .await?;

    tell_owner(&mut tx, &member, incident_id, None).await?;
    if input.kind.involves_personal_data() {
        sqlx::query(
            "INSERT INTO incident_breach_assessments
                (workspace_id, incident_id, processing_role, aware_at, updated_by_member_id)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(
            input
                .processing_role
                .unwrap_or(BreachProcessingRole::Controller),
        )
        .bind(aware_at)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    let summary_text = if input.is_exercise {
        format!("Exercise {reference} recorded")
    } else {
        format!("Incident {reference} recorded")
    };
    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        detected_at,
        TimelineEntryKind::Detection,
        input.csf_function,
        &summary_text,
        &input.description,
        "create",
        &input.request_id,
        &digest,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_created",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok((
        StatusCode::CREATED,
        Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/incidents/{id}", operation_id = "getIncident",
    params(("id" = String, Path, description = "Incident ID")),
    responses(
        (status = 200, description = "Incident record with linked items, breach assessment, follow-ups, engagements, and latest timeline entries; restricted breach fields are redacted by default for reviewers", body = IncidentDetailResponse),
        (status = 400, description = "Invalid incident ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Incident not found in this workspace or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Incident could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, reader) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let redact = check_readable(&mut tx, &member, reader, incident_id, true).await?;
    let now = db_now(&mut tx).await?;
    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        reader,
        incident_id,
        redact,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    put, path = "/api/incidents/{id}", operation_id = "updateIncident",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = UpdateIncident,
    responses(
        (status = 200, description = "Incident updated", body = IncidentDetailResponse),
        (status = 400, description = "Invalid incident fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident, member, or linked record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Incident is closed or changed since it was read, breach assessment exists when downgrading to security-only, or request ID conflict", body = ApiError),
        (status = 500, description = "Incident could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateIncident>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    input.title = text(&input.title, TITLE_MAX)?;
    input.description = text(&input.description, TEXT_MAX)?;
    let detected_at = valid_timestamp(input.detected_at)?;
    let reported_at = valid_timestamp(input.reported_at)?;
    if !valid_id(&input.owner_member_id) || !valid_id(&input.reporter_member_id) {
        return Err(invalid());
    }
    let scope_ids = normalize_ids(&input.affected_system_ids)?;
    let control_ids = normalize_ids(&input.linked_control_ids)?;
    let risk_ids = normalize_ids(&input.linked_risk_ids)?;
    let document_ids = normalize_ids(&input.linked_document_ids)?;
    input.affected_system_ids = scope_ids.iter().map(i64::to_string).collect();
    input.linked_control_ids = control_ids.iter().map(i64::to_string).collect();
    input.linked_risk_ids = risk_ids.iter().map(i64::to_string).collect();
    input.linked_document_ids = document_ids.iter().map(i64::to_string).collect();
    let expected_updated_at = input
        .expected_updated_at
        .ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    let digest = request_digest("update_incident", &input)?;

    let now = db_now(&mut tx).await?;
    let target = incident_id.to_string();
    if record_idempotency(
        &mut tx,
        &member,
        "update_incident",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok(Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }));
    }

    let (
        current_state,
        current_kind,
        current_is_exercise,
        current_reporter_member_id,
        current_updated_at,
    ) = sqlx::query_as::<_, (IncidentState, IncidentKind, bool, String, DateTime<Utc>)>(
        "SELECT state, kind, is_exercise, reporter_member_id, updated_at
             FROM incidents
             WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_state == IncidentState::Closed {
        return Err(conflict(ErrorCode::IncidentClosed));
    }

    if expected_updated_at != current_updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    if input.is_exercise != current_is_exercise {
        return Err(conflict(ErrorCode::ExerciseFlagImmutable));
    }

    if current_kind.involves_personal_data() && !input.kind.involves_personal_data() {
        let has_breach_data = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM incident_breach_assessments
                WHERE workspace_id = $1 AND incident_id = $2
                  AND (processing_role <> 'controller'
                       OR aware_at IS NOT NULL
                       OR cardinality(breach_types) > 0
                       OR risk_to_individuals IS NOT NULL
                       OR cardinality(data_subject_categories) > 0
                       OR approximate_data_subjects IS NOT NULL
                       OR cardinality(personal_data_categories) > 0
                       OR approximate_records IS NOT NULL
                       OR likely_consequences IS NOT NULL
                       OR measures_taken IS NOT NULL
                       OR dpo_contact IS NOT NULL
                       OR processor_controller_informed_at IS NOT NULL
                       OR authority_notification_decision <> 'pending'
                       OR authority_decision_reasoning IS NOT NULL
                       OR authority_notified_at IS NOT NULL
                       OR authority_notification_ref IS NOT NULL
                       OR cardinality(phased_update_refs) > 0
                       OR delay_reason IS NOT NULL
                       OR data_subjects_notification_decision <> 'pending'
                       OR data_subjects_decision_reasoning IS NOT NULL
                       OR data_subjects_notified_at IS NOT NULL
                       OR data_subjects_exemption_basis IS NOT NULL
                       OR cardinality(art33_checklist) > 0
                       OR cardinality(art34_checklist) > 0)
            )",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if has_breach_data {
            return Err(conflict(ErrorCode::BreachAssessmentExists));
        }
        sqlx::query(
            "DELETE FROM incident_breach_assessments WHERE workspace_id = $1 AND incident_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    access::require_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &ANY_INTERNAL_MEMBER,
    )
    .await?;
    if input.reporter_member_id != current_reporter_member_id {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM workspace_members WHERE workspace_id = $1 AND member_id = $2 FOR SHARE",
        )
        .bind(&member.workspace_id)
        .bind(&input.reporter_member_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }

    let previous_owner = owner_of(&mut tx, &member.workspace_id, incident_id).await?;
    sqlx::query(
        "UPDATE incidents SET
            title = $3, description = $4, kind = $5, is_exercise = $6, severity = $7,
            detected_at = $8, reported_at = $9, owner_member_id = $10, reporter_member_id = $11,
            csf_function = $12, updated_by_member_id = $13, updated_at = $14
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&input.title)
    .bind(&input.description)
    .bind(input.kind)
    .bind(input.is_exercise)
    .bind(input.severity)
    .bind(detected_at)
    .bind(reported_at)
    .bind(&input.owner_member_id)
    .bind(&input.reporter_member_id)
    .bind(input.csf_function)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    owner_changed(
        &mut tx,
        &member,
        incident_id,
        &previous_owner,
        now,
        &input.request_id,
        &digest,
    )
    .await?;

    if input.kind.involves_personal_data() {
        sqlx::query(
            "INSERT INTO incident_breach_assessments
                (workspace_id, incident_id, processing_role, updated_by_member_id)
             VALUES ($1, $2, 'controller', $3)
             ON CONFLICT (workspace_id, incident_id) DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    replace_links(
        &mut tx,
        &member,
        incident_id,
        &scope_ids,
        &control_ids,
        &risk_ids,
        &document_ids,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_updated",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/state", operation_id = "changeIncidentState",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = ChangeIncidentState,
    responses(
        (status = 200, description = "Incident state updated and recorded on the timeline", body = IncidentDetailResponse),
        (status = 400, description = "Invalid state transition, closed asked via state route instead of close route, missing reopen reason, or expected_state_required when reopening", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident not found in this workspace", body = ApiError),
        (status = 409, description = "Request ID conflict, or revision_changed when the incident is no longer in the expected state", body = ApiError),
        (status = 500, description = "State could not be updated", body = ApiError)
    )
)]
pub async fn change_state(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeIncidentState>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    if input.state == IncidentState::Closed {
        return Err(invalid_code(ErrorCode::UseCloseEndpoint));
    }
    input.reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let digest = request_digest("change_incident_state", &input)?;
    let now = db_now(&mut tx).await?;
    let target = incident_id.to_string();

    if record_idempotency(
        &mut tx,
        &member,
        "change_incident_state",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok(Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }));
    }

    let (current_state, contained_at, resolved_at) =
        sqlx::query_as::<_, (IncidentState, Option<DateTime<Utc>>, Option<DateTime<Utc>>)>(
            "SELECT state, contained_at, resolved_at FROM incidents
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;

    if input
        .expected_state
        .is_some_and(|read| read != current_state)
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if current_state == IncidentState::Closed {
        if !matches!(
            input.state,
            IncidentState::Open | IncidentState::Investigating
        ) {
            return Err(invalid_code(ErrorCode::InvalidStateTransition));
        }
        // Someone who read the incident before it was closed would otherwise reopen it unknowingly.
        if input.expected_state.is_none() {
            return Err(invalid_code(ErrorCode::ExpectedStateRequired));
        }
        if input.reason.is_none() {
            return Err(invalid_code(ErrorCode::ReasonRequired));
        }
    }

    let next_contained = if input.state == IncidentState::Contained && contained_at.is_none() {
        Some(now)
    } else {
        contained_at
    };
    let next_resolved = if current_state == IncidentState::Closed {
        None
    } else if input.state == IncidentState::Resolved && resolved_at.is_none() {
        Some(now)
    } else {
        resolved_at
    };

    sqlx::query(
        "UPDATE incidents SET
            state = $3,
            contained_at = $4,
            resolved_at = $5,
            closed_at = NULL,
            csf_function = COALESCE($6, csf_function),
            updated_by_member_id = $7,
            updated_at = $8
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(input.state)
    .bind(next_contained)
    .bind(next_resolved)
    .bind(input.csf_function)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    // Reopening an exercise lets its results change, so an approval of the closed record no longer stands.
    if current_state == IncidentState::Closed {
        withdraw_approval(&mut tx, &member.workspace_id, incident_id).await?;
    }

    let summary = state_change_summary(current_state, input.state);
    let body = input
        .reason
        .clone()
        .unwrap_or_else(|| format!("Incident moved to {}.", input.state.label()));
    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::StateChange,
        input.csf_function,
        &summary,
        &body,
        "state",
        &input.request_id,
        &digest,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_state_changed",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/owner", operation_id = "changeIncidentOwner",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = ChangeIncidentOwner,
    responses(
        (status = 200, description = "Incident owner updated", body = IncidentDetailResponse),
        (status = 400, description = "Invalid owner member ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident or owner not found in this workspace", body = ApiError),
        (status = 409, description = "Incident is closed or request ID conflict", body = ApiError),
        (status = 500, description = "Owner could not be updated", body = ApiError)
    )
)]
pub async fn change_owner(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeIncidentOwner>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let digest = request_digest("change_incident_owner", &input)?;
    let now = db_now(&mut tx).await?;
    let target = incident_id.to_string();

    if record_idempotency(
        &mut tx,
        &member,
        "change_incident_owner",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok(Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }));
    }

    let current_state = sqlx::query_scalar::<_, IncidentState>(
        "SELECT state FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_state == IncidentState::Closed {
        return Err(conflict(ErrorCode::IncidentClosed));
    }

    access::require_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &ANY_INTERNAL_MEMBER,
    )
    .await?;

    let previous_owner = owner_of(&mut tx, &member.workspace_id, incident_id).await?;
    sqlx::query(
        "UPDATE incidents SET owner_member_id = $3, updated_by_member_id = $4, updated_at = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&input.owner_member_id)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    owner_changed(
        &mut tx,
        &member,
        incident_id,
        &previous_owner,
        now,
        &input.request_id,
        &digest,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_updated",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/severity", operation_id = "changeIncidentSeverity",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = ChangeIncidentSeverity,
    responses(
        (status = 200, description = "Incident severity updated and recorded on the timeline", body = IncidentDetailResponse),
        (status = 400, description = "Invalid severity or reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident not found in this workspace", body = ApiError),
        (status = 409, description = "Incident is closed or request ID conflict", body = ApiError),
        (status = 500, description = "Severity could not be updated", body = ApiError)
    )
)]
pub async fn change_severity(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeIncidentSeverity>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    input.reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let digest = request_digest("change_incident_severity", &input)?;
    let now = db_now(&mut tx).await?;
    let target = incident_id.to_string();

    if record_idempotency(
        &mut tx,
        &member,
        "change_incident_severity",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok(Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }));
    }

    let (current_state, current_severity) = sqlx::query_as::<_, (IncidentState, IncidentSeverity)>(
        "SELECT state, severity FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_state == IncidentState::Closed {
        return Err(conflict(ErrorCode::IncidentClosed));
    }

    sqlx::query(
        "UPDATE incidents SET severity = $3, updated_by_member_id = $4, updated_at = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(input.severity)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let summary = format!(
        "Severity changed from {} to {}",
        current_severity.label(),
        input.severity.label()
    );
    let body = input
        .reason
        .clone()
        .unwrap_or_else(|| format!("Incident severity set to {}.", input.severity.label()));
    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::Triage,
        None,
        &summary,
        &body,
        "severity",
        &input.request_id,
        &digest,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_updated",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    get, path = "/api/incidents/{id}/timeline", operation_id = "listIncidentTimeline",
    params(
        ("id" = String, Path, description = "Incident ID"),
        ("before" = Option<String>, Query, description = "Cursor from nextBefore on the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 append-only timeline entries, newest first", body = IncidentTimelinePage),
        (status = 400, description = "Invalid incident ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Incident not found in this workspace or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Timeline could not be read", body = ApiError)
    )
)]
pub async fn list_timeline(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<CursorQuery>, QueryRejection>,
) -> Result<Json<IncidentTimelinePage>, AppError> {
    let (mut tx, member, reader) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let redact = check_readable(&mut tx, &member, reader, incident_id, true).await?;
    let (mut entries, next_before) =
        load_timeline_page(&mut tx, &member.workspace_id, incident_id, before, redact).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut entries);

    Ok(Json(IncidentTimelinePage {
        access: member,
        entries,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/timeline", operation_id = "appendIncidentTimeline",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = AppendTimelineEntry,
    responses(
        (status = 200, description = "Original entry returned for an identical idempotent request", body = IncidentTimelineEntryResponse),
        (status = 201, description = "Immutable timeline entry appended", body = IncidentTimelineEntryResponse),
        (status = 400, description = "Invalid timeline entry fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident or corrected timeline entry not found in this workspace", body = ApiError),
        (status = 409, description = "Request ID reused with different inputs", body = ApiError),
        (status = 500, description = "Timeline entry could not be stored", body = ApiError)
    )
)]
pub async fn append_timeline(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AppendTimelineEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<IncidentTimelineEntryResponse>), AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    input.summary = text(&input.summary, TITLE_MAX)?;
    input.body = text(&input.body, TEXT_MAX)?;
    let now = db_now(&mut tx).await?;
    let occurred_at = match input.occurred_at {
        Some(ts) => valid_timestamp(ts)?,
        None => now,
    };
    let correction_of = input
        .correction_of_entry_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    input.correction_of_entry_id = correction_of.map(|v| v.to_string());
    let digest = request_digest("append_timeline", &input)?;

    let target = incident_id.to_string();
    if record_idempotency(
        &mut tx,
        &member,
        "append_timeline",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let existing_id = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM incident_timeline_entries
             WHERE workspace_id = $1 AND incident_id = $2
               AND author_member_id = $3 AND request_id = $4",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| conflict(ErrorCode::RequestIdConflict))?;

        let mut entry = load_timeline_entry(
            &mut tx,
            &member.workspace_id,
            incident_id,
            existing_id,
            false,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut entry]);
        return Ok((
            StatusCode::OK,
            Json(IncidentTimelineEntryResponse {
                access: member,
                entry,
            }),
        ));
    }

    // The receipt comes first and the incident second, as in every other change to an incident: two
    // requests that take them in opposite order wait for each other until PostgreSQL ends one.
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if let Some(target_entry_id) = correction_of {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM incident_timeline_entries
             WHERE workspace_id = $1 AND incident_id = $2 AND id = $3",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(target_entry_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }

    let entry_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO incident_timeline_entries (
            workspace_id, incident_id, occurred_at, entry_kind, csf_function,
            summary, body, correction_of_entry_id, author_member_id, request_id, request_digest
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(occurred_at)
    .bind(input.entry_kind)
    .bind(input.csf_function)
    .bind(&input.summary)
    .bind(&input.body)
    .bind(correction_of)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    touch_incident(&mut tx, &member, incident_id, now).await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_timeline_recorded",
        incident_id,
        None,
    )
    .await?;

    let mut entry =
        load_timeline_entry(&mut tx, &member.workspace_id, incident_id, entry_id, false).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut entry]);

    Ok((
        StatusCode::CREATED,
        Json(IncidentTimelineEntryResponse {
            access: member,
            entry,
        }),
    ))
}

#[utoipa::path(
    put, path = "/api/incidents/{id}/breach", operation_id = "upsertIncidentBreach",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = UpsertBreachAssessment,
    responses(
        (status = 200, description = "Personal data breach assessment saved with server-computed 72-hour deadline and clock state", body = IncidentDetailResponse),
        (status = 400, description = "Invalid breach fields, security-only incident without flagAsBreach, missing decision reasoning, invalid notification timestamp order, or missing delay reason for a late notification", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident not found in this workspace", body = ApiError),
        (status = 409, description = "Incident is closed, the assessment changed since it was read, or request ID conflict", body = ApiError),
        (status = 500, description = "Breach assessment could not be stored", body = ApiError)
    )
)]
pub async fn upsert_breach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpsertBreachAssessment>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    let aware_at = input.aware_at.map(valid_timestamp).transpose()?;
    let processor_controller_informed_at = input
        .processor_controller_informed_at
        .map(valid_timestamp)
        .transpose()?;
    let authority_notified_at = input
        .authority_notified_at
        .map(valid_timestamp)
        .transpose()?;
    let data_subjects_notified_at = input
        .data_subjects_notified_at
        .map(valid_timestamp)
        .transpose()?;

    input.breach_types = normalize_breach_types(&input.breach_types);
    input.data_subject_categories =
        normalize_string_list(&input.data_subject_categories, TITLE_MAX)?;
    input.approximate_data_subjects = validate_count(input.approximate_data_subjects)?;
    input.personal_data_categories =
        normalize_string_list(&input.personal_data_categories, TITLE_MAX)?;
    input.approximate_records = validate_count(input.approximate_records)?;
    input.likely_consequences = optional_text(input.likely_consequences.as_deref(), TEXT_MAX)?;
    input.measures_taken = optional_text(input.measures_taken.as_deref(), TEXT_MAX)?;
    input.dpo_contact = optional_text(input.dpo_contact.as_deref(), TEXT_MAX)?;
    input.authority_decision_reasoning =
        optional_text(input.authority_decision_reasoning.as_deref(), TEXT_MAX)?;
    input.authority_notification_ref =
        optional_text(input.authority_notification_ref.as_deref(), TITLE_MAX)?;
    input.phased_update_refs = normalize_string_list(&input.phased_update_refs, TITLE_MAX)?;
    input.delay_reason = optional_text(input.delay_reason.as_deref(), TEXT_MAX)?;
    input.data_subjects_decision_reasoning =
        optional_text(input.data_subjects_decision_reasoning.as_deref(), TEXT_MAX)?;
    input.art33_checklist = normalize_art33_checklist(&input.art33_checklist)?;
    input.art34_checklist = normalize_art34_checklist(&input.art34_checklist)?;

    // Enforce GDPR Art. 33 / Art. 34 decision & delay invariants.
    if input.authority_notification_decision != NotificationDecision::Pending
        && input.authority_decision_reasoning.is_none()
    {
        return Err(invalid_code(ErrorCode::DecisionReasoningRequired));
    }
    if input.data_subjects_notification_decision != NotificationDecision::Pending
        && input.data_subjects_decision_reasoning.is_none()
    {
        return Err(invalid_code(ErrorCode::DecisionReasoningRequired));
    }
    if let Some(notified_at) = authority_notified_at {
        let Some(aware) = aware_at else {
            return Err(invalid_code(ErrorCode::AwareAtRequired));
        };
        if notified_at < aware {
            return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
        }
        let deadline = notification_deadline(aware);
        if notified_at > deadline && input.delay_reason.is_none() {
            return Err(invalid_code(ErrorCode::DelayReasonRequired));
        }
    }

    let expected_updated_at = input
        .expected_updated_at
        .ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;

    let digest = request_digest("upsert_breach", &input)?;
    let now = db_now(&mut tx).await?;
    // A notification that is still to come would end the 72 hours before anyone was told.
    if authority_notified_at.is_some_and(|at| at > now) {
        return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
    }
    if data_subjects_notified_at.is_some_and(|at| at > now) {
        return Err(invalid());
    }
    let target = incident_id.to_string();

    if record_idempotency(
        &mut tx,
        &member,
        "upsert_breach",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok(Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }));
    }

    let (current_state, current_kind) = sqlx::query_as::<_, (IncidentState, IncidentKind)>(
        "SELECT state, kind FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_state == IncidentState::Closed {
        return Err(conflict(ErrorCode::IncidentClosed));
    }

    let stored_updated_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT updated_at FROM incident_breach_assessments
         WHERE workspace_id = $1 AND incident_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if expected_updated_at != stored_updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    if !current_kind.involves_personal_data() {
        if !input.flag_as_breach {
            return Err(invalid_code(ErrorCode::BreachNotApplicable));
        }
        sqlx::query(
            "UPDATE incidents SET kind = 'both', updated_by_member_id = $3, updated_at = $4
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&member.member_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    // Preserve earlier deciders when a decision and its reasoning have not changed.
    type PrevDecisions = (
        NotificationDecision,
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
        NotificationDecision,
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
    );
    let prev = sqlx::query_as::<_, PrevDecisions>(
        "SELECT authority_notification_decision, authority_decision_reasoning,
                authority_decided_by_member_id, authority_decided_at,
                data_subjects_notification_decision, data_subjects_decision_reasoning,
                data_subjects_decided_by_member_id, data_subjects_decided_at
         FROM incident_breach_assessments
         WHERE workspace_id = $1 AND incident_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (auth_decided_by, auth_decided_at) =
        if input.authority_notification_decision == NotificationDecision::Pending {
            (None, None)
        } else if let Some((prev_dec, prev_reason, prev_by, prev_at, _, _, _, _)) = &prev
            && *prev_dec == input.authority_notification_decision
            && *prev_reason == input.authority_decision_reasoning
            && prev_by.is_some()
            && prev_at.is_some()
        {
            (prev_by.clone(), *prev_at)
        } else {
            (Some(member.member_id.clone()), Some(now))
        };

    let (ds_decided_by, ds_decided_at) =
        if input.data_subjects_notification_decision == NotificationDecision::Pending {
            (None, None)
        } else if let Some((_, _, _, _, prev_dec, prev_reason, prev_by, prev_at)) = &prev
            && *prev_dec == input.data_subjects_notification_decision
            && *prev_reason == input.data_subjects_decision_reasoning
            && prev_by.is_some()
            && prev_at.is_some()
        {
            (prev_by.clone(), *prev_at)
        } else {
            (Some(member.member_id.clone()), Some(now))
        };

    let breach_type_strs: Vec<String> = input
        .breach_types
        .iter()
        .map(|t| t.as_str().to_owned())
        .collect();

    sqlx::query(
        "INSERT INTO incident_breach_assessments (
            workspace_id, incident_id, processing_role, aware_at, breach_types,
            risk_to_individuals, data_subject_categories, approximate_data_subjects,
            personal_data_categories, approximate_records, likely_consequences, measures_taken,
            dpo_contact, processor_controller_informed_at,
            authority_notification_decision, authority_decision_reasoning,
            authority_decided_by_member_id, authority_decided_at,
            authority_notified_at, authority_notification_ref, phased_update_refs, delay_reason,
            data_subjects_notification_decision, data_subjects_decision_reasoning,
            data_subjects_decided_by_member_id, data_subjects_decided_at,
            data_subjects_notified_at, data_subjects_exemption_basis,
            art33_checklist, art34_checklist, updated_by_member_id, updated_at
         ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8,
            $9, $10, $11, $12,
            $13, $14,
            $15, $16,
            $17, $18,
            $19, $20, $21, $22,
            $23, $24,
            $25, $26,
            $27, $28,
            $29, $30, $31, $32
         )
         ON CONFLICT (workspace_id, incident_id) DO UPDATE SET
            processing_role = EXCLUDED.processing_role,
            aware_at = EXCLUDED.aware_at,
            breach_types = EXCLUDED.breach_types,
            risk_to_individuals = EXCLUDED.risk_to_individuals,
            data_subject_categories = EXCLUDED.data_subject_categories,
            approximate_data_subjects = EXCLUDED.approximate_data_subjects,
            personal_data_categories = EXCLUDED.personal_data_categories,
            approximate_records = EXCLUDED.approximate_records,
            likely_consequences = EXCLUDED.likely_consequences,
            measures_taken = EXCLUDED.measures_taken,
            dpo_contact = EXCLUDED.dpo_contact,
            processor_controller_informed_at = EXCLUDED.processor_controller_informed_at,
            authority_notification_decision = EXCLUDED.authority_notification_decision,
            authority_decision_reasoning = EXCLUDED.authority_decision_reasoning,
            authority_decided_by_member_id = EXCLUDED.authority_decided_by_member_id,
            authority_decided_at = EXCLUDED.authority_decided_at,
            authority_notified_at = EXCLUDED.authority_notified_at,
            authority_notification_ref = EXCLUDED.authority_notification_ref,
            phased_update_refs = EXCLUDED.phased_update_refs,
            delay_reason = EXCLUDED.delay_reason,
            data_subjects_notification_decision = EXCLUDED.data_subjects_notification_decision,
            data_subjects_decision_reasoning = EXCLUDED.data_subjects_decision_reasoning,
            data_subjects_decided_by_member_id = EXCLUDED.data_subjects_decided_by_member_id,
            data_subjects_decided_at = EXCLUDED.data_subjects_decided_at,
            data_subjects_notified_at = EXCLUDED.data_subjects_notified_at,
            data_subjects_exemption_basis = EXCLUDED.data_subjects_exemption_basis,
            art33_checklist = EXCLUDED.art33_checklist,
            art34_checklist = EXCLUDED.art34_checklist,
            updated_by_member_id = EXCLUDED.updated_by_member_id,
            updated_at = EXCLUDED.updated_at",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(input.processing_role)
    .bind(aware_at)
    .bind(&breach_type_strs)
    .bind(input.risk_to_individuals)
    .bind(&input.data_subject_categories)
    .bind(input.approximate_data_subjects)
    .bind(&input.personal_data_categories)
    .bind(input.approximate_records)
    .bind(&input.likely_consequences)
    .bind(&input.measures_taken)
    .bind(&input.dpo_contact)
    .bind(processor_controller_informed_at)
    .bind(input.authority_notification_decision)
    .bind(&input.authority_decision_reasoning)
    .bind(&auth_decided_by)
    .bind(auth_decided_at)
    .bind(authority_notified_at)
    .bind(&input.authority_notification_ref)
    .bind(&input.phased_update_refs)
    .bind(&input.delay_reason)
    .bind(input.data_subjects_notification_decision)
    .bind(&input.data_subjects_decision_reasoning)
    .bind(&ds_decided_by)
    .bind(ds_decided_at)
    .bind(data_subjects_notified_at)
    .bind(input.data_subjects_exemption_basis)
    .bind(&input.art33_checklist)
    .bind(&input.art34_checklist)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    sqlx::query(
        "UPDATE incidents SET updated_by_member_id = $3, updated_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let body = format!(
        "Breach assessment updated (authority decision: {}, data subjects decision: {}).",
        input.authority_notification_decision.label(),
        input.data_subjects_notification_decision.label()
    );
    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::BreachAssessment,
        Some(super::types::CsfFunction::Respond),
        "Personal data breach assessment updated",
        &body,
        "breach",
        &input.request_id,
        &digest,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_breach_updated",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/close", operation_id = "closeIncident",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = CloseIncident,
    responses(
        (status = 200, description = "Incident closed with closing review and owned follow-up items", body = IncidentDetailResponse),
        (status = 400, description = "Invalid closing review, missing breach notification decision/reasoning, or missing delay reason for late breach notification", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident or follow-up owner not found in this workspace", body = ApiError),
        (status = 409, description = "Incident already closed or request ID conflict", body = ApiError),
        (status = 500, description = "Incident could not be closed", body = ApiError)
    )
)]
pub async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CloseIncident>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    input.root_cause = text(&input.root_cause, TEXT_MAX)?;
    input.corrective_actions = text(&input.corrective_actions, TEXT_MAX)?;
    input.lessons_learned = optional_text(input.lessons_learned.as_deref(), TEXT_MAX)?;
    let resolved_at = input.resolved_at.map(valid_timestamp).transpose()?;

    if input.follow_up_items.len() > MAX_SELECTIONS {
        return Err(invalid());
    }
    for item in &mut input.follow_up_items {
        item.title = text(&item.title, TITLE_MAX)?;
        if !valid_id(&item.owner_member_id) {
            return Err(invalid());
        }
        item.due_on = item.due_on.map(valid_day).transpose()?;
    }

    let digest = request_digest("close_incident", &input)?;
    let now = db_now(&mut tx).await?;
    let target = incident_id.to_string();

    if record_idempotency(
        &mut tx,
        &member,
        "close_incident",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok(Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }));
    }

    let (current_state, kind, is_exercise) = sqlx::query_as::<_, (IncidentState, IncidentKind, bool)>(
        "SELECT state, kind, is_exercise FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_state == IncidentState::Closed {
        return Err(conflict(ErrorCode::IncidentAlreadyClosed));
    }

    // An exercise closes on its evidence: measured results, or why a target was not measured, and
    // a corrective action for every exercise that missed a target.
    if is_exercise {
        require_closable(
            &mut tx,
            &member.workspace_id,
            incident_id,
            input.follow_up_items.len(),
        )
        .await?;
    }

    // Security-only incidents close cleanly with zero breach fields; personal-data breaches MUST
    // have recorded notification decisions and reasoning (GDPR Art. 33(5)).
    if kind.involves_personal_data() {
        type CloseBreachCheck = (
            Option<DateTime<Utc>>,
            NotificationDecision,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<String>,
            NotificationDecision,
            Option<String>,
        );
        let breach = sqlx::query_as::<_, CloseBreachCheck>(
            "SELECT aware_at,
                    authority_notification_decision, authority_decision_reasoning,
                    authority_notified_at, delay_reason,
                    data_subjects_notification_decision, data_subjects_decision_reasoning
             FROM incident_breach_assessments
             WHERE workspace_id = $1 AND incident_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

        let Some((
            aware_at,
            auth_decision,
            auth_reasoning,
            auth_notified_at,
            delay_reason,
            ds_decision,
            ds_reasoning,
        )) = breach
        else {
            return Err(invalid_code(ErrorCode::BreachDecisionRequired));
        };

        if auth_decision == NotificationDecision::Pending
            || auth_reasoning
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            || ds_decision == NotificationDecision::Pending
            || ds_reasoning.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            return Err(invalid_code(ErrorCode::BreachDecisionRequired));
        }

        if let (Some(aware), Some(notified)) = (aware_at, auth_notified_at)
            && notified > notification_deadline(aware)
            && delay_reason.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            return Err(invalid_code(ErrorCode::DelayReasonRequired));
        }
    }

    for item in &input.follow_up_items {
        access::require_admitted_member(
            &mut tx,
            &member.workspace_id,
            &item.owner_member_id,
            &ANY_INTERNAL_MEMBER,
        )
        .await?;
    }

    sqlx::query(
        "UPDATE incidents SET
            state = 'closed',
            closed_at = $3,
            resolved_at = COALESCE($4, resolved_at, $3),
            root_cause = $5,
            corrective_actions = $6,
            lessons_learned = $7,
            updated_by_member_id = $8,
            updated_at = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(now)
    .bind(resolved_at)
    .bind(&input.root_cause)
    .bind(&input.corrective_actions)
    .bind(&input.lessons_learned)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    for item in &input.follow_up_items {
        let follow_up: i64 = sqlx::query_scalar(
            "INSERT INTO incident_follow_ups
                (workspace_id, incident_id, title, owner_member_id, due_on, created_by_member_id)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(&item.title)
        .bind(&item.owner_member_id)
        .bind(item.due_on)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        // The owner may not be able to open the incident, and finds the follow-up in My work.
        notices::assigned(
            &mut tx,
            Change {
                workspace: &member.workspace_id,
                actor: Some(&member.member_id),
                kind: "incident_follow_up",
                id: &follow_up.to_string(),
                title: &item.title,
                link: "/my-work",
            },
            &item.owner_member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }

    let closure_text = closure_body(input.follow_up_items.len());
    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::Closure,
        Some(super::types::CsfFunction::Identify),
        "Incident closed",
        &closure_text,
        "close",
        &input.request_id,
        &digest,
    )
    .await?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_closed",
        incident_id,
        None,
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    get, path = "/api/incidents/follow-ups", operation_id = "listIncidentFollowUps",
    params(
        ("before" = Option<String>, Query, description = "Cursor from nextBefore on the preceding page; cannot be combined with page"),
        ("page" = Option<String>, Query, description = "1-based page number; cannot be combined with before"),
        ("owner" = Option<String>, Query, description = "Filter by owner member ID"),
        ("status" = Option<String>, Query, description = "Filter by status: open or completed"),
        ("incidentId" = Option<String>, Query, description = "Filter to follow-up items of one incident")
    ),
    responses(
        (status = 200, description = "Owned follow-up items created from incident closing reviews, newest first", body = IncidentFollowUpPage),
        (status = 400, description = "Invalid filter, cursor or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Follow-ups unavailable in this scope", body = ApiError),
        (status = 500, description = "Follow-ups could not be read", body = ApiError)
    )
)]
pub async fn list_follow_up_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<FollowUpListQuery>, QueryRejection>,
) -> Result<Json<IncidentFollowUpPage>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let start = page_start(query.before.as_deref(), query.page.as_deref())?;
    let owner = query
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if owner.is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }
    let status = parse_follow_up_status(query.status.as_deref())?;
    let incident_id = query.incident_id.as_deref().map(positive_id).transpose()?;

    let (mut follow_ups, total, next_before) = list_follow_ups(
        &mut tx,
        &member.workspace_id,
        start,
        owner,
        status,
        incident_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut follow_ups);

    Ok(Json(IncidentFollowUpPage {
        access: member,
        follow_ups,
        total,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/follow-ups/{follow_up_id}/complete", operation_id = "completeIncidentFollowUp",
    params(
        ("id" = String, Path, description = "Incident ID"),
        ("follow_up_id" = String, Path, description = "Follow-up item ID")
    ),
    request_body = CompleteFollowUp,
    responses(
        (status = 200, description = "Follow-up item marked completed by its owner or a member who manages the program", body = IncidentFollowUpResponse),
        (status = 400, description = "Invalid ID or note", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident or follow-up item not found in this workspace, or owned by somebody else when the member does not manage the program", body = ApiError),
        (status = 409, description = "Follow-up already completed or request ID conflict", body = ApiError),
        (status = 500, description = "Follow-up could not be updated", body = ApiError)
    )
)]
pub async fn complete_follow_up(
    State(state): State<AppState>,
    Path((id, follow_up_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CompleteFollowUp>, JsonRejection>,
) -> Result<Json<IncidentFollowUpResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let fu_id = positive_id(&follow_up_id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    input.note = optional_text(input.note.as_deref(), TEXT_MAX)?;
    let digest = request_digest("complete_follow_up", &input)?;
    let now = db_now(&mut tx).await?;
    let target = format!("{incident_id}:{fu_id}");

    if record_idempotency(
        &mut tx,
        &member,
        "complete_follow_up",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let mut follow_up =
            load_follow_up(&mut tx, &member.workspace_id, incident_id, fu_id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut follow_up]);
        return Ok(Json(IncidentFollowUpResponse {
            access: member,
            follow_up,
        }));
    }

    // The incident is locked before its follow-up, in the order closing and approving take them.
    sqlx::query("SELECT 1 FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&member.workspace_id)
        .bind(incident_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let (current_status, title) =
        sqlx::query_as::<_, (super::types::IncidentFollowUpStatus, String)>(
            "SELECT status, title FROM incident_follow_ups
         WHERE workspace_id = $1 AND incident_id = $2 AND id = $3
           AND ($4::text IS NULL OR owner_member_id = $4)
         FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(fu_id)
        .bind(member.program_work_scope())
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;

    if current_status == super::types::IncidentFollowUpStatus::Completed {
        return Err(conflict(ErrorCode::FollowUpAlreadyCompleted));
    }

    sqlx::query(
        "UPDATE incident_follow_ups SET
            status = 'completed',
            completed_at = $4,
            completed_by_member_id = $5,
            completion_note = $6
         WHERE workspace_id = $1 AND incident_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(fu_id)
    .bind(now)
    .bind(&member.member_id)
    .bind(&input.note)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    append_system_timeline_entry(
        &mut tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::Note,
        None,
        "Follow-up item completed",
        &title,
        "complete_follow_up",
        &input.request_id,
        &digest,
    )
    .await?;
    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_timeline_recorded",
        incident_id,
        None,
    )
    .await?;
    touch_incident(&mut tx, &member, incident_id, now).await?;

    let mut follow_up = load_follow_up(&mut tx, &member.workspace_id, incident_id, fu_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut follow_up]);

    Ok(Json(IncidentFollowUpResponse {
        access: member,
        follow_up,
    }))
}

#[utoipa::path(
    post, path = "/api/incidents/{id}/engagements", operation_id = "pinIncidentToEngagement",
    params(("id" = String, Path, description = "Incident ID")),
    request_body = PinIncidentEngagement,
    responses(
        (status = 200, description = "Existing engagement pin updated or replayed", body = IncidentDetailResponse),
        (status = 201, description = "Incident pinned to audit engagement with restricted breach fields redacted by default", body = IncidentDetailResponse),
        (status = 400, description = "Invalid incident or engagement ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident or audit engagement not found in this workspace", body = ApiError),
        (status = 409, description = "Request ID conflict", body = ApiError),
        (status = 500, description = "Incident could not be pinned", body = ApiError)
    )
)]
pub async fn pin_engagement(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PinIncidentEngagement>, JsonRejection>,
) -> Result<(StatusCode, Json<IncidentDetailResponse>), AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.engagement_id) {
        return Err(invalid());
    }
    let digest = request_digest("pin_incident_engagement", &input)?;
    let now = db_now(&mut tx).await?;
    let target = format!("{incident_id}:{}", input.engagement_id);

    if record_idempotency(
        &mut tx,
        &member,
        "pin_incident_engagement",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        let mut incident = load_incident_detail(
            &mut tx,
            &member,
            Reader::Operator,
            incident_id,
            false,
            settings.breach_due_soon_hours,
            now,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, [&mut incident]);
        return Ok((
            StatusCode::OK,
            Json(IncidentDetailResponse {
                access: member,
                as_of: now,
                settings,
                incident,
            }),
        ));
    }

    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM incidents WHERE workspace_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM audit_engagements
         WHERE workspace_id = $1 AND id = $2 AND revoked_at IS NULL FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(&input.engagement_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let existed = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM audit_engagement_incidents
            WHERE workspace_id = $1 AND engagement_id = $2 AND incident_id = $3
        )",
    )
    .bind(&member.workspace_id)
    .bind(&input.engagement_id)
    .bind(incident_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    crate::evidence_retention::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let linked_doc_versions: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT v.document_id, v.tombstoned_at IS NULL
         FROM evidence_document_versions v
         WHERE v.workspace_id = $1
           AND v.document_id IN (
               SELECT idoc.document_id FROM incident_documents idoc
               WHERE idoc.workspace_id = $1 AND idoc.incident_id = $2
           )
         ORDER BY v.document_id ASC, v.version ASC
         FOR SHARE OF v",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut doc_has_live = std::collections::BTreeMap::<i64, bool>::new();
    for (doc_id, is_live) in linked_doc_versions {
        let entry = doc_has_live.entry(doc_id).or_insert(false);
        if is_live {
            *entry = true;
        }
    }
    if doc_has_live.values().any(|has_live| !*has_live) {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    sqlx::query(
        "INSERT INTO audit_engagement_incidents
            (workspace_id, engagement_id, incident_id, redact_restricted_fields, pinned_by_member_id, pinned_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, engagement_id, incident_id) DO UPDATE SET
            redact_restricted_fields = EXCLUDED.redact_restricted_fields,
            pinned_by_member_id = EXCLUDED.pinned_by_member_id,
            pinned_at = EXCLUDED.pinned_at",
    )
    .bind(&member.workspace_id)
    .bind(&input.engagement_id)
    .bind(incident_id)
    .bind(input.redact_restricted_fields)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_engagement_pinned",
        incident_id,
        Some(&input.engagement_id),
    )
    .await?;

    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((
        status,
        Json(IncidentDetailResponse {
            access: member,
            as_of: now,
            settings,
            incident,
        }),
    ))
}

#[utoipa::path(
    delete, path = "/api/incidents/{id}/engagements/{engagement_id}", operation_id = "unpinIncidentFromEngagement",
    params(
        ("id" = String, Path, description = "Incident ID"),
        ("engagement_id" = String, Path, description = "Audit engagement ID")
    ),
    responses(
        (status = 200, description = "Incident unpinned from audit engagement", body = IncidentDetailResponse),
        (status = 400, description = "Invalid incident or engagement ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or capability refused", body = ApiError),
        (status = 404, description = "Incident or engagement pin not found in this workspace", body = ApiError),
        (status = 500, description = "Incident could not be unpinned", body = ApiError)
    )
)]
pub async fn unpin_engagement(
    State(state): State<AppState>,
    Path((id, engagement_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    if !valid_id(&engagement_id) {
        return Err(invalid());
    }
    let deleted = sqlx::query(
        "DELETE FROM audit_engagement_incidents
         WHERE workspace_id = $1 AND incident_id = $2 AND engagement_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&engagement_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected();

    if deleted == 0 {
        return Err(not_found());
    }

    record_incident_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "incident_engagement_unpinned",
        incident_id,
        Some(&engagement_id),
    )
    .await?;

    let now = db_now(&mut tx).await?;
    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let mut incident = load_incident_detail(
        &mut tx,
        &member,
        Reader::Operator,
        incident_id,
        false,
        settings.breach_due_soon_hours,
        now,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut incident]);

    Ok(Json(IncidentDetailResponse {
        access: member,
        as_of: now,
        settings,
        incident,
    }))
}

#[utoipa::path(
    get, path = "/api/incidents/{id}/activity", operation_id = "listIncidentActivity",
    params(
        ("id" = String, Path, description = "Incident ID"),
        ("before" = Option<String>, Query, description = "Cursor from nextBefore on the preceding page")
    ),
    responses(
        (status = 200, description = "Activity trail events recorded for this incident, newest first", body = IncidentActivityPage),
        (status = 400, description = "Invalid incident ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Incident not found in this workspace or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Activity could not be read", body = ApiError)
    )
)]
pub async fn activity(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<CursorQuery>, QueryRejection>,
) -> Result<Json<IncidentActivityPage>, AppError> {
    let (mut tx, member, reader) = incident_member(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    check_readable(&mut tx, &member, reader, incident_id, false).await?;
    let (mut events, next_before) =
        list_activity(&mut tx, &member, reader, incident_id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut events);

    Ok(Json(IncidentActivityPage {
        access: member,
        events,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/incidents/settings", operation_id = "getIncidentSettings",
    responses(
        (status = 200, description = "Editable severity tiers, breach due-soon window, and GDPR Art. 33/34 checklists for the workspace", body = IncidentSettingsResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Incident settings unavailable in this scope", body = ApiError),
        (status = 500, description = "Settings could not be read", body = ApiError)
    )
)]
pub async fn get_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<IncidentSettingsResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(IncidentSettingsResponse {
        access: member,
        settings,
    }))
}

#[utoipa::path(
    put, path = "/api/incidents/settings", operation_id = "updateIncidentSettings",
    request_body = UpdateIncidentSettings,
    responses(
        (status = 200, description = "Workspace incident severity tiers and breach due-soon window updated", body = IncidentSettingsResponse),
        (status = 400, description = "Invalid severity tiers or due-soon hours", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID conflict", body = ApiError),
        (status = 500, description = "Settings could not be saved", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateIncidentSettings>, JsonRejection>,
) -> Result<Json<IncidentSettingsResponse>, AppError> {
    let (mut tx, member, _) = incident_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    if let Some(hours) = input.breach_due_soon_hours
        && !(1..=71).contains(&hours)
    {
        return Err(invalid());
    }
    let normalized_tiers = normalize_severity_tiers(&input.severity_tiers)?;
    let exercise_intervals = input
        .exercise_schedule
        .as_deref()
        .map(normalize_schedule)
        .transpose()?;
    // A write without a schedule keeps the digest it had before schedules existed.
    let digest = match &exercise_intervals {
        Some(intervals) => request_digest(
            "update_incident_settings",
            &(input.breach_due_soon_hours, &normalized_tiers, intervals),
        )?,
        None => request_digest(
            "update_incident_settings",
            &(input.breach_due_soon_hours, &normalized_tiers),
        )?,
    };

    if record_idempotency(
        &mut tx,
        &member,
        "update_incident_settings",
        "settings",
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let settings = load_settings(&mut tx, &member.workspace_id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(IncidentSettingsResponse {
            access: member,
            settings,
        }));
    }

    let settings = save_settings(
        &mut tx,
        &member,
        input.breach_due_soon_hours,
        &normalized_tiers,
        exercise_intervals.as_ref(),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(Json(IncidentSettingsResponse {
        access: member,
        settings,
    }))
}

/// The timeline summary of a state change, in the words the incident record shows.
fn state_change_summary(from: IncidentState, to: IncidentState) -> String {
    format!("Status changed from {} to {}", from.label(), to.label())
}

/// The timeline body of a closure: one follow-up item, or a count of them.
fn closure_body(follow_ups: usize) -> String {
    match follow_ups {
        0 => "Incident closed with closing review recorded.".to_owned(),
        1 => "Incident closed with closing review and 1 follow-up item.".to_owned(),
        count => format!("Incident closed with closing review and {count} follow-up items."),
    }
}
