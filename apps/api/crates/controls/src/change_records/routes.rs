use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::Utc;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    config::DueSoonWindow,
    control_register::PAGE_SIZE,
    errors::{conflict, database_input, database_unavailable, invalid, invalid_code, not_found},
    limits::TEXT_MAX,
    people,
    route_guard::MANAGE_PROGRAM,
    validation::{page_start, positive_id, text},
};

const SOLO_EMERGENCY_CLOSE_HISTORY_NOTE: &str =
    "Follow-up approval waived: no other active approver existed in the workspace at close time.";

use super::{
    filter::{ChangeFilter, SYSTEM_JOIN},
    model::{
        ApproveChangeRequest, ChangeHistoryAction, ChangeImplementationResponse,
        ChangeNotCarriedOutRequest, ChangeRecord, ChangeRecordDetailResponse, ChangeRecordPage,
        ChangeRecordResponse, ChangeSettingsResponse, ChangeSort, ChangeState, ChangeSystemChoice,
        ChangeSystemsPage, ChangeType, ChangesNotCarriedOutRequest, ChangesNotCarriedOutResponse,
        CloseChangeRequest, CreateChangeRecord, DetailQuery, ImplementChangeRequest,
        ListChangesQuery, RejectChangeRequest, ReturnChangeToDraftRequest, SubmitChangeRequest,
        SystemsQuery, UpdateChangeRecord, UpdateChangeSettings, ValidChangeFields,
        emergency_due_at, has_happened, matching_digest, optional_bounded_text, sha256_digest,
        valid_timestamp, validate_change_fields, validate_evidence_document_ids,
        validate_request_id,
    },
    store::{
        ChangeProjection, LockedChangeForEdit, append_history, change_select_sql,
        check_transition_replay, end_not_carried_out, fetch_change, fetch_change_for_member,
        fetch_evidence_documents, fetch_history_page, has_other_active_approver,
        lock_change_for_edit, lock_change_for_member, lock_change_workspace, parse_cursor_id,
        parse_path_change_id, read_emergency_window_hours, read_workspace_settings,
        record_activity, require_system_in_workspace, resolve_evidence_documents,
        self_approval_refused, self_rejection_refused, viewer_scope,
    },
    tell,
};

#[utoipa::path(
    get, path = "/api/changes", operation_id = "listChangeRecords",
    params(ListChangesQuery),
    responses(
        (status = 200, description = "Up to 30 non-code change records matching the period and filters, ordered by sort (newest first by default), with source metadata and workspace emergency-approval settings", body = ChangeRecordPage),
        (status = 400, description = "Invalid period, filter, cursor, sort or page", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "Change records could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<ListChangesQuery>, QueryRejection>,
) -> Result<Json<ChangeRecordPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let filter = ChangeFilter::of_list(&query)?;
    let sort = query.sort.unwrap_or_default();
    let (after, offset) = page_start(query.after.as_deref(), query.page.as_deref())?;
    if after.is_some() && sort != ChangeSort::Newest {
        return Err(invalid());
    }
    let filter_sql = filter.sql(&member, window.map(|Extension(window)| window));

    let may_end = filter.only_approved() && MANAGE_PROGRAM.admits(&member);
    let matching = if may_end {
        "COALESCE(array_agg(c.id ORDER BY c.id), '{}')"
    } else {
        "NULL::bigint[]"
    };
    let (total, matching) = sqlx::query_as_with::<_, (i64, Option<Vec<i64>>), _>(
        sqlx::AssertSqlSafe(format!(
            "SELECT count(*), {matching} FROM change_records c {SYSTEM_JOIN} {filter_sql}"
        )),
        filter.arguments(&member)?,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let list_sql = format!(
        "{select_sql}
         {filter_sql}
           AND ($11::bigint IS NULL OR c.id < $11)
         ORDER BY {order}
         LIMIT $12 OFFSET $13",
        select_sql = change_select_sql(viewer_scope(&member), ChangeProjection::List),
        order = sort.order_sql(),
    );
    let mut changes = sqlx::query_as_with::<_, ChangeRecord, _>(
        sqlx::AssertSqlSafe(list_sql),
        filter.arguments(&member)?,
    )
    .bind(after)
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .bind(offset)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let has_more = changes.len() > PAGE_SIZE;
    if has_more {
        changes.truncate(PAGE_SIZE);
    }
    let next_after = (has_more && sort == ChangeSort::Newest)
        .then(|| changes.last().map(|row| row.id.clone()))
        .flatten();
    people::as_seen_by(member.role, &mut changes);
    let settings = read_workspace_settings(&mut tx, &member.workspace_id, member.role).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordPage {
        access: member,
        changes,
        total,
        matching_digest: matching.as_deref().map(matching_digest).transpose()?,
        next_after,
        has_more,
        settings,
    }))
}

#[utoipa::path(
    get, path = "/api/changes/systems", operation_id = "listChangeSystemChoices",
    params(SystemsQuery),
    responses(
        (status = 200, description = "Up to 30 active Program Scope entries selectable as target systems for change records, by ID", body = ChangeSystemsPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "Systems could not be read", body = ApiError)
    )
)]
pub async fn systems(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<SystemsQuery>, QueryRejection>,
) -> Result<Json<ChangeSystemsPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let after = query.after.as_deref().map(parse_cursor_id).transpose()?;
    let mut systems = sqlx::query_as::<_, ChangeSystemChoice>(
        "SELECT entry.id::text AS id, entry.name, entry.kind
         FROM program_scope_current_entries entry
         WHERE entry.workspace_id = $1
           AND program_scope_entry_in_scope(entry.workspace_id, entry.id, program_scope_today(), 'infinity')
           AND ($2::bigint IS NULL OR entry.id > $2)
         ORDER BY entry.id ASC
         LIMIT $3",
    )
    .bind(&member.workspace_id)
    .bind(after)
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let next_after = if systems.len() > PAGE_SIZE {
        systems.truncate(PAGE_SIZE);
        systems.last().map(|entry| entry.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeSystemsPage {
        access: member,
        systems,
        next_after,
    }))
}

#[utoipa::path(
    put, path = "/api/changes/settings", operation_id = "updateChangeSettings",
    request_body = UpdateChangeSettings,
    responses(
        (status = 200, description = "Updated workspace emergency post-implementation approval window setting", body = ChangeSettingsResponse),
        (status = 400, description = "Window must be a positive whole number of hours", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "Settings could not be updated", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateChangeSettings>, JsonRejection>,
) -> Result<Json<ChangeSettingsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    emergency_due_at(Utc::now(), input.emergency_approval_window_hours)?;
    sqlx::query(
        "INSERT INTO change_record_settings
             (workspace_id, emergency_approval_window_hours, updated_by_member_id, updated_at)
         VALUES ($1, $2, $3, statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE
           SET emergency_approval_window_hours = EXCLUDED.emergency_approval_window_hours,
               updated_by_member_id = EXCLUDED.updated_by_member_id,
               updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(input.emergency_approval_window_hours)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    record_activity(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "change_record_settings_updated",
        None,
    )
    .await?;
    let settings = read_workspace_settings(&mut tx, &member.workspace_id, member.role).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeSettingsResponse {
        access: member,
        settings,
    }))
}

#[utoipa::path(
    post, path = "/api/changes", operation_id = "createChangeRecord",
    request_body = CreateChangeRecord,
    responses(
        (status = 201, description = "Change record created", body = ChangeRecordResponse),
        (status = 200, description = "Original change record for an identical replayed requestId", body = ChangeRecordResponse),
        (status = 400, description = "Invalid change record fields or requestId", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "request_id_reused", body = ApiError),
        (status = 422, description = "unknown_system: systemScopeEntryId does not belong to this workspace", body = ApiError),
        (status = 500, description = "Change record could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateChangeRecord>, JsonRejection>,
) -> Result<(StatusCode, Json<ChangeRecordResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let fields = validate_change_fields(
        &input.title,
        &input.description,
        input.system_scope_entry_id.as_deref(),
        input.category,
        input.change_type,
        input.planned_at,
        input.risk_impact_note.as_deref(),
        input.testing_note.as_deref(),
        input.rollback_plan.as_deref(),
        input.linked_ticket_ref.as_deref(),
        input.checklist,
    )?;
    let digest = sha256_digest(
        "create",
        &(
            &fields.title,
            &fields.description,
            fields.system_scope_entry_id,
            fields.category.as_str(),
            fields.change_type.as_str(),
            fields.planned_at,
            &fields.risk_impact_note,
            &fields.testing_note,
            &fields.rollback_plan,
            &fields.linked_ticket_ref,
            &fields.checklist,
            input.submit,
        ),
    )?;

    if let Some((existing_id, saved_digest)) = sqlx::query_as::<_, (i64, Option<Vec<u8>>)>(
        "SELECT id, request_digest FROM change_records
         WHERE workspace_id = $1 AND requester_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    {
        if saved_digest.as_deref() != Some(digest.as_slice()) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let change = fetch_change_for_member(&mut tx, &member, existing_id).await?;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(ChangeRecordResponse {
                access: member,
                change,
            }),
        ));
    }

    require_system_in_workspace(&mut tx, &member.workspace_id, fields.system_scope_entry_id)
        .await?;

    let initial_state = if !input.submit {
        ChangeState::Draft
    } else if fields.change_type == ChangeType::Standard {
        // Pre-approved standard change: approvedBy stays null (never self-approved by requester).
        ChangeState::Approved
    } else {
        ChangeState::AwaitingApproval
    };

    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO change_records (
             workspace_id, title, description, system_scope_entry_id, category, change_type,
             state, requester_member_id, planned_at, risk_impact_note, testing_note, rollback_plan,
             linked_ticket_ref, checklist_steps, source, request_id, request_digest,
             submitted_at, submitted_by_member_id
         )
         VALUES (
             $1, $2, $3, $4, $5, $6,
             $7, $8, $9, $10, $11, $12,
             $13, $14, 'manual', $15, $16,
             CASE WHEN $17 THEN statement_timestamp() ELSE NULL END,
             CASE WHEN $17 THEN $8 ELSE NULL END
         )
         ON CONFLICT (workspace_id, requester_member_id, request_id)
             WHERE request_id IS NOT NULL
         DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&fields.title)
    .bind(&fields.description)
    .bind(fields.system_scope_entry_id)
    .bind(fields.category)
    .bind(fields.change_type)
    .bind(initial_state)
    .bind(&member.member_id)
    .bind(fields.planned_at)
    .bind(&fields.risk_impact_note)
    .bind(&fields.testing_note)
    .bind(&fields.rollback_plan)
    .bind(&fields.linked_ticket_ref)
    .bind(&fields.checklist)
    .bind(&request_id)
    .bind(&digest)
    .bind(input.submit)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;

    let (status, change_id) = match inserted {
        Some(id) => {
            append_history(
                &mut tx,
                &member.workspace_id,
                id,
                ChangeHistoryAction::Created,
                &member.member_id,
                None,
                ChangeState::Draft,
                None,
                None,
                None,
            )
            .await?;
            record_activity(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                "change_record_created",
                Some(id),
            )
            .await?;
            if input.submit {
                append_history(
                    &mut tx,
                    &member.workspace_id,
                    id,
                    ChangeHistoryAction::Submitted,
                    &member.member_id,
                    Some(ChangeState::Draft),
                    initial_state,
                    None,
                    None,
                    None,
                )
                .await?;
                record_activity(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                    "change_record_submitted",
                    Some(id),
                )
                .await?;
                tell::approvers(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                    id,
                    &request_id,
                )
                .await?;
            }
            (StatusCode::CREATED, id)
        }
        None => {
            let (existing_id, saved_digest) = sqlx::query_as::<_, (i64, Option<Vec<u8>>)>(
                "SELECT id, request_digest FROM change_records
                 WHERE workspace_id = $1 AND requester_member_id = $2 AND request_id = $3",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&request_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_unavailable)?;
            if saved_digest.as_deref() != Some(digest.as_slice()) {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            (StatusCode::OK, existing_id)
        }
    };

    let change = fetch_change_for_member(&mut tx, &member, change_id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((
        status,
        Json(ChangeRecordResponse {
            access: member,
            change,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/changes/{id}", operation_id = "getChangeRecord",
    params(
        ("id" = String, Path, description = "Change record ID"),
        DetailQuery
    ),
    responses(
        (status = 200, description = "Change record detail with linked evidence documents and newest page of history events", body = ChangeRecordDetailResponse),
        (status = 400, description = "Invalid history cursor", body = ApiError),
        (status = 404, description = "Change record unavailable in this scope", body = ApiError),
        (status = 500, description = "Change record could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<DetailQuery>, QueryRejection>,
) -> Result<Json<ChangeRecordDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(parse_cursor_id).transpose()?;
    let change = fetch_change_for_member(&mut tx, &member, change_id).await?;
    let evidence_documents = fetch_evidence_documents(&mut tx, &member, change_id).await?;
    let (history, next_history_before) = fetch_history_page(
        &mut tx,
        &member.workspace_id,
        change_id,
        before,
        member.role,
    )
    .await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordDetailResponse {
        access: member,
        change,
        evidence_documents,
        history,
        next_history_before,
    }))
}

fn describe_edit(previous: &LockedChangeForEdit, next: &ValidChangeFields) -> String {
    let mut changed: Vec<&'static str> = Vec::new();
    if previous.title != next.title {
        changed.push("title");
    }
    if previous.description != next.description {
        changed.push("description");
    }
    if previous.system_scope_entry_id != next.system_scope_entry_id {
        changed.push("target system");
    }
    if previous.category != next.category {
        changed.push("category");
    }
    if previous.change_type != next.change_type {
        changed.push("change type");
    }
    if previous.planned_at != next.planned_at {
        changed.push("planned time");
    }
    if previous.risk_impact_note != next.risk_impact_note {
        changed.push("risk and impact note");
    }
    if previous.testing_note != next.testing_note {
        changed.push("testing note");
    }
    if previous.rollback_plan != next.rollback_plan {
        changed.push("rollback plan");
    }
    if previous.linked_ticket_ref != next.linked_ticket_ref {
        changed.push("linked ticket");
    }
    if changed.is_empty() {
        "Updated change details".to_owned()
    } else {
        format!("Updated {}", changed.join(", "))
    }
}

#[utoipa::path(
    put, path = "/api/changes/{id}", operation_id = "updateChangeRecord",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = UpdateChangeRecord,
    responses(
        (status = 200, description = "Change record updated", body = ChangeRecordResponse),
        (status = 400, description = "Invalid fields, or expected_updated_at_required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Change record unavailable in this scope", body = ApiError),
        (status = 409, description = "emergency_type_permanent, invalid_state_transition, or revision_changed when the record changed since it was read", body = ApiError),
        (status = 422, description = "unknown_system", body = ApiError),
        (status = 500, description = "Change record could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateChangeRecord>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let fields = validate_change_fields(
        &input.title,
        &input.description,
        input.system_scope_entry_id.as_deref(),
        input.category,
        input.change_type,
        input.planned_at,
        input.risk_impact_note.as_deref(),
        input.testing_note.as_deref(),
        input.rollback_plan.as_deref(),
        input.linked_ticket_ref.as_deref(),
        input.checklist,
    )?;

    let locked = lock_change_for_edit(&mut tx, &member, change_id).await?;
    if locked.state != ChangeState::Draft {
        return Err(conflict(ErrorCode::InvalidStateTransition));
    }
    let expected_updated_at = input
        .expected_updated_at
        .ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    if expected_updated_at != locked.updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    // Emergency classification is permanent once recorded (IAN-122 Acceptance 3).
    if locked.change_type == ChangeType::Emergency && fields.change_type != ChangeType::Emergency {
        return Err(conflict(ErrorCode::EmergencyTypePermanent));
    }

    require_system_in_workspace(&mut tx, &member.workspace_id, fields.system_scope_entry_id)
        .await?;

    let edit_note = describe_edit(&locked, &fields);

    sqlx::query(
        "UPDATE change_records
         SET title = $3,
             description = $4,
             system_scope_entry_id = $5,
             category = $6,
             change_type = $7,
             planned_at = $8,
             risk_impact_note = $9,
             testing_note = $10,
             rollback_plan = $11,
             linked_ticket_ref = $12,
             checklist_steps = $13,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(locked.id)
    .bind(&fields.title)
    .bind(&fields.description)
    .bind(fields.system_scope_entry_id)
    .bind(fields.category)
    .bind(fields.change_type)
    .bind(fields.planned_at)
    .bind(&fields.risk_impact_note)
    .bind(&fields.testing_note)
    .bind(&fields.rollback_plan)
    .bind(&fields.linked_ticket_ref)
    .bind(&fields.checklist)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;

    append_history(
        &mut tx,
        &member.workspace_id,
        locked.id,
        ChangeHistoryAction::Edited,
        &member.member_id,
        Some(locked.state),
        locked.state,
        Some(&edit_note),
        None,
        None,
    )
    .await?;

    let change = fetch_change_for_member(&mut tx, &member, locked.id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/submit", operation_id = "submitChangeForApproval",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = SubmitChangeRequest,
    responses(
        (status = 200, description = "Change submitted (standard -> approved; normal/emergency -> awaiting_approval)", body = ChangeRecordResponse),
        (status = 400, description = "Invalid requestId, or expected_updated_at_required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Change record unavailable in this scope", body = ApiError),
        (status = 409, description = "invalid_state_transition, request_id_reused, or revision_changed when the record changed since it was read", body = ApiError),
        (status = 500, description = "Change record could not be submitted", body = ApiError)
    )
)]
pub async fn submit(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SubmitChangeRequest>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let digest = sha256_digest("submit", &change_id)?;

    let locked = lock_change_for_member(&mut tx, &member, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        if locked.state != ChangeState::Draft {
            return Err(conflict(ErrorCode::InvalidStateTransition));
        }
        let expected_updated_at = input
            .expected_updated_at
            .ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
        if expected_updated_at != locked.updated_at {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let next_state = if locked.change_type == ChangeType::Standard {
            ChangeState::Approved
        } else {
            ChangeState::AwaitingApproval
        };
        sqlx::query(
            "UPDATE change_records
             SET state = $3,
                 submitted_at = statement_timestamp(),
                 submitted_by_member_id = $4,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .bind(next_state)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        append_history(
            &mut tx,
            &member.workspace_id,
            locked.id,
            ChangeHistoryAction::Submitted,
            &member.member_id,
            Some(locked.state),
            next_state,
            None,
            Some(&request_id),
            Some(&digest),
        )
        .await?;
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_submitted",
            Some(change_id),
        )
        .await?;
        tell::approvers(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            change_id,
            &request_id,
        )
        .await?;
    }

    let change = fetch_change_for_member(&mut tx, &member, locked.id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/return-to-draft", operation_id = "returnChangeToDraft",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = ReturnChangeToDraftRequest,
    responses(
        (status = 200, description = "Change returned to draft while keeping the submission in history", body = ChangeRecordResponse),
        (status = 400, description = "Invalid requestId or note", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Change record unavailable in this scope", body = ApiError),
        (status = 409, description = "invalid_state_transition or request_id_reused", body = ApiError),
        (status = 500, description = "Change record could not be returned to draft", body = ApiError)
    )
)]
pub async fn return_to_draft(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReturnChangeToDraftRequest>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let note = optional_bounded_text(input.note.as_deref(), TEXT_MAX)?;
    let digest = sha256_digest("return_to_draft", &(change_id, &note))?;

    let locked = lock_change_for_member(&mut tx, &member, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        if locked.state != ChangeState::AwaitingApproval {
            return Err(conflict(ErrorCode::InvalidStateTransition));
        }
        sqlx::query(
            "UPDATE change_records
             SET state = 'draft',
                 submitted_at = NULL,
                 submitted_by_member_id = NULL,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        append_history(
            &mut tx,
            &member.workspace_id,
            locked.id,
            ChangeHistoryAction::ReturnedToDraft,
            &member.member_id,
            Some(locked.state),
            ChangeState::Draft,
            note.as_deref(),
            Some(&request_id),
            Some(&digest),
        )
        .await?;
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_returned_to_draft",
            Some(change_id),
        )
        .await?;
    }

    let change = fetch_change_for_member(&mut tx, &member, locked.id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/approve", operation_id = "approveChangeRecord",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = ApproveChangeRequest,
    responses(
        (status = 200, description = "Change approved by an independent approver (normal -> approved; implemented emergency stays emergency + implemented with both times recorded)", body = ChangeRecordResponse),
        (status = 400, description = "Invalid requestId or note", body = ApiError),
        (status = 403, description = "Origin refused, role_not_allowed, or self_approval_not_allowed (requester cannot approve their own change)", body = ApiError),
        (status = 404, description = "Change record unavailable in this workspace", body = ApiError),
        (status = 409, description = "invalid_state_transition or request_id_reused", body = ApiError),
        (status = 500, description = "Approval could not be recorded", body = ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApproveChangeRequest>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let note = optional_bounded_text(input.note.as_deref(), TEXT_MAX)?;
    let digest = sha256_digest("approve", &(change_id, &note))?;

    let locked = lock_change_workspace(&mut tx, &member.workspace_id, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        // A repeat of a recorded decision is answered above, also when it names no version.
        let expected_updated_at = input
            .expected_updated_at
            .ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
        if expected_updated_at != locked.updated_at {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let next_state = match (locked.change_type, locked.state, locked.approved_at) {
            (_, ChangeState::AwaitingApproval, None) => ChangeState::Approved,
            (ChangeType::Emergency, ChangeState::Implemented, None) => ChangeState::Implemented,
            _ => return Err(conflict(ErrorCode::InvalidStateTransition)),
        };
        // Separation of duties (IAN-122 Acceptance 2): the requester can NEVER approve their own change.
        if !crate::independence::independent(&mut tx, &locked.requester_member_id, &member).await? {
            return Err(self_approval_refused());
        }
        sqlx::query(
            "UPDATE change_records
             SET state = $3,
                 approved_at = statement_timestamp(),
                 approved_by_member_id = $4,
                 approval_note = $5,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .bind(next_state)
        .bind(&member.member_id)
        .bind(&note)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        append_history(
            &mut tx,
            &member.workspace_id,
            locked.id,
            ChangeHistoryAction::Approved,
            &member.member_id,
            Some(locked.state),
            next_state,
            note.as_deref(),
            Some(&request_id),
            Some(&digest),
        )
        .await?;
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_approved",
            Some(change_id),
        )
        .await?;
        tell::requester(&mut tx, &member, change_id, &request_id).await?;
    }

    let mut change = fetch_change(
        &mut tx,
        &member.workspace_id,
        locked.id,
        Some(&member.member_id),
    )
    .await?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, std::slice::from_mut(&mut change));
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/reject", operation_id = "rejectChangeRecord",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = RejectChangeRequest,
    responses(
        (status = 200, description = "Change rejected with reason", body = ChangeRecordResponse),
        (status = 400, description = "Invalid requestId or missing/invalid reason (reason_required)", body = ApiError),
        (status = 403, description = "Origin refused, role_not_allowed, self_approval_not_allowed (creator rejecting a pending service account change), or self_rejection_not_allowed (requester rejecting an implemented emergency change)", body = ApiError),
        (status = 404, description = "Change record unavailable in this workspace", body = ApiError),
        (status = 409, description = "invalid_state_transition or request_id_reused", body = ApiError),
        (status = 500, description = "Rejection could not be recorded", body = ApiError)
    )
)]
pub async fn reject(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RejectChangeRequest>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let reason =
        text(&input.reason, TEXT_MAX).map_err(|_| invalid_code(ErrorCode::ReasonRequired))?;
    let digest = sha256_digest("reject", &(change_id, &reason))?;

    let locked = lock_change_workspace(&mut tx, &member.workspace_id, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        // A repeat of a recorded decision is answered above, also when it names no version.
        let expected_updated_at = input
            .expected_updated_at
            .ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
        if expected_updated_at != locked.updated_at {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let is_unapproved_implemented_emergency = locked.change_type == ChangeType::Emergency
            && locked.state == ChangeState::Implemented
            && locked.approved_at.is_none();
        let can_reject = matches!(locked.state, ChangeState::AwaitingApproval)
            || is_unapproved_implemented_emergency;
        if !can_reject {
            return Err(conflict(ErrorCode::InvalidStateTransition));
        }
        // Keep the existing rejection rule for pending personal requests.
        // A service account's issuer cannot decide either side of its review.
        if (is_unapproved_implemented_emergency
            || locked.requester_member_id.starts_with("service:"))
            && !crate::independence::independent(&mut tx, &locked.requester_member_id, &member)
                .await?
        {
            return Err(if is_unapproved_implemented_emergency {
                self_rejection_refused()
            } else {
                self_approval_refused()
            });
        }
        sqlx::query(
            "UPDATE change_records
             SET state = 'rejected',
                 rejected_at = statement_timestamp(),
                 rejected_by_member_id = $3,
                 rejection_reason = $4,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .bind(&member.member_id)
        .bind(&reason)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        append_history(
            &mut tx,
            &member.workspace_id,
            locked.id,
            ChangeHistoryAction::Rejected,
            &member.member_id,
            Some(locked.state),
            ChangeState::Rejected,
            Some(&reason),
            Some(&request_id),
            Some(&digest),
        )
        .await?;
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_rejected",
            Some(change_id),
        )
        .await?;
        tell::requester(&mut tx, &member, change_id, &request_id).await?;
    }

    let mut change = fetch_change(
        &mut tx,
        &member.workspace_id,
        locked.id,
        Some(&member.member_id),
    )
    .await?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, std::slice::from_mut(&mut change));
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/implement", operation_id = "implementChangeRecord",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = ImplementChangeRequest,
    responses(
        (status = 200, description = "Implementation recorded. A normal change implemented before approval lands in implemented_without_approval; an unapproved emergency change starts its post-implementation approval window", body = ChangeImplementationResponse),
        (status = 400, description = "Invalid fields or evidence document IDs", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Change record unavailable in this workspace", body = ApiError),
        (status = 409, description = "invalid_state_transition or request_id_reused", body = ApiError),
        (status = 422, description = "unknown_evidence_document", body = ApiError),
        (status = 500, description = "Implementation could not be recorded", body = ApiError)
    )
)]
pub async fn implement(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ImplementChangeRequest>, JsonRejection>,
) -> Result<Json<ChangeImplementationResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let actual_at = valid_timestamp(input.actual_at)?;
    if !has_happened(actual_at, Utc::now()) {
        return Err(invalid());
    }
    let notes = optional_bounded_text(input.notes.as_deref(), TEXT_MAX)?;
    let doc_ids = validate_evidence_document_ids(&input.evidence_document_ids)?;
    let digest = sha256_digest(
        "implement",
        &(
            change_id,
            actual_at,
            input.outcome.as_str(),
            &notes,
            &doc_ids,
        ),
    )?;

    let locked = lock_change_workspace(&mut tx, &member.workspace_id, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        let (next_state, without_approval, history_action, needs_emergency_window) =
            match (locked.change_type, locked.state) {
                (ChangeType::Normal, ChangeState::Approved) => (
                    ChangeState::Implemented,
                    false,
                    ChangeHistoryAction::Implemented,
                    false,
                ),
                // IAN-122 Acceptance 1: implementing a normal change before approval lands in
                // implemented_without_approval.
                (ChangeType::Normal, ChangeState::Draft | ChangeState::AwaitingApproval) => (
                    ChangeState::ImplementedWithoutApproval,
                    true,
                    ChangeHistoryAction::ImplementedWithoutApproval,
                    false,
                ),
                (
                    ChangeType::Standard,
                    ChangeState::Draft | ChangeState::AwaitingApproval | ChangeState::Approved,
                ) => (
                    ChangeState::Implemented,
                    false,
                    ChangeHistoryAction::Implemented,
                    false,
                ),
                (
                    ChangeType::Emergency,
                    ChangeState::Draft | ChangeState::AwaitingApproval | ChangeState::Approved,
                ) => (
                    ChangeState::Implemented,
                    false,
                    ChangeHistoryAction::Implemented,
                    locked.approved_at.is_none(),
                ),
                _ => return Err(conflict(ErrorCode::InvalidStateTransition)),
            };

        let resolved_docs = resolve_evidence_documents(&mut tx, &member, &doc_ids).await?;
        let (window_hours, due_at) = if needs_emergency_window {
            match read_emergency_window_hours(&mut tx, &member.workspace_id).await? {
                Some(hours) => {
                    let due = emergency_due_at(actual_at, hours)?;
                    (Some(hours), Some(due))
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };

        sqlx::query(
            "UPDATE change_records
             SET state = $3,
                 implemented_without_approval = $4,
                 actual_at = $5,
                 implemented_at = statement_timestamp(),
                 implemented_by_member_id = $6,
                 outcome = $7,
                 implementation_notes = $8,
                 emergency_approval_window_hours = $9,
                 emergency_approval_due_at = $10,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .bind(next_state)
        .bind(without_approval)
        .bind(actual_at)
        .bind(&member.member_id)
        .bind(input.outcome)
        .bind(&notes)
        .bind(window_hours)
        .bind(due_at)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;

        for (document_id, version) in resolved_docs {
            sqlx::query(
                "INSERT INTO change_record_evidence_documents
                     (workspace_id, change_id, document_id, document_version, linked_by_member_id)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (workspace_id, change_id, document_id) DO NOTHING",
            )
            .bind(&member.workspace_id)
            .bind(locked.id)
            .bind(document_id)
            .bind(version)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(database_input)?;
        }

        append_history(
            &mut tx,
            &member.workspace_id,
            locked.id,
            history_action,
            &member.member_id,
            Some(locked.state),
            next_state,
            notes.as_deref(),
            Some(&request_id),
            Some(&digest),
        )
        .await?;
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_implemented",
            Some(change_id),
        )
        .await?;
        // Approvers were already asked about a change that was submitted first.
        if locked.state == ChangeState::Draft {
            tell::approvers(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                change_id,
                &request_id,
            )
            .await?;
        }
    }

    let mut change = fetch_change(
        &mut tx,
        &member.workspace_id,
        locked.id,
        Some(&member.member_id),
    )
    .await?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, std::slice::from_mut(&mut change));
    let evidence_documents = fetch_evidence_documents(&mut tx, &member, locked.id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeImplementationResponse {
        access: member,
        change,
        evidence_documents,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/close", operation_id = "closeChangeRecord",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = CloseChangeRequest,
    responses(
        (status = 200, description = "Change closed", body = ChangeRecordResponse),
        (status = 400, description = "Invalid requestId or note", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Change record unavailable in this workspace", body = ApiError),
        (status = 409, description = "emergency_approval_required, invalid_state_transition or request_id_reused", body = ApiError),
        (status = 500, description = "Change record could not be closed", body = ApiError)
    )
)]
pub async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CloseChangeRequest>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let note = optional_bounded_text(input.note.as_deref(), TEXT_MAX)?;
    let digest = sha256_digest("close", &(change_id, &note))?;

    let locked = lock_change_workspace(&mut tx, &member.workspace_id, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        let closing_unapproved_emergency = match locked.state {
            ChangeState::Implemented => {
                if locked.change_type == ChangeType::Emergency && locked.approved_at.is_none() {
                    if has_other_active_approver(
                        &mut tx,
                        &member.workspace_id,
                        &locked.requester_member_id,
                    )
                    .await?
                    {
                        return Err(conflict(ErrorCode::EmergencyApprovalRequired));
                    }
                    true
                } else {
                    false
                }
            }
            ChangeState::ImplementedWithoutApproval => false,
            _ => return Err(conflict(ErrorCode::InvalidStateTransition)),
        };
        sqlx::query(
            "UPDATE change_records
             SET state = 'closed',
                 implemented_without_approval = implemented_without_approval OR $5,
                 closed_at = statement_timestamp(),
                 closed_by_member_id = $3,
                 closure_note = $4,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .bind(&member.member_id)
        .bind(&note)
        .bind(closing_unapproved_emergency)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        let (history_action, history_note) = if closing_unapproved_emergency {
            let combined = match note.as_deref() {
                Some(user_note) => format!("{SOLO_EMERGENCY_CLOSE_HISTORY_NOTE}\n\n{user_note}"),
                None => SOLO_EMERGENCY_CLOSE_HISTORY_NOTE.to_owned(),
            };
            (ChangeHistoryAction::ClosedWithoutApproval, Some(combined))
        } else {
            (ChangeHistoryAction::Closed, note)
        };
        append_history(
            &mut tx,
            &member.workspace_id,
            locked.id,
            history_action,
            &member.member_id,
            Some(locked.state),
            ChangeState::Closed,
            history_note.as_deref(),
            Some(&request_id),
            Some(&digest),
        )
        .await?;
        record_activity(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "change_record_closed",
            Some(change_id),
        )
        .await?;
    }

    let mut change = fetch_change(
        &mut tx,
        &member.workspace_id,
        locked.id,
        Some(&member.member_id),
    )
    .await?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, std::slice::from_mut(&mut change));
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/{id}/not-carried-out", operation_id = "recordChangeNotCarriedOut",
    params(("id" = String, Path, description = "Change record ID")),
    request_body = ChangeNotCarriedOutRequest,
    responses(
        (status = 200, description = "The approved change ended without being carried out", body = ChangeRecordResponse),
        (status = 400, description = "Invalid requestId or reason", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Change record unavailable in this workspace", body = ApiError),
        (status = 409, description = "invalid_state_transition or request_id_reused", body = ApiError),
        (status = 500, description = "Change record could not be saved", body = ApiError)
    )
)]
/// Ends an approved change that nobody carried out. The record keeps the reason, the member and the
/// time where a closed change keeps its closure, and no implementation.
pub async fn not_carried_out(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeNotCarriedOutRequest>, JsonRejection>,
) -> Result<Json<ChangeRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let change_id = parse_path_change_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let digest = sha256_digest("not_carried_out", &(change_id, &reason))?;

    let locked = lock_change_workspace(&mut tx, &member.workspace_id, change_id).await?;
    if !check_transition_replay(
        &mut tx,
        &member.workspace_id,
        locked.id,
        &member.member_id,
        &request_id,
        &digest,
    )
    .await?
    {
        if locked.state != ChangeState::Approved {
            return Err(conflict(ErrorCode::InvalidStateTransition));
        }
        end_not_carried_out(
            &mut tx,
            &member,
            &[locked.id],
            &reason,
            &request_id,
            &digest,
        )
        .await?;
    }

    let mut change = fetch_change(
        &mut tx,
        &member.workspace_id,
        locked.id,
        Some(&member.member_id),
    )
    .await?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, std::slice::from_mut(&mut change));
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangeRecordResponse {
        access: member,
        change,
    }))
}

#[utoipa::path(
    post, path = "/api/changes/not-carried-out", operation_id = "recordChangesNotCarriedOut",
    request_body = ChangesNotCarriedOutRequest,
    responses(
        (status = 200, description = "Every one of the approved changes ended without being carried out", body = ChangesNotCarriedOutResponse),
        (status = 400, description = "Invalid requestId, reason, change list or filter", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "A change record is unavailable in this workspace", body = ApiError),
        (status = 409, description = "request_id_reused, or invalid_state_transition when a named change is no longer approved or the filters match other approved changes than the digest names; nothing is recorded", body = ApiError),
        (status = 500, description = "The changes could not be saved", body = ApiError)
    )
)]
/// Ends several approved changes that nobody carried out with one reason, all or none. Each keeps the
/// reason and its own history entry, as `not_carried_out` records for one.
pub async fn several_not_carried_out(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ChangesNotCarriedOutRequest>, JsonRejection>,
) -> Result<Json<ChangesNotCarriedOutResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request_id = validate_request_id(&input.request_id)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let mut named = input
        .change_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    named.sort_unstable();
    let sent = named.len();
    named.dedup();
    if named.len() != sent || sent > PAGE_SIZE || named.is_empty() == input.matching.is_none() {
        return Err(invalid());
    }
    let digest = sha256_digest(
        "several_not_carried_out",
        &(&named, &input.matching, &reason),
    )?;

    let (locked, unchanged) = if let Some(matching) = &input.matching {
        let filter = ChangeFilter::of_approved(matching)?;
        let sql = format!(
            "SELECT c.id FROM change_records c {SYSTEM_JOIN} {} ORDER BY c.id FOR UPDATE OF c",
            filter.sql(&member, window.map(|Extension(window)| window)),
        );
        let ids = sqlx::query_scalar_with::<_, i64, _>(
            sqlx::AssertSqlSafe(sql),
            filter.arguments(&member)?,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        let unchanged = matching_digest(&ids)? == matching.digest;
        (ids, unchanged)
    } else {
        let found = sqlx::query_as::<_, (i64, ChangeState)>(
            "SELECT id, state FROM change_records
             WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(&named)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if found.len() != named.len() {
            return Err(not_found());
        }
        let all_approved = found
            .iter()
            .all(|(_, state)| *state == ChangeState::Approved);
        (named, all_approved)
    };

    // Read after the rows are locked: a retry that waited for the first call finds what it recorded.
    let recorded = sqlx::query_as::<_, (Option<Vec<u8>>, i64)>(
        "SELECT request_digest, count(*) FROM change_record_history
         WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3
         GROUP BY request_digest",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let count = match recorded.as_slice() {
        [] => {
            if locked.is_empty() || !unchanged {
                return Err(conflict(ErrorCode::InvalidStateTransition));
            }
            end_not_carried_out(&mut tx, &member, &locked, &reason, &request_id, &digest).await?;
            i64::try_from(locked.len()).unwrap_or(i64::MAX)
        }
        [(Some(saved), count)] if *saved == digest => *count,
        _ => return Err(conflict(ErrorCode::RequestIdReused)),
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ChangesNotCarriedOutResponse {
        access: member,
        count,
    }))
}
