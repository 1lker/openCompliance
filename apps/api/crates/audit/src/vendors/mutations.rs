use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use open_compliance_core::invalid_field::{InField, invalid_field, refused_body};

use super::{
    AnswerTierQuestions, ApproveVendor, Change, ChangeVendorOwner, CreateVendor, EditVendor,
    OffboardVendor, ReopenVendor, StartVendorUse, VendorChange, VendorResponse, VendorStatus,
    at_revision, catalog_vendor_taken, due_soon_days, insert_revision, optional_catalog_vendor_id,
    request_digest, revise, suggestions, tiering, today, valid_date, vendor_member, writer,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Role},
    config::DueSoonWindow,
    errors::{self, conflict, invalid},
    limits::TEXT_MAX,
    valid_id,
    validation::{optional_text, text},
};

#[utoipa::path(
    post, path = "/api/vendors", operation_id = "createVendor", request_body = CreateVendor,
    responses(
        (status = 200, description = "The original vendor for an identical request by this operator", body = VendorResponse),
        (status = 201, description = "Vendor proposed", body = VendorResponse),
        (status = 400, description = "Invalid vendor fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor register or owner unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID already used for a different vendor, or onlyIfNew is set and a vendor on the register is linked to the catalog vendor (already_on_register)", body = ApiError),
        (status = 500, description = "The vendor could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let (mut tx, member, _) = vendor_member(&state, &headers).await?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.binding.bind(&member)?;
    input.fields.normalize()?;
    input.catalog_vendor_id = optional_catalog_vendor_id(input.catalog_vendor_id.as_deref())?;
    let digest = request_digest("create", &input)?;
    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vendors (workspace_id,created_by_member_id,request_id,catalog_vendor_id)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&input.catalog_vendor_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let due = due_soon_days(window);
    let Some(id) = created else {
        let (id, saved) = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT v.vendor_id,v.request_digest FROM vendors created
             JOIN vendor_revisions v ON (v.workspace_id,v.vendor_id,v.revision)=(created.workspace_id,created.id,1)
             WHERE created.workspace_id=$1 AND created.created_by_member_id=$2 AND created.request_id=$3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if saved != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let vendor = at_revision(&mut tx, &member, id, Some(1), due).await?;
        open_compliance_core::route_guard::record_writes::finish(
            &mut tx,
            &vendor.id,
            vendor.revision,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(VendorResponse {
                access: member,
                vendor,
            }),
        ));
    };
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.fields.owner_member_id,
        Role::Operator,
    )
    .await?;
    if let (true, Some(catalog_vendor_id)) = (input.only_if_new, &input.catalog_vendor_id) {
        // Two people who finish the first setup at the same time take turns, so the second finds the first's vendor.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('new-catalog-vendor:' || $1, 0))",
        )
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if catalog_vendor_taken(&mut tx, &member, id, catalog_vendor_id).await? {
            return Err(conflict(ErrorCode::AlreadyOnRegister));
        }
    }
    let draft = input
        .fields
        .proposed()
        .settle(None, today(&mut tx).await?)?;
    insert_revision(
        &mut tx,
        &member,
        id,
        1,
        VendorChange::Created,
        &draft,
        None,
        &input.binding.request_id,
        &digest,
    )
    .await?;
    if let Some(key) = &input.suggestion_key {
        suggestions::settle_added(&mut tx, &member, key).await?;
    }
    let vendor = at_revision(&mut tx, &member, id, Some(1), due).await?;
    open_compliance_core::route_guard::record_writes::finish(&mut tx, &vendor.id, vendor.revision)
        .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(VendorResponse {
            access: member,
            vendor,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/revisions", operation_id = "editVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = EditVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor details revised", body = VendorResponse),
        (status = 400, description = "Invalid fields, the data shared, processing role or country left out although the vendor has it (vendor_details_required), or personal data shared by an approved or in-use vendor without a data processing agreement reference, link or recorded reason (dpa_reference_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor or owner unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has ended, the request ID belongs to a different change, or another vendor on the register is already linked to the catalog vendor", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn edit(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EditVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.fields.normalize()?;
    input.dpa_exemption_reason = optional_text(input.dpa_exemption_reason.as_deref(), TEXT_MAX)
        .in_field("dpaExemptionReason")?;
    input.catalog_vendor_id = optional_catalog_vendor_id(input.catalog_vendor_id.as_deref())?;
    // A link names a vendor the starter catalog ships: an unknown ID would leave no way back in the form.
    if let Some(catalog_vendor_id) = &input.catalog_vendor_id
        && !super::catalog::shipped()?
            .vendors
            .iter()
            .any(|vendor| &vendor.id == catalog_vendor_id)
    {
        return Err(invalid_field("catalogVendorId"));
    }
    let digest = request_digest("edit", &input)?;
    let fields = &input.fields;
    let reason = &input.dpa_exemption_reason;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Edited,
            reopen_reason: None,
            require_active_owner: false,
            catalog_vendor_id: input.catalog_vendor_id.as_deref(),
        },
        |mut draft, _, _| {
            draft.require_open()?;
            fields.require_recorded_details(&draft)?;
            fields.apply(&mut draft);
            draft.dpa_exemption_reason.clone_from(reason);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/tier", operation_id = "answerVendorTierQuestions",
    params(("id" = String, Path, description = "Vendor ID")), request_body = AnswerTierQuestions,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Tier and next review date set by the documented rule", body = VendorResponse),
        (status = 400, description = "An answer is missing, unknown or extra", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has ended, nobody has said which data it receives (vendor_details_required), or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn answer_tier(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AnswerTierQuestions>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    let digest = request_digest("tier", &input)?;
    let answers = &input.answers;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Tiered,
            reopen_reason: None,
            require_active_owner: false,
            catalog_vendor_id: None,
        },
        |mut draft, today, _| {
            draft.require_open()?;
            let data_shared = draft
                .data_shared
                .ok_or_else(|| conflict(ErrorCode::VendorDetailsRequired))?;
            let tier = tiering::rule()?
                .tier(data_shared, answers)
                .ok_or_else(invalid)?;
            draft.tier = Some(tier);
            draft.tier_answers = Some(answers.clone());
            draft.tier_assessed_on = Some(today);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/approval", operation_id = "approveVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = ApproveVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Approval recorded with the approver, date and conditions", body = VendorResponse),
        (status = 400, description = "Invalid fields, the data shared, role or country is not stated (vendor_details_required), or personal data shared without a data processing agreement reference, link or recorded reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor is not proposed, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApproveVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.conditions =
        optional_text(input.conditions.as_deref(), TEXT_MAX).in_field("conditions")?;
    input.dpa_exemption_reason = optional_text(input.dpa_exemption_reason.as_deref(), TEXT_MAX)
        .in_field("dpaExemptionReason")?;
    if !valid_date(Some(input.approved_on)) {
        return Err(invalid_field("approvedOn"));
    }
    let digest = request_digest("approve", &input)?;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Approved,
            reopen_reason: None,
            require_active_owner: false,
            catalog_vendor_id: None,
        },
        |mut draft, today, member| {
            if draft.status != VendorStatus::Proposed {
                return Err(conflict(ErrorCode::VendorNotProposed));
            }
            if input.approved_on > today {
                return Err(invalid_field("approvedOn"));
            }
            draft.status = VendorStatus::Approved;
            draft.approved_by_member_id = Some(member.member_id.clone());
            draft.approved_on = Some(input.approved_on);
            draft.approval_conditions.clone_from(&input.conditions);
            draft
                .dpa_exemption_reason
                .clone_from(&input.dpa_exemption_reason);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/use", operation_id = "startVendorUse",
    params(("id" = String, Path, description = "Vendor ID")), request_body = StartVendorUse,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor marked in use", body = VendorResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor is not approved, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn start_use(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<StartVendorUse>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    let digest = request_digest("use", &input)?;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::InUse,
            reopen_reason: None,
            require_active_owner: false,
            catalog_vendor_id: None,
        },
        |mut draft, _, _| {
            if draft.status != VendorStatus::Approved {
                return Err(conflict(ErrorCode::ApprovalRequired));
            }
            draft.status = VendorStatus::InUse;
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/offboarding", operation_id = "offboardVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = OffboardVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor ended with its data return or deletion confirmation; its history stays", body = VendorResponse),
        (status = 400, description = "Invalid fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has already ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn offboard(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OffboardVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.confirmation = text(&input.confirmation, TEXT_MAX).in_field("confirmation")?;
    if !valid_date(Some(input.ended_on)) {
        return Err(invalid_field("endedOn"));
    }
    let digest = request_digest("offboard", &input)?;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Ended,
            reopen_reason: None,
            require_active_owner: false,
            catalog_vendor_id: None,
        },
        |mut draft, today, _| {
            draft.require_open()?;
            if input.ended_on > today {
                return Err(invalid_field("endedOn"));
            }
            draft.status = VendorStatus::Ended;
            draft.ended_on = Some(input.ended_on);
            draft.data_disposition = Some(input.data_disposition);
            draft
                .disposition_confirmation
                .clone_from(&Some(input.confirmation.clone()));
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/owner", operation_id = "changeVendorOwner",
    params(("id" = String, Path, description = "Vendor ID")), request_body = ChangeVendorOwner,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor owner updated in a new revision", body = VendorResponse),
        (status = 400, description = "Invalid owner member ID or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor or owner unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The owner change could not be stored", body = ApiError)
    )
)]
pub async fn change_owner(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ChangeVendorOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid_field("ownerMemberId"));
    }
    let digest = request_digest("owner", &input)?;
    let owner_member_id = &input.owner_member_id;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Edited,
            reopen_reason: None,
            require_active_owner: true,
            catalog_vendor_id: None,
        },
        |mut draft, _, _| {
            draft.require_open()?;
            draft.owner_member_id.clone_from(owner_member_id);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/reopen", operation_id = "reopenVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = ReopenVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Ended vendor reopened as proposed with its recorded reason; its history and tier stay", body = VendorResponse),
        (status = 400, description = "Invalid request or missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor is not ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn reopen(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReopenVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(refused_body)?;
    input.reason = text(&input.reason, TEXT_MAX).in_field("reason")?;
    let digest = request_digest("reopen", &input)?;
    let reason = input.reason.clone();
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Reopened,
            reopen_reason: Some(&reason),
            require_active_owner: false,
            catalog_vendor_id: None,
        },
        |mut draft, _, _| {
            if draft.status != VendorStatus::Ended {
                return Err(conflict(ErrorCode::VendorNotEnded));
            }
            draft.status = VendorStatus::Proposed;
            draft.ended_on = None;
            draft.data_disposition = None;
            draft.disposition_confirmation = None;
            draft.approved_by_member_id = None;
            draft.approved_on = None;
            draft.approval_conditions = None;
            draft.dpa_exemption_reason = None;
            Ok(draft)
        },
    )
    .await
}
