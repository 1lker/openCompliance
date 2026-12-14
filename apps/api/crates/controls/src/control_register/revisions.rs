use std::collections::BTreeSet;

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Applicability, CONTROL_OWNERS, Control, ControlActivity, ControlDefinition, ControlQuery,
    ControlResponse, ControlWriteInput, LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE,
    control_derived_joins, control_fields, due_soon_days,
    evidence_schedule::{EvidenceCadence, EvidenceInterval},
    finish_write,
    handover::{self, HandedOver, HandoverNote},
    record_activity,
    retirement::{require_active_control, require_not_retired},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, forbidden, invalid, not_found},
    people::PersonRef,
    valid_id,
    validation::positive_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviseControl {
    #[serde(flatten)]
    input: ControlWriteInput,
    expected_revision: i32,
}

/// One field that changed between the preceding revision and this revision, with both values.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[serde(tag = "field", rename_all = "snake_case")]
enum ControlFieldChange {
    Title {
        before: String,
        after: String,
    },
    Objective {
        before: String,
        after: String,
    },
    Scope {
        before: String,
        after: String,
    },
    Owner {
        before: PersonRef,
        after: PersonRef,
    },
    Applicability {
        before: Applicability,
        after: Applicability,
    },
    ApplicabilityRationale {
        #[schema(required = true)]
        before: Option<String>,
        #[schema(required = true)]
        after: Option<String>,
    },
    NextReviewOn {
        before: NaiveDate,
        after: NaiveDate,
    },
    EvidenceCadence {
        #[schema(required = true)]
        before: Option<EvidenceCadence>,
        #[schema(required = true)]
        after: Option<EvidenceCadence>,
    },
    AutomatedRule {
        #[schema(required = true)]
        before: Option<String>,
        #[schema(required = true)]
        after: Option<String>,
    },
    EvidenceInterval {
        #[schema(required = true)]
        before: Option<EvidenceInterval>,
        #[schema(required = true)]
        after: Option<EvidenceInterval>,
    },
    EvidenceGraceDays {
        #[schema(required = true)]
        before: Option<i32>,
        #[schema(required = true)]
        after: Option<i32>,
    },
    EvidenceAssignee {
        #[schema(required = true)]
        before: Option<PersonRef>,
        #[schema(required = true)]
        after: Option<PersonRef>,
    },
    ReviewIntervalMonths {
        #[schema(required = true)]
        before: Option<i32>,
        #[schema(required = true)]
        after: Option<i32>,
    },
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ControlRevision {
    #[serde(flatten)]
    control: Control,
    /// Fields that changed from the preceding revision, in display order; empty on revision 1.
    changes: Vec<ControlFieldChange>,
    /// Why the control was handed to its new owner, on the revision a member handover wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    handover: Option<HandoverNote>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevisionPage {
    access: Member,
    revisions: Vec<ControlRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassignControlOwner {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// One to 30 distinct control IDs.
    control_ids: Vec<String>,
    /// Active member admitted to own controls.
    owner_member_id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReassignedControl {
    id: String,
    revision: i32,
}

/// Why a bulk control owner reassignment left a control as it was.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlOwnerSkipReason {
    /// The control already had the requested owner.
    Unchanged,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedControlOwner {
    id: String,
    reason: ControlOwnerSkipReason,
}

/// What an owner batch changed and left alone, kept in `program_owner_batches` so an exact
/// retry answers the same. Controls, Policies and Risks each keep their own record types.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnerBatchResult<Updated, Skipped> {
    pub(crate) updated: Vec<Updated>,
    pub(crate) skipped: Vec<Skipped>,
}

impl<Updated, Skipped> Default for OwnerBatchResult<Updated, Skipped> {
    fn default() -> Self {
        Self {
            updated: Vec::new(),
            skipped: Vec::new(),
        }
    }
}

type BulkOwnerResult = OwnerBatchResult<ReassignedControl, SkippedControlOwner>;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkControlOwnerOutcome {
    access: Member,
    updated: Vec<ReassignedControl>,
    skipped: Vec<SkippedControlOwner>,
}

fn parse_cadence(value: &str) -> Option<EvidenceCadence> {
    match value {
        "continuous_automated" => Some(EvidenceCadence::ContinuousAutomated),
        "periodic_manual" => Some(EvidenceCadence::PeriodicManual),
        "event_driven" => Some(EvidenceCadence::EventDriven),
        "policy" => Some(EvidenceCadence::Policy),
        "one_time_design" => Some(EvidenceCadence::OneTimeDesign),
        _ => None,
    }
}

fn parse_interval(value: &str) -> Option<EvidenceInterval> {
    match value {
        "monthly" => Some(EvidenceInterval::Monthly),
        "quarterly" => Some(EvidenceInterval::Quarterly),
        "half_yearly" => Some(EvidenceInterval::HalfYearly),
        "yearly" => Some(EvidenceInterval::Yearly),
        _ => None,
    }
}

fn field_changes(previous: &Control, current: &Control) -> Vec<ControlFieldChange> {
    let mut changes = Vec::new();
    let before = &previous.definition;
    let after = &current.definition;
    if before.title != after.title {
        changes.push(ControlFieldChange::Title {
            before: before.title.clone(),
            after: after.title.clone(),
        });
    }
    if before.objective != after.objective {
        changes.push(ControlFieldChange::Objective {
            before: before.objective.clone(),
            after: after.objective.clone(),
        });
    }
    if before.scope != after.scope {
        changes.push(ControlFieldChange::Scope {
            before: before.scope.clone(),
            after: after.scope.clone(),
        });
    }
    if before.owner_member_id != after.owner_member_id {
        changes.push(ControlFieldChange::Owner {
            before: previous.owner.clone(),
            after: current.owner.clone(),
        });
    }
    if before.applicability != after.applicability {
        changes.push(ControlFieldChange::Applicability {
            before: before.applicability,
            after: after.applicability,
        });
    }
    if before.applicability_rationale != after.applicability_rationale {
        changes.push(ControlFieldChange::ApplicabilityRationale {
            before: before.applicability_rationale.clone(),
            after: after.applicability_rationale.clone(),
        });
    }
    if before.next_review_on != after.next_review_on {
        changes.push(ControlFieldChange::NextReviewOn {
            before: before.next_review_on,
            after: after.next_review_on,
        });
    }
    let before_cadence = before.evidence.cadence().and_then(parse_cadence);
    let after_cadence = after.evidence.cadence().and_then(parse_cadence);
    if before_cadence != after_cadence {
        changes.push(ControlFieldChange::EvidenceCadence {
            before: before_cadence,
            after: after_cadence,
        });
    }
    if before.evidence.automated_rule() != after.evidence.automated_rule() {
        changes.push(ControlFieldChange::AutomatedRule {
            before: before.evidence.automated_rule().map(str::to_owned),
            after: after.evidence.automated_rule().map(str::to_owned),
        });
    }
    let before_interval = before.evidence.interval().and_then(parse_interval);
    let after_interval = after.evidence.interval().and_then(parse_interval);
    if before_interval != after_interval {
        changes.push(ControlFieldChange::EvidenceInterval {
            before: before_interval,
            after: after_interval,
        });
    }
    if before.evidence.grace_days() != after.evidence.grace_days() {
        changes.push(ControlFieldChange::EvidenceGraceDays {
            before: before.evidence.grace_days(),
            after: after.evidence.grace_days(),
        });
    }
    if before.evidence.assignee() != after.evidence.assignee() {
        changes.push(ControlFieldChange::EvidenceAssignee {
            before: previous.evidence_assignee.clone(),
            after: current.evidence_assignee.clone(),
        });
    }
    let interval_change = if previous.review_interval_recorded && current.review_interval_recorded {
        (previous.review_interval_months != current.review_interval_months).then_some((
            previous.review_interval_months,
            current.review_interval_months,
        ))
    } else if current.review_interval_recorded && current.previous_review_interval_recorded {
        (current.previous_review_interval_months != current.review_interval_months).then_some((
            current.previous_review_interval_months,
            current.review_interval_months,
        ))
    } else {
        None
    };
    if let Some((before_interval, after_interval)) = interval_change {
        changes.push(ControlFieldChange::ReviewIntervalMonths {
            before: before_interval,
            after: after_interval,
        });
    }
    changes
}

fn build_revision_page(rows: Vec<Control>) -> (Vec<ControlRevision>, Option<String>) {
    let has_more = rows.len() > PAGE_SIZE;
    let mut revisions = Vec::with_capacity(rows.len().min(PAGE_SIZE));
    let mut iter = rows.into_iter().peekable();
    while revisions.len() < PAGE_SIZE {
        let Some(control) = iter.next() else {
            break;
        };
        let changes = match iter.peek() {
            Some(previous) => field_changes(previous, &control),
            None => Vec::new(),
        };
        revisions.push(ControlRevision {
            control,
            changes,
            handover: None,
        });
    }
    let next_before = has_more
        .then(|| {
            revisions
                .last()
                .map(|entry| entry.control.revision.to_string())
        })
        .flatten();
    (revisions, next_before)
}

#[utoipa::path(
    get, path = "/api/controls/{id}/revisions", operation_id = "listControlRevisions",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable control revisions, newest first, each with its changed fields from the preceding revision", body = RevisionPage),
        (status = 400, description = "Invalid control ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Control revisions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<RevisionPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let control_fields = control_fields("$5::int");
    let derived_joins = control_derived_joins();
    let rows = sqlx::query_as::<_, Control>(sqlx::AssertSqlSafe(format!(
        "{control_fields}
         FROM program_controls c
         CROSS JOIN LATERAL (
             (SELECT r.definition, r.revision, r.revised_by_member_id, r.revised_at
              FROM program_control_revisions r
              WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
                AND ($3::integer IS NULL OR r.revision < $3)
              ORDER BY r.revision DESC LIMIT $4)
             UNION ALL
             SELECT {ORIGINAL_DEFINITION}, 1, c.created_by_member_id, c.created_at
             WHERE $3::integer IS NULL OR $3 > 1
             ORDER BY revision DESC LIMIT $4
         ) snapshot
         {derived_joins}
         WHERE c.workspace_id=$1 AND c.id=$2
         ORDER BY snapshot.revision DESC",
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(due_soon_days(window))
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (mut revisions, next_before) = build_revision_page(rows);
    let numbers: Vec<i32> = revisions
        .iter()
        .map(|entry| entry.control.revision)
        .collect();
    let mut notes = handover::revision_notes(
        &mut tx,
        &member.workspace_id,
        HandedOver::Control,
        id,
        &numbers,
    )
    .await?;
    for entry in &mut revisions {
        entry.handover = notes.remove(&entry.control.revision);
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/revisions", operation_id = "appendControlRevision",
    params(("id" = String, Path, description = "Control ID")),
    request_body = ReviseControl,
    responses(
        (status = 200, description = "Original saved revision for the exact request", body = ControlResponse),
        (status = 201, description = "New control revision recorded", body = ControlResponse),
        (status = 400, description = "Invalid revision or control definition", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or the requested operator owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale, definition is unchanged (control_unchanged), revision limit reached or request ID belongs to a different revision request", body = ApiError),
        (status = 500, description = "Control revision could not be recorded", body = ApiError)
    )
)]
pub async fn append(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<ReviseControl>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon = due_soon_days(window);
    let id = positive_id(&id)?;
    let Json(mut request) = payload.map_err(|_| invalid())?;
    request.input.validate(&member)?;
    if request.expected_revision < 1 {
        return Err(invalid());
    }
    require_control(&mut tx, &member, id, true).await?;
    require_own_control(&mut tx, &member, id).await?;

    // Read revisions after acquiring the row lock so a waiting writer sees the committed head.
    let input = &request.input;
    if let Some(saved) =
        by_revision_request(&mut tx, &member, id, &input.request_id, due_soon).await?
    {
        if saved.revision - 1 != request.expected_revision
            || review_recorded(&mut tx, &member, id, saved.revision).await?
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return finish_write(tx, member, saved, &input.definition, StatusCode::OK).await;
    }

    let head = current_head(&mut tx, &member, id).await?;
    require_not_retired(&mut tx, &member, id).await?;
    if head.revision != request.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if input.definition == head.definition {
        return Err(conflict(ErrorCode::ControlUnchanged));
    }
    let revision = head
        .revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &input.definition.owner_member_id,
        &CONTROL_OWNERS,
    )
    .await?;
    insert_revision(
        &mut tx,
        &member,
        id,
        revision,
        &input.definition,
        head.review_interval_months,
        &input.request_id,
    )
    .await?;
    record_activity(&mut tx, &member, id, revision, ControlActivity::Revised).await?;
    let control = by_revision_request(&mut tx, &member, id, &input.request_id, due_soon)
        .await?
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    finish_write(tx, member, control, &input.definition, StatusCode::CREATED).await
}

/// The record IDs of an owner batch: 1 to [`PAGE_SIZE`] distinct positive IDs, in request order.
pub(crate) fn batch_ids(raw: &[String]) -> Result<Vec<i64>, AppError> {
    if raw.is_empty() || raw.len() > PAGE_SIZE {
        return Err(invalid());
    }
    let ids = raw
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, AppError>>()?;
    if ids.iter().copied().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(invalid());
    }
    Ok(ids)
}

pub(super) struct CurrentRevision {
    pub(super) revision: i32,
    pub(super) definition: ControlDefinition,
    pub(super) review_interval_months: Option<i32>,
    pub(super) review_interval_recorded: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredRevisionDefinition<'a> {
    #[serde(flatten)]
    definition: &'a ControlDefinition,
    review_interval_months: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_review_interval_months: Option<Option<i32>>,
}

/// The current revision of a control, its definition, its effective review interval, and whether
/// the current revision explicitly recorded `reviewIntervalMonths` in its definition JSONB.
pub(super) async fn current_head(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<CurrentRevision, AppError> {
    let (revision, DbJson(definition), review_interval_months, review_interval_recorded) =
        sqlx::query_as::<_, (i32, DbJson<ControlDefinition>, Option<i32>, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT COALESCE(latest.revision, 1),
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION}),
                    CASE
                        WHEN latest.definition IS NOT NULL AND latest.definition ? 'reviewIntervalMonths'
                            THEN (latest.definition->>'reviewIntervalMonths')::integer
                        ELSE c.review_interval_months
                    END,
                    (latest.definition IS NULL OR latest.definition ? 'reviewIntervalMonths')
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = $1 AND c.id = $2"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    Ok(CurrentRevision {
        revision,
        definition,
        review_interval_months,
        review_interval_recorded,
    })
}

/// The digest an owner batch is recorded under: the new owner and the record IDs in request order.
pub(crate) fn owner_batch_digest(owner_member_id: &str, ids: &[i64]) -> Result<Vec<u8>, AppError> {
    Ok(
        Sha256::digest(serde_json::to_vec(&(owner_member_id, ids)).map_err(|_| invalid())?)
            .to_vec(),
    )
}

/// A recorded owner batch: its request digest and its answer.
type RecordedOwnerBatch<Updated, Skipped> = (Vec<u8>, DbJson<OwnerBatchResult<Updated, Skipped>>);

/// The answer an earlier owner batch of `register` recorded under `request_id`, if any. It holds
/// a lock on the request until the transaction ends, so a concurrent retry waits for the first
/// attempt. A request ID reused for a different batch is refused.
pub(crate) async fn replay_owner_batch<Updated, Skipped>(
    connection: &mut PgConnection,
    member: &Member,
    register: &str,
    request_id: &str,
    digest: &[u8],
) -> Result<Option<OwnerBatchResult<Updated, Skipped>>, AppError>
where
    Updated: DeserializeOwned + Send + Unpin + 'static,
    Skipped: DeserializeOwned + Send + Unpin + 'static,
{
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('owner-batch'::text, $1::text, $2::text, $3::text, $4::text)::text, 0))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(register)
    .bind(request_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let recorded: Option<RecordedOwnerBatch<Updated, Skipped>> = sqlx::query_as(
        "SELECT request_digest, result FROM program_owner_batches
         WHERE (workspace_id, member_id, register, request_id) = ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(register)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match recorded {
        None => Ok(None),
        Some((saved_digest, DbJson(result))) if saved_digest == digest => Ok(Some(result)),
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

/// Records an owner batch's answer for [`replay_owner_batch`].
pub(crate) async fn record_owner_batch<Updated, Skipped>(
    connection: &mut PgConnection,
    member: &Member,
    register: &str,
    request_id: &str,
    digest: &[u8],
    result: &OwnerBatchResult<Updated, Skipped>,
) -> Result<(), AppError>
where
    Updated: Serialize + Sync,
    Skipped: Serialize + Sync,
{
    sqlx::query(
        "INSERT INTO program_owner_batches
             (workspace_id, member_id, register, request_id, request_digest, result)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(register)
    .bind(request_id)
    .bind(digest)
    .bind(DbJson(result))
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

fn owner_batch_outcome(member: Member, result: BulkOwnerResult) -> Json<BulkControlOwnerOutcome> {
    Json(BulkControlOwnerOutcome {
        access: member,
        updated: result.updated,
        skipped: result.skipped,
    })
}

#[utoipa::path(
    post, path = "/api/controls/reassign-owner", operation_id = "reassignControlOwners",
    request_body = BulkReassignControlOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkControlOwnerOutcome),
        (status = 201, description = "Each control with a different owner moved to the new owner as a new revision recorded in Activity; controls already owned by that member are listed as skipped", body = BulkControlOwnerOutcome),
        (status = 400, description = "Invalid owner, request ID or control list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "A control or the requested owner is unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused or a control reached the revision limit", body = ApiError),
        (status = 500, description = "The reassignment could not be recorded", body = ApiError)
    )
)]
pub async fn bulk_reassign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassignControlOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkControlOwnerOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) || !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let control_ids = batch_ids(&input.control_ids)?;
    let digest = owner_batch_digest(&input.owner_member_id, &control_ids)?;
    if let Some(result) =
        replay_owner_batch(&mut tx, &member, "control", &input.request_id, &digest).await?
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, owner_batch_outcome(member, result)));
    }
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &CONTROL_OWNERS,
    )
    .await?;
    let sorted_ids: BTreeSet<i64> = control_ids.iter().copied().collect();
    for control_id in sorted_ids {
        require_active_control(&mut tx, &member, control_id).await?;
    }
    let mut result = BulkOwnerResult::default();
    for control_id in control_ids {
        let per_control_req_id = format!("{}:control:{control_id}", input.request_id);
        let reassigned = reassign_owner_revision(
            &mut tx,
            &member,
            control_id,
            &input.owner_member_id,
            &per_control_req_id,
        )
        .await?;
        match reassigned {
            Some(next_rev) => result.updated.push(ReassignedControl {
                id: control_id.to_string(),
                revision: next_rev,
            }),
            None => result.skipped.push(SkippedControlOwner {
                id: control_id.to_string(),
                reason: ControlOwnerSkipReason::Unchanged,
            }),
        }
    }
    record_owner_batch(
        &mut tx,
        &member,
        "control",
        &input.request_id,
        &digest,
        &result,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, owner_batch_outcome(member, result)))
}

/// Appends a normalized control revision changing only `owner_member_id`, preserving the
/// effective `reviewIntervalMonths`, stripping transient `previousReviewIntervalMonths`,
/// and recording `ControlActivity::Revised`. Caller must hold `FOR UPDATE` on `program_controls`.
/// Returns `Ok(None)` when already owned by `owner_member_id`, else `Ok(Some(next_rev))`.
pub async fn reassign_owner_revision(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    owner_member_id: &str,
    request_id: &str,
) -> Result<Option<i32>, AppError> {
    owner_revision(
        connection,
        member,
        control_id,
        owner_member_id,
        None,
        request_id,
    )
    .await
}

/// [`reassign_owner_revision`] for a member handover from `from`: when `from` is also the member
/// asked for the control's periodic evidence, the same revision asks the new owner instead, as a
/// revision naming a new evidence assignee does. Every member who may own a control may be asked.
pub async fn hand_over_owner_revision(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    from: &str,
    owner_member_id: &str,
    request_id: &str,
) -> Result<Option<i32>, AppError> {
    owner_revision(
        connection,
        member,
        control_id,
        owner_member_id,
        Some(from),
        request_id,
    )
    .await
}

async fn owner_revision(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    owner_member_id: &str,
    assignee_from: Option<&str>,
    request_id: &str,
) -> Result<Option<i32>, AppError> {
    require_not_retired(connection, member, control_id).await?;
    let mut head = current_head(&mut *connection, member, control_id).await?;
    if head.definition.owner_member_id == owner_member_id {
        return Ok(None);
    }
    let next_rev = head
        .revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    head.definition.owner_member_id = owner_member_id.to_owned();
    if let Some(from) = assignee_from {
        head.definition
            .evidence
            .hand_over_assignee(from, owner_member_id);
    }
    insert_revision_row(
        &mut *connection,
        member,
        control_id,
        next_rev,
        &head.definition,
        head.review_interval_months,
        request_id,
    )
    .await?;
    record_activity(
        connection,
        member,
        control_id,
        next_rev,
        ControlActivity::Revised,
    )
    .await?;
    Ok(Some(next_rev))
}

/// Appends a normalized control revision changing only `next_review_on`, preserving the
/// effective `reviewIntervalMonths`, stripping transient `previousReviewIntervalMonths`,
/// and recording `ControlActivity::Revised`. Caller must hold `FOR UPDATE` on `program_controls`.
/// Returns `Ok(next_rev)`.
pub async fn move_next_review_revision(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    next_review_on: NaiveDate,
    request_id: &str,
) -> Result<i32, AppError> {
    require_not_retired(connection, member, control_id).await?;
    let mut head = current_head(&mut *connection, member, control_id).await?;
    let next_rev = head
        .revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    head.definition.next_review_on = next_review_on;
    insert_revision_row(
        &mut *connection,
        member,
        control_id,
        next_rev,
        &head.definition,
        head.review_interval_months,
        request_id,
    )
    .await?;
    record_activity(
        connection,
        member,
        control_id,
        next_rev,
        ControlActivity::Revised,
    )
    .await?;
    Ok(next_rev)
}

/// Appends a revision of a control whose row the caller has locked.
pub(super) async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    definition: &ControlDefinition,
    review_interval_months: Option<i32>,
    request_id: &str,
) -> Result<(), AppError> {
    definition
        .evidence
        .require_assignee(&mut *connection, &member.workspace_id)
        .await?;
    insert_revision_row(
        connection,
        member,
        id,
        revision,
        definition,
        review_interval_months,
        request_id,
    )
    .await
}

/// Appends a revision of a control whose row the caller has locked, without checking the people
/// it names: for a caller that keeps them as recorded.
pub(super) async fn insert_revision_row(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    definition: &ControlDefinition,
    review_interval_months: Option<i32>,
    request_id: &str,
) -> Result<(), AppError> {
    insert_revision_with_previous_interval(
        connection,
        member,
        id,
        revision,
        definition,
        review_interval_months,
        None,
        request_id,
    )
    .await
    .map_err(errors::database_input)
}

/// Inserts a control revision row, optionally recording `previous_review_interval_months` when
/// changing the review interval directly on top of a legacy revision that lacked the field.
#[allow(clippy::too_many_arguments)]
pub(super) async fn insert_revision_with_previous_interval(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    definition: &ControlDefinition,
    review_interval_months: Option<i32>,
    previous_review_interval_months: Option<Option<i32>>,
    request_id: &str,
) -> Result<(), sqlx::Error> {
    let stored = StoredRevisionDefinition {
        definition,
        review_interval_months,
        previous_review_interval_months,
    };
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id,control_id,revision,definition,revised_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(DbJson(&stored))
    .bind(&member.member_id)
    .bind(request_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Whether the member already recorded a revision of control `id` under `request_id`.
pub(super) async fn request_recorded(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_control_revisions
                        WHERE workspace_id=$1 AND control_id=$2 AND revised_by_member_id=$3
                          AND request_id=$4)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Whether a review recorded revision `revision` of control `id`: such a revision is no edit to
/// replay.
async fn review_recorded(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_control_reviews
                        WHERE workspace_id=$1 AND control_id=$2 AND result_revision=$3)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn current_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<i32, AppError> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(revision), 1) FROM program_control_revisions
         WHERE workspace_id=$1 AND control_id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn require_control(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<(), AppError> {
    let lock = if lock { "FOR UPDATE" } else { "" };
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT true FROM program_controls WHERE workspace_id=$1 AND id=$2 {lock}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

/// Refuses with `route_guard::WRONG_ROLE` a member whose contribution reaches only the controls
/// they own, on a control whose current revision names another owner. They read every control;
/// they change, add evidence, request evidence and review submissions only on their own. Call
/// after `require_control` locked the row.
pub(crate) async fn require_own_control(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let Some(own) = member.contribution_scope() else {
        return Ok(());
    };
    let owner = sqlx::query_scalar::<_, Option<String>>(sqlx::AssertSqlSafe(format!(
        "SELECT current.definition->>'ownerMemberId' FROM ({}) current WHERE current.id=$2",
        super::current_control_definitions_including_retired()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .flatten();
    if owner.as_deref() == Some(own) {
        Ok(())
    } else {
        Err(crate::route_guard::wrong_role_error())
    }
}

async fn by_revision_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
    due_soon: Option<i32>,
) -> Result<Option<Control>, AppError> {
    let control_fields = control_fields("$5::int");
    let derived_joins = control_derived_joins();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{control_fields}
         FROM program_controls c
         JOIN program_control_revisions snapshot
           ON (snapshot.workspace_id,snapshot.control_id) = (c.workspace_id,c.id)
         {derived_joins}
         WHERE c.workspace_id=$1 AND c.id=$2 AND snapshot.revised_by_member_id=$3
           AND snapshot.request_id=$4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(due_soon)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};
    use serde_json::{Value, json};

    use super::*;
    use crate::control_register::evidence_schedule::EvidenceSchedule;

    fn sample_person(id: &str, name: &str) -> PersonRef {
        PersonRef {
            id: id.to_owned(),
            display_name: name.to_owned(),
            active: Some(true),
        }
    }

    fn sample_control(revision: i32, definition: ControlDefinition, owner: PersonRef) -> Control {
        let now: DateTime<Utc> = "2026-12-06T12:00:00Z".parse().unwrap();
        let evidence_assignee = definition
            .evidence
            .assignee()
            .map(|id| sample_person(id, id));
        Control {
            id: "1".to_owned(),
            external_code: None,
            definition,
            created_by_member_id: "operator".to_owned(),
            created_at: now,
            revision,
            revised_by_member_id: "operator".to_owned(),
            revised_at: now,
            revised_by: sample_person("operator", "Operator"),
            owner_active: true,
            owner,
            evidence_assignee,
            review_interval_months: None,
            review_interval_recorded: true,
            previous_review_interval_months: None,
            previous_review_interval_recorded: false,
            review_due_on: None,
            review_state: None,
            freshness: None,
            health: None,
            retirement: None,
            latest_check: None,
            frameworks: Vec::new(),
            requirement_refs: Vec::new(),
            section_counts: None,
        }
    }

    fn base_definition() -> ControlDefinition {
        ControlDefinition {
            title: "Production access".to_owned(),
            objective: "Limit production access to approved engineers.".to_owned(),
            scope: "Production cluster".to_owned(),
            owner_member_id: "alice".to_owned(),
            applicability: Applicability::Applicable,
            applicability_rationale: Some("Required for production.".to_owned()),
            next_review_on: NaiveDate::from_ymd_opt(2027, 3, 1).unwrap(),
            evidence: EvidenceSchedule::default(),
        }
    }

    #[test]
    fn owner_and_applicability_diff_lists_only_those_two_fields() {
        let before = sample_control(1, base_definition(), sample_person("alice", "Alice Chen"));
        let mut updated = base_definition();
        updated.owner_member_id = "bob".to_owned();
        updated.applicability = Applicability::Excluded;
        let after = sample_control(2, updated, sample_person("bob", "Bob Patel"));

        let changes = field_changes(&before, &after);
        assert_eq!(
            changes,
            vec![
                ControlFieldChange::Owner {
                    before: sample_person("alice", "Alice Chen"),
                    after: sample_person("bob", "Bob Patel"),
                },
                ControlFieldChange::Applicability {
                    before: Applicability::Applicable,
                    after: Applicability::Excluded,
                },
            ]
        );
    }

    #[test]
    fn evidence_schedule_and_rule_changes_are_reported() {
        let before_schedule: EvidenceSchedule = serde_json::from_value(json!({
            "evidenceCadence": "periodic_manual",
            "evidenceInterval": "quarterly",
            "evidenceGraceDays": 10,
            "evidenceAssigneeMemberId": "carol"
        }))
        .unwrap();
        let after_schedule: EvidenceSchedule = serde_json::from_value(json!({
            "evidenceCadence": "continuous_automated",
            "automatedRule": "github.change-approval@1"
        }))
        .unwrap();
        let mut before_def = base_definition();
        before_def.evidence = before_schedule;
        let mut after_def = base_definition();
        after_def.evidence = after_schedule;
        after_def.next_review_on = NaiveDate::from_ymd_opt(2027, 6, 1).unwrap();

        let before = sample_control(1, before_def, sample_person("alice", "Alice Chen"));
        let after = sample_control(2, after_def, sample_person("alice", "Alice Chen"));

        let changes = field_changes(&before, &after);
        assert_eq!(
            changes,
            vec![
                ControlFieldChange::NextReviewOn {
                    before: NaiveDate::from_ymd_opt(2027, 3, 1).unwrap(),
                    after: NaiveDate::from_ymd_opt(2027, 6, 1).unwrap(),
                },
                ControlFieldChange::EvidenceCadence {
                    before: Some(EvidenceCadence::PeriodicManual),
                    after: Some(EvidenceCadence::ContinuousAutomated),
                },
                ControlFieldChange::AutomatedRule {
                    before: None,
                    after: Some("github.change-approval@1".to_owned()),
                },
                ControlFieldChange::EvidenceInterval {
                    before: Some(EvidenceInterval::Quarterly),
                    after: None,
                },
                ControlFieldChange::EvidenceGraceDays {
                    before: Some(10),
                    after: None,
                },
                ControlFieldChange::EvidenceAssignee {
                    before: Some(sample_person("carol", "carol")),
                    after: None,
                },
            ]
        );
    }

    #[test]
    fn paged_revision_boundary_diffs_oldest_item_on_page_against_predecessor() {
        let mut rows = Vec::new();
        for rev in (1..=(PAGE_SIZE as i32 + 1)).rev() {
            let mut def = base_definition();
            def.title = format!("Title rev {rev}");
            rows.push(sample_control(rev, def, sample_person("alice", "Alice")));
        }
        let (page, next_before) = build_revision_page(rows);
        assert_eq!(page.len(), PAGE_SIZE);
        assert_eq!(next_before.as_deref(), Some("2"));
        assert_eq!(page.last().unwrap().control.revision, 2);
        assert_eq!(
            page.last().unwrap().changes,
            vec![ControlFieldChange::Title {
                before: "Title rev 1".to_owned(),
                after: "Title rev 2".to_owned(),
            }]
        );
    }

    #[test]
    fn batch_ids_validates_bounds_uniqueness_and_order() {
        assert_eq!(
            batch_ids(&["12".to_owned(), "3".to_owned(), "7".to_owned()]).unwrap(),
            vec![12, 3, 7]
        );
        assert!(batch_ids(&[]).is_err());
        let max: Vec<String> = (1..=PAGE_SIZE).map(|id| id.to_string()).collect();
        assert_eq!(batch_ids(&max).unwrap().len(), PAGE_SIZE);
        let too_many: Vec<String> = (1..=(PAGE_SIZE + 1)).map(|id| id.to_string()).collect();
        assert!(batch_ids(&too_many).is_err());
        assert!(batch_ids(&["1".to_owned(), "2".to_owned(), "1".to_owned()]).is_err());
        for bad in ["", "0", "-1", "01", "abc"] {
            assert!(batch_ids(&[bad.to_owned()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn review_interval_changes_are_reported_for_set_update_and_clear() {
        let mut rev1 = sample_control(1, base_definition(), sample_person("alice", "Alice Chen"));
        rev1.review_interval_months = None;
        rev1.review_interval_recorded = true;

        let mut rev2 = sample_control(2, base_definition(), sample_person("alice", "Alice Chen"));
        rev2.review_interval_months = Some(12);
        rev2.review_interval_recorded = true;

        let mut rev3 = sample_control(3, base_definition(), sample_person("alice", "Alice Chen"));
        rev3.review_interval_months = Some(6);
        rev3.review_interval_recorded = true;

        let mut rev4 = sample_control(4, base_definition(), sample_person("alice", "Alice Chen"));
        rev4.review_interval_months = None;
        rev4.review_interval_recorded = true;

        assert_eq!(
            field_changes(&rev1, &rev2),
            vec![ControlFieldChange::ReviewIntervalMonths {
                before: None,
                after: Some(12),
            }]
        );
        assert_eq!(
            field_changes(&rev2, &rev3),
            vec![ControlFieldChange::ReviewIntervalMonths {
                before: Some(12),
                after: Some(6),
            }]
        );
        assert_eq!(
            field_changes(&rev3, &rev4),
            vec![ControlFieldChange::ReviewIntervalMonths {
                before: Some(6),
                after: None,
            }]
        );
    }

    #[test]
    fn legacy_revisions_without_recorded_review_interval_report_no_false_change() {
        let mut legacy_old =
            sample_control(2, base_definition(), sample_person("alice", "Alice Chen"));
        legacy_old.review_interval_months = None;
        legacy_old.review_interval_recorded = false;

        let mut legacy_head =
            sample_control(3, base_definition(), sample_person("alice", "Alice Chen"));
        legacy_head.review_interval_months = Some(12);
        legacy_head.review_interval_recorded = false;

        let mut recorded_same =
            sample_control(4, base_definition(), sample_person("alice", "Alice Chen"));
        recorded_same.review_interval_months = Some(12);
        recorded_same.review_interval_recorded = true;

        assert_eq!(field_changes(&legacy_old, &legacy_head), vec![]);
        assert_eq!(field_changes(&legacy_head, &recorded_same), vec![]);
        assert_eq!(field_changes(&recorded_same, &legacy_old), vec![]);
    }

    #[test]
    fn review_interval_change_from_legacy_predecessor_reports_recorded_previous_value() {
        let mut legacy_prev =
            sample_control(2, base_definition(), sample_person("alice", "Alice Chen"));
        legacy_prev.review_interval_months = None;
        legacy_prev.review_interval_recorded = false;

        let mut updated =
            sample_control(3, base_definition(), sample_person("alice", "Alice Chen"));
        updated.review_interval_months = Some(6);
        updated.review_interval_recorded = true;
        updated.previous_review_interval_months = Some(12);
        updated.previous_review_interval_recorded = true;

        assert_eq!(
            field_changes(&legacy_prev, &updated),
            vec![ControlFieldChange::ReviewIntervalMonths {
                before: Some(12),
                after: Some(6),
            }]
        );
    }

    #[test]
    fn stored_revision_definition_serializes_null_interval_and_omits_absent_previous() {
        let def = base_definition();
        let plain = serde_json::to_value(StoredRevisionDefinition {
            definition: &def,
            review_interval_months: None,
            previous_review_interval_months: None,
        })
        .unwrap();
        assert_eq!(plain.get("reviewIntervalMonths"), Some(&Value::Null));
        assert!(plain.get("previousReviewIntervalMonths").is_none());

        let from_legacy_none = serde_json::to_value(StoredRevisionDefinition {
            definition: &def,
            review_interval_months: Some(12),
            previous_review_interval_months: Some(None),
        })
        .unwrap();
        assert_eq!(
            from_legacy_none.get("reviewIntervalMonths"),
            Some(&json!(12))
        );
        assert_eq!(
            from_legacy_none.get("previousReviewIntervalMonths"),
            Some(&Value::Null)
        );
    }
}
