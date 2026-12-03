use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error, valid_id,
};

pub(crate) const PAGE_SIZE: usize = 30;
/// Longest control title, in characters.
pub(crate) const TITLE_MAX: usize = 160;
/// Longest control objective, scope or rationale, in characters.
pub(crate) const TEXT_MAX: usize = 2000;
/// Largest JSON body a control write accepts.
pub(crate) const BODY_LIMIT: usize = 32 * 1024;
const CONTROL_FIELDS: &str = "SELECT c.id::text AS id, c.created_by_member_id, c.created_at,
           snapshot.definition, snapshot.revision, snapshot.revised_by_member_id, snapshot.revised_at,
           EXISTS (
               SELECT 1 FROM workspace_members owner
               WHERE owner.workspace_id = c.workspace_id
                 AND owner.member_id = snapshot.definition->>'ownerMemberId'
                 AND owner.role = 'operator'
           ) AS owner_active,
           jsonb_build_object(
               'id', snapshot.definition->>'ownerMemberId',
               'displayName', COALESCE((
                   SELECT profile.display_name FROM workspace_member_profiles profile
                   WHERE (profile.workspace_id, profile.member_id) = (c.workspace_id, snapshot.definition->>'ownerMemberId')
               ), ''),
               'active', EXISTS (
                   SELECT 1 FROM workspace_members owner
                   WHERE owner.workspace_id = c.workspace_id
                     AND owner.member_id = snapshot.definition->>'ownerMemberId'
                     AND owner.role = 'operator'
               )
           ) AS owner";

pub(crate) const ORIGINAL_DEFINITION: &str = "jsonb_build_object(
    'title', c.title, 'objective', c.objective, 'scope', c.scope, 'ownerMemberId', c.owner_member_id,
    'applicability', c.applicability, 'applicabilityRationale', c.applicability_rationale,
    'nextReviewOn', c.next_review_on,
    'evidenceCadence', c.evidence_cadence, 'evidenceInterval', c.evidence_interval,
    'evidenceGraceDays', c.evidence_grace_days, 'evidenceAssigneeMemberId', c.evidence_assignee_member_id,
    'evidenceCategory', c.evidence_category, 'automatedRule', c.automated_rule
)";

pub(crate) const LATEST_CONTROL_REVISION: &str = "LEFT JOIN LATERAL (
             SELECT definition, revision, revised_by_member_id, revised_at
             FROM program_control_revisions r
             WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE";

/// SQL: today's calendar day in UTC on the database clock.
pub(crate) const TODAY_UTC: &str = "(statement_timestamp() AT TIME ZONE 'UTC')::date";

/// SQL predicate: a due or review date that is before today in UTC. Every overdue list
/// uses this one definition so the same record is overdue everywhere.
pub(crate) fn date_overdue(date: &str) -> String {
    format!("{date} < {TODAY_UTC}")
}

/// SQL: one row per control in the workspace (`$1`) with its current revision number and
/// definition, falling back to the original definition before the first revision.
pub(crate) fn current_control_definitions() -> String {
    format!(
        "SELECT c.id,COALESCE(latest.revision,1) AS revision,
                COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id=$1"
    )
}

/// SQL predicate: manual evidence is recorded on the given control revision.
fn manual_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM control_manual_evidence manual
            WHERE (manual.workspace_id,manual.control_id,manual.control_revision)=({workspace},{control},{revision})
         )"
    )
}

/// SQL predicate: a check receipt is pinned to the given control revision.
fn check_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM control_evidence_links check_link
            WHERE (check_link.workspace_id,check_link.control_id,check_link.control_revision)=({workspace},{control},{revision})
         )"
    )
}

/// SQL predicate: the given control revision has manual or pinned check evidence.
fn evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "({} OR {})",
        manual_evidence_on(workspace, control, revision),
        check_evidence_on(workspace, control, revision)
    )
}

pub(crate) mod applicability_statements;
pub(crate) mod document_pins;
pub(crate) mod evidence_basis;
pub(crate) mod evidence_links;
pub(crate) mod evidence_requests;
pub(crate) mod evidence_schedule;
pub(crate) mod framework_references;
pub(crate) mod manual_evidence;
pub(crate) mod needs_attention;
pub(crate) mod policies;
pub(crate) mod program_risks;
pub(crate) mod program_scope;
pub(crate) mod prowler;
pub(crate) mod readiness;
pub(crate) mod revisions;
pub(crate) mod scope_links;
pub(crate) mod starter_controls;

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "control_applicability", rename_all = "snake_case")]
enum Applicability {
    Applicable,
    Excluded,
}

#[derive(Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ControlDefinition {
    title: String,
    objective: String,
    scope: String,
    owner_member_id: String,
    applicability: Applicability,
    applicability_rationale: Option<String>,
    next_review_on: NaiveDate,
    #[serde(flatten)]
    evidence: evidence_schedule::EvidenceSchedule,
    #[serde(flatten)]
    evidence_basis: evidence_basis::EvidenceBasis,
}

impl ControlDefinition {
    fn normalize(&mut self) -> Result<(), ApiFailure> {
        self.title = text(&self.title, TITLE_MAX)?;
        self.objective = text(&self.objective, TEXT_MAX)?;
        self.scope = text(&self.scope, TEXT_MAX)?;
        self.applicability_rationale = self
            .applicability_rationale
            .as_deref()
            .filter(|reason| !reason.trim().is_empty())
            .map(|reason| text(reason, TEXT_MAX))
            .transpose()?;
        if self.applicability == Applicability::Excluded && self.applicability_rationale.is_none() {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "exclusion_rationale_required",
            ));
        }
        if !valid_id(&self.owner_member_id) || !(1..=9999).contains(&self.next_review_on.year()) {
            return Err(invalid());
        }
        self.evidence.validate()?;
        self.evidence_basis.normalize()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateControl {
    workspace_id: String,
    member_id: String,
    request_id: String,
    #[serde(flatten)]
    definition: ControlDefinition,
}

impl CreateControl {
    fn validate(&mut self, member: &Member) -> Result<(), ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        self.definition.normalize()
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Control {
    id: String,
    #[serde(flatten)]
    #[sqlx(json)]
    definition: ControlDefinition,
    created_by_member_id: String,
    created_at: DateTime<Utc>,
    revision: i32,
    revised_by_member_id: String,
    revised_at: DateTime<Utc>,
    owner_active: bool,
    /// The owner by display name.
    #[sqlx(json)]
    owner: evidence_schedule::periods::PersonRef,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ControlResponse {
    access: Member,
    control: Control,
}

#[derive(Deserialize)]
pub(crate) struct ControlQuery {
    pub(crate) before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlListQuery {
    before: Option<String>,
    evidence_category: Option<evidence_basis::CategoryFilter>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlPage {
    access: Member,
    controls: Vec<Control>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls", operation_id = "listControls",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("evidenceCategory" = Option<String>, Query, description = "Only controls whose current definition has this evidence category: automated_rule, recurring_manual_evidence, policy or record; no_category for controls without one")
    ),
    responses(
        (status = 200, description = "Current definitions for up to 30 controls in the active operator workspace, newest first", body = ControlPage),
        (status = 400, description = "Invalid page cursor or evidence category", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Controls unavailable in this scope", body = ApiError),
        (status = 500, description = "Controls could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlListQuery>, QueryRejection>,
) -> Result<Json<ControlPage>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let category =
        evidence_basis::category_of(&format!("COALESCE(head.definition, {ORIGINAL_DEFINITION})"));
    let mut controls = sqlx::query_as::<_, Control>(&format!(
        "{CONTROL_FIELDS}
         FROM (
             SELECT c.* FROM program_controls c
             LEFT JOIN LATERAL (
                 SELECT r.definition FROM program_control_revisions r
                 WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE c.workspace_id = $1 AND ($2::bigint IS NULL OR c.id < $2)
               AND ($4::text IS NULL OR {category} = $4)
             ORDER BY c.id DESC LIMIT $3
         ) c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition,
                    COALESCE(latest.revision, 1) AS revision,
                    COALESCE(latest.revised_by_member_id, c.created_by_member_id) AS revised_by_member_id,
                    COALESCE(latest.revised_at, c.created_at) AS revised_at
         ) snapshot
         ORDER BY c.id DESC"
    ))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(query.evidence_category.map(evidence_basis::CategoryFilter::as_str))
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if controls.len() > PAGE_SIZE {
        controls.truncate(PAGE_SIZE);
        controls.last().map(|control| control.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ControlPage {
        access: member,
        controls,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls", operation_id = "createControl",
    request_body = CreateControl,
    responses(
        (status = 200, description = "Original control definition for the exact request", body = ControlResponse),
        (status = 201, description = "Control definition recorded", body = ControlResponse),
        (status = 400, description = "Invalid definition or excluded applicability has no rationale", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Controls or the requested operator owner are unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different definition", body = ApiError),
        (status = 500, description = "Control definition could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateControl>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    if let Some(control) = by_request(&mut tx, &member, &input.request_id).await? {
        return finish_write(tx, member, control, &input.definition, StatusCode::OK).await;
    }

    let definition = &input.definition;
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &definition.owner_member_id,
        Role::Operator,
    )
    .await?;
    let created = insert_control(&mut tx, &member, definition, &input.request_id).await?;
    let control = by_request(&mut tx, &member, &input.request_id)
        .await?
        .ok_or_else(|| access::unavailable(sqlx::Error::RowNotFound))?;
    let status = if let Some(id) = created {
        record_activity(
            &mut tx,
            &member,
            id,
            control.revision,
            ControlActivity::Created,
        )
        .await?;
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    finish_write(tx, member, control, definition, status).await
}

/// Records a control at revision 1. Returns None when the member already used the request ID.
async fn insert_control(
    connection: &mut PgConnection,
    member: &Member,
    definition: &ControlDefinition,
    request_id: &str,
) -> Result<Option<i64>, ApiFailure> {
    definition
        .evidence
        .require_assignee(&mut *connection, &member.workspace_id)
        .await?;
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability,
             applicability_rationale, next_review_on, created_by_member_id, request_id,
             evidence_cadence, evidence_interval, evidence_grace_days, evidence_assignee_member_id,
             evidence_category, automated_rule)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&definition.title)
    .bind(&definition.objective)
    .bind(&definition.scope)
    .bind(&definition.owner_member_id)
    .bind(definition.applicability)
    .bind(&definition.applicability_rationale)
    .bind(definition.next_review_on)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(definition.evidence.cadence())
    .bind(definition.evidence.interval())
    .bind(definition.evidence.grace_days())
    .bind(definition.evidence.assignee())
    .bind(
        definition
            .evidence_basis
            .evidence_category
            .map(evidence_basis::EvidenceCategory::as_str),
    )
    .bind(&definition.evidence_basis.automated_rule)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

enum ControlActivity {
    Created,
    Revised,
    EvidenceAttached,
    ManualEvidenceRecorded,
    EvidenceRequested,
    EvidenceSubmitted,
    EvidenceSubmissionReviewed,
}

async fn record_activity(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    revision: i32,
    activity: ControlActivity,
) -> Result<(), ApiFailure> {
    let kind = match activity {
        ControlActivity::Created => "control_created",
        ControlActivity::Revised => "control_revised",
        ControlActivity::EvidenceAttached => "control_evidence_attached",
        ControlActivity::ManualEvidenceRecorded => "control_manual_evidence_recorded",
        ControlActivity::EvidenceRequested => "control_evidence_requested",
        ControlActivity::EvidenceSubmitted => "control_evidence_submitted",
        ControlActivity::EvidenceSubmissionReviewed => "control_evidence_submission_reviewed",
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,control_id,control_revision)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(control_id)
    .bind(revision)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

async fn finish_write(
    tx: Transaction<'_, Postgres>,
    member: Member,
    control: Control,
    expected: &ControlDefinition,
    status: StatusCode,
) -> Result<(StatusCode, Json<ControlResponse>), ApiFailure> {
    if &control.definition != expected {
        return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
    }
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(ControlResponse {
            access: member,
            control,
        }),
    ))
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<Control>, ApiFailure> {
    sqlx::query_as(&format!(
        "{CONTROL_FIELDS}
         FROM program_controls c
         CROSS JOIN LATERAL (
             SELECT {ORIGINAL_DEFINITION} AS definition, 1 AS revision,
                    c.created_by_member_id AS revised_by_member_id, c.created_at AS revised_at
         ) snapshot
         WHERE c.workspace_id=$1 AND c.created_by_member_id=$2 AND c.request_id=$3"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}

pub(crate) async fn operator(
    state: &AppState,
    headers: &HeaderMap,
    write: bool,
) -> Result<(Transaction<'static, Postgres>, Member), ApiFailure> {
    state.access.require_private_mode()?;
    if write {
        state.access.require_origin(headers)?;
    }
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let sign_in_required = || api_error(StatusCode::UNAUTHORIZED, "sign_in_required");
    let member = access::member(&mut tx, &state.access, headers)
        .await?
        .ok_or_else(sign_in_required)?;
    if member.role != Role::Operator || member.workspace_id == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    if write {
        access::require_current_sign_in(&mut tx, &state.access).await?;
    }
    Ok((tx, member))
}

pub(crate) fn text(value: &str, maximum: usize) -> Result<String, ApiFailure> {
    let value = value.trim();
    if value.is_empty() || value.contains('\0') || value.chars().count() > maximum {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

pub(crate) fn positive_id(value: &str) -> Result<i64, ApiFailure> {
    value
        .parse()
        .ok()
        .filter(|id: &i64| *id > 0 && id.to_string() == value)
        .ok_or_else(invalid)
}

pub(crate) fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

pub(crate) fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

#[cfg(test)]
pub(crate) mod tests;
