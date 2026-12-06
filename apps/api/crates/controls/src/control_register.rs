use axum::{
    Extension, Json,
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
    access::{self, Member},
    api_error,
    config::DueSoonWindow,
    people::{PersonRef, person_sql},
    route_guard::{Admits, OWN_CONTROLS},
    valid_id,
};

pub const PAGE_SIZE: usize = 30;
/// Longest control title, in characters.
pub const TITLE_MAX: usize = 160;
/// Longest control objective, scope or rationale, in characters.
pub const TEXT_MAX: usize = 2000;
/// Longest optional external control code (e.g. migrated CISO Assistant `ref_id`), in characters.
pub const EXTERNAL_CODE_MAX: usize = 64;
/// Largest JSON body a control write accepts.
pub const BODY_LIMIT: usize = 32 * 1024;
/// Members who may own a control: those who may change it, as the revision route admits them. An
/// owner who no longer may leaves the control without an owner.
pub const CONTROL_OWNERS: Admits = OWN_CONTROLS;

/// SQL: `value` for the current revision of control `c` shown as `snapshot`, and `older` (null when
/// not given) for an older one.
macro_rules! current_revision_sql {
    ($value:literal) => {
        current_revision_sql!($value, "NULL")
    };
    ($value:literal, $older:literal) => {
        concat!(
            "CASE WHEN snapshot.revision = (
                 SELECT COALESCE(max(head.revision), 1) FROM program_control_revisions head
                 WHERE (head.workspace_id, head.control_id) = (c.workspace_id, c.id)
             ) THEN ",
            $value,
            " ELSE ",
            $older,
            " END"
        )
    };
}

/// The columns of a control (`c`) at a revision (`snapshot`), with whether its owner may still
/// own it.
fn control_fields() -> String {
    [
        "SELECT c.id::text AS id, c.created_by_member_id, c.created_at, c.external_code,
           snapshot.definition, snapshot.revision, snapshot.revised_by_member_id, snapshot.revised_at,
           EXISTS (
               SELECT 1 FROM workspace_members owner
               WHERE owner.workspace_id = c.workspace_id
                 AND owner.member_id = snapshot.definition->>'ownerMemberId'
                 AND ",
        &CONTROL_OWNERS.member_sql("owner"),
        "
           ) AS owner_active, ",
        concat!(
            // The review schedule belongs to the control as it stands, so only its current
            // revision carries it; an older revision keeps the next review date it recorded.
            current_revision_sql!("c.review_interval_months"),
            " AS review_interval_months, ",
            current_revision_sql!(
                "program_control_review_due_on(c.workspace_id, c.id, (snapshot.definition->>'nextReviewOn')::date)",
                "(snapshot.definition->>'nextReviewOn')::date"
            ),
            " AS review_due_on, ",
            person_sql!("c.workspace_id", "snapshot.definition->>'ownerMemberId'"),
            " AS owner, ",
            person_sql!("c.workspace_id", "snapshot.revised_by_member_id"),
            " AS revised_by, ",
            person_sql!(
                "c.workspace_id",
                "snapshot.definition->>'evidenceAssigneeMemberId'"
            ),
            " AS evidence_assignee"
        ),
    ]
    .concat()
}

pub const ORIGINAL_DEFINITION: &str = "jsonb_build_object(
    'title', c.title, 'objective', c.objective, 'scope', c.scope, 'ownerMemberId', c.owner_member_id,
    'applicability', c.applicability, 'applicabilityRationale', c.applicability_rationale,
    'nextReviewOn', c.next_review_on,
    'evidenceCadence', c.evidence_cadence, 'evidenceInterval', c.evidence_interval,
    'evidenceGraceDays', c.evidence_grace_days, 'evidenceAssigneeMemberId', c.evidence_assignee_member_id,
    'automatedRule', c.automated_rule
)";

pub const LATEST_CONTROL_REVISION: &str = "LEFT JOIN LATERAL (
             SELECT definition, revision, revised_by_member_id, revised_at
             FROM program_control_revisions r
             WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE";

/// SQL: today's calendar day in UTC on the database clock.
pub const TODAY_UTC: &str = "(statement_timestamp() AT TIME ZONE 'UTC')::date";

/// SQL: whether `owner_member_id` is a member of the workspace (`$1`) whom `admits` admits.
pub fn member_admitted(admits: Admits) -> String {
    format!(
        "EXISTS (
    SELECT 1 FROM workspace_members member
    WHERE member.workspace_id=$1 AND member.member_id=owner_member_id AND {}
)",
        admits.member_sql("member")
    )
}

/// SQL: whether `owner_member_id` is a current operator of the workspace (`$1`).
pub const OPERATOR_MEMBER: &str = "EXISTS (
    SELECT 1 FROM workspace_members member
    WHERE member.workspace_id=$1 AND member.member_id=owner_member_id AND member.role='operator'
)";

/// Seconds east of UTC of the largest offset in use, UTC+14. The calendar date there is the
/// latest one that has begun anywhere; a later date has not started for anyone yet.
pub(crate) const LATEST_UTC_OFFSET_SECONDS: i32 = 14 * 60 * 60;

/// SQL predicate: a due or review date that is before today in UTC. Every overdue list
/// uses this one definition so the same record is overdue everywhere.
pub fn date_overdue(date: &str) -> String {
    format!("{date} < {TODAY_UTC}")
}

/// SQL: the time state of dated work, for a `date` that is not null: `overdue` before today in
/// UTC, `due_soon` within the due-soon window (`window`, a nullable whole number of days; without
/// a window nothing is due soon), otherwise `upcoming`. My work groups its dated work and the
/// controls register filters reviews by this one rule.
pub fn date_state(date: &str, window: &str) -> String {
    format!(
        "CASE WHEN {overdue} THEN 'overdue'
              WHEN {window} IS NOT NULL AND {date} <= {TODAY_UTC} + {window} THEN 'due_soon'
              ELSE 'upcoming' END",
        overdue = date_overdue(date)
    )
}

/// The time state of a control's next review, as the controls register filters it.
#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Overdue,
    DueSoon,
    Upcoming,
}

impl ReviewState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Overdue => "overdue",
            Self::DueSoon => "due_soon",
            Self::Upcoming => "upcoming",
        }
    }
}

/// SQL: one row per control in the workspace (`$1`) with its current revision number and
/// definition, falling back to the original definition before the first revision.
pub fn current_control_definitions() -> String {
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

/// SQL predicate: a check receipt that is evidence (not a check that was not applicable) is pinned
/// to the given control revision.
fn check_evidence_on(workspace: &str, control: &str, revision: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM control_evidence_links check_link
            WHERE (check_link.workspace_id,check_link.control_id,check_link.control_revision)=({workspace},{control},{revision})
              AND check_link.result<>'not_applicable'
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

pub mod applicability_statements;
pub mod document_pins;
pub mod evidence_items;
pub mod evidence_links;
pub mod evidence_requests;
pub mod evidence_schedule;
pub mod framework_references;
pub mod manual_evidence;
pub mod policies;
pub mod policy_templates;
pub mod program_risks;
pub mod program_scope;
pub mod prowler;
pub mod readiness;
pub mod reviews;
pub mod revisions;
pub mod scope_links;
pub mod starter_controls;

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
        self.evidence.normalize()
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateControl {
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
    /// Optional external control code preserved from a platform migration.
    #[serde(skip_serializing_if = "Option::is_none")]
    external_code: Option<String>,
    #[serde(flatten)]
    #[sqlx(json)]
    definition: ControlDefinition,
    created_by_member_id: String,
    created_at: DateTime<Utc>,
    revision: i32,
    revised_by_member_id: String,
    revised_at: DateTime<Utc>,
    /// The member who recorded this revision.
    #[sqlx(json)]
    revised_by: PersonRef,
    /// Whether the owner may still own controls: an operator of this workspace.
    owner_active: bool,
    /// The owner by display name.
    #[sqlx(json)]
    owner: PersonRef,
    /// The evidence assignee by display name, when the control names one.
    #[sqlx(json(nullable))]
    evidence_assignee: Option<PersonRef>,
    /// Months between reviews; null when the control has none, and on an older revision.
    review_interval_months: Option<i32>,
    /// UTC day the next review is due: with a review interval, the latest review's day plus the
    /// interval; otherwise the day the latest review set, or the next review date the definition
    /// stores. Null when the latest review left the date empty: the control has no next review. An
    /// older revision shows the next review date it recorded.
    review_due_on: Option<NaiveDate>,
}

#[derive(Serialize, ToSchema)]
pub struct ControlResponse {
    access: Member,
    control: Control,
}

#[derive(Deserialize)]
pub struct ControlQuery {
    pub before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlListQuery {
    before: Option<String>,
    evidence_cadence: Option<evidence_schedule::CadenceFilter>,
    owner: Option<String>,
    review: Option<ReviewState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlPage {
    access: Member,
    controls: Vec<Control>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls", operation_id = "listControls",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("evidenceCadence" = inline(Option<evidence_schedule::CadenceFilter>), Query, description = "Only controls whose current definition has this evidence type; not_set for controls without one"),
        ("owner" = Option<String>, Query, description = "Only controls whose current definition names this owner"),
        ("review" = inline(Option<ReviewState>), Query, description = "Only controls whose next review is in this time state, by the rule My work uses")
    ),
    responses(
        (status = 200, description = "Current definitions for up to 30 controls in the active operator workspace, newest first", body = ControlPage),
        (status = 400, description = "Invalid page cursor, evidence type, owner or review state", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Controls unavailable in this scope", body = ApiError),
        (status = 500, description = "Controls could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<ControlListQuery>, QueryRejection>,
) -> Result<Json<ControlPage>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    if query.owner.as_deref().is_some_and(|owner| !valid_id(owner)) {
        return Err(invalid());
    }
    let definition = format!("COALESCE(head.definition, {ORIGINAL_DEFINITION})");
    let cadence = evidence_schedule::cadence_of(&definition);
    let next_review = reviews::review_due_on("c.workspace_id", "c.id", &definition);
    let review_state = date_state(&next_review, "$7::int");
    let control_fields = control_fields();
    let mut controls = sqlx::query_as::<_, Control>(&format!(
        "{control_fields}
         FROM (
             SELECT c.* FROM program_controls c
             LEFT JOIN LATERAL (
                 SELECT r.definition FROM program_control_revisions r
                 WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
                 ORDER BY r.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE c.workspace_id = $1 AND ($2::bigint IS NULL OR c.id < $2)
               AND ($4::text IS NULL OR {cadence} = $4)
               AND ($5::text IS NULL OR {definition}->>'ownerMemberId' = $5)
               AND ($6::text IS NULL OR ({next_review} IS NOT NULL AND {review_state} = $6))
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
    .bind(
        query
            .evidence_cadence
            .map(evidence_schedule::CadenceFilter::as_str),
    )
    .bind(query.owner.as_deref())
    .bind(query.review.map(ReviewState::as_str))
    .bind(window.map(|Extension(window)| i32::from(window.days())))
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
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateControl>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlResponse>), ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    if let Some(control) = by_request(&mut tx, &member, &input.request_id).await? {
        return finish_write(tx, member, control, &input.definition, StatusCode::OK).await;
    }

    let definition = &input.definition;
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &definition.owner_member_id,
        &CONTROL_OWNERS,
    )
    .await?;
    let created = insert_control(&mut tx, &member, definition, &input.request_id, None).await?;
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

/// Records a control at revision 1, with the review interval a starter control declares (none for
/// a control made by hand). Returns None when the member already used the request ID.
async fn insert_control(
    connection: &mut PgConnection,
    member: &Member,
    definition: &ControlDefinition,
    request_id: &str,
    review_interval_months: Option<i32>,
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
             automated_rule, review_interval_months)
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
    .bind(definition.evidence.automated_rule())
    .bind(review_interval_months)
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
    EvidenceRequestReassigned,
    /// A request's due date changed; the change by its ID.
    EvidenceRequestDueDateChanged(i64),
}

async fn record_activity(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    revision: i32,
    activity: ControlActivity,
) -> Result<(), ApiFailure> {
    record_activity_through(connection, member, (control_id, revision), activity, None).await
}

/// Records a control event under `member`, naming the API token when `member`'s token caused it.
async fn record_activity_through(
    connection: &mut PgConnection,
    member: &Member,
    (control_id, revision): (i64, i32),
    activity: ControlActivity,
    api_token_id: Option<i64>,
) -> Result<(), ApiFailure> {
    let kind = match activity {
        ControlActivity::Created => "control_created",
        ControlActivity::Revised => "control_revised",
        ControlActivity::EvidenceAttached => "control_evidence_attached",
        ControlActivity::ManualEvidenceRecorded => "control_manual_evidence_recorded",
        ControlActivity::EvidenceRequested => "control_evidence_requested",
        ControlActivity::EvidenceSubmitted => "control_evidence_submitted",
        ControlActivity::EvidenceSubmissionReviewed => "control_evidence_submission_reviewed",
        ControlActivity::EvidenceRequestReassigned => "control_evidence_request_reassigned",
        ControlActivity::EvidenceRequestDueDateChanged(_) => {
            "control_evidence_request_due_date_changed"
        }
    };
    let item = match activity {
        ControlActivity::EvidenceRequestDueDateChanged(change) => Some(change.to_string()),
        _ => None,
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,control_id,control_revision,audit_item_id,
                                    api_token_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(control_id)
    .bind(revision)
    .bind(item)
    .bind(api_token_id)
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
    let control_fields = control_fields();
    sqlx::query_as(&format!(
        "{control_fields}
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

pub fn text(value: &str, maximum: usize) -> Result<String, ApiFailure> {
    let value = value.trim();
    if value.is_empty() || value.contains('\0') || value.chars().count() > maximum {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

pub fn positive_id(value: &str) -> Result<i64, ApiFailure> {
    value
        .parse()
        .ok()
        .filter(|id: &i64| *id > 0 && id.to_string() == value)
        .ok_or_else(invalid)
}

pub fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

pub fn not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}
