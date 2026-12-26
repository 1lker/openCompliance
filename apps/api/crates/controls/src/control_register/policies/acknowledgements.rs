use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::canonical_json::hex_lower;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{
    MAX_BATCH_IDS, bind_actor, pdf,
    pictures::{self, Pictures, PolicyPicture},
    record_event, require_policy, revision_number,
    second_text::{self, PolicyLanguages, SecondText, second_text_sql},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review,
    control_register::{ControlQuery, PAGE_SIZE, invalid, not_found, positive_id},
    errors,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
};

/// Statement participants confirm before recording a policy acknowledgement.
pub const AGREEMENT_STATEMENT: &str = "I have read and understood this policy.";

pub const ASSIGNMENT_SELECT: &str = concat!(
    "SELECT assignment.id::text AS id,assignment.policy_id::text AS policy_id,
    effective.revision,draft.title,publication.published_at,assignment.recipient_member_id,",
    person_sql!("assignment.workspace_id", "assignment.recipient_member_id"),
    " AS recipient,assignment.assigned_at,
    grant_row.assignment_id IS NOT NULL AS active,ack.acknowledged_at,
    assignment.due_on,round.round_number,
    COALESCE(ack.acknowledged_revision_digest,assignment.revision_digest) AS revision_digest,
    CASE
        WHEN ack.acknowledged_at IS NOT NULL THEN 'acknowledged'
        WHEN assignment.due_on IS NOT NULL
             AND assignment.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date
        THEN 'overdue'
        ELSE 'pending'
    END AS state,
    assignment.revision AS stored_revision,
    draft.content AS effective_content,ack.acknowledged_language,",
    second_text_sql!("draft"),
    " AS second_text
    FROM policy_acknowledgement_assignments assignment
    LEFT JOIN policy_distribution_rounds round
      ON (round.workspace_id,round.id)=(assignment.workspace_id,assignment.round_id)
    LEFT JOIN policy_distribution_active_rounds active_round
      ON (active_round.workspace_id,active_round.round_id)=(assignment.workspace_id,assignment.round_id)
    LEFT JOIN policy_acknowledgement_grants grant_row
      ON (grant_row.workspace_id,grant_row.assignment_id)=(assignment.workspace_id,assignment.id)
    LEFT JOIN policy_acknowledgements ack
      ON (ack.workspace_id,ack.assignment_id)=(assignment.workspace_id,assignment.id)
    CROSS JOIN LATERAL (
        SELECT CASE
            WHEN ack.acknowledged_at IS NOT NULL
            THEN COALESCE(ack.acknowledged_revision,assignment.revision)
            WHEN active_round.active_revision IS NOT NULL
            THEN active_round.active_revision
            ELSE assignment.revision
        END AS revision
    ) effective
    JOIN program_policy_publications publication
      ON (publication.workspace_id,publication.policy_id,publication.revision)
         =(assignment.workspace_id,assignment.policy_id,effective.revision)
    JOIN program_policy_revisions draft
      ON (draft.workspace_id,draft.policy_id,draft.revision)
         =(assignment.workspace_id,assignment.policy_id,effective.revision)
    WHERE assignment.workspace_id=$1"
);
/// Participants read and acknowledge only the revision currently in force (or an open distribution
/// round following minor revisions of the policy currently in force).
pub const IN_FORCE: &str = "(
    (assignment.round_id IS NULL AND EXISTS (
        SELECT 1 FROM program_policy_revision_lifecycle lifecycle
        WHERE (lifecycle.workspace_id,lifecycle.policy_id,lifecycle.revision)
              =(assignment.workspace_id,assignment.policy_id,assignment.revision)
          AND lifecycle.state='in_force'
    ))
    OR (assignment.round_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM policy_distribution_active_rounds active_rd
        WHERE (active_rd.workspace_id,active_rd.round_id)
              =(assignment.workspace_id,assignment.round_id)
    ))
)";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssignPolicyAcknowledgement {
    workspace_id: String,
    member_id: String,
    request_id: String,
    recipient_member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcknowledgePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    revision_digest: String,
    /// The language of the text that was read: required for a policy with two texts, and refused for
    /// a policy with one.
    #[serde(default)]
    read_language: Option<String>,
}

/// One outstanding assignment and the digest of the revision text its reader was shown.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcknowledgeAllItem {
    id: String,
    revision_digest: String,
    /// The language of the text that was read, for a policy with two texts.
    #[serde(default)]
    read_language: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcknowledgeAllPolicies {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// 1 to 500 distinct assignments of the signed-in member.
    #[schema(min_items = 1, max_items = 500)]
    assignments: Vec<AcknowledgeAllItem>,
}

/// Why an assignment of an acknowledge-all request was not acknowledged: it is no longer assigned
/// to the member, the revision text changed since it was shown, or another request already
/// acknowledged it.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcknowledgementSkipReason {
    Unavailable,
    Changed,
    AlreadyAcknowledged,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedAcknowledgement {
    id: String,
    reason: AcknowledgementSkipReason,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcknowledgeAllResponse {
    access: Member,
    /// Every assignment this request acknowledged, also on an exact retry.
    acknowledged: Vec<PolicyAcknowledgementAssignment>,
    skipped: Vec<SkippedAcknowledgement>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ParticipantAcknowledgementState {
    Pending,
    Overdue,
    Acknowledged,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyAcknowledgementAssignment {
    id: String,
    policy_id: String,
    revision: i32,
    title: String,
    published_at: DateTime<Utc>,
    recipient_member_id: String,
    /// The recipient by display name.
    recipient: PersonRef,
    assigned_at: DateTime<Utc>,
    active: bool,
    #[schema(required = true)]
    acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    #[schema(required = true)]
    round_number: Option<i32>,
    revision_digest: String,
    state: ParticipantAcknowledgementState,
    /// The languages of the revision; absent when it has one text.
    #[serde(skip_serializing_if = "Option::is_none")]
    languages: Option<PolicyLanguages>,
    /// The language that was read; absent for a policy with one text and when it was not recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    acknowledged_language: Option<String>,
}

#[derive(FromRow)]
struct AssignmentRow {
    id: String,
    policy_id: String,
    revision: i32,
    stored_revision: i32,
    title: String,
    effective_content: String,
    published_at: DateTime<Utc>,
    recipient_member_id: String,
    #[sqlx(json)]
    recipient: PersonRef,
    assigned_at: DateTime<Utc>,
    active: bool,
    acknowledged_at: Option<DateTime<Utc>>,
    due_on: Option<NaiveDate>,
    round_number: Option<i32>,
    revision_digest: String,
    state: ParticipantAcknowledgementState,
    acknowledged_language: Option<String>,
    #[sqlx(json(nullable))]
    second_text: Option<SecondText>,
}

impl AssignmentRow {
    fn into_assignment(
        self,
        workspace_id: &str,
    ) -> Result<PolicyAcknowledgementAssignment, AppError> {
        let revision_digest =
            if self.acknowledged_at.is_none() && self.revision != self.stored_revision {
                let policy_id = positive_id(&self.policy_id)?;
                revision_digest(
                    workspace_id,
                    policy_id,
                    self.revision,
                    &self.title,
                    &self.effective_content,
                    self.second_text.as_ref(),
                )?
            } else {
                self.revision_digest
            };
        Ok(PolicyAcknowledgementAssignment {
            id: self.id,
            policy_id: self.policy_id,
            revision: self.revision,
            title: self.title,
            published_at: self.published_at,
            recipient_member_id: self.recipient_member_id,
            recipient: self.recipient,
            assigned_at: self.assigned_at,
            active: self.active,
            acknowledged_at: self.acknowledged_at,
            due_on: self.due_on,
            round_number: self.round_number,
            revision_digest,
            state: self.state,
            languages: self.second_text.as_ref().map(PolicyLanguages::from),
            acknowledged_language: self.acknowledged_language,
        })
    }
}

impl NamesPeople for PolicyAcknowledgementAssignment {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.recipient]
    }
}

#[derive(Serialize, ToSchema)]
pub struct PolicyAcknowledgementResponse {
    access: Member,
    assignment: PolicyAcknowledgementAssignment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAcknowledgementPage {
    access: Member,
    assignments: Vec<PolicyAcknowledgementAssignment>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(FromRow)]
struct PublishedText {
    title: String,
    content: String,
    #[sqlx(json(nullable))]
    second_text: Option<SecondText>,
    published_at: DateTime<Utc>,
    effective_from: NaiveDate,
}

#[derive(FromRow)]
struct LiveAssignment {
    policy_id: i64,
    stored_revision: i32,
    effective_revision: i32,
    stored_digest: String,
    already_acknowledged: bool,
    due_on: Option<NaiveDate>,
    round_id: Option<i64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AssignedPolicyText {
    policy_id: String,
    revision: i32,
    title: String,
    content: String,
    /// The same policy in a second language; absent for a policy with one text.
    #[serde(skip_serializing_if = "Option::is_none")]
    second_text: Option<SecondText>,
    published_at: DateTime<Utc>,
    effective_from: NaiveDate,
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    revision_digest: String,
    agreement_statement: String,
    /// The pictures the text names.
    pictures: Vec<PolicyPicture>,
}

/// How an assigned policy is downloaded.
#[derive(Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AssignedPdfQuery {
    /// Take the file with a mark in the place of each character it cannot show. Without it such a
    /// file is refused with those characters named.
    allow_missing_characters: bool,
    /// Which of a policy's two texts to download; the prevailing one when left out.
    language: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PolicyAcknowledgementDetail {
    access: Member,
    assignment: PolicyAcknowledgementAssignment,
    policy: AssignedPolicyText,
}

#[utoipa::path(
    get,path="/api/program/policies/{id}/revisions/{revision}/acknowledgements",operation_id="listPublishedPolicyAcknowledgements",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Exact published revision"),
           ("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 active and historical assignments for the published revision",body=PolicyAcknowledgementPage),
        (status=400,description="Invalid policy, revision or cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Published revision unavailable in this scope",body=ApiError),
        (status=500,description="Assignments could not be read",body=ApiError)
    )
)]
pub async fn list_for_policy(
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyAcknowledgementPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let revision = revision_number(&revision)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    published_text(&mut tx, &member, id, revision).await?;
    let rows = sqlx::query_as::<_, AssignmentRow>(sqlx::AssertSqlSafe(format!(
        "{ASSIGNMENT_SELECT} AND assignment.policy_id=$2 AND effective.revision=$3
         AND ($4::bigint IS NULL OR assignment.id<$4) ORDER BY assignment.id DESC LIMIT $5",
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let assignments = rows
        .into_iter()
        .map(|row| row.into_assignment(&member.workspace_id))
        .collect::<Result<Vec<_>, _>>()?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page(member, assignments)))
}

#[utoipa::path(
    post,path="/api/program/policies/{id}/revisions/{revision}/acknowledgements",operation_id="assignPolicyAcknowledgement",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Exact published revision")),
    request_body=AssignPolicyAcknowledgement,
    responses(
        (status=200,description="Original assignment for an identical request",body=PolicyAcknowledgementResponse),
        (status=201,description="Published revision assigned to an active participant",body=PolicyAcknowledgementResponse),
        (status=400,description="Invalid assignment",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Published revision or participant unavailable in this scope",body=ApiError),
        (status=409,description="Conflicting request or existing active assignment",body=ApiError),
        (status=500,description="Assignment could not be saved",body=ApiError)
    )
)]
pub async fn assign(
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<AssignPolicyAcknowledgement>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyAcknowledgementResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let revision = revision_number(&revision)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.recipient_member_id) {
        return Err(invalid());
    }
    let policy = published_text(&mut tx, &member, id, revision).await?;
    let (previous, eligible) =
        match assigned_by_request(&mut tx, &member, &input.request_id).await? {
            Some(saved) => (Some(saved), Ok(())),
            None => {
                let eligible = match access::require_admitted_member(
                    &mut tx,
                    &member.workspace_id,
                    &input.recipient_member_id,
                    &crate::route_guard::ANY_MEMBER,
                )
                .await
                {
                    Err(error) if !error.is_not_found() => return Err(error),
                    result => result,
                };
                require_policy(&mut tx, &member, id, true).await?;
                (
                    assigned_by_request(&mut tx, &member, &input.request_id).await?,
                    eligible,
                )
            }
        };
    let (status, assignment) = if let Some(saved) = previous {
        (StatusCode::OK, match_request(saved, &input, id, revision)?)
    } else {
        eligible?;
        let duplicate: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_acknowledgement_grants WHERE
             workspace_id=$1 AND policy_id=$2 AND revision=$3 AND recipient_member_id=$4
             AND round_id IS NULL)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(&input.recipient_member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if duplicate {
            return Err(errors::conflict(
                ErrorCode::PolicyAcknowledgementAlreadyAssigned,
            ));
        }
        let digest = revision_digest(
            &member.workspace_id,
            id,
            revision,
            &policy.title,
            &policy.content,
            policy.second_text.as_ref(),
        )?;
        let created = sqlx::query_scalar::<_, i64>(
            "INSERT INTO policy_acknowledgement_assignments
                 (workspace_id,policy_id,revision,recipient_member_id,revision_digest,assigned_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (workspace_id,assigned_by_member_id,request_id) DO NOTHING RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(&input.recipient_member_id)
        .bind(digest)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        if let Some(assignment_id) = created {
            sqlx::query(
                "INSERT INTO policy_acknowledgement_grants (workspace_id,assignment_id,policy_id,revision,recipient_member_id)
                 VALUES ($1,$2,$3,$4,$5)",
            )
            .bind(&member.workspace_id)
            .bind(assignment_id)
            .bind(id)
            .bind(revision)
            .bind(&input.recipient_member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            record_event(
                &mut tx,
                &member,
                id,
                revision,
                "policy_acknowledgement_assigned",
            )
            .await?;
            (
                StatusCode::CREATED,
                assignment(&mut tx, &member, assignment_id).await?,
            )
        } else {
            let saved = assigned_by_request(&mut tx, &member, &input.request_id)
                .await?
                .ok_or_else(not_found)?;
            (StatusCode::OK, match_request(saved, &input, id, revision)?)
        }
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyAcknowledgementResponse {
            access: member,
            assignment,
        }),
    ))
}

#[utoipa::path(
    get,path="/api/policy-acknowledgements",operation_id="listAssignedPolicyAcknowledgements",
    params(("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 live policy assignments for the signed participant",body=PolicyAcknowledgementPage),
        (status=400,description="Invalid cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Participant assignments unavailable in this scope",body=ApiError),
        (status=500,description="Assignments could not be read",body=ApiError)
    )
)]
pub async fn list_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyAcknowledgementPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let rows = sqlx::query_as::<_, AssignmentRow>(sqlx::AssertSqlSafe(format!(
        "{ASSIGNMENT_SELECT} AND grant_row.recipient_member_id=$2
         AND ($3::bigint IS NULL OR grant_row.assignment_id<$3)
         AND (round.id IS NULL OR round.closed_at IS NULL)
         AND NOT EXISTS (
             SELECT 1 FROM policy_distribution_recipients rec
             WHERE (rec.workspace_id,rec.assignment_id)=(assignment.workspace_id,assignment.id)
               AND rec.closed_state IS NOT NULL
         )
         AND {IN_FORCE}
         ORDER BY grant_row.assignment_id DESC LIMIT $4",
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let assignments = rows
        .into_iter()
        .map(|row| row.into_assignment(&member.workspace_id))
        .collect::<Result<Vec<_>, _>>()?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page(member, assignments)))
}

#[utoipa::path(
    get,path="/api/policy-acknowledgements/{id}",operation_id="getAssignedPolicyAcknowledgement",
    params(("id"=String,Path,description="Policy acknowledgement assignment ID")),
    responses(
        (status=200,description="Exact assigned published policy text",body=PolicyAcknowledgementDetail),
        (status=400,description="Invalid assignment ID",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Live assignment unavailable in this scope",body=ApiError),
        (status=500,description="Assigned revision could not be read or verified",body=ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PolicyAcknowledgementDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let grant = live_assignment(&mut tx, &member, id, false).await?;
    let mut policy = pinned_text(&mut tx, &member, &grant).await?;
    policy.pictures = assigned_pictures(&mut tx, &member, &policy).await?.sent();
    let mut assignment = assignment(&mut tx, &member, id).await?;
    people::as_seen_by(member.role, [&mut assignment]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyAcknowledgementDetail {
        access: member,
        assignment,
        policy,
    }))
}

#[utoipa::path(
    get,path="/api/policy-acknowledgements/{id}/pdf",operation_id="downloadAssignedPolicyPdf",
    params(("id"=String,Path,description="Policy acknowledgement assignment ID"),AssignedPdfQuery),
    responses(
        (status=200,description="PDF of the exact assigned published policy text",content_type="application/pdf",body=Vec<u8>),
        (status=400,description="Invalid assignment ID",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Live assignment unavailable in this scope",body=ApiError),
        (status=422,description="The PDF cannot show some characters of the text",body=pdf::MissingCharacters),
        (status=500,description="Assigned revision could not be read, verified or written as PDF",body=ApiError),
        (status=503,description="Other documents are being written (`server_busy`); try again shortly",body=ApiError)
    )
)]
pub async fn assigned_pdf(
    State(state): State<AppState>,
    Path(id): Path<String>,
    query: Result<Query<AssignedPdfQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let turn = open_compliance_core::file_turns::document(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let grant = live_assignment(&mut tx, &member, id, false).await?;
    let policy = pinned_text(&mut tx, &member, &grant).await?;
    let pictures = assigned_pictures(&mut tx, &member, &policy).await?;
    let logo = open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let mut facts = vec![
        ("Revision", policy.revision.to_string()),
        ("Published", pdf::timestamp(policy.published_at)),
        ("Effective from", pdf::date(policy.effective_from)),
    ];
    if let Some(due) = policy.due_on {
        facts.push(("Acknowledge by", pdf::date(due)));
    }
    let (title, content) = second_text::in_language(
        policy.title,
        policy.content,
        policy.second_text,
        query.language.as_deref(),
    )?;
    let file_name = format!(
        "policy-{}-revision-{}.pdf",
        policy.policy_id, policy.revision
    );
    let document = pdf::Document {
        link_addresses: true,
        footer: format!("{}, revision {}", pdf::isolated(&title), policy.revision),
        title: title.clone(),
        facts,
        content,
        pictures,
    };
    let query = pdf::PdfQuery {
        allow_missing_characters: query.allow_missing_characters,
    };
    pdf::respond(title, vec![document], &file_name, logo, &query, turn).await
}

#[utoipa::path(
    post,path="/api/policy-acknowledgements/{id}/acknowledge",operation_id="acknowledgeAssignedPolicy",
    params(("id"=String,Path,description="Policy acknowledgement assignment ID")),request_body=AcknowledgePolicy,
    responses(
        (status=200,description="Original acknowledgement for an exact retry",body=PolicyAcknowledgementResponse),
        (status=201,description="Exact assigned revision acknowledged",body=PolicyAcknowledgementResponse),
        (status=400,description="Invalid acknowledgement binding",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Live assignment unavailable in this scope",body=ApiError),
        (status=409,description="Revision digest mismatch or existing acknowledgement",body=ApiError),
        (status=500,description="Acknowledgement could not be saved",body=ApiError)
    )
)]
pub async fn acknowledge(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AcknowledgePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyAcknowledgementResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !check_review::valid_revision(&input.revision_digest) {
        return Err(invalid());
    }
    let status = acknowledge_assignment(
        &mut tx,
        &member,
        id,
        &input.request_id,
        &input.revision_digest,
        input.read_language.as_deref(),
    )
    .await?;
    let mut assignment = assignment(&mut tx, &member, id).await?;
    people::as_seen_by(member.role, [&mut assignment]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyAcknowledgementResponse {
            access: member,
            assignment,
        }),
    ))
}

#[utoipa::path(
    post,path="/api/policy-acknowledgements/acknowledge-all",operation_id="acknowledgeAllAssignedPolicies",
    request_body=AcknowledgeAllPolicies,
    responses(
        (status=200,description="Each listed assignment acknowledged with the same evidence as one at a time, or skipped with the reason",body=AcknowledgeAllResponse),
        (status=400,description="Invalid binding, assignment ID or digest, no assignments, more than 500, or an assignment listed twice",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=500,description="Acknowledgements could not be saved",body=ApiError)
    )
)]
pub async fn acknowledge_all(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AcknowledgeAllPolicies>, JsonRejection>,
) -> Result<Json<AcknowledgeAllResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.assignments.is_empty() || input.assignments.len() > MAX_BATCH_IDS {
        return Err(invalid());
    }
    let mut items = Vec::with_capacity(input.assignments.len());
    for item in &input.assignments {
        if !check_review::valid_revision(&item.revision_digest) {
            return Err(invalid());
        }
        items.push((
            positive_id(&item.id)?,
            item.revision_digest.as_str(),
            item.read_language.as_deref(),
        ));
    }
    // One order for every request, so two of them never wait on each other's rows.
    items.sort_by_key(|(id, _, _)| *id);
    if items.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(invalid());
    }
    let mut acknowledged = Vec::new();
    let mut skipped = Vec::new();
    for (id, digest, read_language) in items {
        match acknowledge_assignment(
            &mut tx,
            &member,
            id,
            &input.request_id,
            digest,
            read_language,
        )
        .await
        {
            Ok(_) => acknowledged.push(assignment(&mut tx, &member, id).await?),
            Err(error) => {
                let reason = if error.is_not_found() {
                    AcknowledgementSkipReason::Unavailable
                } else if error.code() == ErrorCode::PolicyRevisionDigestMismatch {
                    AcknowledgementSkipReason::Changed
                } else if error.code() == ErrorCode::PolicyAlreadyAcknowledged {
                    AcknowledgementSkipReason::AlreadyAcknowledged
                } else {
                    return Err(error);
                };
                skipped.push(SkippedAcknowledgement {
                    id: id.to_string(),
                    reason,
                });
            }
        }
    }
    people::as_seen_by(member.role, acknowledged.iter_mut());
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AcknowledgeAllResponse {
        access: member,
        acknowledged,
        skipped,
    }))
}

/// Records the member's acknowledgement of assignment `id` with the evidence a single
/// acknowledgement keeps: the exact revision, its digest and the request. Answers `201` for a new
/// acknowledgement and `200` when `request_id` already recorded it.
pub async fn acknowledge_assignment(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
    revision_digest: &str,
    read_language: Option<&str>,
) -> Result<StatusCode, AppError> {
    let grant = live_assignment(&mut *connection, member, id, true).await?;
    let policy = pinned_text(&mut *connection, member, &grant).await?;
    if policy.revision_digest != revision_digest {
        return Err(errors::conflict(ErrorCode::PolicyRevisionDigestMismatch));
    }
    let read_language =
        second_text::acknowledged_language(policy.second_text.as_ref(), read_language)?;
    let previous = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT request_id,acknowledged_language FROM policy_acknowledgements WHERE workspace_id=$1 AND assignment_id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some((previous, recorded_language)) = previous {
        if previous != request_id {
            return Err(errors::conflict(ErrorCode::PolicyAlreadyAcknowledged));
        }
        if recorded_language.as_deref() != read_language {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let acknowledged_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO policy_acknowledgements
                 (workspace_id,assignment_id,request_id,acknowledged_revision,acknowledged_revision_digest,acknowledged_language)
             VALUES ($1,$2,$3,$4,$5,$6) RETURNING acknowledged_at",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(request_id)
        .bind(grant.effective_revision)
        .bind(&policy.revision_digest)
        .bind(read_language)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_input)?;
        if grant.round_id.is_some() {
            let updated: Option<(i64, i64)> = sqlx::query_as(
                "UPDATE policy_distribution_recipients
                 SET acknowledged_at = $3,
                     acknowledged_revision_digest = $4,
                     acknowledged_language = $5
                 WHERE workspace_id = $1
                   AND assignment_id = $2
                   AND acknowledged_at IS NULL
                   AND closed_state IS NULL
                 RETURNING id, round_id",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(acknowledged_at)
            .bind(&policy.revision_digest)
            .bind(read_language)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            if let Some((recipient_id, round_id)) = updated {
                sqlx::query(
                    "INSERT INTO policy_distribution_events
                         (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
                     VALUES ($1, $2, $3, 'recipient_acknowledged', $4, $5, $6)",
                )
                .bind(&member.workspace_id)
                .bind(round_id)
                .bind(recipient_id)
                .bind("Acknowledged by recipient")
                .bind(&member.member_id)
                .bind(acknowledged_at)
                .execute(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?;
            }
        }
        record_event(
            &mut *connection,
            member,
            grant.policy_id,
            grant.effective_revision,
            "policy_acknowledged",
        )
        .await?;
        StatusCode::CREATED
    };
    Ok(status)
}

async fn live_assignment(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    write: bool,
) -> Result<LiveAssignment, AppError> {
    // Standardize lock ordering (`policy_distribution_recipients` before
    // `policy_acknowledgement_grants`) to avoid AB-BA deadlocks with operator exclusions,
    // leaver closure, and reassignment.
    if write {
        sqlx::query_scalar::<_, i64>(
            "SELECT r.id
             FROM policy_distribution_recipients r
             JOIN policy_acknowledgement_assignments a
               ON (a.workspace_id,a.id)=(r.workspace_id,r.assignment_id)
             WHERE r.workspace_id=$1 AND r.assignment_id=$2 AND a.recipient_member_id=$3
             FOR UPDATE OF r",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&member.member_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let lock = if write { "UPDATE" } else { "SHARE" };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT assignment.policy_id,
                assignment.revision AS stored_revision,
                CASE
                    WHEN ack.acknowledged_at IS NOT NULL
                    THEN COALESCE(ack.acknowledged_revision,assignment.revision)
                    WHEN active_round.active_revision IS NOT NULL
                    THEN active_round.active_revision
                    ELSE assignment.revision
                END AS effective_revision,
                COALESCE(ack.acknowledged_revision_digest,assignment.revision_digest) AS stored_digest,
                (ack.acknowledged_at IS NOT NULL) AS already_acknowledged,
                assignment.due_on,
                assignment.round_id
         FROM policy_acknowledgement_grants grant_row
         JOIN policy_acknowledgement_assignments assignment
           ON (assignment.workspace_id,assignment.id)=(grant_row.workspace_id,grant_row.assignment_id)
         LEFT JOIN policy_distribution_active_rounds active_round
           ON (active_round.workspace_id,active_round.round_id)=(assignment.workspace_id,assignment.round_id)
         LEFT JOIN policy_acknowledgements ack
           ON (ack.workspace_id,ack.assignment_id)=(assignment.workspace_id,assignment.id)
         WHERE grant_row.workspace_id=$1 AND grant_row.assignment_id=$2
           AND grant_row.recipient_member_id=$3
           AND (assignment.round_id IS NULL OR EXISTS (
               SELECT 1 FROM policy_distribution_rounds rd
               WHERE (rd.workspace_id,rd.id)=(assignment.workspace_id,assignment.round_id)
                 AND rd.closed_at IS NULL
           ))
           AND NOT EXISTS (
               SELECT 1 FROM policy_distribution_recipients rec
               WHERE (rec.workspace_id,rec.assignment_id)=(assignment.workspace_id,assignment.id)
                 AND rec.closed_state IS NOT NULL
           )
           AND {IN_FORCE}
         FOR {lock} OF grant_row",
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn published_text(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<PublishedText, AppError> {
    sqlx::query_as(
        concat!("SELECT draft.title,draft.content,publication.published_at,publication.effective_from,",
         second_text_sql!("draft"), " AS second_text
         FROM program_policy_publications publication
         JOIN program_policy_revisions draft USING (workspace_id,policy_id,revision)
         WHERE publication.workspace_id=$1 AND publication.policy_id=$2 AND publication.revision=$3"),
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn pinned_text(
    connection: &mut PgConnection,
    member: &Member,
    grant: &LiveAssignment,
) -> Result<AssignedPolicyText, AppError> {
    let policy = published_text(
        connection,
        member,
        grant.policy_id,
        grant.effective_revision,
    )
    .await?;
    let digest = revision_digest(
        &member.workspace_id,
        grant.policy_id,
        grant.effective_revision,
        &policy.title,
        &policy.content,
        policy.second_text.as_ref(),
    )?;
    if (grant.already_acknowledged || grant.effective_revision == grant.stored_revision)
        && digest != grant.stored_digest
    {
        return Err(AppError::internal(ErrorCode::PolicyRevisionUnavailable));
    }
    Ok(AssignedPolicyText {
        policy_id: grant.policy_id.to_string(),
        revision: grant.effective_revision,
        title: policy.title,
        content: policy.content,
        second_text: policy.second_text,
        published_at: policy.published_at,
        effective_from: policy.effective_from,
        due_on: grant.due_on,
        revision_digest: digest,
        agreement_statement: AGREEMENT_STATEMENT.to_owned(),
        pictures: Vec::new(),
    })
}

/// The pictures of a text its reader has been admitted to.
async fn assigned_pictures(
    connection: &mut PgConnection,
    member: &Member,
    policy: &AssignedPolicyText,
) -> Result<Pictures, AppError> {
    let second = policy
        .second_text
        .as_ref()
        .map(|text| text.content.as_str());
    pictures::load(
        connection,
        &member.workspace_id,
        [policy.content.as_str()].into_iter().chain(second),
    )
    .await
}

/// Deterministic SHA-256 digest of a policy revision's identity, title, and body text, and of its
/// second text, the languages and the prevailing one when it has two.
pub fn revision_digest(
    workspace: &str,
    id: i64,
    revision: i32,
    title: &str,
    content: &str,
    second: Option<&SecondText>,
) -> Result<String, AppError> {
    let (domain, bytes): (&[u8], _) = match second {
        None => (
            b"oc-policy-acknowledgement-v1\0",
            serde_json::to_vec(&(workspace, id, revision, title, content)),
        ),
        Some(second) => (
            b"oc-policy-acknowledgement-v2\0",
            serde_json::to_vec(&(
                (workspace, id, revision, title, content),
                (
                    &second.first_language,
                    &second.language,
                    &second.title,
                    &second.content,
                    &second.prevailing_language,
                ),
            )),
        ),
    };
    let bytes = bytes.map_err(|_| AppError::internal(ErrorCode::PolicyRevisionUnavailable))?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    Ok(format!("sha256:{}", hex_lower(digest.finalize())))
}

async fn assignment(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<PolicyAcknowledgementAssignment, AppError> {
    let row = sqlx::query_as::<_, AssignmentRow>(sqlx::AssertSqlSafe(format!(
        "{ASSIGNMENT_SELECT} AND assignment.id=$2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    row.into_assignment(&member.workspace_id)
}

async fn assigned_by_request(
    connection: &mut PgConnection,
    member: &Member,
    nonce: &str,
) -> Result<Option<PolicyAcknowledgementAssignment>, AppError> {
    let row = sqlx::query_as::<_, AssignmentRow>(sqlx::AssertSqlSafe(format!(
        "{ASSIGNMENT_SELECT} AND assignment.assigned_by_member_id=$2 AND assignment.request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(nonce)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    row.map(|row| row.into_assignment(&member.workspace_id))
        .transpose()
}

fn match_request(
    saved: PolicyAcknowledgementAssignment,
    input: &AssignPolicyAcknowledgement,
    id: i64,
    revision: i32,
) -> Result<PolicyAcknowledgementAssignment, AppError> {
    if saved.policy_id != id.to_string()
        || saved.revision != revision
        || saved.recipient_member_id != input.recipient_member_id
    {
        return Err(errors::conflict(ErrorCode::RequestIdReused));
    }
    Ok(saved)
}

fn page(
    access: Member,
    mut assignments: Vec<PolicyAcknowledgementAssignment>,
) -> PolicyAcknowledgementPage {
    let next_before = if assignments.len() > PAGE_SIZE {
        assignments.truncate(PAGE_SIZE);
        assignments.last().map(|row| row.id.clone())
    } else {
        None
    };
    people::as_seen_by(access.role, &mut assignments);
    PolicyAcknowledgementPage {
        access,
        assignments,
        next_before,
    }
}
