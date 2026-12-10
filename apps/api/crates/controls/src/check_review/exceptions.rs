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
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

pub mod constants;
pub mod coverage;
pub mod readiness;
pub mod retest;
pub mod undecidable;

use constants::EXCEPTION_MAX_MONTHS;

use super::{
    CheckLock, EvidenceRevision, ReviewErrorBody, authorize, authorize_member, database_error,
    database_write_error, evidence_revision, require_check, store as reviews, store_error,
    valid_revision, workspace_evidence_revision,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    connector_contract::exception_coverage,
    control_register::{PAGE_SIZE, program_risks::acceptances::RiskAcceptanceReason},
    errors::{conflict, forbidden, invalid, invalid_code, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{multiline_text, positive_id},
};

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_exception_decision", rename_all = "snake_case")]
enum ExceptionDecisionKind {
    Approved,
    Rejected,
}

#[derive(Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_exception_state", rename_all = "snake_case")]
pub(crate) enum ExceptionState {
    /// Waiting for an independent decision.
    Pending,
    Approved,
    Rejected,
    /// Approved, and past its date: it was in force until then.
    Expired,
    /// Proposed, never decided, and past its date: it was never in force.
    Lapsed,
    /// A proposal nobody decided, on a run whose evidence has changed since: a decision is
    /// refused, and a new proposal is the way forward. Never stored: a listing sets it on a
    /// pending exception (`undecidable`).
    Undecidable,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExceptionDecision {
    decision: ExceptionDecisionKind,
    reason: String,
    decided_by_member_id: String,
    decided_by: PersonRef,
    decided_at: DateTime<Utc>,
    /// The role the decider held when deciding: `operator` for an internal approver, `reviewer`
    /// for a decision an external reviewer recorded before exceptions were approved internally.
    decided_as: Role,
    /// The proposer or owner approved it without an independent approver.
    single_operator: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CompensatingControl {
    control_id: String,
    control_revision: i32,
    control_title: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompensatingControlInput {
    control_id: String,
    #[schema(minimum = 1)]
    control_revision: i32,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct VerifiedRetest {
    remediation_id: String,
    proof_run_id: String,
    proof_check_id: String,
    proof_evidence_revision_digest: String,
    observed_at: DateTime<Utc>,
    verified_at: DateTime<Utc>,
    verified_by_member_id: String,
    verified_by: PersonRef,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    linked_by: PersonRef,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckException {
    id: String,
    /// The check the exception was recorded on: this check, or for a connector check another
    /// run of the same rule and target.
    check_id: String,
    #[serde(skip)]
    evidence_revision_digest: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    proposed_by_member_id: String,
    #[sqlx(json)]
    proposed_by: PersonRef,
    proposed_at: DateTime<Utc>,
    /// Structured reason code matching risk acceptance; null for proposals recorded before reason
    /// codes were added.
    #[schema(required = true)]
    reason_code: Option<RiskAcceptanceReason>,
    reason: String,
    expires_at: DateTime<Utc>,
    state: ExceptionState,
    #[sqlx(json)]
    #[schema(required = true)]
    decision: Option<ExceptionDecision>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    compensating_control: Option<CompensatingControl>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_retest: Option<VerifiedRetest>,
    /// Risk this exception accepts, when one was named.
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_id: Option<String>,
    /// Current title of that risk.
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_title: Option<String>,
    /// Earlier exception this proposal renews; that exception and its decision stay unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    renews_exception_id: Option<String>,
}

impl CheckException {
    /// The exception as an audit handoff carries it: the people it names without whether they
    /// still belong to the workspace, which only operators see.
    pub fn for_handoff(mut self) -> Self {
        for person in self.people() {
            person.active = None;
        }
        self
    }
}

impl NamesPeople for CheckException {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.proposed_by];
        people.extend(
            self.decision
                .as_mut()
                .map(|decision| &mut decision.decided_by),
        );
        if let Some(retest) = self.verified_retest.as_mut() {
            people.extend([&mut retest.verified_by, &mut retest.linked_by]);
        }
        people
    }
}

macro_rules! exception_state_sql {
    () => {
        "CASE WHEN d.decision='rejected' THEN 'rejected'
            WHEN p.expires_at <= statement_timestamp() AND d.decision IS NULL THEN 'lapsed'
            WHEN p.expires_at <= statement_timestamp() THEN 'expired'
            WHEN d.decision='approved' THEN 'approved' ELSE 'pending' END::check_exception_state"
    };
}

pub(crate) use exception_state_sql;

pub const EXCEPTION_STATE: &str = exception_state_sql!();

macro_rules! exception_select_from {
    () => {
        concat!(
            "SELECT p.id::text AS id, p.check_id, p.evidence_revision_digest, p.owner_member_id,
       p.proposed_by_member_id,p.proposed_at,p.reason_code,p.reason,p.expires_at,
       ",
    person_sql!("p.workspace_id", "p.owner_member_id"),
    " AS owner, ",
    person_sql!("p.workspace_id", "p.proposed_by_member_id"),
    " AS proposed_by,
       p.risk_id::text AS risk_id,p.renews_exception_id::text AS renews_exception_id,
       (SELECT snapshot.title FROM program_risk_snapshots snapshot
        WHERE (snapshot.workspace_id,snapshot.risk_id)=(p.workspace_id,p.risk_id)
        ORDER BY snapshot.revision DESC LIMIT 1) AS risk_title,
       ",
    exception_state_sql!(),
    " AS state,
       CASE WHEN d.decision IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
            'decision',d.decision,'reason',d.reason,'decidedByMemberId',d.decided_by_member_id,'decidedBy',",
    person_sql!("d.workspace_id", "d.decided_by_member_id"),
    ",'decidedAt',d.decided_at,'decidedAs',d.decided_as,'singleOperator',d.single_operator
       ) END AS decision,
       CASE WHEN p.compensating_control_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
            'controlId',p.compensating_control_id::text,'controlRevision',p.compensating_control_revision,
            'controlTitle',CASE WHEN p.compensating_control_revision=1 THEN control.title ELSE revision.definition->>'title' END
       ) END AS compensating_control,
       CASE WHEN retest.exception_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
            'remediationId',retest.remediation_id::text,'proofRunId',retest.proof_run_id::text,
            'proofCheckId',retest.proof_check_id,'proofEvidenceRevisionDigest',retest.proof_evidence_revision_digest,
            'observedAt',run.recorded_at,'verifiedAt',task.verified_at,'verifiedByMemberId',task.verified_by,
            'verifiedBy',",
    person_sql!("task.workspace_id", "task.verified_by"),
    ",'linkedAt',retest.linked_at,'linkedByMemberId',retest.linked_by_member_id,
            'linkedBy',",
    person_sql!("retest.workspace_id", "retest.linked_by_member_id"),
    "
       ) END AS verified_retest
     FROM check_exception_proposals p
     LEFT JOIN check_exception_decisions d ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
     LEFT JOIN program_controls control ON (control.workspace_id,control.id)=(p.workspace_id,p.compensating_control_id)
     LEFT JOIN program_control_revisions revision
       ON (revision.workspace_id,revision.control_id,revision.revision)=(p.workspace_id,p.compensating_control_id,p.later_control_revision)
     LEFT JOIN check_exception_retests retest ON (retest.workspace_id,retest.check_id,retest.exception_id)=(p.workspace_id,p.check_id,p.id)
     LEFT JOIN github_remediations task ON (task.workspace_id,task.id)=(retest.workspace_id,retest.remediation_id)
     LEFT JOIN github_scheduled_check_runs run ON (run.workspace_id,run.id)=(retest.workspace_id,retest.proof_run_id)"
        )
    };
}

/// Exceptions of the check `$2` in the workspace `$1`.
const EXCEPTION_SELECT: &str = concat!(
    exception_select_from!(),
    " WHERE p.workspace_id=$1 AND p.check_id=$2"
);

/// SQL: whether the exception `p` belongs to the subject of the check `check`: it was recorded on
/// the check itself or, for a connector check, on any run of the same provider, rule and target
/// (`check_exception_subject`). `$1` is the workspace.
pub fn of_subject(check: &str) -> String {
    format!(
        "(p.check_id={check}
          OR check_exception_subject($1,p.check_id)=check_exception_subject($1,{check}))"
    )
}

/// Exceptions of the subject of the check `$2`.
fn subject_exception_select() -> String {
    format!(
        "{} WHERE p.workspace_id=$1 AND {}",
        exception_select_from!(),
        of_subject("$2")
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExceptionQuery {
    evidence_revision_digest: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposeException {
    workspace_id: String,
    member_id: String,
    request_id: String,
    evidence_revision_digest: String,
    owner_member_id: String,
    reason_code: RiskAcceptanceReason,
    reason: String,
    expires_at: DateTime<Utc>,
    compensating_control: Option<CompensatingControlInput>,
    /// Risk the exception accepts.
    risk_id: Option<String>,
    /// Decided or expired exception of this check that this proposal renews.
    renews_exception_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideException {
    workspace_id: String,
    member_id: String,
    request_id: String,
    evidence_revision_digest: String,
    decision: ExceptionDecisionKind,
    reason: String,
    /// Approve as the exception's proposer or owner, or as the owner of a control the check is
    /// evidence for, without an independent approver. The decision keeps this mark.
    #[serde(default)]
    single_operator: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExceptionResponse {
    access: Member,
    check_id: String,
    evidence_revision_digest: String,
    /// Whether this is the current eligible failed GitHub check revision.
    eligible: bool,
    #[schema(required = true)]
    exception: Option<CheckException>,
    /// The newest page of earlier exceptions of the check's subject, newest first: the renewal
    /// chain of `exception`, or for a check with none of its own, the exceptions of earlier runs
    /// it may renew.
    earlier: Vec<CheckException>,
    /// Pass to `GET /api/checks/{id}/exceptions/earlier` for older exceptions; null when there
    /// are none.
    #[schema(required = true)]
    earlier_next_before: Option<String>,
    /// Latest expiry a proposal made now may have: the maximum exception length from now. Set
    /// on the read, not on write responses, so a replayed write returns the same body.
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_expires_at: Option<DateTime<Utc>>,
    /// The maximum exception length in calendar months that `latestExpiresAt` comes from; set
    /// with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum_months: Option<i32>,
    /// The approved exception that covered this failed run when it arrived, if one did.
    #[schema(required = true)]
    covered_by: Option<coverage::CoveringException>,
    /// The exception, proposed on another run of the check's rule and target, that a proposal or
    /// renewal on this check waits for while an approver can still decide it. Set on the read, not
    /// on write responses, and only when that exception is listed in `earlier`.
    #[serde(skip_serializing_if = "Option::is_none")]
    proposal_waits_for: Option<String>,
}

#[utoipa::path(
    get, path = "/api/checks/{id}/exceptions", operation_id = "getCheckRevisionException",
    params(("id" = String, Path, description = "Workspace check ID"),
           ("evidenceRevisionDigest" = String, Query, description = "Exact evidence revision digest")),
    responses(
        (status = 200, description = "Eligibility and the saved exception for the selected revision", body = ExceptionResponse),
        (status = 400, description = "Invalid evidence revision", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 404, description = "Check or revision unavailable in scope", body = ReviewErrorBody),
        (status = 500, description = "Exception unavailable", body = ReviewErrorBody)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ExceptionQuery>, QueryRejection>,
) -> Result<Json<ExceptionResponse>, AppError> {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let digest = query.evidence_revision_digest;
    if !valid_revision(&digest) {
        return Err(invalid());
    }
    let exception = by_revision(&mut tx, &member, &id, &digest).await?;
    let (current, past_deciding) = if exception.is_some() {
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let verdict = require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        (verdict.is_ok(), verdict.as_ref().is_err_and(refused))
    } else {
        let revision = evidence_revision(&state, &mut tx, &member, &id).await?;
        if revision.digest != digest {
            return Err(not_found());
        }
        (eligible(&state, &member.workspace_id, &revision), false)
    };
    let newest = exception
        .as_ref()
        .map(|newest| positive_id(&newest.id))
        .transpose()?;
    let (mut earlier, earlier_next_before) =
        earlier_page(&state, &mut tx, &member, &id, newest).await?;
    // The listed earlier exceptions are settled: one whose evidence cannot be read now is still
    // pending, as it is wherever else pending exceptions are listed.
    let waits_for = match newest_of_subject(&mut tx, &member, &id).await? {
        Some(newest) if newest.check_id != id => {
            let newest = newest.id.to_string();
            earlier
                .iter()
                .any(|item| item.id == newest && matches!(item.state, ExceptionState::Pending))
                .then_some(newest)
        }
        _ => None,
    };
    let bounds = ExpiryBounds::read(&mut tx).await?;
    people::as_seen_by(member.role, &mut earlier);
    let mut out = respond(tx, member, id, digest, current, exception).await?;
    // A read says what a write could not have known: the exception's evidence has moved on.
    if let Some(pending) = out
        .exception
        .as_mut()
        .filter(|pending| matches!(pending.state, ExceptionState::Pending) && past_deciding)
    {
        pending.state = ExceptionState::Undecidable;
    }
    out.earlier = earlier;
    out.earlier_next_before = earlier_next_before;
    out.proposal_waits_for = waits_for;
    out.latest_expires_at = Some(bounds.latest);
    out.maximum_months = Some(EXCEPTION_MAX_MONTHS);
    Ok(Json(out))
}

/// Up to one page of the earlier exceptions of the check's subject older than `before`, newest
/// first, with the cursor of the next page. Operators see every exception of the subject; anyone
/// else only those of checks they review.
async fn earlier_page(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: &str,
    before: Option<i64>,
) -> Result<(Vec<CheckException>, Option<String>), AppError> {
    let reviewer =
        (!(member.is_operator() || member.has_approval())).then_some(member.member_id.as_str());
    let mut earlier = sqlx::query_as::<_, CheckException>(&format!(
        "{} AND ($3::bigint IS NULL OR p.id < $3) AND {} ORDER BY p.id DESC LIMIT $5",
        subject_exception_select(),
        coverage::reviewer_sees("$4"),
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind(reviewer)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_error)?;
    let next_before = if earlier.len() > PAGE_SIZE {
        earlier.truncate(PAGE_SIZE);
        earlier.last().map(|item| item.id.clone())
    } else {
        None
    };
    undecidable::settle(state, tx, &member.workspace_id, earlier.iter_mut()).await?;
    Ok((earlier, next_before))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarlierQuery {
    before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EarlierExceptionPage {
    access: Member,
    /// Up to 30 earlier exceptions, newest first.
    earlier: Vec<CheckException>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/checks/{id}/exceptions/earlier", operation_id = "listEarlierCheckExceptions",
    params(("id" = String, Path, description = "Workspace check ID"),
           ("before" = Option<String>, Query, description = "Use earlierNextBefore from the check's exceptions, or nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 earlier exceptions of the check's rule and target, newest first", body = EarlierExceptionPage),
        (status = 400, description = "Invalid page cursor", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 404, description = "Check unavailable in scope", body = ReviewErrorBody),
        (status = 500, description = "Earlier exceptions unavailable", body = ReviewErrorBody)
    )
)]
pub async fn earlier(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<EarlierQuery>, QueryRejection>,
) -> Result<Json<EarlierExceptionPage>, AppError> {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (mut earlier, next_before) = earlier_page(&state, &mut tx, &member, &id, before).await?;
    tx.commit().await.map_err(database_error)?;
    people::as_seen_by(member.role, &mut earlier);
    Ok(Json(EarlierExceptionPage {
        access: member,
        earlier,
        next_before,
    }))
}

/// The expiry a proposal made now may have, from one reading of the database clock: later than
/// `now` and at most the maximum exception length after it.
struct ExpiryBounds {
    now: DateTime<Utc>,
    latest: DateTime<Utc>,
}

impl ExpiryBounds {
    async fn read(connection: &mut PgConnection) -> Result<Self, AppError> {
        let (now, latest) = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>)>(
            "SELECT statement_timestamp(), statement_timestamp() + make_interval(months => $1)",
        )
        .bind(EXCEPTION_MAX_MONTHS)
        .fetch_one(connection)
        .await
        .map_err(database_error)?;
        Ok(Self { now, latest })
    }

    /// Why `expires_at` is refused, if it is.
    fn refusal(&self, expires_at: DateTime<Utc>) -> Option<ErrorCode> {
        if expires_at <= self.now {
            Some(ErrorCode::InvalidExpiry)
        } else if expires_at > self.latest {
            Some(ErrorCode::ExpiryBeyondMaximum)
        } else {
            None
        }
    }
}

#[utoipa::path(
    post, path = "/api/checks/{id}/exceptions", operation_id = "proposeCheckException",
    params(("id" = String, Path, description = "Workspace check ID")), request_body = ProposeException,
    responses(
        (status = 200, description = "Original proposal for an exact request", body = ExceptionResponse),
        (status = 201, description = "Proposal pinned to a failed GitHub check revision", body = ExceptionResponse),
        (status = 400, description = "Invalid proposal, an expiry in the past, or an expiry beyond the maximum exception length (expiry_beyond_maximum)", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 403, description = "Origin, actor or operator role refused", body = ReviewErrorBody),
        (status = 404, description = "Check, owner or selected control revision unavailable in scope", body = ReviewErrorBody),
        (status = 409, description = "Stale revision, ineligible check or conflicting proposal", body = ReviewErrorBody),
        (status = 500, description = "Exception could not be recorded", body = ReviewErrorBody)
    )
)]
pub async fn propose(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ProposeException>, JsonRejection>,
) -> Result<(StatusCode, Json<ExceptionResponse>), AppError> {
    let (mut tx, member) = authorize_member(&state, &headers).await?;
    require_check(&mut tx, &member, &id, CheckLock::None).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
        &input.evidence_revision_digest,
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let digest = input.evidence_revision_digest;
    let reason = multiline_text(&input.reason, limits::TEXT_MAX, ErrorCode::InvalidReason)?;
    let expires_at = DateTime::<Utc>::from_timestamp_micros(input.expires_at.timestamp_micros())
        .ok_or_else(|| invalid_code(ErrorCode::InvalidExpiry))?;
    let risk = input.risk_id.as_deref().map(positive_id).transpose()?;
    let renews = input
        .renews_exception_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let mut control_pin = None;
    let mut control_available = true;
    if let Some(control) = &input.compensating_control {
        if control.control_revision < 1 {
            return Err(invalid());
        }
        let control_id = positive_id(&control.control_id)?;
        control_pin = Some((control_id, control.control_revision));
        // Acquire the referenced control key before the check row, as control evidence links can take both.
        control_available =
            lock_control_revision(&mut tx, &member, control_id, control.control_revision).await?;
    }
    // One proposal of a subject waits for a decision at a time; take the subject before the check
    // row, as a decision does.
    exception_coverage::lock_subject(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(database_error)?;
    require_check(&mut tx, &member, &id, CheckLock::Write).await?;
    let previous = sqlx::query_as::<_, CheckException>(&format!(
        "{EXCEPTION_SELECT} AND p.proposed_by_member_id=$3 AND p.request_id=$4"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(saved) = previous {
        if saved.evidence_revision_digest != digest
            || saved.owner_member_id != input.owner_member_id
            || saved.reason_code != Some(input.reason_code)
            || saved.reason != reason
            || saved.expires_at != expires_at
            || saved
                .compensating_control
                .as_ref()
                .map(|control| (control.control_id.as_str(), control.control_revision))
                != input
                    .compensating_control
                    .as_ref()
                    .map(|control| (control.control_id.as_str(), control.control_revision))
            || saved.risk_id != input.risk_id
            || saved.renews_exception_id != input.renews_exception_id
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let current = current_eligible(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        let out = respond(tx, member, id, digest, current, Some(saved)).await?;
        return Ok((StatusCode::OK, Json(out)));
    }
    if !control_available {
        return Err(not_found());
    }
    let revision = require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await?;
    let renews_check = match renews {
        None if by_revision(&mut tx, &member, &id, &digest).await?.is_some() => {
            return Err(conflict(ErrorCode::ExceptionAlreadyExists));
        }
        // A proposal pending on another run of the subject is decided first.
        None => match newest_of_subject(&mut tx, &member, &id).await? {
            Some(newest)
                if awaits_decision(&state, &mut tx, &member.workspace_id, &newest).await? =>
            {
                return Err(conflict(ErrorCode::ExceptionPending));
            }
            _ => None,
        },
        Some(renewed) => Some(require_renewable(&state, &mut tx, &member, &id, renewed).await?),
    };
    if let Some(risk) = risk
        && !risk_available(&mut tx, &member, risk).await?
    {
        return Err(not_found());
    }
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    reviews::save_receipt(
        &mut tx,
        &member,
        &id,
        &digest,
        &revision.evidence,
        revision.capture_digest(),
    )
    .await
    .map_err(store_error)?;
    // The expiry is judged against the same reading of the clock the proposal is dated by.
    let bounds = ExpiryBounds::read(&mut tx).await?;
    if let Some(code) = bounds.refusal(expires_at) {
        return Err(invalid_code(code));
    }
    sqlx::query(
        "INSERT INTO check_exception_proposals (workspace_id,check_id,evidence_revision_digest,owner_member_id,
             reason_code,reason,expires_at,proposed_by_member_id,request_id,compensating_control_id,compensating_control_revision,
             risk_id,renews_exception_id,renews_check_id,proposed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)"
    ).bind(&member.workspace_id).bind(&id).bind(&digest).bind(&input.owner_member_id)
      .bind(input.reason_code.as_str()).bind(&reason).bind(expires_at).bind(&member.member_id).bind(&input.request_id)
      .bind(control_pin.map(|(control_id,_)|control_id)).bind(control_pin.map(|(_,revision)|revision))
      .bind(risk).bind(renews).bind(renews_check).bind(bounds.now)
      .execute(&mut *tx).await.map_err(database_write_error)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "check_exception_proposed",
        Some(&id),
    )
    .await
    .map_err(database_error)?;
    let saved = by_revision(&mut tx, &member, &id, &digest)
        .await?
        .ok_or_else(not_found)?;
    let out = respond(tx, member, id, digest, true, Some(saved)).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

#[utoipa::path(
    post, path = "/api/checks/{id}/exceptions/{exception_id}/decision", operation_id = "decideCheckException",
    params(("id" = String, Path, description = "Workspace check ID"), ("exception_id" = String, Path, description = "Exception ID")),
    request_body = DecideException,
    responses(
        (status = 200, description = "Recorded decision for the exact proposal, by an internal approver", body = ExceptionResponse),
        (status = 400, description = "Invalid decision, or a single-operator mark on a rejection or from an independent approver", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 403, description = "Origin or actor refused, a member without approval, or an approver who is not independent and did not mark the approval as single-operator: approver_is_proposer, approver_is_exception_owner or approver_owns_control", body = ReviewErrorBody),
        (status = 404, description = "Check or exception unavailable in scope", body = ReviewErrorBody),
        (status = 409, description = "Stale, expired, already decided or conflicting request", body = ReviewErrorBody),
        (status = 500, description = "Decision could not be recorded", body = ReviewErrorBody)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DecideException>, JsonRejection>,
) -> Result<Json<ExceptionResponse>, AppError> {
    let (mut tx, member) = authorize_member(&state, &headers).await?;
    // An approval records the runs that arrived while it was written; take the subject before the
    // check row, as a proposal does.
    exception_coverage::lock_subject(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(database_error)?;
    require_check(&mut tx, &member, &id, CheckLock::Write).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
        &input.evidence_revision_digest,
    )?;
    let number = positive_id(&exception_id)?;
    let target = sqlx::query_as::<_, CheckException>(&format!("{EXCEPTION_SELECT} AND p.id=$3"))
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(number)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    if input.single_operator && input.decision != ExceptionDecisionKind::Approved {
        return Err(invalid());
    }
    let digest = input.evidence_revision_digest;
    let reason = multiline_text(&input.reason, limits::TEXT_MAX, ErrorCode::InvalidReason)?;
    let previous = sqlx::query_as::<_, CheckException>(&format!(
        "{EXCEPTION_SELECT} AND d.decided_by_member_id=$3 AND d.request_id=$4"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(saved) = previous {
        let matches = saved.id == exception_id
            && saved.evidence_revision_digest == digest
            && saved.decision.as_ref().is_some_and(|decision| {
                decision.decision == input.decision
                    && decision.reason == reason
                    && decision.single_operator == input.single_operator
            });
        if !matches {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let current = current_eligible(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        return Ok(Json(
            respond(tx, member, id, digest, current, Some(saved)).await?,
        ));
    }
    if target.evidence_revision_digest != digest {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if target.decision.is_some() {
        return Err(conflict(ErrorCode::ExceptionAlreadyDecided));
    }
    if matches!(
        target.state,
        ExceptionState::Expired | ExceptionState::Lapsed
    ) {
        return Err(conflict(ErrorCode::ExceptionExpired));
    }
    require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await?;
    // Who may decide is asked only of a decision that can still be made: an exact retry, a
    // settled exception and evidence that has moved answer first, whatever has changed about the
    // approver since.
    match (
        not_independent(&mut tx, &member, &id, &target).await?,
        input.single_operator,
    ) {
        (Some(refusal), false) => return Err(forbidden(refusal)),
        (None, true) => return Err(invalid()),
        _ => {}
    }
    reviews::receipt(&mut tx, &member, &id, &digest)
        .await
        .map_err(store_error)?;
    if input.decision == ExceptionDecisionKind::Approved {
        access::require_workspace_role(
            &mut tx,
            &member.workspace_id,
            &target.owner_member_id,
            Role::Operator,
        )
        .await?;
    }
    let result=sqlx::query(
        "INSERT INTO check_exception_decisions (workspace_id,check_id,exception_id,decision,reason,decided_by_member_id,request_id,
             decided_as,single_operator)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9 FROM check_exception_proposals
         WHERE workspace_id=$1 AND check_id=$2 AND id=$3 AND expires_at>statement_timestamp()"
    ).bind(&member.workspace_id).bind(&id).bind(number).bind(input.decision).bind(reason)
      .bind(&member.member_id).bind(&input.request_id).bind(member.role).bind(input.single_operator)
      .execute(&mut *tx).await.map_err(database_write_error)?;
    if result.rows_affected() == 0 {
        return Err(conflict(ErrorCode::ExceptionExpired));
    }
    if input.decision == ExceptionDecisionKind::Approved {
        exception_coverage::record_after_approval(&mut tx, &member.workspace_id, &id)
            .await
            .map_err(database_error)?;
    }
    let kind = match input.decision {
        ExceptionDecisionKind::Approved => "check_exception_approved",
        ExceptionDecisionKind::Rejected => "check_exception_rejected",
    };
    // The event names the exception, so the activity log reads its proposer and the rule that
    // allowed the decision from the decision it records.
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,check_id,audit_item_id)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(&id)
    .bind(number.to_string())
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    let saved = by_revision(&mut tx, &member, &id, &digest)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(
        respond(tx, member, id, digest, true, Some(saved)).await?,
    ))
}

/// Why the member is not an independent approver of `exception`, if they are not: they proposed
/// it, they own it, they own a control the check is evidence for, or they own the compensating
/// control it relies on ([`owns_control`]). Each answer names its reason, so the approver is told
/// why they were refused.
async fn not_independent(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    exception: &CheckException,
) -> Result<Option<ErrorCode>, AppError> {
    if member.member_id == exception.proposed_by_member_id {
        return Ok(Some(ErrorCode::ApproverIsProposer));
    }
    if member.member_id == exception.owner_member_id {
        return Ok(Some(ErrorCode::ApproverIsExceptionOwner));
    }
    let compensating = exception
        .compensating_control
        .as_ref()
        .map(|control| positive_id(&control.control_id))
        .transpose()?;
    let owns_control = sqlx::query_scalar::<_, bool>(&format!(
        "SELECT {}",
        owns_control("$3", "$2", "$4::bigint")
    ))
    .bind(&member.workspace_id)
    .bind(check)
    .bind(&member.member_id)
    .bind(compensating)
    .fetch_one(connection)
    .await
    .map_err(database_error)?;
    Ok(owns_control.then_some(ErrorCode::ApproverOwnsControl))
}

/// SQL: the rule a check of workspace `$1` is a result of: its connector record's rule, or the
/// GitHub change approval rule for a pull request capture. NULL for a check of neither.
fn check_rule(check: &str) -> String {
    format!(
        "COALESCE(
             (SELECT record.rule_id FROM connector_check_records record
              WHERE (record.workspace_id,record.check_id)=($1,{check})),
             (SELECT '{github}'::text FROM github_change_captures capture
              WHERE (capture.workspace_id,capture.check_id)=($1,{check})))",
        github = crate::connector_contract::github::RULE.id,
    )
}

/// SQL: the numeric GitHub repository ID a check of workspace `$1` was recorded against, or NULL
/// when its connector record names the repository only by its slug or there is no record.
fn github_repository_id(check: &str) -> String {
    format!(
        "(SELECT record.target_id FROM connector_check_records record
          WHERE (record.workspace_id,record.check_id)=($1,{check}) AND record.target_id ~ '^[0-9]+$')"
    )
}

/// SQL predicate: the member `member` owns a current control of workspace `$1` that the check
/// `check` is evidence for, or the compensating control `compensating` (NULL for none). A control
/// has the check as evidence when a check of the same subject is pinned to it, when its automated
/// test is the check's rule, or when one of its active evidence items is provided by that rule. A
/// pinned check has the same subject when it is the check itself or another run of the same
/// connector rule and target (`connector_check_subject`, GitHub's rules included), so a GitHub
/// change check matches the other change checks of its repository by GitHub's repository ID; a
/// capture recorded without that ID is matched by its repository slug instead. An approver who
/// owns such a control is not independent of an exception to the check.
pub fn owns_control(member: &str, check: &str, compensating: &str) -> String {
    let rule = check_rule(check);
    let linked_rule = check_rule("link.check_id");
    format!(
        "EXISTS (
             SELECT 1 FROM ({controls}) current
             WHERE current.definition->>'ownerMemberId'={member}
               AND (current.id={compensating}
                    OR split_part(current.definition->>'automatedRule','@',1)={rule}
                    OR EXISTS (
                        SELECT 1 FROM control_evidence_links link
                        WHERE (link.workspace_id,link.control_id)=($1,current.id)
                          AND (link.check_id={check}
                               OR connector_check_subject($1,link.check_id)=connector_check_subject($1,{check})
                               OR ({linked_rule}='{github}' AND {rule}='{github}'
                                   AND ({linked_id} IS NULL OR {checked_id} IS NULL)
                                   AND (SELECT linked.repository FROM checks linked
                                        WHERE (linked.workspace_id,linked.id)=($1,link.check_id))
                                     =(SELECT checked.repository FROM checks checked
                                        WHERE (checked.workspace_id,checked.id)=($1,{check}))))
                    )
                    OR EXISTS (
                        SELECT 1 FROM control_evidence_items item
                        CROSS JOIN LATERAL (
                            SELECT r.definition,r.status FROM control_evidence_item_revisions r
                            WHERE (r.workspace_id,r.item_id)=(item.workspace_id,item.id)
                            ORDER BY r.revision DESC LIMIT 1
                        ) latest
                        WHERE (item.workspace_id,item.control_id)=($1,current.id)
                          AND latest.status='active'
                          AND split_part(latest.definition->>'rule','@',1)={rule}
                    ))
         )",
        controls = crate::control_register::current_control_definitions(),
        github = crate::connector_contract::github::RULE.id,
        linked_id = github_repository_id("link.check_id"),
        checked_id = github_repository_id(check),
    )
}

fn validate(
    member: &Member,
    workspace: &str,
    actor: &str,
    request_id: &str,
    digest: &str,
) -> Result<(), AppError> {
    if member.workspace_id != workspace {
        return Err(not_found());
    }
    if member.member_id != actor {
        return Err(forbidden(ErrorCode::SessionChanged));
    }
    if !valid_id(request_id) || !valid_revision(digest) {
        return Err(invalid());
    }
    Ok(())
}

/// A failed GitHub capture or a failed check recorded by any connector can carry an exception.
fn eligible(state: &AppState, workspace: &str, revision: &EvidenceRevision) -> bool {
    let source = match &revision.capture {
        Some(capture) => {
            capture.change_approval_outcome == Some(crate::github_approval::Outcome::Failed)
                && (!capture.synthetic_example
                    || (state.access.approval_example && workspace == crate::access::WORKSPACE))
        }
        None => revision
            .evidence
            .get("source")
            .and_then(|source| source.get("provider"))
            .is_some_and(serde_json::Value::is_string),
    };
    source
        && revision
            .evidence
            .get("status")
            .and_then(serde_json::Value::as_str)
            == Some("failed")
}

/// Whether `digest` is the check's current evidence revision and the check can carry an exception.
async fn current_eligible(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace: &str,
    id: &str,
    digest: &str,
) -> bool {
    require_current(state, tx, workspace, id, digest)
        .await
        .is_ok()
}

/// Refuses an action on `digest` unless it is the check's current evidence revision and the check
/// can carry an exception. A decision needs this, and so does a proposal. A proposal nobody
/// decided that it `refused` can no longer be decided (`undecidable`).
async fn require_current(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace: &str,
    id: &str,
    digest: &str,
) -> Result<EvidenceRevision, AppError> {
    let revision = workspace_evidence_revision(state, tx, workspace, id).await?;
    match refusal(state, workspace, &revision, digest) {
        Some(refused) => Err(refused),
        None => Ok(revision),
    }
}

/// Why `require_current` refuses `digest` when `revision` is the check's current evidence revision.
fn refusal(
    state: &AppState,
    workspace: &str,
    revision: &EvidenceRevision,
    digest: &str,
) -> Option<AppError> {
    if revision.digest != digest {
        return Some(conflict(ErrorCode::RevisionChanged));
    }
    if !eligible(state, workspace, revision) {
        return Some(conflict(ErrorCode::ExceptionNotEligible));
    }
    None
}

/// Whether a failure of `require_current` refuses a decision for good: the run's evidence has
/// moved, the check can no longer carry an exception, or the check is gone. A failure to read the
/// evidence is not a verdict; the proposal can be decided once the evidence is readable again.
pub(crate) fn refused(failure: &AppError) -> bool {
    failure.is_not_found()
        || (failure.status() == StatusCode::CONFLICT
            && matches!(
                failure.code(),
                ErrorCode::RevisionChanged | ErrorCode::ExceptionNotEligible
            ))
}

async fn lock_control_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<bool, AppError> {
    let available=sqlx::query_scalar::<_,bool>(
        "SELECT true FROM program_controls control
         WHERE control.workspace_id=$1 AND control.id=$2 AND ($3::integer=1 OR EXISTS (
             SELECT 1 FROM program_control_revisions revision
             WHERE (revision.workspace_id,revision.control_id,revision.revision)=(control.workspace_id,control.id,$3)
         )) FOR KEY SHARE",
    ).bind(&member.workspace_id).bind(id).bind(revision).fetch_optional(connection).await.map_err(database_error)?;
    Ok(available.is_some())
}

/// A renewal names the newest exception of the check's subject once that exception is decided,
/// expired, or pending but no longer decidable (`awaits_decision`). For a connector check the
/// subject is every run of the same provider, rule and target, so a renewal may be proposed on a
/// later run than the one the renewed exception was decided on. Returns the check of the renewed
/// exception.
async fn require_renewable(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: &str,
    renewed: i64,
) -> Result<String, AppError> {
    sqlx::query_as::<_, CheckException>(&format!("{} AND p.id=$3", subject_exception_select()))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(renewed)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    let newest = newest_of_subject(tx, member, id)
        .await?
        .ok_or_else(not_found)?;
    if newest.id != renewed {
        return Err(conflict(ErrorCode::ExceptionAlreadyRenewed));
    }
    if awaits_decision(state, tx, &member.workspace_id, &newest).await? {
        return Err(conflict(ErrorCode::ExceptionPending));
    }
    Ok(newest.check_id)
}

struct NewestException {
    check_id: String,
    id: i64,
    evidence_revision_digest: String,
    state: ExceptionState,
}

/// Whether an approver can still decide the exception: it is pending and its run is still at the
/// evidence revision it was proposed on. Once that revision moves, a decision is refused
/// (`revision_changed`), so the exception no longer holds up proposals and renewals. When the
/// run's evidence cannot be read now there is no verdict, so the exception is still waiting: the
/// failure is logged once and returned for the caller to answer with.
async fn awaits_decision(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace: &str,
    exception: &NewestException,
) -> Result<bool, AppError> {
    if !matches!(exception.state, ExceptionState::Pending) {
        return Ok(false);
    }
    match require_current(
        state,
        tx,
        workspace,
        &exception.check_id,
        &exception.evidence_revision_digest,
    )
    .await
    {
        Ok(_) => Ok(true),
        Err(failure) if refused(&failure) => Ok(false),
        Err(failure) => {
            tracing::error!(
                check = %exception.check_id,
                "Evidence of a check with a pending exception could not be read"
            );
            Err(failure)
        }
    }
}

/// The newest exception of the subject of the check `id`, whichever run it was recorded on.
async fn newest_of_subject(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<Option<NewestException>, AppError> {
    let newest = sqlx::query_as::<_, (String, i64, String, ExceptionState)>(&format!(
        "SELECT p.check_id,p.id,p.evidence_revision_digest,{EXCEPTION_STATE}
         FROM check_exception_proposals p
         LEFT JOIN check_exception_decisions d ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
         WHERE p.workspace_id=$1 AND {}
         ORDER BY p.id DESC LIMIT 1",
        of_subject("$2")
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(database_error)?;
    Ok(newest.map(
        |(check_id, id, evidence_revision_digest, state)| NewestException {
            check_id,
            id,
            evidence_revision_digest,
            state,
        },
    ))
}

async fn risk_available(
    connection: &mut PgConnection,
    member: &Member,
    risk: i64,
) -> Result<bool, AppError> {
    let found = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM program_risks WHERE workspace_id=$1 AND id=$2 FOR KEY SHARE",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .fetch_optional(connection)
    .await
    .map_err(database_error)?;
    Ok(found.is_some())
}

/// The exception recorded on the exact check revision `digest`, with its proposer and, once
/// decided, its decision, approver and single-operator mark: what an audit engagement shows and
/// its signed handoff carries for a selected check revision.
pub async fn on_revision(
    connection: &mut PgConnection,
    workspace: &str,
    check: &str,
    digest: &str,
) -> Result<Option<CheckException>, sqlx::Error> {
    sqlx::query_as(&format!(
        "{EXCEPTION_SELECT} AND p.evidence_revision_digest=$3 ORDER BY p.id DESC LIMIT 1"
    ))
    .bind(workspace)
    .bind(check)
    .bind(digest)
    .fetch_optional(connection)
    .await
}

async fn by_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    digest: &str,
) -> Result<Option<CheckException>, AppError> {
    sqlx::query_as(&format!(
        "{EXCEPTION_SELECT} AND p.evidence_revision_digest=$3 ORDER BY p.id DESC LIMIT 1"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(digest)
    .fetch_optional(connection)
    .await
    .map_err(database_error)
}

/// Completes a read or write: the response with the exception that covers the check, read in the
/// same transaction, which then commits.
async fn respond(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    access: Member,
    check_id: String,
    evidence_revision_digest: String,
    eligible: bool,
    mut exception: Option<CheckException>,
) -> Result<ExceptionResponse, AppError> {
    people::as_seen_by(access.role, &mut exception);
    let covered_by = coverage::covering(&mut tx, &access, &check_id).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(ExceptionResponse {
        access,
        check_id,
        evidence_revision_digest,
        eligible,
        exception,
        earlier: Vec::new(),
        earlier_next_before: None,
        latest_expires_at: None,
        maximum_months: None,
        covered_by,
        proposal_waits_for: None,
    })
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::{ErrorCode, ExpiryBounds};

    #[test]
    fn an_expiry_is_judged_against_one_reading_of_the_clock() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 9, 0, 0).unwrap();
        let latest = Utc.with_ymd_and_hms(2027, 12, 4, 9, 0, 0).unwrap();
        let bounds = ExpiryBounds { now, latest };
        let tick = Duration::microseconds(1);
        assert_eq!(bounds.refusal(now), Some(ErrorCode::InvalidExpiry));
        assert_eq!(bounds.refusal(now + tick), None);
        assert_eq!(bounds.refusal(latest), None);
        assert_eq!(
            bounds.refusal(latest + tick),
            Some(ErrorCode::ExpiryBeyondMaximum)
        );
    }
}
