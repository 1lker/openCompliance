//! Risk acceptance: a risk whose treatment is "accept" is accepted by an internal approver, never by
//! the external auditor. A program manager proposes the acceptance of the risk's current revision
//! with a reason code, a rationale and a review date; a member holding the approval capability who
//! neither proposed it nor owns the risk approves or rejects it. The proposer or the risk owner may
//! approve alone only with the "no independent approver" mark, which the decision keeps. An approved
//! acceptance past its review date returns to the queue.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    FIELDS, OWNER_ACCEPTED_FIELDS, ProgramRisk, ProgramRiskResponse, SCOPE_JOIN, closure,
    revisions::{current_revision, require_risk},
    settle_exceptions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::TODAY_UTC,
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    limits,
    notices::{self, Approvers, Change},
    notification_events::NotificationEventKind,
    people::{NamesPeople, PersonRef},
    route_guard::APPROVE,
    valid_id,
    validation::{positive_id, text},
};

/// SQL: the newest acceptance of the risk `risk` at or before the revision `snapshot.revision`,
/// as a JSON object, or NULL. Its state is judged now against that revision.
macro_rules! acceptance_sql {
    () => {
        concat!(
            "(SELECT jsonb_build_object(
                'id', acceptance.id::text, 'riskRevision', acceptance.risk_revision,
                'reasonCode', acceptance.reason_code, 'reason', acceptance.reason,
                'reviewOn', acceptance.review_on, 'proposedAt', acceptance.proposed_at,
                'proposedByMemberId', acceptance.proposed_by_member_id,
                'proposedBy', ",
            $crate::people::person_sql!("risk.workspace_id", "acceptance.proposed_by_member_id"),
            ",
                'state', CASE WHEN acceptance.risk_revision < snapshot.revision THEN 'superseded'
                              WHEN acceptance.withdrawn_at IS NOT NULL THEN 'withdrawn'
                              WHEN decision.decision = 'rejected' THEN 'rejected'
                              WHEN acceptance.review_on < (statement_timestamp() AT TIME ZONE 'UTC')::date
                                   AND decision.decision IS NULL THEN 'lapsed'
                              WHEN decision.decision IS NULL THEN 'pending'
                              WHEN acceptance.review_on < (statement_timestamp() AT TIME ZONE 'UTC')::date
                                   THEN 'review_due'
                              ELSE 'approved' END,
                'decision', CASE WHEN decision.decision IS NULL THEN NULL ELSE jsonb_build_object(
                    'decision', decision.decision, 'reason', decision.reason,
                    'decidedAt', decision.decided_at,
                    'decidedByMemberId', decision.decided_by_member_id,
                    'decidedBy', ",
            $crate::people::person_sql!("risk.workspace_id", "decision.decided_by_member_id"),
            ",
                    'singleOperator', decision.single_operator) END,
                'withdrawal', CASE WHEN acceptance.withdrawn_at IS NULL THEN NULL ELSE jsonb_build_object(
                    'withdrawnAt', acceptance.withdrawn_at,
                    'withdrawnByMemberId', acceptance.withdrawn_by_member_id,
                    'withdrawnBy', ",
            $crate::people::person_sql!("risk.workspace_id", "acceptance.withdrawn_by_member_id"),
            ") END)
             FROM program_risk_acceptances acceptance
             LEFT JOIN program_risk_acceptance_decisions decision
               ON (decision.workspace_id, decision.risk_id, decision.acceptance_id)
                = (acceptance.workspace_id, acceptance.risk_id, acceptance.id)
             WHERE (acceptance.workspace_id, acceptance.risk_id) = (risk.workspace_id, risk.id)
               AND acceptance.risk_revision <= snapshot.revision
             ORDER BY acceptance.id DESC LIMIT 1)"
        )
    };
}

pub(crate) use acceptance_sql;

/// SQL: the risk owner's acceptance of the risk `risk` at revision `snapshot.revision`, as a
/// JSON object, or NULL.
macro_rules! owner_acceptance_sql {
    () => {
        concat!(
            "(SELECT jsonb_build_object(
                'riskRevision', owner_acceptance.risk_revision,
                'acceptedAt', owner_acceptance.accepted_at,
                'acceptedByMemberId', owner_acceptance.accepted_by_member_id,
                'acceptedBy', ",
            $crate::people::person_sql!(
                "risk.workspace_id",
                "owner_acceptance.accepted_by_member_id"
            ),
            ")
             FROM program_risk_owner_acceptances owner_acceptance
             WHERE (owner_acceptance.workspace_id, owner_acceptance.risk_id, owner_acceptance.risk_revision)
                 = (risk.workspace_id, risk.id, snapshot.revision))"
        )
    };
}

pub(crate) use owner_acceptance_sql;

/// [`acceptance_sql`] for other crates: the acceptance of `risk` at `snapshot.revision`, or NULL.
pub const ACCEPTANCE_SQL: &str = acceptance_sql!();

/// [`owner_acceptance_sql`] for other crates: the risk owner's acceptance of `risk` at
/// `snapshot.revision`, or NULL.
pub const OWNER_ACCEPTANCE_SQL: &str = owner_acceptance_sql!();

/// Why a risk is accepted: the risk acceptance reason codes of the exception and risk acceptance
/// playbook, as written there.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[sqlx(type_name = "text")]
pub enum RiskAcceptanceReason {
    /// Residual risk within approved organizational risk appetite.
    #[sqlx(rename = "RESIDUAL_RISK_WITHIN_APPETITE")]
    ResidualRiskWithinAppetite,
    /// Mitigation cost grossly disproportionate to low impact.
    #[sqlx(rename = "PROPORTIONALITY_COST_VS_IMPACT")]
    ProportionalityCostVsImpact,
    /// Inherent third-party cloud/SaaS platform architecture limit.
    #[sqlx(rename = "SHARED_CLOUD_PLATFORM_LIMITATION")]
    SharedCloudPlatformLimitation,
    /// Residual financial impact partially transferred with documented acceptance of remainder.
    #[sqlx(rename = "INSURED_OR_CONTRACTUALLY_CAPPED")]
    InsuredOrContractuallyCapped,
}

impl RiskAcceptanceReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ResidualRiskWithinAppetite => "RESIDUAL_RISK_WITHIN_APPETITE",
            Self::ProportionalityCostVsImpact => "PROPORTIONALITY_COST_VS_IMPACT",
            Self::SharedCloudPlatformLimitation => "SHARED_CLOUD_PLATFORM_LIMITATION",
            Self::InsuredOrContractuallyCapped => "INSURED_OR_CONTRACTUALLY_CAPPED",
        }
    }
}

/// Where an acceptance stands, judged now against the risk revision of the record that lists it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskAcceptanceState {
    /// Waiting for an approver.
    Pending,
    /// Approved, and its review date is today or later.
    Approved,
    /// Approved, and its review date has passed: the risk is back in the queue.
    ReviewDue,
    Rejected,
    /// Withdrawn by the proposer before any decision was recorded.
    Withdrawn,
    /// Proposed, never decided, and past its review date: it was never in force.
    Lapsed,
    /// For an earlier revision of the risk than the record's.
    Superseded,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskAcceptanceDecisionKind {
    Approved,
    Rejected,
}

impl RiskAcceptanceDecisionKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAcceptanceDecision {
    decision: RiskAcceptanceDecisionKind,
    /// Up to 2,000 characters.
    reason: String,
    pub(super) decided_at: DateTime<Utc>,
    decided_by_member_id: String,
    pub(super) decided_by: PersonRef,
    /// The proposer or the risk owner approved it without an independent approver.
    pub(super) single_operator: bool,
}

/// Record of the proposer withdrawing a pending acceptance before any decision was made.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAcceptanceWithdrawal {
    withdrawn_at: DateTime<Utc>,
    withdrawn_by_member_id: String,
    withdrawn_by: PersonRef,
}

/// The newest acceptance of a risk: the proposal and, once decided or withdrawn, that outcome.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAcceptance {
    id: String,
    /// The risk revision it accepts.
    risk_revision: i32,
    reason_code: RiskAcceptanceReason,
    /// Up to 2,000 characters.
    pub(super) reason: String,
    /// UTC date on which the acceptance is reviewed; past it, the risk returns to the queue.
    pub(super) review_on: NaiveDate,
    proposed_at: DateTime<Utc>,
    proposed_by_member_id: String,
    proposed_by: PersonRef,
    pub(super) state: RiskAcceptanceState,
    #[schema(required = true)]
    pub(super) decision: Option<RiskAcceptanceDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    withdrawal: Option<RiskAcceptanceWithdrawal>,
}

impl NamesPeople for RiskAcceptance {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.proposed_by];
        if let Some(decision) = &mut self.decision {
            people.push(&mut decision.decided_by);
        }
        if let Some(withdrawal) = &mut self.withdrawal {
            people.push(&mut withdrawal.withdrawn_by);
        }
        people
    }
}

/// The risk owner's acceptance of a risk revision's residual risk (ISO/IEC 27001:2022 6.1.3 f).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskOwnerAcceptance {
    /// The risk revision the risk owner accepted.
    risk_revision: i32,
    accepted_at: DateTime<Utc>,
    accepted_by_member_id: String,
    accepted_by: PersonRef,
}

impl NamesPeople for RiskOwnerAcceptance {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.accepted_by]
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptResidualRisk {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The risk's current revision; its treatment must be "accept" and the caller must own it.
    expected_revision: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposeRiskAcceptance {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The risk's current revision; its treatment must be "accept".
    expected_revision: i32,
    reason_code: RiskAcceptanceReason,
    /// Up to 2,000 characters after trimming.
    reason: String,
    /// UTC date after today on which the acceptance is reviewed.
    review_on: NaiveDate,
    /// Also record the risk owner's residual-risk sign-off for this revision in the same
    /// transaction. Requires the caller to own the risk and have no owner sign-off on it yet.
    #[serde(default)]
    include_owner_sign_off: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideRiskAcceptance {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    decision: RiskAcceptanceDecisionKind,
    /// Up to 2,000 characters after trimming.
    reason: String,
    /// Approve as the acceptance's proposer or the risk's owner, without an independent approver.
    /// The decision keeps this mark.
    #[serde(default)]
    single_operator: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawRiskAcceptance {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
}

/// The stored proposal a request names, with what the routes compare.
#[derive(FromRow)]
struct Proposal {
    id: i64,
    risk_id: i64,
    risk_revision: i32,
    reason_code: String,
    reason: String,
    review_on: NaiveDate,
    proposed_by_member_id: String,
    decision: Option<String>,
    withdrawn_at: Option<DateTime<Utc>>,
}

fn acceptance_link(risk: &ProgramRisk) -> String {
    format!("/risk-register?risk={}&tab=acceptance", risk.id)
}

fn acceptance_change<'a>(member: &'a Member, risk: &'a ProgramRisk, link: &'a str) -> Change<'a> {
    Change {
        workspace: &member.workspace_id,
        actor: Some(&member.member_id),
        kind: "risk",
        id: &risk.id,
        title: &risk.title,
        link,
    }
}

fn binding(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

/// The risk's current snapshot, as the register lists it.
async fn current_risk(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: i64,
) -> Result<ProgramRisk, AppError> {
    let mut risk = sqlx::query_as::<_, ProgramRisk>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         {SCOPE_JOIN} WHERE risk.workspace_id=$1 AND risk.id=$2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    settle_exceptions(
        state,
        tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    Ok(risk)
}

/// The risk's snapshot at `revision` as of the owner acceptance recorded at `accepted_at`,
/// keeping replays scoped to the revision the caller owned and never disclosing newer revisions
/// or check exceptions linked afterward.
async fn owner_accepted_risk(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: i64,
    revision: i32,
    accepted_at: DateTime<Utc>,
) -> Result<ProgramRisk, AppError> {
    let mut risk = sqlx::query_as::<_, ProgramRisk>(sqlx::AssertSqlSafe(format!(
        "SELECT {OWNER_ACCEPTED_FIELDS} FROM program_risks risk
         JOIN program_risk_snapshots snapshot
           ON (snapshot.workspace_id, snapshot.risk_id, snapshot.revision)
            = (risk.workspace_id, risk.id, $3)
         {SCOPE_JOIN} WHERE risk.workspace_id=$1 AND risk.id=$2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(accepted_at)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    settle_exceptions(
        state,
        tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    Ok(risk)
}

async fn proposal(
    connection: &mut PgConnection,
    member: &Member,
    risk: i64,
    acceptance: i64,
) -> Result<Option<Proposal>, AppError> {
    sqlx::query_as::<_, Proposal>(
        "SELECT acceptance.id, acceptance.risk_id, acceptance.risk_revision, acceptance.reason_code, acceptance.reason,
                acceptance.review_on, acceptance.proposed_by_member_id, decision.decision, acceptance.withdrawn_at
         FROM program_risk_acceptances acceptance
         LEFT JOIN program_risk_acceptance_decisions decision
           ON (decision.workspace_id, decision.risk_id, decision.acceptance_id)
            = (acceptance.workspace_id, acceptance.risk_id, acceptance.id)
         WHERE acceptance.workspace_id=$1 AND acceptance.risk_id=$2 AND acceptance.id=$3",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .bind(acceptance)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    risk: i64,
    acceptance: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,risk_id,risk_acceptance_id)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(risk)
    .bind(acceptance)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/acceptances", operation_id = "proposeRiskAcceptance",
    params(("id" = String, Path, description = "Risk ID")), request_body = ProposeRiskAcceptance,
    responses(
        (status = 200, description = "The original proposal for an identical request by this member", body = ProgramRiskResponse),
        (status = 201, description = "Acceptance of the risk's current revision proposed; an approver decides it", body = ProgramRiskResponse),
        (status = 400, description = "Invalid fields, reason (invalid_reason) or review date (invalid_review_date: not an ISO 4-digit year after today in UTC)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, a member who does not manage the program, or (when includeOwnerSignOff is set) a caller who is not the risk owner (not_risk_owner)", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 409, description = "revision_changed, treatment_not_accept, already_accepted, acceptance_pending, acceptance_in_force or request_id_reused", body = ApiError),
        (status = 500, description = "The proposal could not be recorded", body = ApiError)
    )
)]
pub async fn propose(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ProposeRiskAcceptance>, JsonRejection>,
) -> Result<(StatusCode, Json<ProgramRiskResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let reason = text(&input.reason, limits::TEXT_MAX)
        .map_err(|_| invalid_code(ErrorCode::InvalidReason))?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    require_risk(&mut tx, &member, id, true).await?;
    let replay = sqlx::query_as::<_, Proposal>(
        "SELECT acceptance.id, acceptance.risk_id, acceptance.risk_revision, acceptance.reason_code, acceptance.reason,
                acceptance.review_on, acceptance.proposed_by_member_id, decision.decision, acceptance.withdrawn_at
         FROM program_risk_acceptances acceptance
         LEFT JOIN program_risk_acceptance_decisions decision
           ON (decision.workspace_id, decision.risk_id, decision.acceptance_id)
            = (acceptance.workspace_id, acceptance.risk_id, acceptance.id)
         WHERE acceptance.workspace_id=$1 AND acceptance.proposed_by_member_id=$2
           AND acceptance.request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let owner_replay = sqlx::query_as::<_, (i64, i32)>(
        "SELECT risk_id, risk_revision FROM program_risk_owner_acceptances
         WHERE workspace_id=$1 AND accepted_by_member_id=$2 AND request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved) = replay {
        let owner_matches = if input.include_owner_sign_off {
            owner_replay == Some((id, input.expected_revision))
        } else {
            owner_replay != Some((id, input.expected_revision))
        };
        if saved.risk_id != id
            || saved.risk_revision != input.expected_revision
            || saved.reason_code != input.reason_code.as_str()
            || saved.reason != reason
            || saved.review_on != input.review_on
            || !owner_matches
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        if input.include_owner_sign_off && owner_replay.is_some() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        closure::require_open_risk(&mut tx, &member, id).await?;
        let (current, owner, strategy) =
            sqlx::query_as::<_, (i32, String, Option<super::RiskTreatmentStrategy>)>(
                "SELECT revision, owner_member_id, treatment_strategy FROM program_risk_snapshots
             WHERE workspace_id=$1 AND risk_id=$2 ORDER BY revision DESC LIMIT 1",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        if input.include_owner_sign_off && owner != member.member_id {
            return Err(forbidden(ErrorCode::NotRiskOwner));
        }
        if current != input.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let today =
            sqlx::query_scalar::<_, NaiveDate>(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
        if !(1..=9999).contains(&input.review_on.year()) || input.review_on <= today {
            return Err(invalid_code(ErrorCode::InvalidReviewDate));
        }
        if strategy != Some(super::RiskTreatmentStrategy::Accept) {
            return Err(conflict(ErrorCode::TreatmentNotAccept));
        }
        if input.include_owner_sign_off {
            let already = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM program_risk_owner_acceptances
                 WHERE workspace_id=$1 AND risk_id=$2 AND risk_revision=$3)",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(current)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if already {
                return Err(conflict(ErrorCode::AlreadyAccepted));
            }
        }
        let open = sqlx::query_scalar::<_, Option<String>>(sqlx::AssertSqlSafe(format!(
            "SELECT CASE WHEN acceptance.withdrawn_at IS NULL AND decision.decision IS NULL AND NOT {overdue} THEN 'acceptance_pending'
                         WHEN decision.decision='approved' AND NOT {overdue} THEN 'acceptance_in_force'
                    END
             FROM program_risk_acceptances acceptance
             LEFT JOIN program_risk_acceptance_decisions decision
               ON (decision.workspace_id, decision.risk_id, decision.acceptance_id)
                = (acceptance.workspace_id, acceptance.risk_id, acceptance.id)
             WHERE acceptance.workspace_id=$1 AND acceptance.risk_id=$2 AND acceptance.risk_revision=$3
             ORDER BY acceptance.id DESC LIMIT 1",
            overdue = crate::control_register::date_overdue("acceptance.review_on"),
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(current)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .flatten();
        if let Some(code) = open {
            return Err(conflict(match code.as_str() {
                "acceptance_pending" => ErrorCode::AcceptancePending,
                _ => ErrorCode::AcceptanceInForce,
            }));
        }
        if input.include_owner_sign_off {
            let owner_inserted = sqlx::query_scalar::<_, i32>(
                "INSERT INTO program_risk_owner_acceptances
                     (workspace_id,risk_id,risk_revision,accepted_by_member_id,request_id)
                 VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (workspace_id, accepted_by_member_id, request_id) DO NOTHING
                 RETURNING risk_revision",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(current)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            if owner_inserted.is_none() {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
        }
        let acceptance = sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_risk_acceptances
                 (workspace_id,risk_id,risk_revision,reason_code,reason,review_on,proposed_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT (workspace_id, proposed_by_member_id, request_id) DO NOTHING RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(current)
        .bind(input.reason_code.as_str())
        .bind(&reason)
        .bind(input.review_on)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        record_event(&mut tx, &member, "risk_acceptance_proposed", id, acceptance).await?;
        StatusCode::CREATED
    };
    let risk = current_risk(&state, &mut tx, &member, id).await?;
    if let Some(acceptance) = risk
        .acceptance
        .as_ref()
        .filter(|_| status == StatusCode::CREATED)
    {
        notices::approval_asked(
            &mut tx,
            acceptance_change(&member, &risk, &acceptance_link(&risk)),
            NotificationEventKind::ApprovalRequested,
            &acceptance.id,
            Approvers::All(APPROVE),
            &[&member.member_id, &risk.owner_member_id],
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProgramRiskResponse {
            access: member,
            risk,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/acceptances/{acceptance_id}/decision", operation_id = "decideRiskAcceptance",
    params(("id" = String, Path, description = "Risk ID"), ("acceptance_id" = String, Path, description = "Acceptance ID")),
    request_body = DecideRiskAcceptance,
    responses(
        (status = 200, description = "Recorded decision on the acceptance, by an internal approver", body = ProgramRiskResponse),
        (status = 400, description = "Invalid decision, reason (invalid_reason), or a single-operator mark on a rejection or from an independent approver", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, a member without approval (the external auditor included), or an approver who is not independent and did not mark the approval as single-operator: approver_is_proposer or approver_is_risk_owner", body = ApiError),
        (status = 404, description = "Risk or acceptance unavailable in this scope", body = ApiError),
        (status = 409, description = "acceptance_already_decided, acceptance_withdrawn, acceptance_lapsed (its review date has passed), revision_changed (the risk was reassessed after the proposal) or request_id_reused", body = ApiError),
        (status = 500, description = "The decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    Path((id, acceptance_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DecideRiskAcceptance>, JsonRejection>,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let acceptance_id = positive_id(&acceptance_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.single_operator && input.decision != RiskAcceptanceDecisionKind::Approved {
        return Err(invalid());
    }
    let reason = text(&input.reason, limits::TEXT_MAX)
        .map_err(|_| invalid_code(ErrorCode::InvalidReason))?;
    require_risk(&mut tx, &member, id, true).await?;
    let target = proposal(&mut tx, &member, id, acceptance_id)
        .await?
        .ok_or_else(not_found)?;
    let replay = sqlx::query_as::<_, (i64, i64, String, String, bool)>(
        "SELECT risk_id, acceptance_id, decision, reason, single_operator
         FROM program_risk_acceptance_decisions
         WHERE workspace_id=$1 AND decided_by_member_id=$2 AND request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((risk, acceptance, decision, saved_reason, single_operator)) = replay {
        if risk != id
            || acceptance != target.id
            || decision != input.decision.as_str()
            || saved_reason != reason
            || single_operator != input.single_operator
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let risk = current_risk(&state, &mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(ProgramRiskResponse {
            access: member,
            risk,
        }));
    }
    closure::require_open_risk(&mut tx, &member, id).await?;
    if target.decision.is_some() {
        return Err(conflict(ErrorCode::AcceptanceAlreadyDecided));
    }
    if target.withdrawn_at.is_some() {
        return Err(conflict(ErrorCode::AcceptanceWithdrawn));
    }
    if current_revision(&mut tx, &member, id).await? != target.risk_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let today =
        sqlx::query_scalar::<_, NaiveDate>(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if target.review_on < today {
        return Err(conflict(ErrorCode::AcceptanceLapsed));
    }
    // Who may decide is asked only of a decision that can still be made: an exact retry, a decided
    // acceptance, a reassessed risk and a lapsed proposal answer first.
    match (
        not_independent(&mut tx, &member, id, &target).await?,
        input.single_operator,
    ) {
        (Some(refusal), false) => return Err(forbidden(refusal)),
        (None, true) => return Err(invalid()),
        _ => {}
    }
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_risk_acceptance_decisions
             (workspace_id,risk_id,acceptance_id,decision,reason,decided_by_member_id,single_operator,request_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (workspace_id, decided_by_member_id, request_id) DO NOTHING RETURNING acceptance_id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(target.id)
    .bind(input.decision.as_str())
    .bind(&reason)
    .bind(&member.member_id)
    .bind(input.single_operator)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if inserted.is_none() {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    let kind = match input.decision {
        RiskAcceptanceDecisionKind::Approved => "risk_acceptance_approved",
        RiskAcceptanceDecisionKind::Rejected => "risk_acceptance_rejected",
    };
    record_event(&mut tx, &member, kind, id, target.id).await?;
    let risk = current_risk(&state, &mut tx, &member, id).await?;
    notices::decided(
        &mut tx,
        acceptance_change(&member, &risk, &acceptance_link(&risk)),
        &target.id.to_string(),
        &target.proposed_by_member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramRiskResponse {
        access: member,
        risk,
    }))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/acceptances/{acceptance_id}/withdraw",
    operation_id = "withdrawRiskAcceptance",
    params(("id" = String, Path, description = "Risk ID"), ("acceptance_id" = String, Path, description = "Acceptance ID")),
    request_body = WithdrawRiskAcceptance,
    responses(
        (status = 200, description = "Pending acceptance proposal withdrawn by its proposer, keeping who withdrew it and when", body = ProgramRiskResponse),
        (status = 400, description = "Invalid risk, acceptance or request identifier", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, a member who does not manage the program, or a member other than the proposer (not_acceptance_proposer)", body = ApiError),
        (status = 404, description = "Risk or acceptance unavailable in this scope", body = ApiError),
        (status = 409, description = "acceptance_withdrawn, acceptance_already_decided, acceptance_lapsed, revision_changed or request_id_reused", body = ApiError),
        (status = 500, description = "The withdrawal could not be recorded", body = ApiError)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path((id, acceptance_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawRiskAcceptance>, JsonRejection>,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let acceptance_id = positive_id(&acceptance_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    require_risk(&mut tx, &member, id, true).await?;
    let target = proposal(&mut tx, &member, id, acceptance_id)
        .await?
        .ok_or_else(not_found)?;
    let replay = sqlx::query_as::<_, (i64, i64)>(
        "SELECT risk_id, id FROM program_risk_acceptances
         WHERE workspace_id=$1 AND withdrawn_by_member_id=$2 AND withdraw_request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((saved_risk, saved_acceptance)) = replay {
        if saved_risk != id || saved_acceptance != target.id {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let risk = current_risk(&state, &mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(ProgramRiskResponse {
            access: member,
            risk,
        }));
    }
    closure::require_open_risk(&mut tx, &member, id).await?;
    if target.proposed_by_member_id != member.member_id {
        return Err(forbidden(ErrorCode::NotAcceptanceProposer));
    }
    if target.withdrawn_at.is_some() {
        return Err(conflict(ErrorCode::AcceptanceWithdrawn));
    }
    if target.decision.is_some() {
        return Err(conflict(ErrorCode::AcceptanceAlreadyDecided));
    }
    if current_revision(&mut tx, &member, id).await? != target.risk_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let today =
        sqlx::query_scalar::<_, NaiveDate>(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if target.review_on < today {
        return Err(conflict(ErrorCode::AcceptanceLapsed));
    }
    let updated = sqlx::query(
        "UPDATE program_risk_acceptances
         SET withdrawn_at = statement_timestamp(),
             withdrawn_by_member_id = $4,
             withdraw_request_id = $5
         WHERE workspace_id = $1 AND risk_id = $2 AND id = $3 AND withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(target.id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|db| db.is_unique_violation())
        {
            conflict(ErrorCode::RequestIdReused)
        } else {
            errors::database_input(error)
        }
    })?
    .rows_affected();
    if updated != 1 {
        return Err(conflict(ErrorCode::AcceptanceWithdrawn));
    }
    record_event(&mut tx, &member, "risk_acceptance_withdrawn", id, target.id).await?;
    let risk = current_risk(&state, &mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramRiskResponse {
        access: member,
        risk,
    }))
}

/// Why the member is not an independent approver of the acceptance, if they are not: they proposed
/// it, or they own the risk's current revision.
async fn not_independent(
    connection: &mut PgConnection,
    member: &Member,
    risk: i64,
    proposal: &Proposal,
) -> Result<Option<ErrorCode>, AppError> {
    if member.member_id == proposal.proposed_by_member_id {
        return Ok(Some(ErrorCode::ApproverIsProposer));
    }
    let owner = sqlx::query_scalar::<_, String>(
        "SELECT owner_member_id FROM program_risk_snapshots
         WHERE workspace_id=$1 AND risk_id=$2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((owner == member.member_id).then_some(ErrorCode::ApproverIsRiskOwner))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/owner-acceptance",
    operation_id = "acceptResidualRiskAsOwner",
    params(("id" = String, Path, description = "Risk ID")),
    request_body = AcceptResidualRisk,
    responses(
        (status = 200, description = "The original owner acceptance for an identical request by this member", body = ProgramRiskResponse),
        (status = 201, description = "Residual risk accepted by the risk owner for the current revision", body = ProgramRiskResponse),
        (status = 400, description = "Invalid risk ID, revision or request identifier", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, external role refused, or the caller is not the risk owner (not_risk_owner)", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 409, description = "revision_changed, treatment_not_accept, already_accepted or request_id_reused", body = ApiError),
        (status = 500, description = "The owner acceptance could not be recorded", body = ApiError)
    )
)]
pub async fn accept_by_owner(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AcceptResidualRisk>, JsonRejection>,
) -> Result<(StatusCode, Json<ProgramRiskResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    require_risk(&mut tx, &member, id, true).await?;
    let replay = sqlx::query_as::<_, (i64, i32, DateTime<Utc>)>(
        "SELECT risk_id, risk_revision, accepted_at FROM program_risk_owner_acceptances
         WHERE workspace_id=$1 AND accepted_by_member_id=$2 AND request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (status, saved_revision, accepted_at) =
        if let Some((saved_risk, saved_revision, accepted_at)) = replay {
            if saved_risk != id || saved_revision != input.expected_revision {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            (StatusCode::OK, saved_revision, accepted_at)
        } else {
            closure::require_open_risk(&mut tx, &member, id).await?;
            let (current, owner, strategy) = sqlx::query_as::<
                _,
                (i32, String, Option<super::RiskTreatmentStrategy>),
            >(
                "SELECT revision, owner_member_id, treatment_strategy FROM program_risk_snapshots
                     WHERE workspace_id=$1 AND risk_id=$2 ORDER BY revision DESC LIMIT 1",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if owner != member.member_id {
                return Err(forbidden(ErrorCode::NotRiskOwner));
            }
            if current != input.expected_revision {
                return Err(conflict(ErrorCode::RevisionChanged));
            }
            if strategy != Some(super::RiskTreatmentStrategy::Accept) {
                return Err(conflict(ErrorCode::TreatmentNotAccept));
            }
            let already = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM program_risk_owner_acceptances
                 WHERE workspace_id=$1 AND risk_id=$2 AND risk_revision=$3)",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(current)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if already {
                return Err(conflict(ErrorCode::AlreadyAccepted));
            }
            let inserted = sqlx::query_as::<_, (i32, DateTime<Utc>)>(
                "INSERT INTO program_risk_owner_acceptances
                     (workspace_id,risk_id,risk_revision,accepted_by_member_id,request_id)
                 VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (workspace_id, accepted_by_member_id, request_id) DO NOTHING
                 RETURNING risk_revision, accepted_at",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(current)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            let Some((saved_revision, accepted_at)) = inserted else {
                return Err(conflict(ErrorCode::RequestIdReused));
            };
            (StatusCode::CREATED, saved_revision, accepted_at)
        };
    let risk =
        owner_accepted_risk(&state, &mut tx, &member, id, saved_revision, accepted_at).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ProgramRiskResponse {
            access: member,
            risk,
        }),
    ))
}
