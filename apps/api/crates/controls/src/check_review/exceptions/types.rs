use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{constants::EXCEPTION_MAX_MONTHS, coverage};
use crate::connector_contract::FailingResource;
use crate::{
    AppError, ErrorCode,
    access::{Member, Role},
    check_review::database_error,
    control_register::program_risks::acceptances::RiskAcceptanceReason,
    people::{NamesPeople, PersonRef, person_sql},
};

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_exception_decision", rename_all = "snake_case")]
pub(super) enum ExceptionDecisionKind {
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
    /// Proposed, never decided, and withdrawn by its proposer before a decision was recorded.
    Withdrawn,
    /// A proposal nobody decided, on a run whose evidence has changed since: a decision is
    /// refused, and a new proposal is the way forward. Never stored: a listing sets it on a
    /// pending exception (`undecidable`).
    Undecidable,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExceptionWithdrawal {
    pub(super) withdrawn_by_member_id: String,
    pub(super) withdrawn_by: PersonRef,
    pub(super) withdrawn_at: DateTime<Utc>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExceptionDecision {
    pub(super) decision: ExceptionDecisionKind,
    pub(super) reason: String,
    pub(super) decided_by_member_id: String,
    pub(super) decided_by: PersonRef,
    pub(super) decided_at: DateTime<Utc>,
    /// The role the decider held when deciding: `operator` for an internal approver, `reviewer`
    /// for a decision an external reviewer recorded before exceptions were approved internally.
    pub(super) decided_as: Role,
    /// The proposer or owner approved it without an independent approver.
    pub(super) single_operator: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct CompensatingControl {
    pub(super) control_id: String,
    pub(super) control_revision: i32,
    pub(super) control_title: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CompensatingControlInput {
    pub(super) control_id: String,
    #[schema(minimum = 1)]
    pub(super) control_revision: i32,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct VerifiedRetest {
    pub(super) remediation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) proof_run_id: Option<String>,
    pub(super) proof_check_id: String,
    pub(super) proof_evidence_revision_digest: String,
    pub(super) observed_at: DateTime<Utc>,
    pub(super) verified_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) verified_by_member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) verified_by: Option<PersonRef>,
    pub(super) linked_at: DateTime<Utc>,
    pub(super) linked_by_member_id: String,
    pub(super) linked_by: PersonRef,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckException {
    pub(super) id: String,
    /// The check the exception was recorded on: this check, or for a connector check another
    /// run of the same rule and target.
    pub(super) check_id: String,
    #[serde(skip)]
    pub(super) evidence_revision_digest: String,
    pub(super) owner_member_id: String,
    #[sqlx(json)]
    pub(super) owner: PersonRef,
    pub(super) proposed_by_member_id: String,
    #[sqlx(json)]
    pub(super) proposed_by: PersonRef,
    pub(super) proposed_at: DateTime<Utc>,
    /// Structured reason code matching risk acceptance; null for proposals recorded before reason
    /// codes were added.
    #[schema(required = true)]
    pub(super) reason_code: Option<RiskAcceptanceReason>,
    pub(super) reason: String,
    pub(super) expires_at: DateTime<Utc>,
    pub(super) state: ExceptionState,
    #[sqlx(json)]
    #[schema(required = true)]
    pub(super) decision: Option<ExceptionDecision>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) withdrawal: Option<ExceptionWithdrawal>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) compensating_control: Option<CompensatingControl>,
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) verified_retest: Option<VerifiedRetest>,
    /// Risk this exception accepts, when one was named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) risk_id: Option<String>,
    /// Current title of that risk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) risk_title: Option<String>,
    /// Earlier exception this proposal renews; that exception and its decision stay unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) renews_exception_id: Option<String>,
    /// The resources this exception accepts, named as the run it was proposed on named them;
    /// absent when it accepts the whole rule and target. Any other resource that fails still
    /// fails the check.
    #[sqlx(json)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) accepted_resources: Option<Vec<FailingResource>>,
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

    /// The exception beside a redacted copy of its check: the accepted resources numbered,
    /// because a name, and an ID made from one, can repeat what the copy masks.
    pub fn without_resource_names(mut self) -> Self {
        for (resource, number) in self.accepted_resources.iter_mut().flatten().zip(1..) {
            *resource =
                FailingResource::new(format!("resource-{number}"), format!("Resource {number}"));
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
        people.extend(
            self.withdrawal
                .as_mut()
                .map(|withdrawal| &mut withdrawal.withdrawn_by),
        );
        if let Some(retest) = self.verified_retest.as_mut() {
            if let Some(verified_by) = retest.verified_by.as_mut() {
                people.push(verified_by);
            }
            people.push(&mut retest.linked_by);
        }
        people
    }
}

macro_rules! exception_state_sql {
    () => {
        "CASE WHEN p.withdrawn_at IS NOT NULL THEN 'withdrawn'
            WHEN d.decision='rejected' THEN 'rejected'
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
       CASE WHEN p.withdrawn_at IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
            'withdrawnByMemberId',p.withdrawn_by_member_id,'withdrawnBy',",
    person_sql!("p.workspace_id", "p.withdrawn_by_member_id"),
    ",'withdrawnAt',p.withdrawn_at
       ) END AS withdrawal,
       CASE WHEN p.compensating_control_id IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
            'controlId',p.compensating_control_id::text,'controlRevision',p.compensating_control_revision,
            'controlTitle',CASE WHEN p.compensating_control_revision=1 THEN control.title ELSE revision.definition->>'title' END
       ) END AS compensating_control,
       CASE WHEN retest.exception_id IS NULL THEN 'null'::jsonb ELSE jsonb_strip_nulls(jsonb_build_object(
            'remediationId',retest.remediation_id::text,'proofRunId',retest.proof_run_id::text,
            'proofCheckId',retest.proof_check_id,'proofEvidenceRevisionDigest',retest.proof_evidence_revision_digest,
            'observedAt',COALESCE(run.recorded_at,proof_check.checked_at),
            'verifiedAt',COALESCE(task.verified_at,proof_check.checked_at),
            'verifiedByMemberId',task.verified_by,
            'verifiedBy',CASE WHEN task.verified_by IS NOT NULL THEN ",
    person_sql!("task.workspace_id", "task.verified_by"),
    " END,'linkedAt',retest.linked_at,'linkedByMemberId',retest.linked_by_member_id,
            'linkedBy',",
    person_sql!("retest.workspace_id", "retest.linked_by_member_id"),
    "
       )) END AS verified_retest,
       CASE WHEN p.accepted_resources IS NULL THEN 'null'::jsonb ELSE (
            SELECT COALESCE(jsonb_agg(jsonb_build_object('id',accepted.id,'name',COALESCE(named.name,accepted.id))
                                      ORDER BY COALESCE(named.name,accepted.id),accepted.id),'[]'::jsonb)
            FROM unnest(p.accepted_resources) AS accepted(id)
            LEFT JOIN LATERAL (
                SELECT resource->>'name' AS name
                FROM connector_check_records excepted, jsonb_array_elements(
                     CASE WHEN jsonb_typeof(excepted.record->'failingResources')='array'
                          THEN excepted.record->'failingResources' ELSE '[]'::jsonb END) resource
                WHERE (excepted.workspace_id,excepted.check_id)=(p.workspace_id,p.check_id)
                  AND resource->>'id'=accepted.id
                LIMIT 1
            ) named ON true
       ) END AS accepted_resources
     FROM check_exception_proposals p
     LEFT JOIN check_exception_decisions d ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
     LEFT JOIN program_controls control ON (control.workspace_id,control.id)=(p.workspace_id,p.compensating_control_id)
     LEFT JOIN program_control_revisions revision
       ON (revision.workspace_id,revision.control_id,revision.revision)=(p.workspace_id,p.compensating_control_id,p.later_control_revision)
     LEFT JOIN check_exception_retests retest ON (retest.workspace_id,retest.check_id,retest.exception_id)=(p.workspace_id,p.check_id,p.id)
     LEFT JOIN remediation_tasks task ON (task.workspace_id,task.id)=(retest.workspace_id,retest.remediation_id)
     LEFT JOIN github_scheduled_check_runs run ON (run.workspace_id,run.id)=(retest.workspace_id,retest.proof_run_id)
     LEFT JOIN checks proof_check ON (proof_check.workspace_id,proof_check.id)=(retest.workspace_id,retest.proof_check_id)"
        )
    };
}

/// Exceptions of the check `$2` in the workspace `$1`.
pub(super) const EXCEPTION_SELECT: &str = concat!(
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
pub(super) fn subject_exception_select() -> String {
    format!(
        "{} WHERE p.workspace_id=$1 AND {}",
        exception_select_from!(),
        of_subject("$2")
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExceptionQuery {
    pub(super) evidence_revision_digest: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposeException {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) evidence_revision_digest: String,
    pub(super) owner_member_id: String,
    pub(super) reason_code: RiskAcceptanceReason,
    #[schema(max_length = 2000)]
    pub(super) reason: String,
    pub(super) expires_at: DateTime<Utc>,
    pub(super) compensating_control: Option<CompensatingControlInput>,
    /// Risk the exception accepts.
    pub(super) risk_id: Option<String>,
    /// Decided or expired exception of this check that this proposal renews.
    pub(super) renews_exception_id: Option<String>,
    /// IDs of the resources the exception accepts, each one this check failed on; omit to
    /// accept the whole rule and target.
    #[serde(default)]
    #[schema(max_items = 100)]
    pub(super) accepted_resources: Option<Vec<String>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideException {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) evidence_revision_digest: String,
    pub(super) decision: ExceptionDecisionKind,
    #[schema(max_length = 2000)]
    pub(super) reason: String,
    /// Approve as the exception's proposer or owner, or as the owner of a control the check is
    /// evidence for, without an independent approver. The decision keeps this mark.
    #[serde(default)]
    pub(super) single_operator: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawException {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    pub(super) request_id: String,
    pub(super) evidence_revision_digest: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExceptionResponse {
    pub(super) access: Member,
    pub(super) check_id: String,
    pub(super) evidence_revision_digest: String,
    /// Whether this is the current eligible failed GitHub check revision.
    pub(super) eligible: bool,
    #[schema(required = true)]
    pub(super) exception: Option<CheckException>,
    /// The newest page of earlier exceptions of the check's subject, newest first: the renewal
    /// chain of `exception`, or for a check with none of its own, the exceptions of earlier runs
    /// it may renew.
    pub(super) earlier: Vec<CheckException>,
    /// Pass to `GET /api/checks/{id}/exceptions/earlier` for older exceptions; null when there
    /// are none.
    #[schema(required = true)]
    pub(super) earlier_next_before: Option<String>,
    /// Latest expiry a proposal made now may have: the maximum exception length from now. Set
    /// on the read, not on write responses, so a replayed write returns the same body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) latest_expires_at: Option<DateTime<Utc>>,
    /// The maximum exception length in calendar months that `latestExpiresAt` comes from; set
    /// with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) maximum_months: Option<i32>,
    /// The approved exception that covered this failed run when it arrived, if one did.
    #[schema(required = true)]
    pub(super) covered_by: Option<coverage::CoveringException>,
    /// The exception, proposed on another run of the check's rule and target, that a proposal or
    /// renewal on this check waits for while an approver can still decide it. Set on the read, not
    /// on write responses, and only when that exception is listed in `earlier`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) proposal_waits_for: Option<String>,
    /// The resources this run failed on, which a proposal may accept one by one; empty when the
    /// run names none and an exception can only accept its whole rule and target.
    pub(super) failing_resources: Vec<FailingResource>,
    /// Whether what `exception` names covers everything this run failed on. False when a failing
    /// resource is not named, and also when the run did not read everything, because named
    /// resources never accept incomplete evidence. Null without an exception.
    #[schema(required = true)]
    pub(super) names_every_failure: Option<bool>,
    /// For a failed run no exception covers: the approved exception, decided before it on another
    /// run of its rule and target, that accepts some of the resources it failed on. Operators and
    /// approvers only.
    #[schema(required = true)]
    pub(super) partly_accepted: Option<coverage::PartlyAccepted>,
    /// The first complete passing run of the check's rule and target after this failed run: an
    /// exception decided on this run covers no failure after it. Operators and approvers only.
    #[schema(required = true)]
    pub(super) later_pass: Option<coverage::LaterPass>,
    /// Whether a remediation task of this check has a passing retest that the exception can link.
    /// Operators only.
    pub(super) retest_available: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarlierQuery {
    pub(super) before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EarlierExceptionPage {
    pub(super) access: Member,
    /// Up to 30 earlier exceptions, newest first.
    pub(super) earlier: Vec<CheckException>,
    #[schema(required = true)]
    pub(super) next_before: Option<String>,
}

/// The expiry a proposal made now may have, from one reading of the database clock: later than
/// `now` and at most the maximum exception length after it.
pub(super) struct ExpiryBounds {
    pub(super) now: DateTime<Utc>,
    pub(super) latest: DateTime<Utc>,
}

impl ExpiryBounds {
    pub(super) async fn read(connection: &mut PgConnection) -> Result<Self, AppError> {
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
    pub(super) fn refusal(&self, expires_at: DateTime<Utc>) -> Option<ErrorCode> {
        if expires_at <= self.now {
            Some(ErrorCode::InvalidExpiry)
        } else if expires_at > self.latest {
            Some(ErrorCode::ExpiryBeyondMaximum)
        } else {
            None
        }
    }
}

pub(super) struct NewestException {
    pub(super) check_id: String,
    pub(super) id: i64,
    pub(super) evidence_revision_digest: String,
    pub(super) state: ExceptionState,
}
