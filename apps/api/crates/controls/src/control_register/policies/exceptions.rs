//! Exceptions to a policy: a person, or a team, system or device in words, that need not follow it until a
//! day. A program manager proposes one with a reason; a member holding the approval capability who neither
//! proposed it nor is exempt by it decides. Only while no such approver is left may the proposer or the
//! exempt person approve it, and the decision keeps that mark. An approved exception ends by itself after
//! its last day. It is a record about people: no test or control reads it.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{bind_actor, policy_retired, record_event, require_policy, summary};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review::exceptions::constants::EXCEPTION_MAX_MONTHS,
    control_register::{ControlQuery, PAGE_SIZE, TODAY_UTC, positive_id, text},
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    independence, limits,
    notices::{self, Approvers, Change},
    notification_events::{NotificationEventKind, POLICY_EXCEPTION_TARGET},
    people::{self, NamesPeople, PersonRef, person_json},
    people_register::departures::open_membership_sql,
    route_guard::{ADMINISTER, APPROVE},
};

pub mod audited;
pub mod ending;

/// Longest name of a team, system or device that is exempt, in Unicode characters.
const SUBJECT_MAX: usize = 160;

/// The exceptions of one policy with their decision, as `exception` and `decision`; conditions follow.
/// `$1` is the workspace ID.
const FROM: &str = "FROM policy_exceptions exception
     LEFT JOIN policy_exception_decisions decision
       ON (decision.workspace_id, decision.exception_id) = (exception.workspace_id, exception.id)
     LEFT JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = (exception.workspace_id, exception.person_id)
     WHERE exception.workspace_id = $1";

/// SQL: where the exception `{exception}` with its decision `{decision}` stands today.
pub fn state_sql(exception: &str, decision: &str) -> String {
    format!(
        "CASE WHEN {exception}.ended_at IS NOT NULL AND {decision}.decision IS NULL THEN 'withdrawn'
              WHEN {exception}.ended_at IS NOT NULL THEN 'ended'
              WHEN {decision}.decision = 'rejected' THEN 'rejected'
              WHEN {exception}.expires_on >= {TODAY_UTC} AND {decision}.decision IS NULL THEN 'pending'
              WHEN {exception}.expires_on >= {TODAY_UTC} THEN 'approved'
              WHEN {decision}.decision IS NULL THEN 'lapsed'
              ELSE 'expired' END"
    )
}

/// SQL: the open membership of the person `{exception}` exempts, or NULL for anybody else.
fn exempt_member_sql(exception: &str) -> String {
    format!(
        "(SELECT {} FROM policy_directory_people exempt
          WHERE (exempt.workspace_id, exempt.id) = ({exception}.workspace_id, {exception}.person_id))",
        open_membership_sql("exempt"),
    )
}

/// SQL: whether `member` neither proposed the exception `{exception}` nor is exempt by it.
pub fn independent_sql(exception: &str, member: &str) -> String {
    format!(
        "({proposal} AND {exempt} IS DISTINCT FROM {member})",
        proposal = independence::predicate(
            &format!("{exception}.workspace_id"),
            &format!("{exception}.proposed_by_member_id"),
            member,
        ),
        exempt = exempt_member_sql(exception),
    )
}

/// SQL: whether an active approver who is independent of the exception `{exception}` is left.
pub fn independent_approver_left_sql(exception: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members approver
                 LEFT JOIN workspace_member_profiles profile
                   ON (profile.workspace_id, profile.member_id) = (approver.workspace_id, approver.member_id)
                 WHERE approver.workspace_id = {exception}.workspace_id AND profile.deactivated_at IS NULL
                   AND {} AND {})",
        APPROVE.member_sql("approver"),
        independent_sql(exception, "approver.member_id"),
    )
}

/// SQL: the place in the list of those that wait, those in force and the rest, highest first.
fn group_sql(exception: &str, decision: &str) -> String {
    format!(
        "CASE {} WHEN 'pending' THEN 2 WHEN 'approved' THEN 1 ELSE 0 END",
        state_sql(exception, decision)
    )
}

/// SQL: whether the exception `{exception}` with its decision `{decision}` waits for a decision the caller may
/// take. `$2` is the caller and `$3` whether they may approve.
fn waits_for_caller_sql(exception: &str, decision: &str) -> String {
    format!(
        "($3::boolean AND {} = 'pending' AND ({} OR NOT {}))",
        state_sql(exception, decision),
        independent_sql(exception, "$2::text"),
        independent_approver_left_sql(exception),
    )
}

/// SQL: whether the exception `{exception}` has a renewal that waits for its decision or was approved, and was
/// not ended early.
pub fn renewed_sql(exception: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM policy_exceptions renewal
                 LEFT JOIN policy_exception_decisions renewal_decision
                   ON (renewal_decision.workspace_id, renewal_decision.exception_id)
                    = (renewal.workspace_id, renewal.id)
                 WHERE (renewal.workspace_id, renewal.renews_exception_id)
                     = ({exception}.workspace_id, {exception}.id)
                   AND {} NOT IN ('rejected', 'withdrawn', 'lapsed', 'ended'))",
        state_sql("renewal", "renewal_decision"),
    )
}

/// Where an exception stands today, in UTC.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExceptionState {
    /// Waiting for an approver.
    Pending,
    /// Approved, and its last day is today or later.
    Approved,
    Rejected,
    /// Approved, and its last day has passed.
    Expired,
    /// Never decided before its last day passed: it was never in force.
    Lapsed,
    /// Taken back before a decision, by its proposer or an administrator.
    Withdrawn,
    /// Approved and ended before its last day.
    Ended,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExceptionDecisionKind {
    Approved,
    Rejected,
}

impl PolicyExceptionDecisionKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

/// How the caller may decide a pending exception.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExceptionDecider {
    Independent,
    /// They proposed it or are exempt by it, and no other approver is left: they may approve it with the
    /// `singleOperator` mark.
    SingleOperator,
    /// They proposed it or are exempt by it, and another approver decides.
    Involved,
}

/// Who or what is exempt.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyExceptionSubject {
    /// The person in People, or null for a team, system or device.
    #[schema(required = true)]
    person_id: Option<String>,
    /// The person's name as People says it now, or the words the proposer wrote.
    name: String,
    /// Whether the exempt person has left, so that the exception cannot be renewed.
    person_left: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyExceptionDecision {
    decision: PolicyExceptionDecisionKind,
    reason: String,
    decided_at: DateTime<Utc>,
    decided_by: PersonRef,
    /// The proposer or the exempt person approved it because no other approver was left.
    single_operator: bool,
}

/// Its withdrawal before a decision, or its early end after the approval.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyExceptionEnd {
    pub ended_at: DateTime<Utc>,
    pub ended_by: PersonRef,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyException {
    id: String,
    policy_id: String,
    /// The version in force when it was proposed.
    policy_revision: i32,
    #[sqlx(json)]
    subject: PolicyExceptionSubject,
    reason: String,
    /// The last UTC day it is in force.
    expires_on: NaiveDate,
    #[sqlx(json)]
    state: PolicyExceptionState,
    proposed_at: DateTime<Utc>,
    #[sqlx(json)]
    proposed_by: PersonRef,
    #[schema(required = true)]
    renews_exception_id: Option<String>,
    /// Whether a renewal of it waits for a decision or was approved.
    renewed: bool,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    decision: Option<PolicyExceptionDecision>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    end: Option<PolicyExceptionEnd>,
    /// How the caller may decide it; null when it is not pending or they are no approver.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    decidable_as: Option<PolicyExceptionDecider>,
}

impl NamesPeople for PolicyException {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.proposed_by];
        people.extend(
            self.decision
                .as_mut()
                .map(|decision| &mut decision.decided_by),
        );
        people.extend(self.end.as_mut().map(|end| &mut end.ended_by));
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyExceptionPage {
    access: Member,
    policy_id: String,
    /// Those the caller may decide first, then the other pending ones, the approved ones and the rest, each
    /// part with the newest first.
    exceptions: Vec<PolicyException>,
    #[schema(required = true)]
    next_before: Option<String>,
    /// The latest last day an exception proposed today may have.
    latest_expires_on: NaiveDate,
    /// The longest an exception may run, in months.
    maximum_months: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyExceptionResponse {
    access: Member,
    exception: PolicyException,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposePolicyException {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// The exempt person's ID in People. Give either this or `subject`.
    #[serde(default)]
    person_id: Option<String>,
    /// The exempt team, system or device. Give either this or `personId`.
    #[serde(default)]
    #[schema(max_length = 160)]
    subject: Option<String>,
    #[schema(max_length = 2000)]
    reason: String,
    /// The last UTC day it is in force: after today and at most 12 months away.
    expires_on: NaiveDate,
    /// The approved or expired exception of the same person or subject that this one follows.
    #[serde(default)]
    renews_exception_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecidePolicyException {
    workspace_id: String,
    member_id: String,
    request_id: String,
    decision: PolicyExceptionDecisionKind,
    #[schema(max_length = 2000)]
    reason: String,
    /// Approve as the proposer or the exempt person because no other approver is left. The decision keeps
    /// this mark.
    #[serde(default)]
    single_operator: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndPolicyException {
    workspace_id: String,
    member_id: String,
    request_id: String,
}

/// SQL: an exception as the API shows it. `$1` is the workspace ID, `$2` the caller and `$3` whether they
/// may approve.
fn select() -> String {
    let state = state_sql("exception", "decision");
    format!(
        "SELECT exception.id::text AS id, exception.policy_id::text AS policy_id, exception.policy_revision,
                jsonb_build_object('personId', exception.person_id::text,
                    'name', COALESCE(person.display_name, exception.subject),
                    'personLeft', COALESCE(NOT person.active, false)) AS subject,
                exception.reason, exception.expires_on, to_jsonb({state}) AS state, exception.proposed_at,
                {proposed_by} AS proposed_by, exception.renews_exception_id::text AS renews_exception_id,
                {renewed} AS renewed,
                CASE WHEN decision.decision IS NOT NULL THEN jsonb_build_object(
                    'decision', decision.decision, 'reason', decision.reason,
                    'decidedAt', decision.decided_at, 'decidedBy', {decided_by},
                    'singleOperator', decision.single_operator) END AS decision,
                CASE WHEN exception.ended_at IS NOT NULL THEN jsonb_build_object(
                    'endedAt', exception.ended_at, 'endedBy', {ended_by}) END AS \"end\",
                CASE WHEN NOT $3::boolean OR {state} <> 'pending' THEN NULL
                     WHEN {independent} THEN '\"independent\"'::jsonb
                     WHEN {others} THEN '\"involved\"'::jsonb
                     ELSE '\"single_operator\"'::jsonb END AS decidable_as
         {FROM}",
        proposed_by = person_json("exception.workspace_id", "exception.proposed_by_member_id"),
        decided_by = person_json("decision.workspace_id", "decision.decided_by_member_id"),
        ended_by = person_json("exception.workspace_id", "exception.ended_by_member_id"),
        renewed = renewed_sql("exception"),
        independent = independent_sql("exception", "$2::text"),
        others = independent_approver_left_sql("exception"),
    )
}

async fn find(
    connection: &mut PgConnection,
    member: &Member,
    policy: i64,
    id: i64,
) -> Result<PolicyException, AppError> {
    let mut exception = sqlx::query_as::<_, PolicyException>(sqlx::AssertSqlSafe(format!(
        "{} AND exception.policy_id = $4 AND exception.id = $5",
        select()
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(APPROVE.admits(member))
    .bind(policy)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut exception]);
    Ok(exception)
}

/// Today in UTC and the latest day an exception proposed today may last to.
async fn expiry_bounds(connection: &mut PgConnection) -> Result<(NaiveDate, NaiveDate), AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {TODAY_UTC}, ({TODAY_UTC} + make_interval(months => $1))::date"
    )))
    .bind(EXCEPTION_MAX_MONTHS)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// What a notice about an exception calls it, and where it opens.
async fn notice(
    connection: &mut PgConnection,
    member: &Member,
    policy: i64,
) -> Result<(String, String), AppError> {
    let title = summary(connection, member, policy).await?.title;
    Ok((title, link(policy)))
}

/// The policy's exceptions in the app.
fn link(policy: i64) -> String {
    format!("/policies/{policy}?tab=exceptions")
}

fn change<'a>(member: &'a Member, id: &'a str, title: &'a str, link: &'a str) -> Change<'a> {
    Change {
        workspace: &member.workspace_id,
        actor: Some(&member.member_id),
        kind: POLICY_EXCEPTION_TARGET,
        id,
        title,
        link,
    }
}

#[utoipa::path(
    get, path = "/api/program/policies/{id}/exceptions", operation_id = "listPolicyExceptions",
    params(("id" = String, Path, description = "Policy ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 exceptions to the policy", body = PolicyExceptionPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "A member who neither manages the program nor approves", body = ApiError),
        (status = 404, description = "Policy unavailable in this scope", body = ApiError),
        (status = 500, description = "Exceptions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyExceptionPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policy = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_policy(&mut tx, &member, policy, false).await?;
    let place = format!(
        "({}, {}, exception.id)",
        waits_for_caller_sql("exception", "decision"),
        group_sql("exception", "decision"),
    );
    let mut exceptions = sqlx::query_as::<_, PolicyException>(sqlx::AssertSqlSafe(format!(
        "{select} AND exception.policy_id = $4
           AND ($5::bigint IS NULL OR {place} < (
               SELECT {anchor} FROM policy_exceptions anchor
               LEFT JOIN policy_exception_decisions anchor_decision
                 ON (anchor_decision.workspace_id, anchor_decision.exception_id) = (anchor.workspace_id, anchor.id)
               WHERE (anchor.workspace_id, anchor.policy_id, anchor.id) = ($1, $4, $5)))
         ORDER BY {place} DESC LIMIT $6",
        select = select(),
        anchor = format_args!(
            "{}, {}, anchor.id",
            waits_for_caller_sql("anchor", "anchor_decision"),
            group_sql("anchor", "anchor_decision")
        ),
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(APPROVE.admits(&member))
    .bind(policy)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let more = exceptions.len() > PAGE_SIZE;
    exceptions.truncate(PAGE_SIZE);
    let next_before = more
        .then(|| exceptions.last().map(|exception| exception.id.clone()))
        .flatten();
    people::as_seen_by(member.role, &mut exceptions);
    let (_, latest_expires_on) = expiry_bounds(&mut tx).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyExceptionPage {
        access: member,
        policy_id: id,
        exceptions,
        next_before,
        latest_expires_on,
        maximum_months: EXCEPTION_MAX_MONTHS,
    }))
}

/// A stored proposal, as a repeated request is compared with it.
type SavedProposal = (
    i64,
    i64,
    Option<i64>,
    Option<String>,
    String,
    NaiveDate,
    Option<i64>,
);

#[utoipa::path(
    post, path = "/api/program/policies/{id}/exceptions", operation_id = "proposePolicyException",
    params(("id" = String, Path, description = "Policy ID")), request_body = ProposePolicyException,
    responses(
        (status = 200, description = "The original proposal for an identical request by this member", body = PolicyExceptionResponse),
        (status = 201, description = "Exception proposed; an approver decides it", body = PolicyExceptionResponse),
        (status = 400, description = "Invalid fields, reason (invalid_reason), last day (invalid_expiry_date: not after today in UTC, or not after the last day of the exception it renews) or a last day beyond the maximum length (expiry_beyond_maximum)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, or a member who does not manage the program", body = ApiError),
        (status = 404, description = "Policy or renewed exception unavailable in this scope", body = ApiError),
        (status = 409, description = "policy_retired, policy_revision_not_in_force (no version is in force), exempt_person_unavailable (nobody current in People has this ID), exception_already_renewed or request_id_reused", body = ApiError),
        (status = 500, description = "The exception could not be recorded", body = ApiError)
    )
)]
pub async fn propose(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ProposePolicyException>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyExceptionResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policy = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let person = input.person_id.as_deref().map(positive_id).transpose()?;
    let subject = input
        .subject
        .as_deref()
        .map(|subject| text(subject, SUBJECT_MAX))
        .transpose()?;
    if person.is_some() == subject.is_some() {
        return Err(invalid());
    }
    let reason = text(&input.reason, limits::TEXT_MAX)
        .map_err(|_| invalid_code(ErrorCode::InvalidReason))?;
    let renews = input
        .renews_exception_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let retired = policy_retired(&mut tx, &member, policy, true).await?;
    let replay: Option<SavedProposal> = sqlx::query_as(
        "SELECT id, policy_id, person_id, subject, reason, expires_on, renews_exception_id
         FROM policy_exceptions
         WHERE workspace_id = $1 AND proposed_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((saved, saved_policy, saved_person, saved_subject, saved_reason, day, renewed)) =
        replay
    {
        if (
            saved_policy,
            saved_person,
            saved_subject,
            saved_reason,
            day,
            renewed,
        ) != (policy, person, subject, reason, input.expires_on, renews)
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let exception = find(&mut tx, &member, policy, saved).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PolicyExceptionResponse {
                access: member,
                exception,
            }),
        ));
    }
    if retired {
        return Err(conflict(ErrorCode::PolicyRetired));
    }
    let (today, latest) = expiry_bounds(&mut tx).await?;
    if input.expires_on <= today {
        return Err(invalid_code(ErrorCode::InvalidExpiryDate));
    }
    if input.expires_on > latest {
        return Err(invalid_code(ErrorCode::ExpiryBeyondMaximum));
    }
    let revision = in_force_revision(&mut tx, &member, policy)
        .await?
        .ok_or_else(|| conflict(ErrorCode::PolicyRevisionNotInForce))?;
    if let Some(person) = person {
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM policy_directory_people
                            WHERE workspace_id = $1 AND id = $2 AND active)",
        )
        .bind(&member.workspace_id)
        .bind(person)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !current {
            return Err(conflict(ErrorCode::ExemptPersonUnavailable));
        }
    }
    if let Some(renews) = renews {
        require_renewable(
            &mut tx,
            &member,
            policy,
            renews,
            person,
            subject.as_deref(),
            input.expires_on,
        )
        .await?;
    }
    let saved: i64 = sqlx::query_scalar(
        "INSERT INTO policy_exceptions
             (workspace_id, policy_id, policy_revision, person_id, subject, reason, expires_on,
              proposed_by_member_id, request_id, renews_exception_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (workspace_id, proposed_by_member_id, request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(policy)
    .bind(revision)
    .bind(person)
    .bind(&subject)
    .bind(&reason)
    .bind(input.expires_on)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(renews)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
    record_event(
        &mut tx,
        &member,
        policy,
        revision,
        "policy_exception_proposed",
    )
    .await?;
    let exception = find(&mut tx, &member, policy, saved).await?;
    let exempt: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM policy_exceptions exception
         WHERE exception.workspace_id = $1 AND exception.id = $2",
        exempt_member_sql("exception")
    )))
    .bind(&member.workspace_id)
    .bind(saved)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut involved = vec![member.member_id.as_str()];
    involved.extend(exempt.as_deref());
    let (title, link) = notice(&mut tx, &member, policy).await?;
    notices::approval_asked(
        &mut tx,
        change(&member, &exception.id, &title, &link),
        NotificationEventKind::ApprovalRequested,
        &exception.id,
        Approvers::All(APPROVE),
        &involved,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PolicyExceptionResponse {
            access: member,
            exception,
        }),
    ))
}

async fn in_force_revision(
    connection: &mut PgConnection,
    member: &Member,
    policy: i64,
) -> Result<Option<i32>, AppError> {
    sqlx::query_scalar(
        "SELECT revision FROM program_policy_revision_lifecycle
         WHERE workspace_id = $1 AND policy_id = $2 AND state = 'in_force'",
    )
    .bind(&member.workspace_id)
    .bind(policy)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Refuses to renew an exception that was never in force, was ended early, exempts somebody else, lasts at least
/// as long as the renewal would or has a renewal already.
async fn require_renewable(
    connection: &mut PgConnection,
    member: &Member,
    policy: i64,
    renews: i64,
    person: Option<i64>,
    subject: Option<&str>,
    expires_on: NaiveDate,
) -> Result<(), AppError> {
    let (same, in_force_once, renewed, ends): (bool, bool, bool, NaiveDate) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT (exception.person_id, exception.subject) IS NOT DISTINCT FROM ($4::bigint, $5::text),
                    {} IN ('approved', 'expired'), {}, exception.expires_on
             {FROM} AND exception.policy_id = $2 AND exception.id = $3",
            state_sql("exception", "decision"),
            renewed_sql("exception"),
        )))
        .bind(&member.workspace_id)
        .bind(policy)
        .bind(renews)
        .bind(person)
        .bind(subject)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if !same || !in_force_once {
        return Err(invalid());
    }
    if renewed {
        return Err(conflict(ErrorCode::ExceptionAlreadyRenewed));
    }
    if expires_on <= ends {
        return Err(invalid_code(ErrorCode::InvalidExpiryDate));
    }
    Ok(())
}

#[utoipa::path(
    post, path = "/api/program/policies/{id}/exceptions/{exception_id}/decision", operation_id = "decidePolicyException",
    params(("id" = String, Path, description = "Policy ID"), ("exception_id" = String, Path, description = "Exception ID")),
    request_body = DecidePolicyException,
    responses(
        (status = 200, description = "Recorded decision, or the original one for an identical request", body = PolicyExceptionResponse),
        (status = 400, description = "Invalid decision, reason (invalid_reason), or a single-operator mark on a rejection or from an independent approver", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, a member without approval, or an approver who proposed the exception or is exempt by it: independent_approver_required, also with the single-operator mark while another approver is left", body = ApiError),
        (status = 404, description = "Policy or exception unavailable in this scope", body = ApiError),
        (status = 409, description = "policy_retired, exception_already_decided, exception_withdrawn, exception_expired or request_id_reused", body = ApiError),
        (status = 500, description = "The decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DecidePolicyException>, JsonRejection>,
) -> Result<Json<PolicyExceptionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policy = positive_id(&id)?;
    let number = positive_id(&exception_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.single_operator && input.decision != PolicyExceptionDecisionKind::Approved {
        return Err(invalid());
    }
    let reason = text(&input.reason, limits::TEXT_MAX)
        .map_err(|_| invalid_code(ErrorCode::InvalidReason))?;
    let retired = policy_retired(&mut tx, &member, policy, true).await?;
    let target = find(&mut tx, &member, policy, number).await?;
    let replay: Option<(i64, String, String, bool)> = sqlx::query_as(
        "SELECT exception_id, decision, reason, single_operator FROM policy_exception_decisions
         WHERE workspace_id = $1 AND decided_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((saved, decision, saved_reason, single_operator)) = replay {
        if (saved, decision.as_str(), saved_reason, single_operator)
            != (
                number,
                input.decision.as_str(),
                reason,
                input.single_operator,
            )
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(PolicyExceptionResponse {
            access: member,
            exception: target,
        }));
    }
    if retired {
        return Err(conflict(ErrorCode::PolicyRetired));
    }
    match target.state {
        PolicyExceptionState::Pending => {}
        PolicyExceptionState::Withdrawn => return Err(conflict(ErrorCode::ExceptionWithdrawn)),
        PolicyExceptionState::Lapsed => return Err(conflict(ErrorCode::ExceptionExpired)),
        _ => return Err(conflict(ErrorCode::ExceptionAlreadyDecided)),
    }
    match (target.decidable_as, input.single_operator) {
        (Some(PolicyExceptionDecider::Independent), false)
        | (Some(PolicyExceptionDecider::SingleOperator), true) => {}
        (Some(PolicyExceptionDecider::Independent), true) => return Err(invalid()),
        _ => return Err(forbidden(ErrorCode::IndependentApproverRequired)),
    }
    sqlx::query(
        "INSERT INTO policy_exception_decisions
             (workspace_id, exception_id, decision, reason, decided_by_member_id, single_operator, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&member.workspace_id)
    .bind(number)
    .bind(input.decision.as_str())
    .bind(&reason)
    .bind(&member.member_id)
    .bind(input.single_operator)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let kind = match input.decision {
        PolicyExceptionDecisionKind::Approved => "policy_exception_approved",
        PolicyExceptionDecisionKind::Rejected => "policy_exception_rejected",
    };
    record_event(&mut tx, &member, policy, target.policy_revision, kind).await?;
    let exception = find(&mut tx, &member, policy, number).await?;
    let (title, link) = notice(&mut tx, &member, policy).await?;
    notices::decided(
        &mut tx,
        change(&member, &exception.id, &title, &link),
        &exception.id,
        &exception.proposed_by.id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyExceptionResponse {
        access: member,
        exception,
    }))
}

#[utoipa::path(
    post, path = "/api/program/policies/{id}/exceptions/{exception_id}/end", operation_id = "endPolicyException",
    params(("id" = String, Path, description = "Policy ID"), ("exception_id" = String, Path, description = "Exception ID")),
    request_body = EndPolicyException,
    responses(
        (status = 200, description = "A pending exception withdrawn by its proposer or an administrator, or an approved one ended today, or the original answer for an identical request", body = PolicyExceptionResponse),
        (status = 400, description = "Invalid fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused, a member who does not manage the program, or a pending exception somebody else proposed, for a member who is no administrator (not_exception_proposer)", body = ApiError),
        (status = 404, description = "Policy or exception unavailable in this scope", body = ApiError),
        (status = 409, description = "policy_retired, exception_already_decided (it was rejected), exception_withdrawn (it was withdrawn or ended), exception_expired or request_id_reused", body = ApiError),
        (status = 500, description = "The end could not be recorded", body = ApiError)
    )
)]
pub async fn end(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<EndPolicyException>, JsonRejection>,
) -> Result<Json<PolicyExceptionResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policy = positive_id(&id)?;
    let number = positive_id(&exception_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let retired = policy_retired(&mut tx, &member, policy, true).await?;
    let target = find(&mut tx, &member, policy, number).await?;
    let replay: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM policy_exceptions
         WHERE workspace_id = $1 AND ended_by_member_id = $2 AND end_request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(saved) = replay {
        if saved != number {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(PolicyExceptionResponse {
            access: member,
            exception: target,
        }));
    }
    if retired {
        return Err(conflict(ErrorCode::PolicyRetired));
    }
    let kind = match target.state {
        PolicyExceptionState::Pending
            if target.proposed_by.id != member.member_id && !ADMINISTER.admits(&member) =>
        {
            return Err(forbidden(ErrorCode::NotExceptionProposer));
        }
        PolicyExceptionState::Pending => "policy_exception_withdrawn",
        PolicyExceptionState::Approved => "policy_exception_ended",
        PolicyExceptionState::Rejected => return Err(conflict(ErrorCode::ExceptionAlreadyDecided)),
        PolicyExceptionState::Withdrawn | PolicyExceptionState::Ended => {
            return Err(conflict(ErrorCode::ExceptionWithdrawn));
        }
        PolicyExceptionState::Expired | PolicyExceptionState::Lapsed => {
            return Err(conflict(ErrorCode::ExceptionExpired));
        }
    };
    sqlx::query(
        "UPDATE policy_exceptions
         SET ended_at = statement_timestamp(), ended_by_member_id = $3, end_request_id = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(number)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(&mut tx, &member, policy, target.policy_revision, kind).await?;
    let exception = find(&mut tx, &member, policy, number).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyExceptionResponse {
        access: member,
        exception,
    }))
}
