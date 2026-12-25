use axum::http::StatusCode;
use sqlx::PgConnection;

use super::{
    coverage,
    types::{
        CheckException, EXCEPTION_SELECT, EXCEPTION_STATE, ExceptionResponse, ExceptionState,
        NewestException, of_subject, subject_exception_select,
    },
    undecidable,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::Member,
    check_review::{EvidenceRevision, database_error, workspace_evidence_revision},
    control_register::PAGE_SIZE,
    errors::{conflict, not_found},
    github_remediation_store, people,
    validation::positive_id,
};

/// Up to one page of the earlier exceptions of the check's subject older than `before`, newest
/// first, with the cursor of the next page. Operators see every exception of the subject; anyone
/// else only those of checks they review.
pub(super) async fn earlier_page(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: &str,
    before: Option<i64>,
) -> Result<(Vec<CheckException>, Option<String>), AppError> {
    let reviewer =
        (!(member.is_operator() || member.has_approval())).then_some(member.member_id.as_str());
    let mut earlier = sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{} AND ($3::bigint IS NULL OR p.id < $3) AND {} ORDER BY p.id DESC LIMIT $5",
        subject_exception_select(),
        coverage::reviewer_sees("$4"),
    )))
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

/// Why the member is not an independent approver of `exception`, if they are not: they proposed
/// it, they own it, they own a control the check is evidence for, or they own the compensating
/// control it relies on ([`owns_control`]). Each answer names its reason, so the approver is told
/// why they were refused.
pub(super) async fn not_independent(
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
    let owns_control = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        owns_control("$3", "$2", "$4::bigint")
    )))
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
/// Supports both legacy `<repo_id>` and PR-scoped `<repo_id>#<number>` target IDs.
fn github_repository_id(check: &str) -> String {
    format!(
        "(SELECT split_part(record.target_id, '#', 1) FROM connector_check_records record
          WHERE (record.workspace_id,record.check_id)=($1,{check})
            AND split_part(record.target_id, '#', 1) ~ '^[0-9]+$')"
    )
}

/// SQL predicate: the member `member` owns a current control of workspace `$1` that the check
/// `check` is evidence for, or the compensating control `compensating` (NULL for none). A control
/// has the check as evidence when a check of the same subject is pinned to it, when its automated
/// test is the check's rule, or when one of its active evidence items is provided by that rule. A
/// pinned check has the same subject when it is the check itself or another run of the same
/// connector rule and target (`connector_check_subject`), or for `github.change-approval` another
/// pull request in the same repository matched by GitHub's numeric repository ID (falling back to
/// the repository slug when a capture was recorded without that ID). An approver who owns such a
/// control is not independent of an exception to the check.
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
                                   AND (({linked_id} IS NOT NULL AND {linked_id}={checked_id})
                                        OR (({linked_id} IS NULL OR {checked_id} IS NULL)
                                            AND (SELECT linked.repository FROM checks linked
                                                 WHERE (linked.workspace_id,linked.id)=($1,link.check_id))
                                              =(SELECT checked.repository FROM checks checked
                                                 WHERE (checked.workspace_id,checked.id)=($1,{check}))))))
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

/// A failed GitHub capture or a failed check recorded by any connector can carry an exception.
pub(super) fn eligible(state: &AppState, workspace: &str, revision: &EvidenceRevision) -> bool {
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
pub(super) async fn current_eligible(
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
pub(super) async fn require_current(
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
pub(super) fn refusal(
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

/// A renewal names the newest exception of the check's subject once that exception is decided,
/// expired, or pending but no longer decidable (`awaits_decision`). For a connector check the
/// subject is every run of the same provider, rule and target, so a renewal may be proposed on a
/// later run than the one the renewed exception was decided on. Returns the check of the renewed
/// exception.
pub(super) async fn require_renewable(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    member: &Member,
    id: &str,
    renewed: i64,
) -> Result<String, AppError> {
    sqlx::query_as::<_, CheckException>(sqlx::AssertSqlSafe(format!(
        "{} AND p.id=$3",
        subject_exception_select()
    )))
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

/// Whether an approver can still decide the exception: it is pending and its run is still at the
/// evidence revision it was proposed on. Once that revision moves, a decision is refused
/// (`revision_changed`), so the exception no longer holds up proposals and renewals. When the
/// run's evidence cannot be read now there is no verdict, so the exception is still waiting: the
/// failure is logged once and returned for the caller to answer with.
pub(super) async fn awaits_decision(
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

/// The newest non-withdrawn exception of the subject of the check `id`, whichever run it was
/// recorded on.
pub(super) async fn newest_of_subject(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<Option<NewestException>, AppError> {
    let newest = sqlx::query_as::<_, (String, i64, String, ExceptionState)>(sqlx::AssertSqlSafe(format!(
        "SELECT p.check_id,p.id,p.evidence_revision_digest,{EXCEPTION_STATE}
         FROM check_exception_proposals p
         LEFT JOIN check_exception_decisions d ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
         WHERE p.workspace_id=$1 AND p.withdrawn_at IS NULL AND {}
         ORDER BY p.id DESC LIMIT 1",
        of_subject("$2")
    )))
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

pub(super) async fn risk_available(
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
/// its signed handoff carries for a selected check revision. The exception in force comes first, so
/// an early renewal that waits for a decision or was refused never hides it. Then non-withdrawn
/// proposals take precedence over withdrawn ones, so withdrawing a renewal never hides an earlier
/// decided exception on the same revision.
pub async fn on_revision(
    connection: &mut PgConnection,
    workspace: &str,
    check: &str,
    digest: &str,
) -> Result<Option<CheckException>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.evidence_revision_digest=$3
         ORDER BY ({EXCEPTION_STATE})='approved' DESC, (p.withdrawn_at IS NOT NULL) ASC, p.id DESC LIMIT 1"
    )))
    .bind(workspace)
    .bind(check)
    .bind(digest)
    .fetch_optional(connection)
    .await
}

pub(super) async fn by_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    digest: &str,
) -> Result<Option<CheckException>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.evidence_revision_digest=$3 ORDER BY (p.withdrawn_at IS NOT NULL) ASC, p.id DESC LIMIT 1"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(digest)
    .fetch_optional(connection)
    .await
    .map_err(database_error)
}

/// Completes a read or write: the response with the exception that covers the check, read in the
/// same transaction, which then commits.
pub(super) async fn respond(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    access: Member,
    check_id: String,
    evidence_revision_digest: String,
    eligible: bool,
    mut exception: Option<CheckException>,
) -> Result<ExceptionResponse, AppError> {
    people::as_seen_by(access.role, &mut exception);
    let covered_by = coverage::covering(&mut tx, &access, &check_id).await?;
    let failing_resources =
        coverage::failing_resources(&mut tx, &access.workspace_id, &check_id).await?;
    let names_every_failure = match &exception {
        Some(own) => {
            let accepted = own.accepted_resources.as_ref();
            let accepted =
                accepted.map(|named| named.iter().map(|item| item.id.as_str()).collect());
            Some(coverage::accepts_run(&mut tx, &access.workspace_id, &check_id, accepted).await?)
        }
        None => None,
    };
    let partly_accepted = match &exception {
        Some(own) if matches!(own.state, ExceptionState::Approved) => None,
        _ => coverage::partly_accepted(&mut tx, &access, &check_id).await?,
    };
    let later_pass = coverage::later_pass(&mut tx, &access, &check_id).await?;
    let retest_available = access.is_operator()
        && github_remediation_store::has_verified_retest(&mut tx, &access.workspace_id, &check_id)
            .await
            .map_err(database_error)?;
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
        failing_resources,
        names_every_failure,
        partly_accepted,
        later_pass,
        retest_available,
    })
}
