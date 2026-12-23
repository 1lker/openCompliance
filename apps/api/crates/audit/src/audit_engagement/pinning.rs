use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{PgConnection, Postgres, Transaction};

use super::{
    AuditEngagement, AuditSelection, ENGAGEMENT_FIELDS, MAX_SELECTIONS, PEOPLE_SQL, SCOPE,
    assurance::assurance_sql,
    period::{self, Governing, GoverningDateKind, PERIOD_STATE_SQL},
};
use crate::{
    AppError, AppState, ErrorCode,
    access::Member,
    check_review, check_review_store as reviews,
    errors::{self, conflict, not_found},
    github_store::{self, ReviewCapture},
};

/// Attaches the reports among the selected records. `attach_checks` attaches the checks.
pub(super) async fn attach_reports(
    tx: &mut Transaction<'_, Postgres>,
    engagement: &AuditEngagement,
    selections: &[&AuditSelection],
) -> Result<(), AppError> {
    for selection in selections {
        let AuditSelection::Report {
            finding_id,
            report_id,
        } = selection
        else {
            continue;
        };
        let inserted = sqlx::query(
            "INSERT INTO audit_engagement_reports (workspace_id, engagement_id, finding_id, report_id)
             SELECT workspace_id, $2, finding_id, id FROM external_finding_reports
             WHERE workspace_id = $1 AND finding_id = $3 AND id = $4
               AND ($5::date IS NULL OR assessed_on >= $5) AND assessed_on < $6",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind(finding_id)
        .bind(report_id)
        .bind(engagement.window().from)
        .bind(engagement.window().until)
        .execute(&mut **tx)
        .await
        .map_err(errors::database_input)?;
        if inserted.rows_affected() != 1 {
            return Err(selection_unavailable());
        }
    }
    Ok(())
}

/// Attaches the checks `period::refusals` has just pinned in this transaction, in one statement.
/// Their rows stay locked, so what it read about them still holds.
pub(super) async fn attach_checks(
    tx: &mut Transaction<'_, Postgres>,
    engagement: &AuditEngagement,
    pinned: &[period::PinnedCheck],
) -> Result<(), AppError> {
    if pinned.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = pinned.iter().map(|check| check.check_id.as_str()).collect();
    let digests: Vec<&str> = pinned.iter().map(|check| check.digest.as_str()).collect();
    let dates: Vec<NaiveDate> = pinned.iter().map(|check| check.effective_on).collect();
    sqlx::query(
        "INSERT INTO audit_engagement_checks
             (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         SELECT $1, $2, c.check_id, c.digest, c.effective_on
         FROM unnest($3::text[], $4::text[], $5::date[]) AS c (check_id, digest, effective_on)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(&ids)
    .bind(&digests)
    .bind(&dates)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Locks every check row referenced by engagement creation or period preview once in canonical
/// `CR.0` (`id COLLATE "C" ASC`) order before caller-ordered `pin_check` calls run.
pub(super) async fn prelock_checks_for_share(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    direct_check_ids: &[String],
    statement_id: Option<i64>,
    nonconformity_ids: &[i64],
    github_run_id: Option<i64>,
) -> Result<(), AppError> {
    if direct_check_ids.is_empty()
        && statement_id.is_none()
        && nonconformity_ids.is_empty()
        && github_run_id.is_none()
    {
        return Ok(());
    }
    sqlx::query(
        "SELECT c.id
         FROM checks c
         WHERE c.workspace_id = $1
           AND (
               c.id = ANY($2::text[])
               OR ($3::bigint IS NOT NULL AND c.id IN (
                   SELECT asrl.check_id FROM applicability_statement_receipt_links asrl
                   WHERE asrl.workspace_id = $1 AND asrl.statement_id = $3
               ))
               OR (cardinality($4::bigint[]) > 0 AND c.id IN (
                   SELECT nc.check_id FROM nonconformities nc
                   WHERE nc.workspace_id = $1 AND nc.id = ANY($4) AND nc.check_id IS NOT NULL
               ))
               OR ($5::bigint IS NOT NULL AND c.id IN (
                   SELECT unnest(gcr.check_ids) FROM github_collection_runs gcr
                   WHERE gcr.workspace_id = $1 AND gcr.id = $5 AND gcr.captured <= $6
               ))
           )
         ORDER BY c.id COLLATE \"C\" ASC
         FOR SHARE OF c",
    )
    .bind(workspace_id)
    .bind(direct_check_ids)
    .bind(statement_id)
    .bind(nonconformity_ids)
    .bind(github_run_id)
    .bind(MAX_SELECTIONS as i64)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

pub(super) async fn pin_check(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
    digest: &str,
) -> Result<Governing, AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(selection_unavailable)?;
    match reviews::receipt(tx, member, check_id, digest).await {
        Ok(receipt) => {
            let repository = receipt
                .evidence
                .get("repository")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(evidence_unavailable)?;
            let capture = github_store::review_capture(
                tx,
                state.evidence_store.as_ref(),
                &member.workspace_id,
                check_id,
                repository,
            )
            .await
            .map_err(|_| evidence_unavailable())?;
            if receipt.capture_digest.as_deref()
                != capture.as_ref().map(|capture| capture.digest.as_str())
            {
                return Err(evidence_unavailable());
            }
            effective_date(&receipt.evidence, capture.as_ref()).ok_or_else(selection_unavailable)
        }
        Err(reviews::Error::Tombstoned) => Err(conflict(ErrorCode::EvidenceTombstoned)),
        Err(reviews::Error::NotFound) => {
            let revision = check_review::evidence_revision(state, tx, member, check_id)
                .await
                .map_err(|_| evidence_unavailable())?;
            if revision.digest != digest {
                return Err(selection_unavailable());
            }
            let date = effective_date(&revision.evidence, revision.capture.as_ref())
                .ok_or_else(selection_unavailable)?;
            reviews::save_receipt(
                tx,
                member,
                check_id,
                digest,
                &revision.evidence,
                revision.capture_digest(),
            )
            .await
            .map_err(receipt_error)?;
            Ok(date)
        }
        Err(_) => Err(evidence_unavailable()),
    }
}

/// Governing date of a check: the pull request merge date of its GitHub capture, otherwise the date it was checked.
fn effective_date(
    evidence: &serde_json::Value,
    capture: Option<&ReviewCapture>,
) -> Option<Governing> {
    match capture {
        Some(capture) => capture.merged_on.map(|date| Governing {
            date,
            kind: GoverningDateKind::PullRequestMerged,
        }),
        None => evidence
            .get("checkedAt")
            .and_then(serde_json::Value::as_str)
            .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
            .map(|time| Governing::checked_at(time.with_timezone(&Utc))),
    }
}

/// Current evidence revision digest of a check the member can read. A check that does not exist for the member has none; a failure to read it stays a failure.
pub(super) async fn check_digest(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    check_id: &str,
) -> Result<Option<String>, AppError> {
    match check_review::evidence_revision(state, tx, member, check_id).await {
        Ok(revision) => Ok(Some(revision.digest)),
        Err(failure) if failure.is_not_found() => Ok(None),
        Err(_) => Err(evidence_unavailable()),
    }
}

/// Every record the engagement pins and counts toward `MAX_ENGAGEMENT_RECORDS`: its evidence selections,
/// statement, GitHub window, vendors, document versions, policies, program scope entries and risks.
pub(super) async fn pinned_records(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<usize, AppError> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT (SELECT count(*) FROM audit_engagement_checks WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_reports WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_prowler_evidence WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_manual_evidence WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_applicability_statements WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_github_windows WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_vendors WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_document_versions WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_controls WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_policies WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_policy_versions WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_policy_rosters WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_scope_entries WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_risks WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_governance WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_internal_audits WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_management_reviews WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_nonconformities WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_iso27001_soa WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_risk_snapshots WHERE workspace_id = $1 AND engagement_id = $2)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

pub(super) async fn engagement_in_scope(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    write: bool,
) -> Result<AuditEngagement, AppError> {
    let lock = if write { "UPDATE" } else { "SHARE" };
    let assurance = assurance_sql(true);
    let query = format!(
        "SELECT e.*, {PERIOD_STATE_SQL}, {ENGAGEMENT_FIELDS}, {PEOPLE_SQL}, {assurance}
         FROM audit_engagements e
         WHERE {SCOPE} AND e.id = $4 FOR {lock} OF e"
    );
    let engagement = sqlx::query_as::<_, AuditEngagement>(sqlx::AssertSqlSafe(&query[..]))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .map(AuditEngagement::with_lifecycle)
        .ok_or_else(not_found)?;
    if write {
        super::phases::ensure_baseline(connection, &engagement).await?;
    }
    Ok(engagement)
}

#[derive(Clone, Copy)]
pub(super) enum AuditTarget<'a> {
    List,
    Engagement(&'a str),
    Check(&'a str, &'a str, &'a str),
    Report(&'a str, &'a str, &'a str),
    Feedback(&'a str, &'a str),
    ManualEvidence(&'a str, &'a str),
    ApplicabilityStatement(&'a str, i64),
    /// A member of the audit team, or a logged change to the access window or the assurance, by
    /// its ID.
    TeamRecord(&'a str, &'a str),
    /// A population of the engagement, by its ID.
    Population(&'a str, &'a str),
    /// A request of the audit team, by its ID.
    Request(&'a str, &'a str),
}

pub(super) async fn event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    target: AuditTarget<'_>,
) -> Result<(), AppError> {
    event_returning_id(connection, member, kind, target)
        .await
        .map(|_| ())
}

pub(super) async fn event_returning_id(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    target: AuditTarget<'_>,
) -> Result<i64, AppError> {
    let (engagement, check, finding, item, statement) = match target {
        AuditTarget::List => (None, None, None, None, None),
        AuditTarget::Engagement(id) => (Some(id), None, None, None, None),
        AuditTarget::Check(id, check, digest) => (Some(id), Some(check), None, Some(digest), None),
        AuditTarget::Report(id, finding, report) => {
            (Some(id), None, Some(finding), Some(report), None)
        }
        AuditTarget::Feedback(id, feedback) => (Some(id), None, None, Some(feedback), None),
        AuditTarget::ManualEvidence(id, evidence)
        | AuditTarget::TeamRecord(id, evidence)
        | AuditTarget::Population(id, evidence)
        | AuditTarget::Request(id, evidence) => (Some(id), None, None, Some(evidence), None),
        AuditTarget::ApplicabilityStatement(id, statement) => {
            (Some(id), None, None, None, Some(statement))
        }
    };
    sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, check_id,
             external_finding_id, audit_item_id, applicability_statement_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement)
    .bind(check)
    .bind(finding)
    .bind(item)
    .bind(statement)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn policy_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    engagement_id: &str,
    audit_item_id: Option<&str>,
    policy: Option<(i64, i32)>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, audit_engagement_id, audit_item_id,
              policy_id, policy_revision)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement_id)
    .bind(audit_item_id)
    .bind(policy.map(|(policy_id, _)| policy_id))
    .bind(policy.map(|(_, revision)| revision))
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

pub(super) fn selection_unavailable() -> AppError {
    conflict(ErrorCode::SelectionUnavailable)
}

pub(super) fn receipt_error(error: reviews::Error) -> AppError {
    match error {
        reviews::Error::NotFound => not_found(),
        reviews::Error::Tombstoned => conflict(ErrorCode::EvidenceTombstoned),
        _ => evidence_unavailable(),
    }
}

fn evidence_unavailable() -> AppError {
    AppError::internal(ErrorCode::EvidenceUnavailable)
}
