use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Postgres, Transaction, types::Json as SqlJson};

use super::{
    AuditEngagement, AuditSelection, PinnedSelection, SelectedCheckMeta, WithdrawnMeta,
    receipt_error,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    check_review_store::{self as reviews, Receipt},
    checks::{CheckStatus, SelfReportedSource},
    errors::{self, not_found},
    evidence_retention::redactions,
    external_findings::{RECORDED_BY, REPORT_COLUMNS, Report},
    people::{PersonRef, person_sql, profile_display_name_sql},
};

#[derive(sqlx::FromRow)]
struct NamedCheckRow {
    check_id: String,
    evidence_revision_digest: String,
    title: String,
    status: Option<String>,
    repository: Option<String>,
    checked_at: Option<String>,
    self_reported: Option<SqlJson<SelfReportedSource>>,
    tombstoned_at: Option<DateTime<Utc>>,
    redaction_id: Option<i64>,
    withdrawn_by_member_id: Option<String>,
    withdrawn_by_name: Option<String>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
    withdrawn_at: Option<DateTime<Utc>>,
    withdrawn_reason: Option<String>,
}

#[derive(sqlx::FromRow)]
struct NamedReportRow {
    finding_id: String,
    report_id: String,
    title: String,
    revision_number: i32,
    withdrawn_by_member_id: Option<String>,
    withdrawn_by_name: Option<String>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
    withdrawn_at: Option<DateTime<Utc>>,
    withdrawn_reason: Option<String>,
}

/// The selected check revisions and external reports, each with its title, redaction status, and
/// withdrawal metadata, in the order `selections` lists them.
pub(super) async fn named_selections(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    limit: i64,
) -> Result<Vec<PinnedSelection>, AppError> {
    let checks: Vec<NamedCheckRow> = sqlx::query_as(concat!(
        "SELECT pin.check_id, pin.evidence_revision_digest,
                COALESCE(receipt.evidence->>'title', pin.check_id) AS title,
                receipt.evidence->>'status' AS status,
                receipt.evidence->>'repository' AS repository,
                receipt.evidence->>'checkedAt' AS checked_at,
                receipt.evidence->'selfReported' AS self_reported,
                receipt.tombstoned_at,
                pin.redaction_id,
                pin.withdrawn_by_member_id,
                ",
        profile_display_name_sql!("withdrawn_by"),
        " AS withdrawn_by_name, ",
        person_sql!("pin.workspace_id", "pin.withdrawn_by_member_id"),
        " AS withdrawn_by,
                pin.withdrawn_at,
                pin.withdrawn_reason
         FROM audit_engagement_checks pin
         JOIN review_evidence_receipts receipt
           ON (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
            = (pin.workspace_id, pin.check_id, pin.evidence_revision_digest)
         LEFT JOIN workspace_member_profiles withdrawn_by
           ON (withdrawn_by.workspace_id, withdrawn_by.member_id)
            = (pin.workspace_id, pin.withdrawn_by_member_id)
         WHERE pin.workspace_id = $1 AND pin.engagement_id = $2
         ORDER BY pin.check_id, pin.evidence_revision_digest LIMIT $3"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let reports: Vec<NamedReportRow> = sqlx::query_as(concat!(
        "SELECT pin.finding_id, pin.report_id, finding.title, report.revision_number,
                pin.withdrawn_by_member_id,
                ",
        profile_display_name_sql!("withdrawn_by"),
        " AS withdrawn_by_name, ",
        person_sql!("pin.workspace_id", "pin.withdrawn_by_member_id"),
        " AS withdrawn_by,
                pin.withdrawn_at,
                pin.withdrawn_reason
         FROM audit_engagement_reports pin
         JOIN external_finding_reports report
           ON (report.workspace_id, report.finding_id, report.id)
            = (pin.workspace_id, pin.finding_id, pin.report_id)
         JOIN external_findings finding
           ON (finding.workspace_id, finding.id) = (report.workspace_id, report.finding_id)
         LEFT JOIN workspace_member_profiles withdrawn_by
           ON (withdrawn_by.workspace_id, withdrawn_by.member_id)
            = (pin.workspace_id, pin.withdrawn_by_member_id)
         WHERE pin.workspace_id = $1 AND pin.engagement_id = $2
         ORDER BY pin.finding_id, pin.report_id LIMIT $3"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut out = Vec::with_capacity(checks.len() + reports.len());
    for row in checks {
        let mut title = row.title;
        let mut status = row.status.as_deref().and_then(|value| {
            serde_json::from_value::<CheckStatus>(serde_json::Value::String(value.to_owned())).ok()
        });
        let mut repository = row.repository;
        let mut checked_at = row
            .checked_at
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let mut self_reported = row.self_reported.map(|SqlJson(source)| Box::new(source));
        let mut original_digest = None;
        let mut redacted = false;
        let mut redaction = None;
        let mut redaction_missing = false;

        let restricted = engagement.restricts_checks() || row.redaction_id.is_some();
        if restricted && row.withdrawn_at.is_none() {
            if let Some(resolved) = redactions::resolve_check_redaction(
                connection,
                &engagement.workspace_id,
                &row.check_id,
                &row.evidence_revision_digest,
                row.redaction_id,
            )
            .await?
            {
                if let Some(redacted_title) = resolved
                    .payload
                    .get("title")
                    .and_then(serde_json::Value::as_str)
                {
                    title = redacted_title.to_owned();
                }
                status = resolved
                    .payload
                    .get("status")
                    .cloned()
                    .and_then(|value| serde_json::from_value::<CheckStatus>(value).ok());
                repository = resolved
                    .payload
                    .get("repository")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                checked_at = resolved
                    .payload
                    .get("checkedAt")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                    .map(|dt| dt.with_timezone(&Utc));
                self_reported = resolved
                    .payload
                    .get("selfReported")
                    .cloned()
                    .and_then(|value| serde_json::from_value::<SelfReportedSource>(value).ok())
                    .map(Box::new);
                original_digest = Some(row.evidence_revision_digest.clone());
                redacted = true;
                redaction = Some(Box::new(resolved.summary));
            } else if row.tombstoned_at.is_none() {
                redaction_missing = true;
            }
        }

        if row.tombstoned_at.is_some() && !redacted {
            status = None;
            repository = None;
            checked_at = None;
        }

        if member.is_reviewer() && (redaction_missing || row.withdrawn_at.is_some()) {
            self_reported = None;
            status = None;
            repository = None;
            checked_at = None;
            title = if row.withdrawn_at.is_some() {
                "[Withdrawn]".to_owned()
            } else {
                "[Redacted]".to_owned()
            };
        }

        out.push(PinnedSelection::Check {
            check_id: row.check_id,
            evidence_revision_digest: row.evidence_revision_digest,
            title,
            status,
            repository,
            checked_at,
            self_reported,
            original_digest,
            redacted,
            redaction,
            redaction_missing,
            tombstoned_at: row.tombstoned_at,
            withdrawn_by_member_id: row.withdrawn_by_member_id,
            withdrawn_by_name: row.withdrawn_by_name,
            withdrawn_by: row.withdrawn_by,
            withdrawn_at: row.withdrawn_at,
            withdrawn_reason: row.withdrawn_reason,
        });
    }

    for row in reports {
        let title = if member.is_reviewer() && row.withdrawn_at.is_some() {
            "Withdrawn report".to_owned()
        } else {
            row.title
        };
        out.push(PinnedSelection::Report {
            finding_id: row.finding_id,
            report_id: row.report_id,
            title,
            revision_number: row.revision_number,
            withdrawn_by_member_id: row.withdrawn_by_member_id,
            withdrawn_by_name: row.withdrawn_by_name,
            withdrawn_by: row.withdrawn_by,
            withdrawn_at: row.withdrawn_at,
            withdrawn_reason: row.withdrawn_reason,
        });
    }

    Ok(out)
}

pub(super) async fn selections(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
    limit: Option<i64>,
) -> Result<Vec<AuditSelection>, AppError> {
    let checks = sqlx::query_as::<_, (String, String)>(
        "SELECT check_id, evidence_revision_digest FROM audit_engagement_checks
         WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY check_id, evidence_revision_digest LIMIT $3",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let reports = sqlx::query_as::<_, (String, String)>(
        "SELECT finding_id, report_id FROM audit_engagement_reports
         WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY finding_id, report_id LIMIT $3",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(checks
        .into_iter()
        .map(
            |(check_id, evidence_revision_digest)| AuditSelection::Check {
                check_id,
                evidence_revision_digest,
            },
        )
        .chain(
            reports
                .into_iter()
                .map(|(finding_id, report_id)| AuditSelection::Report {
                    finding_id,
                    report_id,
                }),
        )
        .collect())
}

pub(super) async fn selected_check(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
    check_id: &str,
    digest: &str,
) -> Result<Receipt, AppError> {
    let meta = selected_check_meta(tx, member, engagement, check_id, digest).await?;
    if meta.withdrawn_at.is_some() {
        return Err(errors::forbidden(ErrorCode::AuditRecordWithdrawn));
    }
    reviews::receipt(tx, member, check_id, digest)
        .await
        .map_err(receipt_error)
}

pub(super) async fn selected_check_meta(
    tx: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    check_id: &str,
    digest: &str,
) -> Result<SelectedCheckMeta, AppError> {
    sqlx::query_as(concat!(
        "SELECT c.withdrawn_by_member_id, ",
        profile_display_name_sql!("p"),
        " AS withdrawn_by_name,
                c.withdrawn_at, c.withdrawn_reason, c.redaction_id
         FROM audit_engagement_checks c
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (c.workspace_id, c.withdrawn_by_member_id)
         WHERE c.workspace_id = $1 AND c.engagement_id = $2
           AND c.check_id = $3 AND c.evidence_revision_digest = $4
           AND ($5::date IS NULL OR c.effective_on >= $5) AND c.effective_on < $6"
    ))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(check_id)
    .bind(digest)
    .bind(engagement.window().from)
    .bind(engagement.window().until)
    .fetch_optional(tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

pub(super) async fn selected_report_withdrawal(
    tx: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    finding_id: &str,
    report_id: &str,
) -> Result<WithdrawnMeta, AppError> {
    sqlx::query_as(concat!(
        "SELECT selection.withdrawn_by_member_id,
                ",
        profile_display_name_sql!("p"),
        " AS withdrawn_by_name,
                selection.withdrawn_at,
                selection.withdrawn_reason
         FROM audit_engagement_reports selection
         JOIN external_finding_reports r ON (r.workspace_id, r.finding_id, r.id) =
             (selection.workspace_id, selection.finding_id, selection.report_id)
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (selection.workspace_id, selection.withdrawn_by_member_id)
         WHERE selection.workspace_id = $1 AND selection.engagement_id = $2
           AND selection.finding_id = $3 AND selection.report_id = $4
           AND ($5::date IS NULL OR r.assessed_on >= $5) AND r.assessed_on < $6"
    ))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(finding_id)
    .bind(report_id)
    .bind(engagement.window().from)
    .bind(engagement.window().until)
    .fetch_optional(tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

pub(super) async fn selected_report(
    tx: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    finding_id: &str,
    report_id: &str,
) -> Result<Report, AppError> {
    let withdrawn =
        selected_report_withdrawal(&mut *tx, member, engagement, finding_id, report_id).await?;
    if withdrawn.withdrawn_at.is_some() {
        return Err(errors::forbidden(ErrorCode::AuditRecordWithdrawn));
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM audit_engagement_reports selection
         JOIN external_finding_reports r ON (r.workspace_id, r.finding_id, r.id) =
             (selection.workspace_id, selection.finding_id, selection.report_id)
         WHERE selection.workspace_id = $1 AND selection.engagement_id = $2
           AND selection.finding_id = $3 AND selection.report_id = $4
           AND ($5::date IS NULL OR r.assessed_on >= $5) AND r.assessed_on < $6"
    )))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(finding_id)
    .bind(report_id)
    .bind(engagement.window().from)
    .bind(engagement.window().until)
    .fetch_optional(tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}
