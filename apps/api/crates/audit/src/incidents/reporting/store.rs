//! Reads the reporting duties of an incident and works out their deadlines.

use chrono::{DateTime, Duration, Utc};
use sqlx::{FromRow, PgConnection};

use crate::{
    AppError,
    errors::{self, not_found},
    people::{PersonRef, person_json},
};

use super::{
    laws::{LAWS, LawRule, REPORT_DUE_SOON_HOURS, Starts, rule_of},
    types::{
        AuthorityReport, IncidentAuthorityReport, IncidentNextReport, IncidentReportingDuty,
        ReportClockState, ReportingDecision, ReportingLaw,
    },
};

/// SQL: the first unsent report of incident `i` whose deadline runs, as one row `next_report`, or NULLs.
/// A duty a person ruled out no longer counts.
pub const NEXT_REPORT_SQL: &str = "LEFT JOIN LATERAL (
        SELECT report.law, report.report, report.due_at
        FROM incident_authority_reports report
        JOIN incident_reporting_duties duty
          ON (duty.workspace_id, duty.incident_id, duty.law)
           = (report.workspace_id, report.incident_id, report.law)
        WHERE (report.workspace_id, report.incident_id) = (i.workspace_id, i.id)
          AND duty.decision = 'applies'
          AND report.submitted_at IS NULL AND report.due_at IS NOT NULL
        ORDER BY report.due_at, report.law, report.report
        LIMIT 1
    ) next_report ON true";

pub fn clock_state(
    due_at: Option<DateTime<Utc>>,
    submitted_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> ReportClockState {
    match (due_at, submitted_at) {
        (Some(due), Some(sent)) if sent > due => ReportClockState::SentLate,
        (_, Some(_)) => ReportClockState::SentOnTime,
        (None, None) => ReportClockState::Unstarted,
        (Some(due), None) if now > due => ReportClockState::PastDeadline,
        (Some(due), None) if now >= due - Duration::hours(REPORT_DUE_SOON_HOURS) => {
            ReportClockState::DueSoon
        }
        (Some(_), None) => ReportClockState::Pending,
    }
}

pub fn next_report(
    law: Option<ReportingLaw>,
    report: Option<AuthorityReport>,
    due_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<IncidentNextReport> {
    Some(IncidentNextReport {
        law: law?,
        report: report?,
        due_at: due_at?,
        clock_state: clock_state(due_at, None, now),
    })
}

/// The unsent report of an incident's duties whose deadline comes first.
pub fn first_due(duties: &[IncidentReportingDuty]) -> Option<IncidentNextReport> {
    duties
        .iter()
        .flat_map(|duty| duty.reports.iter().map(move |report| (duty.law, report)))
        .filter(|(_, report)| report.submitted_at.is_none())
        .filter_map(|(law, report)| {
            Some(IncidentNextReport {
                law,
                report: report.report,
                due_at: report.due_at?,
                clock_state: report.clock_state,
            })
        })
        .min_by_key(|next| (next.due_at, next.law, next.report))
}

#[derive(Clone, FromRow)]
struct DutyRow {
    law: ReportingLaw,
    decision: ReportingDecision,
    reason: Option<String>,
    aware_at: Option<DateTime<Utc>>,
    classified_at: Option<DateTime<Utc>>,
    trust_service: bool,
    handled_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    decided_by: PersonRef,
    decided_at: DateTime<Utc>,
}

#[derive(Clone, FromRow)]
struct ReportRow {
    law: ReportingLaw,
    report: AuthorityReport,
    due_at: Option<DateTime<Utc>>,
    submitted_at: Option<DateTime<Utc>>,
    latest_update_at: Option<DateTime<Utc>>,
    reference: Option<String>,
    delay_reason: Option<String>,
    #[sqlx(json(nullable))]
    recorded_by: Option<PersonRef>,
}

async fn duty_rows(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
) -> Result<(Vec<DutyRow>, Vec<ReportRow>), AppError> {
    let decided_by = person_json("d.workspace_id", "d.decided_by_member_id");
    let duties = sqlx::query_as::<_, DutyRow>(sqlx::AssertSqlSafe(format!(
        "SELECT d.law, d.decision, d.reason, d.aware_at, d.classified_at, d.trust_service,
                d.handled_at, {decided_by} AS decided_by, d.decided_at
         FROM incident_reporting_duties d
         WHERE d.workspace_id = $1 AND d.incident_id = $2"
    )))
    .bind(workspace_id)
    .bind(incident_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(errors::database_unavailable)?;
    let recorded_by = person_json("r.workspace_id", "r.recorded_by_member_id");
    let reports = sqlx::query_as::<_, ReportRow>(sqlx::AssertSqlSafe(format!(
        "SELECT r.law, r.report, r.due_at, r.submitted_at, r.latest_update_at, r.reference,
                r.delay_reason,
                CASE WHEN r.recorded_by_member_id IS NOT NULL THEN {recorded_by} END AS recorded_by
         FROM incident_authority_reports r
         WHERE r.workspace_id = $1 AND r.incident_id = $2"
    )))
    .bind(workspace_id)
    .bind(incident_id)
    .fetch_all(conn)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((duties, reports))
}

fn starts(duty: &DutyRow, reports: &[ReportRow]) -> Starts {
    let sent = |report: AuthorityReport| {
        reports
            .iter()
            .find(|row| row.law == duty.law && row.report == report)
            .and_then(|row| row.latest_update_at.or(row.submitted_at))
    };
    Starts {
        aware_at: duty.aware_at,
        classified_at: duty.classified_at,
        handled_at: duty.handled_at,
        incident_notification_at: sent(AuthorityReport::IncidentNotification),
        initial_notification_at: sent(AuthorityReport::InitialNotification),
        intermediate_report_at: sent(AuthorityReport::IntermediateReport),
        trust_service: duty.trust_service,
        progress_reported: sent(AuthorityReport::ProgressReport).is_some(),
    }
}

/// Every law's duty on the incident, in the order of `LAWS`. `is_open` says that the incident is real and
/// not closed, so that a law of a framework in use still needs a decision.
pub async fn load_duties(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    is_open: bool,
    redact: bool,
    now: DateTime<Utc>,
) -> Result<Vec<IncidentReportingDuty>, AppError> {
    let (duties, reports) = duty_rows(conn, workspace_id, incident_id).await?;
    let frameworks = if is_open && duties.len() < LAWS.len() {
        frameworks_in_use(conn, workspace_id).await?
    } else {
        Vec::new()
    };
    Ok(LAWS
        .iter()
        .map(|rule| {
            let row = duties.iter().find(|row| row.law == rule.law);
            let needs_decision =
                row.is_none() && frameworks.iter().any(|name| name == rule.framework);
            duty(rule, row, &reports, needs_decision, redact, now)
        })
        .collect())
}

fn duty(
    rule: &LawRule,
    row: Option<&DutyRow>,
    reports: &[ReportRow],
    needs_decision: bool,
    redact: bool,
    now: DateTime<Utc>,
) -> IncidentReportingDuty {
    let shown = |text: &Option<String>| if redact { None } else { text.clone() };
    let views = row
        .filter(|row| row.decision == ReportingDecision::Applies)
        .map(|row| {
            let starts = starts(row, reports);
            rule.reports
                .iter()
                .filter_map(|report| {
                    let saved = reports
                        .iter()
                        .find(|saved| saved.law == rule.law && saved.report == report.report)?;
                    Some(IncidentAuthorityReport {
                        report: report.report,
                        citation: report.citation.to_owned(),
                        limits: report
                            .limits_for(&starts)
                            .iter()
                            .map(|rule| rule.limit)
                            .collect(),
                        due_at: saved.due_at,
                        clock_state: clock_state(saved.due_at, saved.submitted_at, now),
                        submitted_at: saved.submitted_at,
                        latest_update_at: saved.latest_update_at,
                        reference: shown(&saved.reference),
                        delay_reason: shown(&saved.delay_reason),
                        recorded_by: saved.recorded_by.clone(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    IncidentReportingDuty {
        law: rule.law,
        act: rule.act.to_owned(),
        source_url: rule.source_url.to_owned(),
        decision: row.map(|row| row.decision),
        needs_decision,
        reason: row.and_then(|row| shown(&row.reason)),
        aware_at: row.and_then(|row| row.aware_at),
        classified_at: row.and_then(|row| row.classified_at),
        trust_service: row.is_some_and(|row| row.trust_service),
        handled_at: row.and_then(|row| row.handled_at),
        decided_by: row.map(|row| row.decided_by.clone()),
        decided_at: row.map(|row| row.decided_at),
        delay_reason_required: rule.delay_reason_required,
        restricted_fields_redacted: redact,
        reports: views,
    }
}

/// The frameworks of the workspace's active packs.
async fn frameworks_in_use(
    conn: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar(
        "SELECT DISTINCT p.framework FROM framework_packs p
         WHERE p.workspace_id = $1
           AND COALESCE((SELECT a.active FROM framework_pack_activations a
                         WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                         ORDER BY a.id DESC LIMIT 1), false)",
    )
    .bind(workspace_id)
    .fetch_all(conn)
    .await
    .map_err(errors::database_unavailable)
}

/// Adds the reports a law asks for and writes the deadline of each from what is recorded now.
pub async fn write_deadlines(
    conn: &mut PgConnection,
    workspace_id: &str,
    incident_id: i64,
    law: ReportingLaw,
) -> Result<(), AppError> {
    let (duties, reports) = duty_rows(conn, workspace_id, incident_id).await?;
    let duty = duties
        .iter()
        .find(|row| row.law == law)
        .ok_or_else(not_found)?;
    let starts = starts(duty, &reports);
    for rule in rule_of(law).reports {
        let is_recorded = reports
            .iter()
            .any(|row| row.law == law && row.report == rule.report);
        if rule.optional && !is_recorded {
            continue;
        }
        sqlx::query(
            "INSERT INTO incident_authority_reports (workspace_id, incident_id, law, report, due_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (workspace_id, incident_id, law, report) DO UPDATE SET due_at = EXCLUDED.due_at",
        )
        .bind(workspace_id)
        .bind(incident_id)
        .bind(law)
        .bind(rule.report)
        .bind(rule.due_at(&starts))
        .execute(&mut *conn)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}
