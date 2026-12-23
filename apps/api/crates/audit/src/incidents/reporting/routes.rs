//! Records whether a law's reporting duty applies to an incident, and the reports that were sent.
//!
//! Both stay open on a closed incident: a final report is often due weeks after the incident is over.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    access::Member,
    errors::{self, conflict, invalid, invalid_code, not_found},
    validation::positive_id,
};

use super::{
    laws::{LawRule, ReportRule, rule_of},
    store::write_deadlines,
    types::{
        AuthorityReport, DecideReportingDuty, RecordAuthorityReport, ReportStart,
        ReportingDecision, ReportingLaw,
    },
};
use crate::incidents::{
    constants::{TEXT_MAX, TITLE_MAX},
    exercise::operator_detail,
    store::{
        Idempotency, append_system_timeline_entry, db_now, record_idempotency,
        record_incident_event,
    },
    types::{CsfFunction, IncidentDetailResponse, TimelineEntryKind},
    validation::{bind_request, optional_text, request_digest, valid_timestamp},
};

/// A moment as the timeline's sentences write it. The web app recognises those sentences to show them in the reader's
/// language (`apps/web/src/incidents/timelineText.ts`): change both together.
fn timestamp(value: DateTime<Utc>) -> String {
    value.format("%-d %b %Y, %H:%M UTC").to_string()
}

fn parse<T: serde::de::DeserializeOwned>(value: String) -> Result<T, AppError> {
    serde_json::from_value(serde_json::Value::String(value)).map_err(|_| not_found())
}

/// Locks the incident and refuses the save when it changed since the editor read it.
async fn lock_incident(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    incident_id: i64,
    expected_updated_at: DateTime<Utc>,
) -> Result<(), AppError> {
    let updated_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT updated_at FROM incidents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if updated_at != expected_updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    Ok(())
}

/// What a save says on the incident's timeline.
struct Entry<'a> {
    summary: &'a str,
    body: &'a str,
    operation: &'a str,
    request_id: &'a str,
    digest: &'a [u8; 32],
}

/// Marks the incident as changed and writes the timeline entry and the activity event of the save.
async fn note_change(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    incident_id: i64,
    now: DateTime<Utc>,
    entry: Entry<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE incidents SET updated_by_member_id = $3, updated_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    append_system_timeline_entry(
        tx,
        &member.workspace_id,
        incident_id,
        &member.member_id,
        now,
        TimelineEntryKind::Notification,
        Some(CsfFunction::Respond),
        entry.summary,
        entry.body,
        entry.operation,
        entry.request_id,
        entry.digest,
    )
    .await?;
    record_incident_event(
        tx,
        &member.workspace_id,
        &member.member_id,
        "incident_updated",
        incident_id,
        None,
    )
    .await
}

/// Refuses a moment that is still to come.
fn past(value: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Result<(), AppError> {
    if value.is_some_and(|at| at > now) {
        return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
    }
    Ok(())
}

#[utoipa::path(
    put, path = "/api/incidents/{id}/reporting/{law}", operation_id = "decideIncidentReporting",
    params(
        ("id" = String, Path, description = "Incident ID"),
        ("law" = ReportingLaw, Path, description = "The law whose reporting duty is decided")
    ),
    request_body = DecideReportingDuty,
    responses(
        (status = 200, description = "Decision saved with the deadline of every report the law asks for; also on a closed incident", body = IncidentDetailResponse),
        (status = 400, description = "Missing awareness time (aware_at_required), missing DORA classification time, a time in the future or before awareness (invalid_timestamp_order), a field of the other law, or no version named (expected_updated_at_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident not found in this workspace, or unknown law", body = ApiError),
        (status = 409, description = "The incident changed since it was read (revision_changed), or the request ID conflicts", body = ApiError),
        (status = 500, description = "Decision could not be saved", body = ApiError)
    )
)]
pub async fn decide_reporting_duty(
    State(state): State<AppState>,
    Path((id, law)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DecideReportingDuty>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let law: ReportingLaw = parse(law)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    input.reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    input.aware_at = input.aware_at.map(valid_timestamp).transpose()?;
    input.classified_at = input.classified_at.map(valid_timestamp).transpose()?;
    input.handled_at = input.handled_at.map(valid_timestamp).transpose()?;
    let is_other_law = match law {
        ReportingLaw::Nis2 => input.classified_at.is_some(),
        ReportingLaw::Dora => input.trust_service || input.handled_at.is_some(),
    };
    if is_other_law {
        return Err(invalid());
    }
    if input.decision == ReportingDecision::Applies {
        if input.aware_at.is_none() {
            return Err(invalid_code(ErrorCode::AwareAtRequired));
        }
        if law == ReportingLaw::Dora && input.classified_at.is_none() {
            return Err(invalid());
        }
    }
    if input.aware_at.is_none() && (input.classified_at.is_some() || input.handled_at.is_some()) {
        return Err(invalid_code(ErrorCode::AwareAtRequired));
    }
    for later in [input.classified_at, input.handled_at] {
        if later < input.aware_at && later.is_some() {
            return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
        }
    }

    // The version is no part of the decision, so a repeat of a recorded save is answered whether it names one or not.
    let expected_updated_at = input.expected_updated_at.take();
    let digest = request_digest("decide_reporting_duty", &input)?;
    let now = db_now(&mut tx).await?;
    let target = format!("{incident_id}:{}", law.as_str());
    if record_idempotency(
        &mut tx,
        &member,
        "decide_reporting_duty",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let response = operator_detail(&mut tx, member, incident_id, now).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(response));
    }
    for moment in [input.aware_at, input.classified_at, input.handled_at] {
        past(moment, now)?;
    }
    let expected_updated_at =
        expected_updated_at.ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    lock_incident(&mut tx, &member, incident_id, expected_updated_at).await?;

    // A report cannot have been sent before the awareness its deadline counts from.
    let first_sent = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT min(submitted_at) FROM incident_authority_reports
         WHERE workspace_id = $1 AND incident_id = $2 AND law = $3",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(law)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if first_sent.is_some() && first_sent < input.aware_at {
        return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
    }

    // Whoever decided stays named while only the times change.
    sqlx::query(
        "INSERT INTO incident_reporting_duties AS duty (
            workspace_id, incident_id, law, decision, reason, aware_at, classified_at,
            trust_service, handled_at, decided_by_member_id, decided_at, updated_by_member_id,
            updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $10, $11)
         ON CONFLICT (workspace_id, incident_id, law) DO UPDATE SET
            decision = EXCLUDED.decision,
            reason = EXCLUDED.reason,
            aware_at = EXCLUDED.aware_at,
            classified_at = EXCLUDED.classified_at,
            trust_service = EXCLUDED.trust_service,
            handled_at = EXCLUDED.handled_at,
            decided_by_member_id = CASE WHEN duty.decision = EXCLUDED.decision
                THEN duty.decided_by_member_id ELSE EXCLUDED.decided_by_member_id END,
            decided_at = CASE WHEN duty.decision = EXCLUDED.decision
                THEN duty.decided_at ELSE EXCLUDED.decided_at END,
            updated_by_member_id = EXCLUDED.updated_by_member_id,
            updated_at = EXCLUDED.updated_at",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(law)
    .bind(input.decision)
    .bind(&input.reason)
    .bind(input.aware_at)
    .bind(input.classified_at)
    .bind(input.trust_service)
    .bind(input.handled_at)
    .bind(&member.member_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if input.decision == ReportingDecision::Applies {
        write_deadlines(&mut tx, &member.workspace_id, incident_id, law).await?;
    }

    let name = rule_of(law).name;
    let (summary, mut body) = match input.decision {
        ReportingDecision::Applies => (
            format!("{name} reporting applies"),
            format!("{name} reporting was marked as applying to this incident."),
        ),
        ReportingDecision::NotApplicable => (
            format!("{name} reporting does not apply"),
            format!("{name} reporting was marked as not applying to this incident."),
        ),
    };
    for (label, moment) in [
        ("Became aware", input.aware_at),
        ("Classified as major", input.classified_at),
        ("Handling ended", input.handled_at),
    ] {
        if let Some(at) = moment {
            body.push_str(&format!(" {label}: {}.", timestamp(at)));
        }
    }
    note_change(
        &mut tx,
        &member,
        incident_id,
        now,
        Entry {
            summary: &summary,
            body: &body,
            operation: "reporting",
            request_id: &input.request_id,
            digest: &digest,
        },
    )
    .await?;

    let response = operator_detail(&mut tx, member, incident_id, now).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

/// The report whose sending starts the deadline of `rule`.
fn report_before(rule: &ReportRule) -> Option<AuthorityReport> {
    rule.limits.iter().find_map(|limit| match limit.limit.from {
        ReportStart::IncidentNotification => Some(AuthorityReport::IncidentNotification),
        ReportStart::InitialNotification => Some(AuthorityReport::InitialNotification),
        ReportStart::IntermediateReport => Some(AuthorityReport::IntermediateReport),
        ReportStart::Aware | ReportStart::Classified | ReportStart::Handled => None,
    })
}

fn report_rule(
    law: &'static LawRule,
    report: AuthorityReport,
) -> Result<&'static ReportRule, AppError> {
    law.reports
        .iter()
        .find(|rule| rule.report == report)
        .ok_or_else(not_found)
}

#[utoipa::path(
    put, path = "/api/incidents/{id}/reporting/{law}/reports/{report}", operation_id = "recordIncidentAuthorityReport",
    params(
        ("id" = String, Path, description = "Incident ID"),
        ("law" = ReportingLaw, Path, description = "The law that asks for the report"),
        ("report" = AuthorityReport, Path, description = "The report that was sent")
    ),
    request_body = RecordAuthorityReport,
    responses(
        (status = 200, description = "Report recorded, or taken back with a null submittedAt, and the deadlines that count from it worked out again; also on a closed incident", body = IncidentDetailResponse),
        (status = 400, description = "A time in the future or before the report it follows (invalid_timestamp_order), a report it follows that is not recorded yet (earlier_report_required), a missing reason for a late report where the law asks for one (delay_reason_required), or no version named (expected_updated_at_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or capability refused", body = ApiError),
        (status = 404, description = "Incident not found in this workspace, the law does not apply to it, or the law asks for no such report", body = ApiError),
        (status = 409, description = "The incident changed since it was read (revision_changed), or the request ID conflicts", body = ApiError),
        (status = 500, description = "Report could not be recorded", body = ApiError)
    )
)]
pub async fn record_authority_report(
    State(state): State<AppState>,
    Path((id, law, report)): Path<(String, String, String)>,
    headers: HeaderMap,
    payload: Result<Json<RecordAuthorityReport>, JsonRejection>,
) -> Result<Json<IncidentDetailResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let incident_id = positive_id(&id)?;
    let law: ReportingLaw = parse(law)?;
    let report: AuthorityReport = parse(report)?;
    let law_rule = rule_of(law);
    let rule = report_rule(law_rule, report)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    input.submitted_at = input.submitted_at.map(valid_timestamp).transpose()?;
    input.latest_update_at = input.latest_update_at.map(valid_timestamp).transpose()?;
    input.reference = optional_text(input.reference.as_deref(), TITLE_MAX)?;
    input.delay_reason = optional_text(input.delay_reason.as_deref(), TEXT_MAX)?;
    if input.latest_update_at.is_some() && report != AuthorityReport::IntermediateReport {
        return Err(invalid());
    }
    if input.submitted_at.is_none()
        && (input.latest_update_at.is_some()
            || input.reference.is_some()
            || input.delay_reason.is_some())
    {
        return Err(invalid());
    }
    if input.latest_update_at.is_some() && input.latest_update_at < input.submitted_at {
        return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
    }

    let expected_updated_at = input.expected_updated_at.take();
    let digest = request_digest("record_authority_report", &input)?;
    let now = db_now(&mut tx).await?;
    let target = format!("{incident_id}:{}:{}", law.as_str(), report.label());
    if record_idempotency(
        &mut tx,
        &member,
        "record_authority_report",
        &target,
        &input.request_id,
        &digest,
    )
    .await?
        == Idempotency::Replay
    {
        let response = operator_detail(&mut tx, member, incident_id, now).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(response));
    }
    past(input.submitted_at, now)?;
    past(input.latest_update_at, now)?;
    let expected_updated_at =
        expected_updated_at.ok_or_else(|| invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    lock_incident(&mut tx, &member, incident_id, expected_updated_at).await?;

    let aware_at = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT aware_at FROM incident_reporting_duties
         WHERE workspace_id = $1 AND incident_id = $2 AND law = $3 AND decision = 'applies'",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(law)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let sent = sqlx::query_as::<_, (AuthorityReport, DateTime<Utc>)>(
        "SELECT report, submitted_at FROM incident_authority_reports
         WHERE workspace_id = $1 AND incident_id = $2 AND law = $3 AND submitted_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(law)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let sent_at = |wanted: AuthorityReport| {
        sent.iter()
            .find(|(report, _)| *report == wanted)
            .map(|(_, at)| *at)
    };
    // The reports that follow this one, whose deadlines count from it.
    let first_following = law_rule
        .reports
        .iter()
        .filter(|other| report_before(other) == Some(report))
        .filter_map(|other| sent_at(other.report))
        .min();
    if let Some(submitted_at) = input.submitted_at {
        let earliest = match report_before(rule) {
            Some(before) => Some(
                sent_at(before).ok_or_else(|| invalid_code(ErrorCode::EarlierReportRequired))?,
            ),
            None => aware_at,
        };
        if earliest.is_some_and(|at| submitted_at < at)
            || first_following.is_some_and(|at| at < submitted_at)
        {
            return Err(invalid_code(ErrorCode::InvalidTimestampOrder));
        }
        sqlx::query(
            "INSERT INTO incident_authority_reports (
                workspace_id, incident_id, law, report, submitted_at, latest_update_at, reference,
                delay_reason, recorded_by_member_id, recorded_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (workspace_id, incident_id, law, report) DO UPDATE SET
                submitted_at = EXCLUDED.submitted_at,
                latest_update_at = EXCLUDED.latest_update_at,
                reference = EXCLUDED.reference,
                delay_reason = EXCLUDED.delay_reason,
                recorded_by_member_id = EXCLUDED.recorded_by_member_id,
                recorded_at = EXCLUDED.recorded_at",
        )
        .bind(&member.workspace_id)
        .bind(incident_id)
        .bind(law)
        .bind(report)
        .bind(submitted_at)
        .bind(input.latest_update_at)
        .bind(&input.reference)
        .bind(&input.delay_reason)
        .bind(&member.member_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    } else {
        if first_following.is_some() {
            return Err(invalid_code(ErrorCode::EarlierReportRequired));
        }
        // An optional report is owed only while it is recorded.
        let statement = if rule.optional {
            "DELETE FROM incident_authority_reports
             WHERE workspace_id = $1 AND incident_id = $2 AND law = $3 AND report = $4"
        } else {
            "UPDATE incident_authority_reports SET submitted_at = NULL, latest_update_at = NULL,
                reference = NULL, delay_reason = NULL, recorded_by_member_id = NULL,
                recorded_at = NULL
             WHERE workspace_id = $1 AND incident_id = $2 AND law = $3 AND report = $4"
        };
        sqlx::query(statement)
            .bind(&member.workspace_id)
            .bind(incident_id)
            .bind(law)
            .bind(report)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
    }
    write_deadlines(&mut tx, &member.workspace_id, incident_id, law).await?;

    // Lateness is judged against the deadline just written.
    let is_late = sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(submitted_at > due_at, false) FROM incident_authority_reports
         WHERE workspace_id = $1 AND incident_id = $2 AND law = $3 AND report = $4",
    )
    .bind(&member.workspace_id)
    .bind(incident_id)
    .bind(law)
    .bind(report)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .unwrap_or_default();
    if is_late && law_rule.delay_reason_required && input.delay_reason.is_none() {
        return Err(invalid_code(ErrorCode::DelayReasonRequired));
    }

    let name = law_rule.name;
    let label = report.label();
    let (summary, body) = match input.submitted_at {
        Some(at) => {
            let mut body = format!("The {name} {label} was sent on {}.", timestamp(at));
            if let Some(update) = input.latest_update_at {
                body.push_str(&format!(" Latest update sent on {}.", timestamp(update)));
            }
            if is_late {
                body.push_str(" This was after its deadline.");
            }
            (format!("{name} {label} recorded"), body)
        }
        None => (
            format!("{name} {label} taken back"),
            format!("The record that the {name} {label} was sent was taken back."),
        ),
    };
    note_change(
        &mut tx,
        &member,
        incident_id,
        now,
        Entry {
            summary: &summary,
            body: &body,
            operation: "authority-report",
            request_id: &input.request_id,
            digest: &digest,
        },
    )
    .await?;

    let response = operator_detail(&mut tx, member, incident_id, now).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
