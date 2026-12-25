//! The single audit-period rule shared by evidence selection checks, the preview route and engagement creation.
//! A period engagement takes evidence dated inside its period; a point-in-time engagement takes
//! evidence dated up to and including its as-of date.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AuditSelection, MAX_SELECTIONS, assurance::ScopeEntryRef, check_digest, document_versions,
    manual_evidence, pin_check, policies, policy_rosters, prowler,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, invalid},
    validation::positive_id,
};

/// The date a record is judged by and what that date means.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GoverningDateKind {
    /// UTC date the pull request behind a GitHub capture merged.
    PullRequestMerged,
    /// UTC date a check without a GitHub capture was observed.
    Checked,
    /// Date an external report was assessed.
    Assessed,
    /// Date a custodian recorded manual evidence for.
    EvidenceDated,
    /// UTC date a retained Prowler result was observed.
    Observed,
    /// Date a published policy revision came into force.
    InForce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Governing {
    pub(super) date: NaiveDate,
    pub(super) kind: GoverningDateKind,
}

impl Governing {
    pub(super) fn checked_at(time: DateTime<Utc>) -> Self {
        Self {
            date: time.date_naive(),
            kind: GoverningDateKind::Checked,
        }
    }

    pub(super) fn inside(&self, window: EvidenceWindow) -> bool {
        window.contains(self.date)
    }
}

/// The UTC dates selected evidence must fall in. An operating period is half-open: its first
/// day is included and its end date is not. A point-in-time engagement takes everything up to
/// and including its as-of date.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EvidenceWindow {
    /// First included date; none for a point-in-time engagement.
    pub(crate) from: Option<NaiveDate>,
    /// First excluded date.
    pub(crate) until: NaiveDate,
}

impl EvidenceWindow {
    pub(crate) fn period(from: NaiveDate, until: NaiveDate) -> Self {
        Self {
            from: Some(from),
            until,
        }
    }

    pub(crate) fn as_of(date: NaiveDate) -> Option<Self> {
        date.succ_opt().map(|until| Self { from: None, until })
    }

    pub(crate) fn contains(&self, date: NaiveDate) -> bool {
        self.from.is_none_or(|from| date >= from) && date < self.until
    }
}

/// Where an engagement's UTC period stands today. A period is half-open: its first date is included and its end date is not.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeriodState {
    /// The first included date is still ahead.
    NotStarted,
    InProgress,
    /// The end date has been reached.
    Ended,
}

impl TryFrom<String> for PeriodState {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "not_started" => Ok(Self::NotStarted),
            "in_progress" => Ok(Self::InProgress),
            "ended" => Ok(Self::Ended),
            _ => Err("unknown period state"),
        }
    }
}

/// Selected next to the engagement's own columns so every read answers `PeriodState` from the database clock, never from the client's.
pub(super) const PERIOD_STATE_SQL: &str = "CASE
    WHEN period_until <= (now() AT TIME ZONE 'UTC')::date THEN 'ended'
    WHEN period_from > (now() AT TIME ZONE 'UTC')::date THEN 'not_started'
    ELSE 'in_progress'
END AS period_state";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeriodStatus {
    InPeriod,
    OutsidePeriod,
    Unavailable,
}

/// A record named for the period check. Check digests may be omitted to use the current revision.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum PeriodRecord {
    Check {
        #[serde(rename = "checkId")]
        check_id: String,
        #[serde(
            default,
            rename = "evidenceRevisionDigest",
            skip_serializing_if = "Option::is_none"
        )]
        evidence_revision_digest: Option<String>,
    },
    Report {
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "reportId")]
        report_id: String,
    },
    ManualEvidence {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "manualEvidenceId")]
        manual_evidence_id: String,
    },
    Prowler {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "controlRevision")]
        control_revision: i32,
        #[serde(rename = "prowlerEvidenceId")]
        prowler_evidence_id: String,
    },
    DocumentVersion {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "pinId")]
        pin_id: String,
    },
    /// A document version uploaded on an evidence request submission, judged by its evidence date.
    EvidenceRequestUpload {
        #[serde(rename = "controlId")]
        control_id: String,
        #[serde(rename = "evidenceRequestId")]
        evidence_request_id: String,
        attempt: i32,
    },
    /// A policy, judged by the published revisions in force in the window.
    Policy {
        #[serde(rename = "policyId")]
        policy_id: String,
    },
    /// A specific published policy revision, judged by whether it was in force during the window.
    PolicyVersion {
        #[serde(rename = "policyId")]
        policy_id: String,
        revision: i32,
    },
    /// A dated acknowledgement roster for a published policy revision, judged by its as-of date.
    PolicyRoster {
        #[serde(rename = "policyId")]
        policy_id: String,
        revision: i32,
        #[serde(rename = "asOfOn")]
        as_of_on: NaiveDate,
        #[serde(default, rename = "roundId", skip_serializing_if = "Option::is_none")]
        round_id: Option<String>,
    },
}

impl From<&AuditSelection> for PeriodRecord {
    fn from(selection: &AuditSelection) -> Self {
        match selection {
            AuditSelection::Check {
                check_id,
                evidence_revision_digest,
            } => Self::Check {
                check_id: check_id.clone(),
                evidence_revision_digest: Some(evidence_revision_digest.clone()),
            },
            AuditSelection::Report {
                finding_id,
                report_id,
            } => Self::Report {
                finding_id: finding_id.clone(),
                report_id: report_id.clone(),
            },
        }
    }
}

impl From<&manual_evidence::ManualEvidenceSelection> for PeriodRecord {
    fn from(selection: &manual_evidence::ManualEvidenceSelection) -> Self {
        Self::ManualEvidence {
            control_id: selection.control_id.clone(),
            manual_evidence_id: selection.manual_evidence_id.clone(),
        }
    }
}

impl From<&document_versions::DocumentVersionSelection> for PeriodRecord {
    fn from(selection: &document_versions::DocumentVersionSelection) -> Self {
        Self::DocumentVersion {
            control_id: selection.control_id.clone(),
            pin_id: selection.pin_id.clone(),
        }
    }
}

impl From<&document_versions::EvidenceRequestUploadSelection> for PeriodRecord {
    fn from(selection: &document_versions::EvidenceRequestUploadSelection) -> Self {
        Self::EvidenceRequestUpload {
            control_id: selection.control_id.clone(),
            evidence_request_id: selection.evidence_request_id.clone(),
            attempt: selection.attempt,
        }
    }
}

impl From<&prowler::ProwlerEvidenceSelection> for PeriodRecord {
    fn from(selection: &prowler::ProwlerEvidenceSelection) -> Self {
        Self::Prowler {
            control_id: selection.control_id.clone(),
            control_revision: selection.control_revision,
            prowler_evidence_id: selection.prowler_evidence_id.clone(),
        }
    }
}

impl From<&policies::PolicyVersionSelection> for PeriodRecord {
    fn from(selection: &policies::PolicyVersionSelection) -> Self {
        Self::PolicyVersion {
            policy_id: selection.policy_id.clone(),
            revision: selection.revision,
        }
    }
}

impl From<&policy_rosters::PolicyRosterSelection> for PeriodRecord {
    fn from(selection: &policy_rosters::PolicyRosterSelection) -> Self {
        Self::PolicyRoster {
            policy_id: selection.policy_id.clone(),
            revision: selection.revision,
            as_of_on: selection.as_of_on,
            round_id: selection.round_id.clone(),
        }
    }
}

/// The server's answer for one record. Unavailable records carry no date.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RecordPeriod {
    record: PeriodRecord,
    status: PeriodStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    governing_date: Option<NaiveDate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    governing_date_kind: Option<GoverningDateKind>,
    /// Revisions of a policy in force in the window, first one first; these are the ones the
    /// engagement takes. Only the period preview names them, and only for a policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_revisions: Option<Vec<i32>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeriodPreviewRequest {
    /// First included UTC date of an operating period. Not with `asOfOn`.
    #[serde(default)]
    period_from: Option<NaiveDate>,
    /// First excluded UTC date of an operating period. Not with `asOfOn`.
    #[serde(default)]
    period_until: Option<NaiveDate>,
    /// As-of date of a point-in-time engagement: evidence up to and including it.
    #[serde(default)]
    as_of_on: Option<NaiveDate>,
    #[schema(max_items = 50)]
    records: Vec<PeriodRecord>,
}

/// The window an engagement's dates name: an as-of date alone, or a period alone.
pub(super) fn window_of(
    period_from: Option<NaiveDate>,
    period_until: Option<NaiveDate>,
    as_of_on: Option<NaiveDate>,
) -> Option<EvidenceWindow> {
    match (period_from, period_until, as_of_on) {
        (None, None, Some(date)) => EvidenceWindow::as_of(date),
        (Some(from), Some(until), None) if from < until => {
            Some(EvidenceWindow::period(from, until))
        }
        _ => None,
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeriodPreview {
    access: Member,
    /// One answer per requested record, in request order. Check records requested without a digest return the current one.
    records: Vec<RecordPeriod>,
}

/// Body of a 409 from engagement creation or a change of its assurance.
#[derive(Serialize, ToSchema)]
pub struct CreateConflict {
    pub(super) error: ErrorCode,
    /// Present with `selection_unavailable` only: every refused record with its reason. Accepted records are not listed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused: Vec<RecordPeriod>,
    /// Present with `scope_entry_not_in_scope` only: every refused scope entry with the days the
    /// scope register holds it in scope. Accepted entries are not listed.
    #[serde(rename = "scopeEntries", skip_serializing_if = "Vec::is_empty")]
    scope_entries: Vec<ScopeEntryRef>,
}

impl CreateConflict {
    pub(super) fn scope(error: ErrorCode, scope_entries: Vec<ScopeEntryRef>) -> Self {
        Self {
            error,
            refused: Vec::new(),
            scope_entries,
        }
    }
}

fn answer(record: PeriodRecord, evaluated: Option<(Governing, bool)>) -> RecordPeriod {
    match evaluated {
        Some((governing, in_period)) => RecordPeriod {
            status: if in_period {
                PeriodStatus::InPeriod
            } else {
                PeriodStatus::OutsidePeriod
            },
            record,
            governing_date: Some(governing.date),
            governing_date_kind: Some(governing.kind),
            policy_revisions: None,
        },
        None => RecordPeriod {
            record,
            status: PeriodStatus::Unavailable,
            governing_date: None,
            governing_date_kind: None,
            policy_revisions: None,
        },
    }
}

fn valid_record(record: &PeriodRecord) -> bool {
    let key = |value: &str| !value.is_empty() && value.len() <= 256 && !value.contains('\0');
    match record {
        PeriodRecord::Check {
            check_id,
            evidence_revision_digest,
        } => {
            key(check_id)
                && evidence_revision_digest
                    .as_deref()
                    .is_none_or(crate::check_review::valid_revision)
        }
        PeriodRecord::Report {
            finding_id,
            report_id,
        } => key(finding_id) && key(report_id),
        PeriodRecord::ManualEvidence {
            control_id,
            manual_evidence_id,
        } => positive_id(control_id).is_ok() && positive_id(manual_evidence_id).is_ok(),
        PeriodRecord::Prowler {
            control_id,
            control_revision,
            prowler_evidence_id,
        } => {
            *control_revision > 0
                && positive_id(control_id).is_ok()
                && positive_id(prowler_evidence_id).is_ok()
        }
        PeriodRecord::DocumentVersion { control_id, pin_id } => {
            positive_id(control_id).is_ok() && positive_id(pin_id).is_ok()
        }
        PeriodRecord::EvidenceRequestUpload {
            control_id,
            evidence_request_id,
            attempt,
        } => {
            *attempt > 0
                && positive_id(control_id).is_ok()
                && positive_id(evidence_request_id).is_ok()
        }
        PeriodRecord::Policy { policy_id } => positive_id(policy_id).is_ok(),
        PeriodRecord::PolicyVersion {
            policy_id,
            revision,
        } => positive_id(policy_id).is_ok() && *revision > 0,
        PeriodRecord::PolicyRoster {
            policy_id,
            revision,
            round_id,
            ..
        } => {
            positive_id(policy_id).is_ok()
                && *revision > 0
                && round_id.as_deref().is_none_or(|id| positive_id(id).is_ok())
        }
    }
}

/// Resolve the governing date and in-period verdict of one record in the member's workspace.
/// Anything the member cannot read, or that cannot be judged, resolves to `None`.
async fn evaluate(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    record: &mut PeriodRecord,
    window: EvidenceWindow,
) -> Result<Option<(Governing, bool)>, AppError> {
    let by_date = |governing: Option<Governing>| governing.map(|g| (g, g.inside(window)));
    Ok(match record {
        PeriodRecord::Check {
            check_id,
            evidence_revision_digest,
        } => {
            let digest = match evidence_revision_digest {
                Some(digest) => digest.clone(),
                None => match check_digest(state, tx, member, check_id).await? {
                    Some(digest) => digest,
                    None => return Ok(None),
                },
            };
            let resolved = pin_check(state, tx, member, check_id, &digest).await;
            *evidence_revision_digest = Some(digest);
            match resolved {
                Ok(governing) => by_date(Some(governing)),
                Err(failure) => return lookup_failure(failure).map(by_date),
            }
        }
        PeriodRecord::Report {
            finding_id,
            report_id,
        } => by_date(report_governing(tx, &member.workspace_id, finding_id, report_id).await?),
        PeriodRecord::ManualEvidence {
            control_id,
            manual_evidence_id,
        } => by_date(
            manual_evidence::governing(tx, &member.workspace_id, control_id, manual_evidence_id)
                .await?,
        ),
        PeriodRecord::Prowler {
            control_id,
            control_revision,
            prowler_evidence_id,
        } => by_date(
            prowler::governing(
                tx,
                &member.workspace_id,
                control_id,
                *control_revision,
                prowler_evidence_id,
            )
            .await?,
        ),
        PeriodRecord::DocumentVersion { control_id, pin_id } => by_date(
            document_versions::governing(tx, &member.workspace_id, control_id, pin_id).await?,
        ),
        PeriodRecord::EvidenceRequestUpload {
            control_id,
            evidence_request_id,
            attempt,
        } => by_date(
            document_versions::governing_request_upload(
                tx,
                &member.workspace_id,
                control_id,
                evidence_request_id,
                *attempt,
            )
            .await?,
        ),
        PeriodRecord::Policy { policy_id } => {
            by_date(policies::governing(tx, &member.workspace_id, policy_id, window).await?)
        }
        PeriodRecord::PolicyVersion {
            policy_id,
            revision,
        } => {
            policies::assess_version(tx, &member.workspace_id, policy_id, *revision, window).await?
        }
        PeriodRecord::PolicyRoster {
            policy_id,
            revision,
            as_of_on,
            round_id,
        } => {
            policy_rosters::assess_roster(
                tx,
                &member.workspace_id,
                policy_rosters::RosterTarget {
                    policy_id,
                    revision: *revision,
                    as_of_on: *as_of_on,
                    round_id: round_id.as_deref(),
                },
                window,
            )
            .await?
        }
    })
}

/// Records that are missing, withdrawn, stale or unreadable are unavailable. A server error is never a verdict on the record, so it stays a failure of the request.
fn lookup_failure(failure: AppError) -> Result<Option<Governing>, AppError> {
    if failure.status().is_server_error() {
        Err(failure)
    } else {
        Ok(None)
    }
}

async fn report_governing(
    connection: &mut PgConnection,
    workspace_id: &str,
    finding_id: &str,
    report_id: &str,
) -> Result<Option<Governing>, AppError> {
    Ok(sqlx::query_scalar::<_, NaiveDate>(
        "SELECT assessed_on FROM external_finding_reports WHERE workspace_id = $1 AND finding_id = $2 AND id = $3",
    )
    .bind(workspace_id)
    .bind(finding_id)
    .bind(report_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|date| Governing {
        date,
        kind: GoverningDateKind::Assessed,
    }))
}

async fn assess(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    mut record: PeriodRecord,
    window: EvidenceWindow,
) -> Result<RecordPeriod, AppError> {
    let evaluated = evaluate(state, tx, member, &mut record, window).await?;
    Ok(answer(record, evaluated))
}

/// A check revision `refusals` pinned: its row is locked and its receipt stored.
pub(super) struct PinnedCheck {
    pub(super) check_id: String,
    pub(super) digest: String,
    pub(super) effective_on: NaiveDate,
}

/// Judge every selected record of a create request and list those that cannot be included. Answers
/// the checks it pinned, for `attach_checks`.
pub(super) async fn refusals(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    records: Vec<PeriodRecord>,
    window: EvidenceWindow,
) -> Result<Vec<PinnedCheck>, AppError> {
    let mut pinned = Vec::new();
    let mut refused = Vec::new();
    for record in records {
        let assessed = assess(state, tx, member, record, window).await?;
        if assessed.status != PeriodStatus::InPeriod {
            refused.push(assessed);
        } else if let (
            PeriodRecord::Check {
                check_id,
                evidence_revision_digest: Some(digest),
            },
            Some(effective_on),
        ) = (assessed.record, assessed.governing_date)
        {
            pinned.push(PinnedCheck {
                check_id,
                digest,
                effective_on,
            });
        }
    }
    if refused.is_empty() {
        Ok(pinned)
    } else {
        let refusal = CreateConflict {
            error: ErrorCode::SelectionUnavailable,
            refused,
            scope_entries: Vec::new(),
        };
        Err(AppError::with_payload(
            StatusCode::CONFLICT,
            refusal.error,
            refusal,
        ))
    }
}

/// Adds to every policy that is in the period the revisions the engagement would take.
async fn name_policy_revisions(
    connection: &mut PgConnection,
    workspace_id: &str,
    records: &mut [RecordPeriod],
    window: EvidenceWindow,
) -> Result<(), AppError> {
    let policy_of = |answer: &RecordPeriod| match (&answer.record, answer.status) {
        (PeriodRecord::Policy { policy_id }, PeriodStatus::InPeriod) => positive_id(policy_id).ok(),
        _ => None,
    };
    let policy_ids: Vec<i64> = records.iter().filter_map(policy_of).collect();
    let in_force = policies::in_force(connection, workspace_id, &policy_ids, window).await?;
    for answer in records {
        if let Some(policy_id) = policy_of(answer) {
            answer.policy_revisions = Some(
                in_force
                    .iter()
                    .filter(|(id, _, _)| *id == policy_id)
                    .map(|(_, revision, _)| *revision)
                    .collect(),
            );
        }
    }
    Ok(())
}

#[utoipa::path(
    post, path = "/api/audit-engagements/period-preview", operation_id = "previewAuditPeriod",
    request_body = PeriodPreviewRequest,
    responses(
        (status = 200, description = "Per-record governing date and period result, using the rule engagement creation applies", body = PeriodPreview),
        (status = 400, description = "Invalid period or records", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin refused", body = ApiError),
        (status = 404, description = "Operator-scoped preview unavailable", body = ApiError),
        (status = 500, description = "Preview could not be computed, for example when selected evidence could not be read", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PeriodPreviewRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<PeriodPreview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let window = window_of(input.period_from, input.period_until, input.as_of_on);
    let Some(window) = window.filter(|_| {
        !input.records.is_empty()
            && input.records.len() <= MAX_SELECTIONS
            && input.records.iter().all(valid_record)
    }) else {
        return Err(invalid());
    };
    let check_ids: Vec<String> = input
        .records
        .iter()
        .filter_map(|record| match record {
            PeriodRecord::Check { check_id, .. } => Some(check_id.clone()),
            _ => None,
        })
        .collect();
    super::prelock_checks_for_share(&mut tx, &member.workspace_id, &check_ids, None, &[], None)
        .await?;
    let mut records = Vec::with_capacity(input.records.len());
    for record in input.records {
        records.push(assess(&state, &mut tx, &member, record, window).await?);
    }
    name_policy_revisions(&mut tx, &member.workspace_id, &mut records, window).await?;
    // Nothing is committed: resolving a revision may stage a receipt that only creation keeps.
    drop(tx);
    Ok(Json(PeriodPreview {
        access: member,
        records,
    }))
}
