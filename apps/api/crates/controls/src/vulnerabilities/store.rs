//! Database queries, SQL projections, authorization helpers, and audit logging for vulnerabilities.

use axum::{Extension, http::HeaderMap};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::vulnerability_primitives::format_human_date;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};

use super::{
    constants::PAGE_SIZE,
    exploited::{self, KnownExploited, LISTED_SQL},
    likelihood::{self, ExploitLikelihood, LIKELIHOOD_SQL},
    types::{
        ClosedTimeliness, FalsePositiveProposal, SeverityScale, Vulnerability,
        VulnerabilityAcceptance, VulnerabilityDetail, VulnerabilityHistoryEntry,
        VulnerabilityReviewerSelection, VulnerabilityScopeRef, VulnerabilitySeverity,
        VulnerabilitySource, VulnerabilityStatus, VulnerabilityTimeliness, cvss_tenths_to_score,
    },
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    capabilities::{Capability, Reach},
    config::DueSoonWindow,
    control_register::TODAY_UTC,
    errors::{self, conflict, forbidden, invalid, not_found},
    evidence_documents::names_as_seen_by,
    people::{self, PersonRef, owner_json, person_sql},
    route_guard::{self, APPROVE, Admits, OPENS_VULNERABILITIES},
    valid_id,
    validation::positive_id,
};

/// How the signed-in member may read the vulnerability register.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Reader {
    /// Manages the program and reads the whole register.
    Operator,
    /// Approves without managing the program: reads only vulnerabilities with an acceptance proposal.
    Approver,
    /// Reads only vulnerabilities selected in one of their open audit engagements.
    Reviewer,
}

impl Reader {
    /// How `member` reads the register; `None` for a role that never does.
    pub fn of(member: &Member) -> Option<Self> {
        if member.reach(Capability::ProgramManagement) == Some(Reach::Workspace) {
            Some(Self::Operator)
        } else if member.is_reviewer() {
            Some(Self::Reviewer)
        } else if member.has_approval() {
            Some(Self::Approver)
        } else {
            None
        }
    }

    /// SQL predicate: vulnerability `v` is visible to this reader, bound at `member_param`.
    pub fn visible_sql(self, member_param: &str) -> String {
        match self {
            Self::Operator => format!("({member_param}::text IS NOT NULL)"),
            Self::Approver => {
                format!("({member_param}::text IS NOT NULL AND {HAS_ACCEPTANCE_PROPOSAL_SQL})")
            }
            Self::Reviewer => reviewer_visible_sql(member_param),
        }
    }
}

/// SQL predicate: vulnerability `v` has an acceptance proposal, so approvers read it.
const HAS_ACCEPTANCE_PROPOSAL_SQL: &str = "EXISTS (
    SELECT 1 FROM vulnerability_acceptances proposal
    WHERE (proposal.workspace_id, proposal.vulnerability_id) = (v.workspace_id, v.id))";

/// SQL predicate: the owner of vulnerability `v` can open it, by the rules of [`Reader`].
fn owner_opens_sql() -> String {
    let holds = |admits: &Admits| admits.holder_sql("v.workspace_id", "v.owner_member_id");
    format!(
        "({} OR ({HAS_ACCEPTANCE_PROPOSAL_SQL} AND {}))",
        holds(&OPENS_VULNERABILITIES),
        holds(&APPROVE),
    )
}

/// Whether `member` may open the vulnerability `id`, by the rules of its page.
pub async fn vulnerability_open_to(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<bool, sqlx::Error> {
    let Some(reader) = Reader::of(member) else {
        return Ok(false);
    };
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM vulnerabilities v
                        WHERE v.workspace_id = $1 AND v.id = $2 AND {visible})",
        visible = reader.visible_sql("$3"),
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

/// Admits a program manager, an approver or a reviewer through `access::guard`; refuses any other role with 403.
pub async fn vulnerability_reader(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member, Reader), AppError> {
    let (tx, member) = access::guard(state, headers).await?;
    let reader = Reader::of(&member).ok_or_else(route_guard::wrong_role_error)?;
    Ok((tx, member, reader))
}

pub fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<i32> {
    window.map(|Extension(window)| i32::from(window.days()))
}

pub fn bind_session(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: Option<&str>,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if let Some(request_id) = request_id
        && !valid_id(request_id)
    {
        return Err(invalid());
    }
    Ok(())
}

pub fn request_digest(action: &str, request: &impl Serialize) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(request).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(action.as_bytes());
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

/// SQL expression for effective status of `v`, automatically returning expired acceptances to `open`.
pub const EFFECTIVE_STATUS_SQL: &str = "CASE WHEN v.status = 'accepted' AND v.accepted_expires_on < (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'open' ELSE v.status END";

/// SQL expression for whether `v`'s stored acceptance is expired.
pub const ACCEPTANCE_EXPIRED_SQL: &str = "(v.status = 'accepted' AND v.accepted_expires_on < (statement_timestamp() AT TIME ZONE 'UTC')::date)";

/// SQL expression for server-computed timeliness of `v` given a nullable due-soon window expression.
pub fn timeliness_sql(window_param: &str) -> String {
    format!(
        "CASE
            WHEN v.status = 'fixed' THEN v.closed_timeliness
            WHEN v.status = 'false_positive' THEN 'false_positive'
            WHEN v.status = 'accepted' AND v.accepted_expires_on >= {TODAY_UTC} THEN 'accepted'
            WHEN v.due_date < {TODAY_UTC} THEN 'open_past_due'
            WHEN {window_param}::int IS NOT NULL AND v.due_date <= {TODAY_UTC} + {window_param}::int THEN 'due_soon'
            ELSE 'within_deadline'
        END"
    )
}

/// SQL predicate: engagement `e` is open to its audit team (mirrors `audit_engagement::team_open!`).
pub const ENGAGEMENT_OPEN_SQL: &str = "(e.revoked_at IS NULL AND e.completed_at IS NULL AND e.released_at IS NOT NULL AND (e.access_starts_on IS NULL OR (now() AT TIME ZONE 'UTC')::date BETWEEN e.access_starts_on AND e.access_ends_on))";

/// SQL predicate: vulnerability `v` is selected in an open audit engagement reviewed by `reviewer_param`.
pub fn reviewer_visible_sql(reviewer_param: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM vulnerability_reviewer_selections sel
            JOIN audit_engagements e
              ON (e.workspace_id, e.id) = (sel.workspace_id, sel.engagement_id)
            JOIN audit_engagement_reviewers r
              ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
            WHERE (sel.workspace_id, sel.vulnerability_id) = (v.workspace_id, v.id)
              AND {ENGAGEMENT_OPEN_SQL}
              AND r.member_id = {reviewer_param}
              AND r.removed_at IS NULL
        )"
    )
}

/// SQL predicate: `reader` may see which document proves the closure of vulnerability `v`. The audit
/// team bound at `member_param` sees one that an open engagement of theirs selects, under the rule
/// of a document linked to an incident.
fn closure_document_visible_sql(reader: Reader, member_param: &str) -> String {
    match reader {
        Reader::Operator => "true".to_owned(),
        // An approver decides an acceptance without the evidence that a fix was made.
        Reader::Approver => "false".to_owned(),
        Reader::Reviewer => format!(
            "EXISTS (
                SELECT 1 FROM audit_engagement_document_versions selected
                JOIN audit_engagements e
                  ON (e.workspace_id, e.id) = (selected.workspace_id, selected.engagement_id)
                JOIN audit_engagement_reviewers r
                  ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
                WHERE (selected.workspace_id, selected.document_id)
                    = (v.workspace_id, v.closure_evidence_document_id)
                  AND selected.withdrawn_at IS NULL
                  AND {ENGAGEMENT_OPEN_SQL}
                  AND r.member_id = {member_param}
                  AND r.removed_at IS NULL
                  AND (
                      NOT ('document_versions' = ANY(e.restricted_export_classes)
                           OR selected.redaction_id IS NOT NULL)
                      OR EXISTS (
                          SELECT 1 FROM evidence_redactions red
                          WHERE red.workspace_id = selected.workspace_id
                            AND red.target_kind = 'document_version'
                            AND red.document_id = selected.document_id
                            AND red.document_version = selected.document_version
                            AND red.tombstoned_at IS NULL
                            AND (selected.redaction_id IS NULL OR red.id = selected.redaction_id)
                      )
                  )
            )"
        ),
    }
}

/// SQL JSONB object for one row `a` of `vulnerability_acceptances`.
pub const ACCEPTANCE_OBJECT_SQL: &str = concat!(
    "jsonb_build_object(
        'id', a.id::text,
        'reason', a.reason,
        'expiresOn', a.expires_on,
        'proposedAt', a.proposed_at,
        'proposedByMemberId', a.proposed_by_member_id,
        'proposedBy', ",
    person_sql!("a.workspace_id", "a.proposed_by_member_id"),
    ",
        'state', CASE
            WHEN a.decision = 'rejected' THEN 'rejected'
            WHEN a.decision IS NULL AND a.expires_on < (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'lapsed'
            WHEN a.decision IS NULL THEN 'pending'
            WHEN a.expires_on < (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'expired'
            ELSE 'approved'
        END,
        'decision', CASE WHEN a.decision IS NULL THEN NULL ELSE jsonb_build_object(
            'decision', a.decision,
            'reason', a.decision_reason,
            'decidedAt', a.decided_at,
            'decidedByMemberId', a.decided_by_member_id,
            'decidedBy', ",
    person_sql!("a.workspace_id", "a.decided_by_member_id"),
    "
        ) END
    )"
);

/// SQL JSONB object for one row `fp` of `vulnerability_false_positive_proposals`.
pub const FALSE_POSITIVE_OBJECT_SQL: &str = concat!(
    "jsonb_build_object(
        'id', fp.id::text,
        'reason', fp.reason,
        'proposedAt', fp.proposed_at,
        'proposedByMemberId', fp.proposed_by_member_id,
        'proposedBy', ",
    person_sql!("fp.workspace_id", "fp.proposed_by_member_id"),
    ",
        'state', CASE
            WHEN fp.decision = 'confirmed' THEN 'confirmed'
            WHEN fp.decision = 'rejected' THEN 'rejected'
            ELSE 'pending'
        END,
        'decision', CASE WHEN fp.decision IS NULL THEN NULL ELSE jsonb_build_object(
            'decision', fp.decision,
            'reason', fp.decision_reason,
            'decidedAt', fp.decided_at,
            'decidedByMemberId', fp.decided_by_member_id,
            'decidedBy', ",
    person_sql!("fp.workspace_id", "fp.decided_by_member_id"),
    "
        ) END
    )"
);

/// SELECT projection for `VulnerabilityRow` over `vulnerabilities v`, for `reader` bound at
/// `member_param`.
pub fn vulnerability_fields(window_param: &str, reader: Reader, member_param: &str) -> String {
    let timeliness = timeliness_sql(window_param);
    let closure_document_visible = closure_document_visible_sql(reader, member_param);
    format!(
        concat!(
            "v.id::text AS id,
             v.source,
             v.title,
             v.description,
             v.affected_scope_id::text AS affected_scope_id,
             (SELECT jsonb_build_object('id', entry.id::text, 'kind', entry.kind, 'name', entry.name)
              FROM program_scope_current_entries entry
              WHERE (entry.workspace_id, entry.id) = (v.workspace_id, v.affected_scope_id)) AS affected_scope,
             v.severity,
             v.source_severity,
             v.source_severity_at,
             v.source_unlisted_at,
             v.severity_scale,
             v.cvss_score_tenths,
             v.cvss_vector,
             v.found_at,
             v.due_date,
             v.policy_days_at_recording,
             v.owner_member_id,
             {owner} AS owner,
             EXISTS (SELECT 1 FROM workspace_members owner
                     WHERE owner.workspace_id = v.workspace_id
                       AND owner.member_id = v.owner_member_id
                       AND owner.role = 'operator') AS owner_active,
             {effective_status} AS effective_status,
             {timeliness} AS timeliness,
             v.closed_timeliness,
             v.ever_closed_late,
             v.closed_at,
             v.closed_by_member_id, ",
            person_sql!("v.workspace_id", "v.closed_by_member_id"),
            " AS closed_by,
             v.closure_evidence_note,
             v.closure_evidence_reference,
             CASE WHEN {closure_document_visible}
                  THEN v.closure_evidence_document_id::text END AS closure_evidence_document_id,
             (SELECT doc.title FROM evidence_documents doc
              WHERE (doc.workspace_id, doc.id) = (v.workspace_id, v.closure_evidence_document_id)
                AND {closure_document_visible}) AS closure_evidence_document_title,
             v.closure_scan_batch_id::text AS closure_scan_batch_id,
             v.references_json,
             v.cve_ids,
             {listed} AS known_exploited,
             {likelihood} AS exploit_likelihood,
             v.scanner_name,
             v.external_key,
             v.import_batch_id::text AS import_batch_id,
             (SELECT {acceptance_obj}
              FROM vulnerability_acceptances a
              WHERE (a.workspace_id, a.vulnerability_id) = (v.workspace_id, v.id)
              ORDER BY a.id DESC LIMIT 1) AS acceptance,
             {acceptance_expired} AS acceptance_expired,
             (SELECT {fp_obj}
              FROM vulnerability_false_positive_proposals fp
              WHERE (fp.workspace_id, fp.vulnerability_id) = (v.workspace_id, v.id)
              ORDER BY fp.id DESC LIMIT 1) AS false_positive_proposal,
             v.created_at,
             v.created_by_member_id, ",
            person_sql!("v.workspace_id", "v.created_by_member_id"),
            " AS created_by,
             v.updated_at,
             v.updated_by_member_id, ",
            person_sql!("v.workspace_id", "v.updated_by_member_id"),
            " AS updated_by"
        ),
        owner = owner_json("v.workspace_id", "v.owner_member_id", &owner_opens_sql()),
        effective_status = EFFECTIVE_STATUS_SQL,
        timeliness = timeliness,
        closure_document_visible = closure_document_visible,
        acceptance_obj = ACCEPTANCE_OBJECT_SQL,
        acceptance_expired = ACCEPTANCE_EXPIRED_SQL,
        fp_obj = FALSE_POSITIVE_OBJECT_SQL,
        listed = LISTED_SQL,
        likelihood = LIKELIHOOD_SQL,
    )
}

#[derive(FromRow)]
pub struct VulnerabilityRow {
    id: String,
    source: String,
    title: String,
    description: String,
    affected_scope_id: Option<String>,
    #[sqlx(json(nullable))]
    affected_scope: Option<VulnerabilityScopeRef>,
    severity: String,
    source_severity: Option<String>,
    source_severity_at: Option<DateTime<Utc>>,
    source_unlisted_at: Option<DateTime<Utc>>,
    severity_scale: String,
    cvss_score_tenths: Option<i16>,
    cvss_vector: Option<String>,
    found_at: NaiveDate,
    due_date: NaiveDate,
    policy_days_at_recording: i32,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    owner_active: bool,
    effective_status: String,
    timeliness: String,
    closed_timeliness: Option<String>,
    ever_closed_late: bool,
    closed_at: Option<DateTime<Utc>>,
    closed_by_member_id: Option<String>,
    #[sqlx(json(nullable))]
    closed_by: Option<PersonRef>,
    closure_evidence_note: Option<String>,
    closure_evidence_reference: Option<String>,
    closure_evidence_document_id: Option<String>,
    closure_evidence_document_title: Option<String>,
    closure_scan_batch_id: Option<String>,
    #[sqlx(json)]
    references_json: Vec<String>,
    cve_ids: Vec<String>,
    #[sqlx(json)]
    known_exploited: Vec<KnownExploited>,
    #[sqlx(json(nullable))]
    exploit_likelihood: Option<ExploitLikelihood>,
    scanner_name: Option<String>,
    external_key: Option<String>,
    import_batch_id: Option<String>,
    #[sqlx(json(nullable))]
    acceptance: Option<VulnerabilityAcceptance>,
    acceptance_expired: bool,
    #[sqlx(json(nullable))]
    false_positive_proposal: Option<FalsePositiveProposal>,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
    #[sqlx(json)]
    created_by: PersonRef,
    updated_at: DateTime<Utc>,
    updated_by_member_id: String,
    #[sqlx(json)]
    updated_by: PersonRef,
}

impl VulnerabilityRow {
    pub fn into_vulnerability(self, reader: Reader) -> Result<Vulnerability, AppError> {
        let source = match self.source.as_str() {
            "scanner_import" => VulnerabilitySource::ScannerImport,
            "penetration_test" => VulnerabilitySource::PenetrationTest,
            "manual" => VulnerabilitySource::Manual,
            _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
        };
        let parse_severity = |value: &str| match value {
            "critical" => Ok(VulnerabilitySeverity::Critical),
            "high" => Ok(VulnerabilitySeverity::High),
            "medium" => Ok(VulnerabilitySeverity::Medium),
            "low" => Ok(VulnerabilitySeverity::Low),
            _ => Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
        };
        let severity = parse_severity(&self.severity)?;
        let source_severity = self
            .source_severity
            .as_deref()
            .map(parse_severity)
            .transpose()?;
        let severity_scale = match self.severity_scale.as_str() {
            "cvss_v3" => SeverityScale::CvssV3,
            "cvss_v4" => SeverityScale::CvssV4,
            "qualitative" => SeverityScale::Qualitative,
            _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
        };
        let status = match self.effective_status.as_str() {
            "open" => VulnerabilityStatus::Open,
            "in_progress" => VulnerabilityStatus::InProgress,
            "fixed" => VulnerabilityStatus::Fixed,
            "accepted" => VulnerabilityStatus::Accepted,
            "false_positive" => VulnerabilityStatus::FalsePositive,
            _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
        };
        let timeliness = match self.timeliness.as_str() {
            "within_deadline" => VulnerabilityTimeliness::WithinDeadline,
            "due_soon" => VulnerabilityTimeliness::DueSoon,
            "open_past_due" => VulnerabilityTimeliness::OpenPastDue,
            "on_time" => VulnerabilityTimeliness::OnTime,
            "late" => VulnerabilityTimeliness::Late,
            "accepted" => VulnerabilityTimeliness::Accepted,
            "false_positive" => VulnerabilityTimeliness::FalsePositive,
            _ => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
        };
        let closed_timeliness = match self.closed_timeliness.as_deref() {
            None => None,
            Some("on_time") => Some(ClosedTimeliness::OnTime),
            Some("late") => Some(ClosedTimeliness::Late),
            Some(_) => return Err(errors::database_unavailable(sqlx::Error::RowNotFound)),
        };

        // An approver decides an acceptance without the evidence that a fix was made.
        let reads_closure_evidence = reader != Reader::Approver;

        Ok(Vulnerability {
            id: self.id,
            source,
            title: self.title,
            description: self.description,
            affected_scope_id: self.affected_scope_id,
            affected_scope: self.affected_scope,
            severity,
            source_severity,
            source_severity_at: self.source_severity_at,
            source_unlisted_at: self.source_unlisted_at,
            severity_scale,
            cvss_score: cvss_tenths_to_score(self.cvss_score_tenths),
            cvss_vector: self.cvss_vector,
            found_at: self.found_at,
            due_date: self.due_date,
            policy_days_at_recording: self.policy_days_at_recording,
            owner_member_id: self.owner_member_id,
            owner: self.owner,
            owner_active: (reader != Reader::Reviewer).then_some(self.owner_active),
            status,
            timeliness,
            closed_timeliness,
            ever_closed_late: self.ever_closed_late,
            closed_at: self.closed_at,
            closed_by_member_id: self.closed_by_member_id,
            closed_by: self.closed_by,
            closure_evidence_note: self
                .closure_evidence_note
                .filter(|_| reads_closure_evidence),
            closure_evidence_reference: self
                .closure_evidence_reference
                .filter(|_| reads_closure_evidence),
            closure_evidence_document_id: self.closure_evidence_document_id,
            closure_evidence_document_title: self.closure_evidence_document_title,
            closure_scan_batch_id: self.closure_scan_batch_id,
            references: self.references_json,
            cve_ids: self.cve_ids,
            known_exploited: self.known_exploited,
            exploit_likelihood: self.exploit_likelihood,
            scanner_name: self.scanner_name,
            external_key: self.external_key,
            import_batch_id: self.import_batch_id,
            acceptance: self.acceptance,
            acceptance_expired: self.acceptance_expired,
            false_positive_proposal: self.false_positive_proposal,
            created_at: self.created_at,
            created_by_member_id: self.created_by_member_id,
            created_by: self.created_by,
            updated_at: self.updated_at,
            updated_by_member_id: self.updated_by_member_id,
            updated_by: self.updated_by,
        })
    }
}

/// Stored row locked for mutation.
#[derive(FromRow)]
pub struct LockedVulnerability {
    pub id: i64,
    pub status: String,
    pub owner_member_id: String,
    pub due_date: NaiveDate,
    pub ever_closed_late: bool,
    pub accepted_expires_on: Option<NaiveDate>,
    pub updated_at: DateTime<Utc>,
}

/// Locks a vulnerability row in the member's workspace for update; returns 404 if absent or in another workspace.
pub async fn lock_vulnerability(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<LockedVulnerability, AppError> {
    sqlx::query_as::<_, LockedVulnerability>(
        "SELECT id, status, owner_member_id, due_date, ever_closed_late, accepted_expires_on, updated_at
         FROM vulnerabilities
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// If a locked vulnerability has an expired acceptance, materializes its return to `open` and logs history.
pub async fn materialize_expired_acceptance_if_needed(
    connection: &mut PgConnection,
    member: &Member,
    locked: &mut LockedVulnerability,
    today: NaiveDate,
) -> Result<(), AppError> {
    if locked.status == "accepted"
        && let Some(expires_on) = locked.accepted_expires_on
        && expires_on < today
    {
        sqlx::query(
            "UPDATE vulnerabilities
             SET status = 'open',
                 accepted_expires_on = NULL,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(locked.id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        record_history(
            connection,
            member,
            locked.id,
            "acceptance_expired",
            &format!(
                "Acceptance expired after {}; vulnerability returned to open.",
                format_human_date(expires_on)
            ),
            None,
            None,
        )
        .await?;
        locked.status = "open".to_owned();
        locked.accepted_expires_on = None;
    }
    Ok(())
}

/// Returns today's UTC date on the database clock.
pub async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar::<_, NaiveDate>(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Returns the latest calendar date currently started anywhere (UTC+14), matching `control_register`.
pub async fn max_found_day(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar::<_, NaiveDate>(
        "SELECT ((statement_timestamp() AT TIME ZONE 'UTC') + interval '14 hours')::date",
    )
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Loads the operator's view of vulnerabilities `ids`, in the order given; an ID with no record in the
/// member's workspace is left out.
pub async fn load_vulnerabilities(
    connection: &mut PgConnection,
    member: &Member,
    ids: &[i64],
    due_soon: Option<i32>,
) -> Result<Vec<Vulnerability>, AppError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let fields = vulnerability_fields("$3", Reader::Operator, "NULL");
    let rows = sqlx::query_as::<_, VulnerabilityRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM vulnerabilities v
         WHERE v.workspace_id = $1 AND v.id = ANY($2)"
    )))
    .bind(&member.workspace_id)
    .bind(ids)
    .bind(due_soon)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_id = std::collections::HashMap::new();
    for row in rows {
        let vulnerability = row.into_vulnerability(Reader::Operator)?;
        by_id.insert(vulnerability.id.clone(), vulnerability);
    }
    let mut vulnerabilities: Vec<Vulnerability> = ids
        .iter()
        .filter_map(|id| by_id.remove(&id.to_string()))
        .collect();
    people::as_seen_by(member.role, &mut vulnerabilities);
    names_as_seen_by(member, &mut vulnerabilities);
    Ok(vulnerabilities)
}

/// Loads one vulnerability visible to `reader`. Unselected findings for reviewers answer 404.
pub async fn load_vulnerability(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    id: i64,
    due_soon: Option<i32>,
) -> Result<Vulnerability, AppError> {
    let mut vulnerability = read_vulnerability(connection, member, reader, id, due_soon).await?;
    names_as_seen_by(member, [&mut vulnerability]);
    Ok(vulnerability)
}

/// [`load_vulnerability`] with its closure document named, for a package that carries it.
async fn read_vulnerability(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    id: i64,
    due_soon: Option<i32>,
) -> Result<Vulnerability, AppError> {
    let fields = vulnerability_fields("$4", reader, "$3");
    let visible = reader.visible_sql("$3");
    let row = sqlx::query_as::<_, VulnerabilityRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM vulnerabilities v
         WHERE v.workspace_id = $1
           AND v.id = $2
           AND {visible}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(due_soon)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let mut vulnerability = row.into_vulnerability(reader)?;
    people::as_seen_by(member.role, [&mut vulnerability]);
    Ok(vulnerability)
}

/// Verifies one vulnerability exists in the workspace and is visible to `reader`; otherwise returns 404.
pub async fn require_readable_vulnerability(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    id: i64,
) -> Result<(), AppError> {
    let visible = reader.visible_sql("$3");
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT true
         FROM vulnerabilities v
         WHERE v.workspace_id = $1
           AND v.id = $2
           AND {visible}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

/// History entries that name the audit engagement a vulnerability was selected for or taken from.
const SELECTION_HISTORY_KINDS: [&str; 2] = ["reviewer_selected", "reviewer_unselected"];

/// Loads one page of a vulnerability's history older than `before`, newest first, with the next
/// cursor. Only program management reads which engagements selected it: an audit team finds its own
/// under the reviewer selections.
pub async fn load_history_page(
    connection: &mut PgConnection,
    workspace_id: &str,
    reader: Reader,
    vulnerability_id: i64,
    before: Option<i64>,
) -> Result<(Vec<VulnerabilityHistoryEntry>, Option<String>), AppError> {
    let mut history = sqlx::query_as::<_, VulnerabilityHistoryEntry>(concat!(
        "SELECT h.id::text AS id, h.kind, h.summary, h.actor_member_id, ",
        person_sql!("h.workspace_id", "h.actor_member_id"),
        " AS actor, h.recorded_at
         FROM vulnerability_history h
         WHERE h.workspace_id = $1
           AND h.vulnerability_id = $2
           AND ($3::bigint IS NULL OR h.id < $3)
           AND ($5 OR h.kind <> ALL($6))
         ORDER BY h.id DESC
         LIMIT $4"
    ))
    .bind(workspace_id)
    .bind(vulnerability_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(reader == Reader::Operator)
    .bind(SELECTION_HISTORY_KINDS)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if history.len() > PAGE_SIZE {
        history.truncate(PAGE_SIZE);
        history.last().map(|entry| entry.id.clone())
    } else {
        None
    };
    Ok((history, next_before))
}

/// Loads full detail for one vulnerability visible to `reader`.
pub async fn load_detail(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    id: i64,
    due_soon: Option<i32>,
) -> Result<VulnerabilityDetail, AppError> {
    let vulnerability = load_vulnerability(connection, member, reader, id, due_soon).await?;

    let mut acceptances: Vec<VulnerabilityAcceptance> = sqlx::query_scalar::<
        _,
        sqlx::types::Json<VulnerabilityAcceptance>,
    >(sqlx::AssertSqlSafe(format!(
        "SELECT {ACCEPTANCE_OBJECT_SQL}
         FROM vulnerability_acceptances a
         WHERE a.workspace_id = $1 AND a.vulnerability_id = $2
         ORDER BY a.id DESC"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|item| item.0)
    .collect();

    let mut false_positive_proposals: Vec<FalsePositiveProposal> =
        sqlx::query_scalar::<_, sqlx::types::Json<FalsePositiveProposal>>(sqlx::AssertSqlSafe(
            format!(
                "SELECT {FALSE_POSITIVE_OBJECT_SQL}
         FROM vulnerability_false_positive_proposals fp
         WHERE fp.workspace_id = $1 AND fp.vulnerability_id = $2
         ORDER BY fp.id DESC"
            ),
        ))
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|item| item.0)
        .collect();

    let (mut history, history_next_before) =
        load_history_page(&mut *connection, &member.workspace_id, reader, id, None).await?;

    // Reviewers see only their own active open audit engagements, never other engagements' titles.
    let mut reviewer_selections =
        sqlx::query_as::<_, VulnerabilityReviewerSelection>(sqlx::AssertSqlSafe(format!(
            concat!(
                "SELECT sel.engagement_id, e.title AS engagement_title,
                    sel.selected_at, sel.selected_by_member_id, ",
                person_sql!("sel.workspace_id", "sel.selected_by_member_id"),
                " AS selected_by
             FROM vulnerability_reviewer_selections sel
             JOIN audit_engagements e
               ON (e.workspace_id, e.id) = (sel.workspace_id, sel.engagement_id)
             WHERE sel.workspace_id = $1 AND sel.vulnerability_id = $2
               AND ($3 OR (
                   {open}
                   AND EXISTS (
                       SELECT 1 FROM audit_engagement_reviewers r
                       WHERE (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
                         AND r.member_id = $4
                         AND r.removed_at IS NULL
                   )
               ))
             ORDER BY sel.selected_at DESC, sel.engagement_id ASC"
            ),
            open = ENGAGEMENT_OPEN_SQL
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(reader == Reader::Operator)
        .bind(&member.member_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

    people::as_seen_by(member.role, &mut acceptances);
    people::as_seen_by(member.role, &mut false_positive_proposals);
    people::as_seen_by(member.role, &mut history);
    people::as_seen_by(member.role, &mut reviewer_selections);

    Ok(VulnerabilityDetail {
        access: member.clone(),
        vulnerability,
        acceptances,
        false_positive_proposals,
        history,
        history_next_before,
        reviewer_selections,
        exploited_list: exploited::read_list(connection).await?,
        likelihood_list: likelihood::read_list(connection).await?,
    })
}

/// A vulnerability with its acceptances, false-positive proposals and whole history, as an audit
/// handoff package carries it. People are named without their membership status.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityForHandoff {
    pub vulnerability: Vulnerability,
    pub acceptances: Vec<VulnerabilityAcceptance>,
    pub false_positive_proposals: Vec<FalsePositiveProposal>,
    pub history: Vec<VulnerabilityHistoryEntry>,
}

/// Reads vulnerability `id` for a handoff package. The caller has checked that the engagement
/// selects it, and clears the closure document unless the package carries it. The engagements that
/// select it are left out, in the history too.
pub async fn for_handoff(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<VulnerabilityForHandoff, AppError> {
    let detail = load_detail(connection, member, Reader::Operator, id, None).await?;
    let mut vulnerability =
        read_vulnerability(connection, member, Reader::Operator, id, None).await?;
    vulnerability.owner_active = None;
    let mut acceptances = detail.acceptances;
    let mut false_positive_proposals = detail.false_positive_proposals;
    let mut history = detail.history;
    let mut next = detail.history_next_before;
    while let Some(before) = next {
        let (page, older) = load_history_page(
            connection,
            &member.workspace_id,
            Reader::Operator,
            id,
            Some(positive_id(&before)?),
        )
        .await?;
        history.extend(page);
        next = older;
    }
    history.retain(|entry| !SELECTION_HISTORY_KINDS.contains(&entry.kind.as_str()));
    people::as_seen_by(access::Role::Reviewer, [&mut vulnerability]);
    people::as_seen_by(access::Role::Reviewer, &mut acceptances);
    people::as_seen_by(access::Role::Reviewer, &mut false_positive_proposals);
    people::as_seen_by(access::Role::Reviewer, &mut history);
    Ok(VulnerabilityForHandoff {
        vulnerability,
        acceptances,
        false_positive_proposals,
        history,
    })
}

/// Validates and locks an optional Program scope entry in the member's workspace.
pub async fn require_active_scope_entry(
    connection: &mut PgConnection,
    workspace_id: &str,
    scope_id: i64,
) -> Result<(), AppError> {
    let active = sqlx::query_scalar::<_, bool>(
        "SELECT program_scope_entry_active(workspace_id, id)
         FROM program_scope_entries
         WHERE workspace_id = $1 AND id = $2
         FOR SHARE",
    )
    .bind(workspace_id)
    .bind(scope_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if !active {
        return Err(conflict(ErrorCode::ScopeEntryNotInScope));
    }
    Ok(())
}

/// Validates and locks an evidence document in the member's workspace.
pub async fn require_evidence_document(
    connection: &mut PgConnection,
    workspace_id: &str,
    document_id: i64,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM evidence_documents
         WHERE workspace_id = $1 AND id = $2
         FOR SHARE",
    )
    .bind(workspace_id)
    .bind(document_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

/// Appends one history entry; returns `Err(conflict(ErrorCode::RequestIdReused))` if `request_id` collided.
pub async fn record_history(
    connection: &mut PgConnection,
    member: &Member,
    vulnerability_id: i64,
    kind: &str,
    summary: &str,
    request_id: Option<&str>,
    request_digest: Option<&[u8; 32]>,
) -> Result<(), AppError> {
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vulnerability_history
             (workspace_id, vulnerability_id, kind, summary, actor_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, actor_member_id, request_id) WHERE request_id IS NOT NULL
         DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(vulnerability_id)
    .bind(kind)
    .bind(summary)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(request_digest.map(|d| d.as_slice()))
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if inserted.is_none() {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    Ok(())
}

/// Checks whether a previous action with `(member, request_id)` already ran; returns `Ok(true)` on
/// exact replay, `Err(conflict(ErrorCode::RequestIdReused))` on mismatch, or `Ok(false)` when fresh.
pub async fn check_history_replay(
    connection: &mut PgConnection,
    member: &Member,
    vulnerability_id: i64,
    kind: &str,
    request_id: &str,
    digest: &[u8; 32],
) -> Result<bool, AppError> {
    let prior = sqlx::query_as::<_, (i64, String, Option<Vec<u8>>)>(
        "SELECT vulnerability_id, kind, request_digest
         FROM vulnerability_history
         WHERE workspace_id = $1 AND actor_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match prior {
        None => Ok(false),
        Some((prior_vuln, prior_kind, Some(prior_digest)))
            if prior_vuln == vulnerability_id
                && prior_kind == kind
                && prior_digest.as_slice() == digest.as_slice() =>
        {
            Ok(true)
        }
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

/// Writes an audit event to `access_events`.
pub async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    vulnerability_id: Option<i64>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, vulnerability_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(vulnerability_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}
