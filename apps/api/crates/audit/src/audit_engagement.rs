use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction, types::Json as SqlJson};
use utoipa::ToSchema;

use assurance::{
    AssuranceChange, AssuranceType, FrameworkPackRef, Lifecycle, ScopeEntryRef, assurance_sql,
};
use period::{
    EvidenceWindow, Governing, GoverningDateKind, PERIOD_STATE_SQL, PeriodRecord, PeriodState,
};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review,
    check_review_store::{self as reviews, Receipt},
    checks::{NextAuditMilestone, SelfReportedSource, reviewer_guard::deny_audit_record_access},
    control_register::{
        applicability_statements::StatementHeader, iso27001_soa::Iso27001SoaHeader,
        program_risks::snapshots::RiskAssessmentSnapshotHeader,
    },
    errors::{self, conflict, invalid, not_found},
    evidence_retention::{
        redactions::{self, RedactionSummary},
        types::RestrictedExportClass,
    },
    external_findings::{RECORDED_BY, REPORT_COLUMNS, Report, report_files},
    github_store::{self, ReviewCapture},
    limits,
    page_cursor::{AfterQuery, after_cursor},
    people::{self, NamesPeople, PersonRef, person_sql},
    remediation_tasks, valid_id,
    validation::positive_id,
    vendors,
};

/// SQL condition under which the audit team may work in the engagement aliased `$e`: the
/// operator released it, it is neither revoked nor completed, and the database's UTC date is
/// inside its access window. Engagements recorded before access windows existed have none.
#[macro_export]
macro_rules! team_open {
    ($e:ident) => {
        concat!(
            "(",
            stringify!($e),
            ".revoked_at IS NULL AND ",
            stringify!($e),
            ".completed_at IS NULL AND ",
            stringify!($e),
            ".released_at IS NOT NULL AND (",
            stringify!($e),
            ".access_starts_on IS NULL OR ",
            "(now() AT TIME ZONE 'UTC')::date BETWEEN ",
            stringify!($e),
            ".access_starts_on AND ",
            stringify!($e),
            ".access_ends_on))"
        )
    };
}
pub use crate::team_open;

pub mod added_evidence;
pub mod applicability_statement;
pub mod assurance;
pub mod candidates;
pub mod continuity;
pub mod document_versions;
pub mod export_restrictions;
pub mod feedback;
pub mod github_window_sample;
pub mod governance_records;
pub mod handoff;
pub mod handoff_history;
pub mod iso27001_soa;
pub mod manual_evidence;
pub mod period;
pub mod policies;
pub mod policy_rosters;
mod prowler;
pub mod risk_snapshots;
pub mod risks;
pub mod team;
pub mod withdrawals;

const PAGE_SIZE: usize = 50;
pub const MAX_SELECTIONS: usize = 50;
const SCOPE: &str = concat!(
    "e.workspace_id = $1 AND ($2 OR (",
    team_open!(e),
    " AND EXISTS (
    SELECT 1 FROM audit_engagement_reviewers r
    WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id AND r.member_id = $3
      AND r.removed_at IS NULL
)))"
);
/// Deduplicated `(policy_id, revision)` rows pinned to the engagement aliased `_e`: explicitly
/// frozen selections plus closed pins (when completed) or revisions in force in the window (when
/// open).
macro_rules! pinned_policy_revisions_sql {
    () => {
        "
        SELECT pv.policy_id, pv.revision
        FROM audit_engagement_policy_versions pv
        WHERE pv.workspace_id = _e.workspace_id AND pv.engagement_id = _e.id
        UNION
        SELECT pp.policy_id, pp.revision
        FROM audit_engagement_policy_pins pp
        WHERE _e.completed_at IS NOT NULL
          AND pp.workspace_id = _e.workspace_id AND pp.engagement_id = _e.id
        UNION
        SELECT p.policy_id, p.revision
        FROM audit_engagement_policies ep
        JOIN program_policy_publications p
          ON (p.workspace_id, p.policy_id) = (ep.workspace_id, ep.policy_id)
        JOIN program_policies policy
          ON (policy.workspace_id, policy.id) = (p.workspace_id, p.policy_id)
        CROSS JOIN LATERAL (
            SELECT least(
                (SELECT min(q.effective_from) FROM program_policy_publications q
                 WHERE (q.workspace_id, q.policy_id) = (p.workspace_id, p.policy_id)
                   AND (q.effective_from, q.revision) > (p.effective_from, p.revision)),
                (policy.retired_at AT TIME ZONE 'UTC')::date
            ) AS ends_on
        ) next
        WHERE _e.completed_at IS NULL
          AND ep.workspace_id = _e.workspace_id AND ep.engagement_id = _e.id
          AND p.effective_from < _e.period_until
          AND (next.ends_on IS NULL OR (next.ends_on > _e.period_from AND next.ends_on > p.effective_from))"
    };
}

/// Columns every engagement read selects next to `e.*`, with `$3` bound to the current member.
const ENGAGEMENT_FIELDS: &str = concat!(
    "
    (SELECT count(*) FROM audit_engagement_reviewers r
     WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id AND r.removed_at IS NULL) AS active_reviewers,
    (SELECT count(*) FROM audit_engagement_reviewers r
     WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id AND r.removed_at IS NOT NULL) AS removed_reviewers,
    (SELECT count(*) FROM audit_engagement_checks c
     WHERE c.workspace_id = e.workspace_id AND c.engagement_id = e.id)
    + (SELECT count(*) FROM audit_engagement_reports c
       WHERE c.workspace_id = e.workspace_id AND c.engagement_id = e.id)
    + (SELECT count(*)
       FROM audit_engagements _e
       CROSS JOIN LATERAL (",
    pinned_policy_revisions_sql!(),
    ") sp
       WHERE _e.workspace_id = e.workspace_id AND _e.id = e.id)
    + (SELECT count(*) FROM audit_engagement_policy_rosters pr
       WHERE pr.workspace_id = e.workspace_id AND pr.engagement_id = e.id)
    + (SELECT count(*) FROM audit_engagement_iso27001_soa s
       WHERE s.workspace_id = e.workspace_id AND s.engagement_id = e.id)
    + (SELECT count(*) FROM audit_engagement_risk_snapshots rs
       WHERE rs.workspace_id = e.workspace_id AND rs.engagement_id = e.id) AS review_items,
    (SELECT count(*) FROM audit_engagement_checks c
     WHERE c.workspace_id = e.workspace_id AND c.engagement_id = e.id AND NOT EXISTS (
         SELECT 1 FROM audit_engagement_feedback f
         WHERE f.workspace_id = c.workspace_id AND f.engagement_id = c.engagement_id AND f.kind = 'disposition'
           AND f.check_id = c.check_id AND f.evidence_revision_digest = c.evidence_revision_digest))
    + (SELECT count(*) FROM audit_engagement_reports c
       WHERE c.workspace_id = e.workspace_id AND c.engagement_id = e.id AND NOT EXISTS (
           SELECT 1 FROM audit_engagement_feedback f
           WHERE f.workspace_id = c.workspace_id AND f.engagement_id = c.engagement_id AND f.kind = 'disposition'
             AND f.finding_id = c.finding_id AND f.report_id = c.report_id))
    + (SELECT count(*)
       FROM audit_engagements _e
       CROSS JOIN LATERAL (",
    pinned_policy_revisions_sql!(),
    ") sp
       WHERE _e.workspace_id = e.workspace_id AND _e.id = e.id
         AND NOT EXISTS (
             SELECT 1 FROM audit_engagement_feedback f
             WHERE f.workspace_id = _e.workspace_id AND f.engagement_id = _e.id AND f.kind = 'disposition'
               AND f.policy_id = sp.policy_id AND f.policy_revision = sp.revision))
    + (SELECT count(*) FROM audit_engagement_policy_rosters pr
       WHERE pr.workspace_id = e.workspace_id AND pr.engagement_id = e.id AND NOT EXISTS (
           SELECT 1 FROM audit_engagement_feedback f
           WHERE f.workspace_id = pr.workspace_id AND f.engagement_id = pr.engagement_id AND f.kind = 'disposition'
             AND f.policy_roster_id = pr.id))
    + (SELECT count(*) FROM audit_engagement_iso27001_soa s
       WHERE s.workspace_id = e.workspace_id AND s.engagement_id = e.id AND NOT EXISTS (
           SELECT 1 FROM audit_engagement_feedback f
           WHERE f.workspace_id = s.workspace_id AND f.engagement_id = s.engagement_id AND f.kind = 'disposition'
             AND f.iso27001_soa_version_id = s.soa_version_id))
    + (SELECT count(*) FROM audit_engagement_risk_snapshots rs
       WHERE rs.workspace_id = e.workspace_id AND rs.engagement_id = e.id AND NOT EXISTS (
           SELECT 1 FROM audit_engagement_feedback f
           WHERE f.workspace_id = rs.workspace_id AND f.engagement_id = rs.engagement_id AND f.kind = 'disposition'
             AND f.risk_snapshot_id = rs.snapshot_id)) AS items_to_review,
    (SELECT count(*) FROM audit_engagement_feedback f
     WHERE f.workspace_id = e.workspace_id AND f.engagement_id = e.id AND f.kind = 'follow_up'
       AND NOT EXISTS (
           SELECT 1 FROM audit_engagement_feedback r
           WHERE r.workspace_id = f.workspace_id AND r.engagement_id = f.engagement_id
             AND r.follow_up_id = f.id AND r.kind = 'resolution')) AS open_follow_ups,
    (SELECT p.display_name FROM audit_engagement_reviewers r
     JOIN workspace_member_profiles p ON (p.workspace_id, p.member_id) = (r.workspace_id, r.invited_by_member_id)
     WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id AND r.member_id = $3) AS invited_by_display_name,
    (SELECT p.display_name FROM workspace_member_profiles p
     WHERE p.workspace_id = e.workspace_id AND p.member_id = e.created_by_member_id) AS created_by_display_name,
    (SELECT p.display_name FROM workspace_member_profiles p
     WHERE p.workspace_id = e.workspace_id AND p.member_id = e.revoked_by_member_id) AS revoked_by_display_name,
    CASE
        WHEN e.completed_at IS NOT NULL THEN 'completed'
        WHEN e.revoked_at IS NOT NULL OR e.access_ends_on < (now() AT TIME ZONE 'UTC')::date THEN 'access_ended'
        WHEN NOT EXISTS (
            SELECT 1 FROM audit_engagement_reviewers r
            WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id AND r.removed_at IS NULL
        ) AND EXISTS (
            SELECT 1 FROM audit_engagement_reviewers r
            WHERE r.workspace_id = e.workspace_id AND r.engagement_id = e.id
        ) THEN 'reviewer_removed'
        WHEN e.released_at IS NULL THEN 'draft'
        WHEN e.access_starts_on > (now() AT TIME ZONE 'UTC')::date THEN 'access_scheduled'
        WHEN EXISTS (
            SELECT 1 FROM audit_engagement_feedback f
            WHERE f.workspace_id = e.workspace_id AND f.engagement_id = e.id
        ) THEN 'in_review'
        ELSE 'released'
    END AS state"
);

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementActor {
    workspace_id: String,
    member_id: String,
}

impl EngagementActor {
    fn validate(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
        }
        Ok(())
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum AuditSelection {
    Check {
        #[serde(rename = "checkId")]
        check_id: String,
        #[serde(rename = "evidenceRevisionDigest")]
        evidence_revision_digest: String,
    },
    Report {
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "reportId")]
        report_id: String,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A selected check revision or external report with the title people know it by.
#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum PinnedSelection {
    Check {
        #[serde(rename = "checkId")]
        check_id: String,
        #[serde(rename = "evidenceRevisionDigest")]
        evidence_revision_digest: String,
        /// The check's title in the pinned revision (or redacted payload when restricted).
        title: String,
        /// Present when a script reported the check for a custom rule through an API token: the
        /// result is self-reported.
        #[serde(rename = "selfReported", skip_serializing_if = "Option::is_none")]
        self_reported: Option<Box<SelfReportedSource>>,
        /// Original immutable revision digest when `redacted` is true.
        #[serde(rename = "originalDigest", skip_serializing_if = "Option::is_none")]
        original_digest: Option<String>,
        /// True when this check resolves to an immutable redacted derivative.
        #[serde(default, skip_serializing_if = "is_false")]
        redacted: bool,
        /// Summary of the redacted derivative linked to the original revision digest.
        #[serde(skip_serializing_if = "Option::is_none")]
        redaction: Option<Box<RedactionSummary>>,
        /// True when restricted export requires a redacted derivative and none exists yet.
        #[serde(rename = "redactionMissing", default, skip_serializing_if = "is_false")]
        redaction_missing: bool,
        /// Set when retention or DSR erasure deleted the original receipt to a digest tombstone.
        #[serde(rename = "tombstonedAt", skip_serializing_if = "Option::is_none")]
        tombstoned_at: Option<DateTime<Utc>>,
        #[serde(
            rename = "withdrawnByMemberId",
            skip_serializing_if = "Option::is_none"
        )]
        withdrawn_by_member_id: Option<String>,
        #[serde(rename = "withdrawnByName", skip_serializing_if = "Option::is_none")]
        withdrawn_by_name: Option<String>,
        #[serde(rename = "withdrawnBy", skip_serializing_if = "Option::is_none")]
        withdrawn_by: Option<PersonRef>,
        #[serde(rename = "withdrawnAt", skip_serializing_if = "Option::is_none")]
        withdrawn_at: Option<DateTime<Utc>>,
        #[serde(rename = "withdrawnReason", skip_serializing_if = "Option::is_none")]
        withdrawn_reason: Option<String>,
    },
    Report {
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "reportId")]
        report_id: String,
        /// The title of the finding the report belongs to.
        title: String,
        #[serde(rename = "revisionNumber")]
        revision_number: i32,
        #[serde(
            rename = "withdrawnByMemberId",
            skip_serializing_if = "Option::is_none"
        )]
        withdrawn_by_member_id: Option<String>,
        #[serde(rename = "withdrawnByName", skip_serializing_if = "Option::is_none")]
        withdrawn_by_name: Option<String>,
        #[serde(rename = "withdrawnBy", skip_serializing_if = "Option::is_none")]
        withdrawn_by: Option<PersonRef>,
        #[serde(rename = "withdrawnAt", skip_serializing_if = "Option::is_none")]
        withdrawn_at: Option<DateTime<Utc>>,
        #[serde(rename = "withdrawnReason", skip_serializing_if = "Option::is_none")]
        withdrawn_reason: Option<String>,
    },
}

impl NamesPeople for PinnedSelection {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        match self {
            Self::Check { withdrawn_by, .. } | Self::Report { withdrawn_by, .. } => {
                withdrawn_by.as_mut().into_iter().collect()
            }
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateAuditEngagement {
    #[serde(flatten)]
    actor: EngagementActor,
    request_id: String,
    title: String,
    /// Optional lead reviewer, an existing reviewer member. More reviewers are invited from the engagement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reviewer_member_id: Option<String>,
    /// First included UTC date of the operating period. Not for a point-in-time type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    period_from: Option<NaiveDate>,
    /// First excluded UTC date of the operating period. Not for a point-in-time type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    period_until: Option<NaiveDate>,
    /// First UTC date the audit team may sign in to the engagement.
    access_starts_on: NaiveDate,
    /// Last UTC date the audit team may sign in to the engagement.
    access_ends_on: NaiveDate,
    /// Selected check revisions and external reports.
    selections: Vec<AuditSelection>,
    /// Manual metadata selections share the 50-item limit with selections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    manual_evidence_selections: Vec<manual_evidence::ManualEvidenceSelection>,
    /// Retained Prowler results, selected by exact control revision and included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    prowler_evidence_selections: Vec<prowler::ProwlerEvidenceSelection>,
    /// Optional saved statement, counted as one selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applicability_statement_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    github_window_sample: Option<github_window_sample::PinGitHubWindowSample>,
    /// Vendors the reviewer may read, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vendor_ids: Vec<String>,
    /// Document versions pinned to controls, frozen with their digest and included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    document_version_selections: Vec<document_versions::DocumentVersionSelection>,
    /// Omitted for an unspecified type, which keeps a period like engagements recorded before
    /// types. Kept for clients written before types existed.
    #[serde(default, skip_serializing_if = "AssuranceType::is_unspecified")]
    assurance_type: AssuranceType,
    /// The as-of date of a point-in-time type, which takes no period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    as_of_on: Option<NaiveDate>,
    /// A framework pack recorded in this workspace; it names the edition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    framework_pack: Option<assurance::FrameworkPackKey>,
    /// Program scope entries of this workspace, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scope_entry_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auditor_firm: Option<String>,
    /// Policies, each pinned to the published revisions in force on the as-of date or during the
    /// period, and included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    policy_ids: Vec<String>,
    /// Published policy revisions frozen immediately at selection, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    policy_version_selections: Vec<policies::PolicyVersionSelection>,
    /// Dated policy acknowledgement rosters frozen immediately at selection, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    policy_roster_selections: Vec<policy_rosters::PolicyRosterSelection>,
    /// Internal audits pinned at their current revision, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    internal_audit_ids: Vec<String>,
    /// Management reviews pinned at their current revision, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    management_review_ids: Vec<String>,
    /// Nonconformities and corrective actions pinned at their current revision, included in the
    /// shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nonconformity_ids: Vec<String>,
    /// Record types restricted to redacted derivatives only in this engagement (default empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restricted_export_classes: Vec<RestrictedExportClass>,
    /// Optional approved ISO/IEC 27001:2022 Statement of Applicability version, counted as one
    /// selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    iso27001_soa_version_id: Option<String>,
    /// Frozen Risk Assessment Snapshot IDs, included in the shared 50-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    risk_snapshot_ids: Vec<String>,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagement {
    id: String,
    workspace_id: String,
    title: String,
    period_from: NaiveDate,
    period_until: NaiveDate,
    /// Whether the period has not started, is in progress or has ended, judged on the server's UTC date. Independent of revocation.
    #[sqlx(try_from = "String")]
    period_state: PeriodState,
    /// Where the engagement stands for the audit team, judged on the server's UTC date.
    #[sqlx(try_from = "String")]
    state: team::EngagementState,
    /// First UTC date of audit team access. Engagements recorded before access windows have none.
    #[schema(required = true)]
    access_starts_on: Option<NaiveDate>,
    /// Last UTC date of audit team access.
    #[schema(required = true)]
    access_ends_on: Option<NaiveDate>,
    #[schema(required = true)]
    released_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    completed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    completed_by_member_id: Option<String>,
    /// Reviewers who currently have the engagement.
    active_reviewers: i64,
    /// Reviewers the operator removed.
    removed_reviewers: i64,
    /// Selected checks, external reports, pinned policies, policy rosters, ISO 27001 Statements of
    /// Applicability, and frozen risk assessment snapshots that take a reviewer disposition.
    review_items: i64,
    /// Selected checks, external reports, pinned policies, policy rosters, ISO 27001 Statements of
    /// Applicability, and frozen risk assessment snapshots with no disposition yet.
    items_to_review: i64,
    /// Follow-up threads on this engagement that have not been resolved yet. Left out of the
    /// handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    open_follow_ups: Option<i64>,
    /// Who invited the current member, when the current member is on the audit team.
    #[schema(required = true)]
    invited_by_display_name: Option<String>,
    created_by_member_id: String,
    #[schema(required = true)]
    created_by_display_name: Option<String>,
    created_at: DateTime<Utc>,
    revoked_by_member_id: Option<String>,
    #[schema(required = true)]
    revoked_by_display_name: Option<String>,
    revoked_at: Option<DateTime<Utc>>,
    /// The creator by display name. People by name are left out of the handoff export, which
    /// keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    created_by: Option<PersonRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    revoked_by: Option<PersonRef>,
    /// Who closed the engagement, by display name. Left out of the handoff export.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    completed_by: Option<PersonRef>,
    /// Planned, fieldwork or closed; absent once revoked. Left out of the handoff export, which
    /// records the state at export.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(skip)]
    lifecycle: Option<Lifecycle>,
    /// Absent for an engagement recorded before types, whose type is unspecified.
    #[serde(skip_serializing_if = "AssuranceType::is_unspecified")]
    #[sqlx(try_from = "String")]
    assurance_type: AssuranceType,
    /// The date a point-in-time engagement is judged at. Its period is that one day.
    #[serde(skip_serializing_if = "Option::is_none")]
    as_of_on: Option<NaiveDate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    framework_pack: Option<FrameworkPackRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    scope_entries: Option<Vec<ScopeEntryRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auditor_firm: Option<String>,
    /// Changes to the type, framework pack, scope or auditor firm made after the engagement was
    /// released, oldest first, each with its reason. Read on the engagement, left out of the
    /// engagement list; the handoff export carries every one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    assurance_changes: Option<Vec<AssuranceChange>>,
    /// Evidence record types restricted to redacted derivatives only in this engagement.
    /// Omitted when empty to keep pre-restriction handoff exports byte-identical.
    #[serde(skip_serializing_if = "export_restrictions::RestrictedExportClassList::is_empty")]
    #[sqlx(try_from = "Vec<String>")]
    #[schema(value_type = Vec<RestrictedExportClass>)]
    restricted_export_classes: export_restrictions::RestrictedExportClassList,
}

impl AuditEngagement {
    pub(crate) fn restricts_documents(&self) -> bool {
        self.restricted_export_classes
            .contains(RestrictedExportClass::DocumentVersions)
    }

    pub(crate) fn restricts_checks(&self) -> bool {
        self.restricted_export_classes
            .contains(RestrictedExportClass::CheckReceipts)
    }

    pub(crate) fn restricted_export_classes_vec(&self) -> Vec<RestrictedExportClass> {
        self.restricted_export_classes.to_vec()
    }

    /// The dates selected evidence must fall in.
    fn window(&self) -> EvidenceWindow {
        match self.as_of_on {
            Some(_) => EvidenceWindow {
                from: None,
                until: self.period_until,
            },
            None => EvidenceWindow::period(self.period_from, self.period_until),
        }
    }

    fn with_lifecycle(mut self) -> Self {
        self.lifecycle = Lifecycle::of(&self);
        self
    }
}

impl NamesPeople for AuditEngagement {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        [
            &mut self.created_by,
            &mut self.revoked_by,
            &mut self.completed_by,
        ]
        .into_iter()
        .flatten()
        .chain(
            self.assurance_changes
                .iter_mut()
                .flatten()
                .filter_map(AssuranceChange::person),
        )
        .collect()
    }
}

/// The engagement's people by display name, selected next to the columns of `audit_engagements e`.
const PEOPLE_SQL: &str = concat!(
    person_sql!("e.workspace_id", "e.created_by_member_id"),
    " AS created_by, ",
    person_sql!("e.workspace_id", "e.revoked_by_member_id"),
    " AS revoked_by, ",
    person_sql!("e.workspace_id", "e.completed_by_member_id"),
    " AS completed_by"
);

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementPage {
    access: Member,
    engagements: Vec<AuditEngagement>,
    next_after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementDetail {
    access: Member,
    engagement: AuditEngagement,
    /// The audit team. Reviewers see the current team; operators also see removed reviewers.
    reviewers: Vec<team::EngagementReviewer>,
    selections: Vec<PinnedSelection>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    manual_evidence_selections: Vec<manual_evidence::PinnedManualEvidence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prowler_evidence: Vec<prowler::SelectedProwlerEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability_statement: Option<StatementHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    github_window_sample: Option<github_window_sample::GitHubWindowSample>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    document_versions: Vec<document_versions::SelectedDocumentVersion>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vendor_ids: Vec<String>,
    /// Policy revisions in force on the as-of date or during the period, including explicitly
    /// frozen policy versions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    policies: Vec<policies::SelectedPolicy>,
    /// Dated policy acknowledgement rosters frozen at selection.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    policy_rosters: Vec<policy_rosters::SelectedPolicyRosterSummary>,
    /// Risks at the revision pinned when each was added, with their independent acceptance and
    /// owner residual-risk acceptance, by risk ID.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    risks: Vec<risks::SelectedRisk>,
    /// Internal audits pinned at the revision current when each was added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    internal_audits: Vec<governance_records::SelectedInternalAudit>,
    /// Management reviews pinned at the revision current when each was added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    management_reviews: Vec<governance_records::SelectedManagementReview>,
    /// Nonconformities and corrective actions pinned at the revision current when each was added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    nonconformities: Vec<governance_records::SelectedNonconformity>,
    /// Selected approved ISO/IEC 27001:2022 Statement of Applicability version header.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    iso27001_soa: Option<Iso27001SoaHeader>,
    /// Selected frozen Risk Assessment Snapshot headers, newest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    risk_snapshots: Vec<RiskAssessmentSnapshotHeader>,
    review_summary: ReviewSummary,
}

/// The selected checks, external reports, pinned policies, frozen policy rosters, ISO 27001
/// Statements of Applicability, and frozen risk assessment snapshots by the latest disposition the
/// audit team recorded on each: `accepted`, `flagged` (follow-up requested or exception noted) or
/// `waitingForReview` (none yet). Other kinds carry no disposition, so they are not counted.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviewSummary {
    accepted: i64,
    flagged: i64,
    waiting_for_review: i64,
}

async fn review_summary(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<ReviewSummary, AppError> {
    const QUERY: &str = concat!(
        "WITH pinned_policies AS (
             SELECT sp.policy_id, sp.revision
             FROM audit_engagements _e
             CROSS JOIN LATERAL (",
        pinned_policy_revisions_sql!(),
        ") sp
             WHERE _e.workspace_id = $1 AND _e.id = $2
         ),
         latest AS (
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = c.workspace_id AND f.engagement_id = c.engagement_id
                       AND f.kind = 'disposition' AND f.check_id = c.check_id
                       AND f.evidence_revision_digest = c.evidence_revision_digest
                     ORDER BY f.id DESC LIMIT 1) AS disposition
             FROM audit_engagement_checks c WHERE c.workspace_id = $1 AND c.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = r.workspace_id AND f.engagement_id = r.engagement_id
                       AND f.kind = 'disposition' AND f.finding_id = r.finding_id AND f.report_id = r.report_id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_reports r WHERE r.workspace_id = $1 AND r.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = $1 AND f.engagement_id = $2
                       AND f.kind = 'disposition' AND f.policy_id = sp.policy_id
                       AND f.policy_revision = sp.revision
                     ORDER BY f.id DESC LIMIT 1)
             FROM pinned_policies sp
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = pr.workspace_id AND f.engagement_id = pr.engagement_id
                       AND f.kind = 'disposition' AND f.policy_roster_id = pr.id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_policy_rosters pr WHERE pr.workspace_id = $1 AND pr.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = s.workspace_id AND f.engagement_id = s.engagement_id
                       AND f.kind = 'disposition' AND f.iso27001_soa_version_id = s.soa_version_id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_iso27001_soa s WHERE s.workspace_id = $1 AND s.engagement_id = $2
             UNION ALL
             SELECT (SELECT f.disposition FROM audit_engagement_feedback f
                     WHERE f.workspace_id = rs.workspace_id AND f.engagement_id = rs.engagement_id
                       AND f.kind = 'disposition' AND f.risk_snapshot_id = rs.snapshot_id
                     ORDER BY f.id DESC LIMIT 1)
             FROM audit_engagement_risk_snapshots rs WHERE rs.workspace_id = $1 AND rs.engagement_id = $2)
         SELECT count(*) FILTER (WHERE disposition = 'accepted') AS accepted,
                count(*) FILTER (WHERE disposition IN ('follow_up_requested', 'exception_noted')) AS flagged,
                count(*) FILTER (WHERE disposition IS NULL) AS waiting_for_review
         FROM latest"
    );
    sqlx::query_as(QUERY)
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditCheckEvidence {
    access: Member,
    #[serde(flatten)]
    receipt: Receipt,
    /// The exception recorded on this exact check revision: its proposer, owner, reason and
    /// expiry, and once decided its approver, the role they decided as and whether they approved
    /// it without an independent approver. Read-only here: management decides it, never the
    /// audit team. Null when the revision has none.
    #[schema(required = true)]
    exception: Option<check_review::exceptions::CheckException>,
    /// The approved exception that covered this failed connector run when it arrived, if one did.
    #[schema(required = true)]
    covered_by: Option<check_review::exceptions::coverage::CoveringException>,
    /// Connector remediation tasks following this check that an operator closed without proof while
    /// the connector was disconnected, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    remediation_closures_without_proof: Vec<remediation_tasks::RemediationClosureWithoutProof>,
    /// True when the returned receipt payload is an immutable redacted derivative.
    #[serde(default, skip_serializing_if = "is_false")]
    redacted: bool,
    /// Summary of the redacted derivative linking its redacted digest to the original digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    redaction: Option<RedactionSummary>,
}

#[derive(Serialize, ToSchema)]
pub struct AuditReportEvidence {
    access: Member,
    report: Report,
}

/// The nearest upcoming date of an open audit engagement visible to `member`: `None` when the
/// member cannot read engagements, or when no visible open engagement has an upcoming date.
/// Completed and revoked engagements, and the open-ended access sentinel (`9999-12-31`), are
/// ignored.
pub async fn next_milestone(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Option<NextAuditMilestone>, sqlx::Error> {
    let (manages_program, reviewer) = if crate::route_guard::MANAGE_PROGRAM.admits(member) {
        (true, "")
    } else if let Some(reviewer) = member.reviewer_scope() {
        (false, reviewer)
    } else {
        return Ok(None);
    };
    let query = format!(
        "WITH today AS (
             SELECT (now() AT TIME ZONE 'UTC')::date AS day
         ),
         open_engagements AS (
             SELECT e.id, e.title, e.as_of_on, e.period_from, e.period_until,
                    e.access_starts_on, e.access_ends_on
             FROM audit_engagements e
             WHERE {SCOPE}
               AND e.completed_at IS NULL
               AND e.revoked_at IS NULL
         ),
         candidates AS (
             SELECT e.id AS engagement_id, e.title AS engagement_title, m.kind, m.date, m.priority
             FROM open_engagements e
             CROSS JOIN today
             CROSS JOIN LATERAL (
                 VALUES
                     ('as_of'::text, e.as_of_on, 1),
                     ('period_starts'::text, CASE WHEN e.as_of_on IS NULL THEN e.period_from END, 2),
                     ('period_ends'::text, CASE WHEN e.as_of_on IS NULL THEN e.period_until END, 3),
                     ('access_starts'::text, e.access_starts_on, 4),
                     ('access_ends'::text, CASE WHEN e.access_ends_on < DATE '9999-12-31' THEN e.access_ends_on END, 5)
             ) AS m(kind, date, priority)
             WHERE m.date IS NOT NULL
               AND (
                   (m.kind IN ('as_of', 'access_ends') AND m.date >= today.day)
                   OR (m.kind IN ('period_starts', 'period_ends', 'access_starts') AND m.date > today.day)
               )
         )
         SELECT engagement_id, engagement_title, kind, date
         FROM candidates
         ORDER BY date ASC, priority ASC, engagement_id ASC
         LIMIT 1"
    );
    sqlx::query_as::<_, NextAuditMilestone>(&query)
        .bind(&member.workspace_id)
        .bind(manages_program)
        .bind(reviewer)
        .fetch_optional(connection)
        .await
}

#[utoipa::path(
    get, path = "/api/audit-engagements", operation_id = "listAuditEngagements",
    params(("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")),
    responses(
        (status = 200, description = "Engagements visible to the current member", body = AuditEngagementPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Audit engagements unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    cursor: Result<Query<AfterQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let after = after_cursor(cursor)?;
    let assurance = assurance_sql(false);
    let query = format!(
        "SELECT e.*, {PERIOD_STATE_SQL}, {ENGAGEMENT_FIELDS}, {PEOPLE_SQL}, {assurance}
         FROM audit_engagements e WHERE {SCOPE}
         AND ($4::text IS NULL OR e.id > $4) ORDER BY e.id LIMIT $5 FOR SHARE OF e"
    );
    let mut engagements = sqlx::query_as::<_, AuditEngagement>(&query)
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(after)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(AuditEngagement::with_lifecycle)
        .collect::<Vec<_>>();
    let next_after = if engagements.len() > PAGE_SIZE {
        engagements.truncate(PAGE_SIZE);
        engagements.last().map(|row| row.id.clone())
    } else {
        None
    };
    event(&mut tx, &member, "audit_engagement_read", AuditTarget::List).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut engagements);
    Ok(Json(AuditEngagementPage {
        access: member,
        engagements,
        next_after,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements", operation_id = "createAuditEngagement",
    request_body = CreateAuditEngagement,
    responses(
        (status = 201, description = "Scoped auditor engagement created", body = AuditEngagement),
        (status = 200, description = "Existing engagement for an identical retry", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "The caller cannot create engagements here, or the reviewer, saved statement or collection window is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Selected records outside the period or unavailable (listed in refused), or the request ID conflicts", body = period::CreateConflict),
        (status = 500, description = "Engagement could not be recorded, or selected evidence could not be read", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    maximum: Option<Extension<team::MaxAccessWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateAuditEngagement>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditEngagement>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let (period_from, period_until) = validate(&mut input)?;
    let attributes = assurance::attributes(
        input.framework_pack.as_ref(),
        &input.scope_entry_ids,
        input.auditor_firm.as_deref(),
    )?;
    // The digest compares requests as stored, so a retry that only reorders or pads them replays.
    input.scope_entry_ids = attributes
        .scope_entry_ids
        .iter()
        .map(i64::to_string)
        .collect();
    input.auditor_firm.clone_from(&attributes.auditor_firm);
    let statement_id = input
        .applicability_statement_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let iso27001_soa_version_id = input
        .iso27001_soa_version_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let bytes = serde_json::to_vec(&input).map_err(|_| invalid())?;
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let restricted_sql = export_restrictions::to_sql_values(&input.restricted_export_classes);
    let created = sqlx::query_scalar::<_, String>(
        "INSERT INTO audit_engagements
             (workspace_id, title, period_from, period_until, reviewer_member_id, created_by_member_id,
              request_id, request_digest, access_starts_on, access_ends_on, assurance_type, as_of_on,
              restricted_export_classes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&input.title)
    .bind(period_from)
    .bind(period_until)
    .bind(&input.reviewer_member_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .bind(input.access_starts_on)
    .bind(input.access_ends_on)
    .bind(input.assurance_type.stored())
    .bind(input.as_of_on)
    .bind(&restricted_sql)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let Some(created) = created else {
        let previous_id = sqlx::query_scalar::<_, String>(
            "SELECT id FROM audit_engagements
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3 AND request_digest = $4",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .bind(digest.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        let existing = engagement_in_scope(&mut tx, &member, &previous_id, false).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(existing)));
    };
    // Only a new engagement is held to today's date: a retry returns the one already saved.
    team::check_window(
        &mut tx,
        input.access_starts_on,
        input.access_ends_on,
        maximum.map(|Extension(window)| window),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &created, true).await?;
    if let Some(reviewer) = &input.reviewer_member_id {
        team::require_reviewer_member(&mut tx, &member.workspace_id, reviewer).await?;
    }
    assurance::store(&mut tx, &engagement, input.assurance_type, &attributes).await?;
    let records = input
        .selections
        .iter()
        .map(PeriodRecord::from)
        .chain(
            input
                .manual_evidence_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .prowler_evidence_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .document_version_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .policy_ids
                .iter()
                .map(|policy_id| PeriodRecord::Policy {
                    policy_id: policy_id.clone(),
                }),
        )
        .chain(
            input
                .policy_version_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .policy_roster_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .collect();
    // Acquire shared L2 lifecycle locks in canonical order (CR -> UD) before locking any checks or
    // document versions FOR SHARE so multi-class engagement creation never deadlocks with
    // retention runs or DSR erasure.
    crate::evidence_retention::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        crate::evidence_retention::EvidenceRetentionClass::ConnectorReceipts,
    )
    .await
    .map_err(errors::database_unavailable)?;
    crate::evidence_retention::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let doc_pin_ids = input
        .document_version_selections
        .iter()
        .map(|selection| positive_id(&selection.pin_id))
        .collect::<Result<Vec<_>, _>>()?;
    let vendor_ids = input
        .vendor_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let nonconformity_ids = input
        .nonconformity_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;

    // Global canonical L4 pre-lock passes (CR.0 -> CR.1 -> UD.0) per `evidence_retention::engine`,
    // strictly BEFORE `period::refusals` (which invokes `pin_check` / `document_versions::governing`
    // in input order), so every check, capture, and document version attached across selections,
    // statements, GitHub samples, vendors, and nonconformities is locked once in ascending PK order.
    let mut direct_check_ids: Vec<String> = input
        .selections
        .iter()
        .filter_map(|selection| match selection {
            AuditSelection::Check { check_id, .. } => Some(check_id.clone()),
            AuditSelection::Report { .. } => None,
        })
        .collect();
    let mut github_run_id: Option<i64> = None;
    if let Some(sample) = input.github_window_sample.as_ref()
        && let Ok(value) = serde_json::to_value(sample)
    {
        if let Some(run_id_str) = value
            .get("collectionRunId")
            .and_then(serde_json::Value::as_str)
            && let Ok(parsed) = positive_id(run_id_str)
        {
            github_run_id = Some(parsed);
        }
        if let Some(samples) = value.get("samples").and_then(serde_json::Value::as_array) {
            for item in samples {
                if let Some(check_id) = item.get("checkId").and_then(serde_json::Value::as_str) {
                    direct_check_ids.push(check_id.to_owned());
                }
            }
        }
    }
    prelock_checks_for_share(
        &mut tx,
        &member.workspace_id,
        &direct_check_ids,
        statement_id,
        &nonconformity_ids,
        github_run_id,
    )
    .await?;
    if let Some(run_id) = github_run_id {
        sqlx::query(
            "SELECT g.check_id
             FROM github_change_captures g
             WHERE g.workspace_id = $1
               AND g.check_id IN (
                   SELECT unnest(gcr.check_ids) FROM github_collection_runs gcr
                   WHERE gcr.workspace_id = $1 AND gcr.id = $2 AND gcr.captured <= $3
               )
             ORDER BY g.check_id COLLATE \"C\" ASC
             FOR SHARE OF g",
        )
        .bind(&member.workspace_id)
        .bind(run_id)
        .bind(MAX_SELECTIONS as i64)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    if !doc_pin_ids.is_empty() || !vendor_ids.is_empty() || !nonconformity_ids.is_empty() {
        sqlx::query(
            "SELECT v.document_id, v.version
             FROM evidence_document_versions v
             WHERE v.workspace_id = $1
               AND (v.document_id, v.version) IN (
                   SELECT p.document_id, p.document_version
                   FROM control_document_pins p
                   WHERE p.workspace_id = $1 AND p.id = ANY($2::bigint[])
                   UNION
                   SELECT vr.report_document_id, vr.report_version
                   FROM vendor_reviews vr
                   WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($3::bigint[])
                     AND vr.report_document_id IS NOT NULL AND vr.report_version IS NOT NULL
                   UNION
                   SELECT vr.questionnaire_document_id, vr.questionnaire_version
                   FROM vendor_reviews vr
                   WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($3::bigint[])
                     AND vr.questionnaire_document_id IS NOT NULL
                     AND vr.questionnaire_version IS NOT NULL
                   UNION
                   SELECT vr.certificate_document_id, vr.certificate_version
                   FROM vendor_reviews vr
                   WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($3::bigint[])
                     AND vr.certificate_document_id IS NOT NULL
                     AND vr.certificate_version IS NOT NULL
                   UNION
                   SELECT ner.evidence_document_id, ner.evidence_document_version
                   FROM nonconformity_effectiveness_reviews ner
                   WHERE ner.workspace_id = $1 AND ner.nonconformity_id = ANY($4::bigint[])
                     AND ner.evidence_document_id IS NOT NULL
                     AND ner.evidence_document_version IS NOT NULL
               )
             ORDER BY v.document_id ASC, v.version ASC
             FOR SHARE OF v",
        )
        .bind(&member.workspace_id)
        .bind(&doc_pin_ids)
        .bind(&vendor_ids)
        .bind(&nonconformity_ids)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    period::refusals(&state, &mut tx, &member, records, engagement.window()).await?;
    let mut seen_rosters =
        std::collections::HashSet::with_capacity(input.policy_roster_selections.len());
    for selection in &input.policy_roster_selections {
        let (policy_id, revision, as_of_on, round_id) = selection.parsed()?;
        let policy_rosters::ResolvedRound::Valid(effective_round_id) =
            policy_rosters::resolve_effective_round(
                &mut tx,
                &engagement.workspace_id,
                policy_id,
                revision,
                as_of_on,
                round_id,
            )
            .await?
        else {
            return Err(selection_unavailable());
        };
        if !seen_rosters.insert((policy_id, revision, as_of_on, effective_round_id)) {
            return Err(invalid());
        }
    }
    for selection in &input.selections {
        attach(&state, &mut tx, &member, &engagement, selection).await?;
    }
    for selection in &input.manual_evidence_selections {
        manual_evidence::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in &input.prowler_evidence_selections {
        prowler::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in &input.document_version_selections {
        document_versions::attach(&mut tx, &engagement, selection).await?;
    }
    for policy_id in &input.policy_ids {
        policies::attach(&mut tx, &engagement, policy_id).await?;
    }
    for selection in &input.policy_version_selections {
        policies::attach_version(&mut tx, &member, &engagement, selection).await?;
    }
    for selection in &input.policy_roster_selections {
        policy_rosters::attach(&mut tx, &member, &engagement, selection).await?;
    }
    if let Some(statement_id) = statement_id {
        applicability_statement::attach(&mut tx, &member, &engagement, statement_id).await?;
    }
    if !vendors::selection::attach(
        &mut tx,
        &member.workspace_id,
        &engagement.id,
        &input.vendor_ids,
    )
    .await?
    {
        return Err(selection_unavailable());
    }
    let internal_audit_ids = input
        .internal_audit_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !governance_records::attach_internal_audits(&mut tx, &engagement, &internal_audit_ids)
        .await?
    {
        return Err(selection_unavailable());
    }
    let management_review_ids = input
        .management_review_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !governance_records::attach_management_reviews(&mut tx, &engagement, &management_review_ids)
        .await?
    {
        return Err(selection_unavailable());
    }
    if !governance_records::attach_nonconformities(&mut tx, &engagement, &nonconformity_ids).await?
    {
        return Err(selection_unavailable());
    }
    // Pin GitHub window sample after all other CR/UD evidence attachments (and before ISO 27001
    // SoA / risk snapshot attachments) because `pin`, `iso27001_soa::attach`, and
    // `risk_snapshots::attach_many` insert `access_events` rows (acquiring L3(S, ActivityLog));
    // completing all L4(S, CR/UD) row locks before the first `access_events` insert keeps lock
    // acquisition strictly acyclic.
    if let Some(selection) = input.github_window_sample {
        github_window_sample::pin(&state, &mut tx, &member, &engagement, selection).await?;
    }
    if let Some(soa_version_id) = iso27001_soa_version_id {
        iso27001_soa::attach(&mut tx, &member, &engagement, soa_version_id).await?;
    }
    let risk_snapshot_ids = input
        .risk_snapshot_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !risk_snapshots::attach_many(&mut tx, &member, &engagement, &risk_snapshot_ids).await? {
        return Err(selection_unavailable());
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_created",
        AuditTarget::Engagement(&engagement.id),
    )
    .await?;
    if let Some(reviewer) = &input.reviewer_member_id {
        team::add_reviewer(&mut tx, &member, &engagement.id, reviewer, true).await?;
    }
    let engagement = engagement_in_scope(&mut tx, &member, &engagement.id, false).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(engagement)))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}", operation_id = "getAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Engagement metadata, selected evidence identifiers and retained Prowler projections", body = AuditEngagementDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 422, description = "The engagement exceeds 50 selections", body = ApiError),
        (status = 500, description = "Engagement or selected statement could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let mut selections =
        named_selections(&mut tx, &member, &engagement, (MAX_SELECTIONS + 1) as i64).await?;
    let manual_evidence_selections = manual_evidence::pinned(&mut tx, &engagement).await?;
    let mut prowler_evidence = prowler::named(&mut tx, &engagement).await?;
    let mut applicability_statement =
        applicability_statement::header(&mut tx, &member, &engagement).await?;
    let github_window_sample = github_window_sample::read(&mut tx, &engagement).await?;
    let vendor_ids = vendors::selection::selected(
        &mut tx,
        &member.workspace_id,
        &id,
        (MAX_SELECTIONS + 1) as i64,
    )
    .await?;
    let mut document_versions =
        document_versions::selections(&mut tx, &engagement, member.is_reviewer(), false).await?;
    let mut policies = policies::selected(&mut tx, &engagement, false).await?;
    let policy_rosters = policy_rosters::summaries(&mut tx, &engagement).await?;
    let mut risks = risks::selected(&mut tx, &engagement).await?;
    let mut internal_audits =
        governance_records::selected_internal_audits(&mut tx, &engagement).await?;
    let mut management_reviews =
        governance_records::selected_management_reviews(&mut tx, &engagement).await?;
    let mut nonconformities =
        governance_records::selected_nonconformities(&mut tx, &engagement).await?;
    let mut iso27001_soa = iso27001_soa::header(&mut tx, &engagement).await?;
    let risk_snapshots =
        risk_snapshots::selected_headers(&mut tx, &engagement, member.role).await?;
    let reviewers = team::reviewers(&mut tx, &member, &engagement.id).await?;
    let review_summary = review_summary(&mut tx, &engagement).await?;
    if selections.len()
        + vendor_ids.len()
        + manual_evidence_selections.len()
        + prowler_evidence.len()
        + usize::from(applicability_statement.is_some())
        + usize::from(github_window_sample.is_some())
        + document_versions.len()
        + policies::count(&policies)
        + policy_rosters.len()
        + risks.len()
        + internal_audits.len()
        + management_reviews.len()
        + nonconformities.len()
        + usize::from(iso27001_soa.is_some())
        + risk_snapshots.len()
        + engagement.scope_entries.as_ref().map_or(0, Vec::len)
        > MAX_SELECTIONS
    {
        return Err(handoff::too_large());
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_read",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut engagement]);
    people::as_seen_by(member.role, &mut selections);
    people::as_seen_by(member.role, &mut document_versions);
    people::as_seen_by(member.role, &mut applicability_statement);
    people::as_seen_by(member.role, &mut prowler_evidence);
    people::as_seen_by(member.role, &mut policies);
    people::as_seen_by(member.role, &mut risks);
    people::as_seen_by(member.role, &mut internal_audits);
    people::as_seen_by(member.role, &mut management_reviews);
    people::as_seen_by(member.role, &mut nonconformities);
    people::as_seen_by(member.role, &mut iso27001_soa);
    Ok(Json(AuditEngagementDetail {
        access: member,
        engagement,
        reviewers,
        selections,
        manual_evidence_selections,
        prowler_evidence,
        applicability_statement,
        github_window_sample,
        vendor_ids,
        document_versions,
        policies,
        policy_rosters,
        risks,
        internal_audits,
        management_reviews,
        nonconformities,
        iso27001_soa,
        risk_snapshots,
        review_summary,
    }))
}

#[derive(sqlx::FromRow)]
struct NamedCheckRow {
    check_id: String,
    evidence_revision_digest: String,
    title: String,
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
async fn named_selections(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    limit: i64,
) -> Result<Vec<PinnedSelection>, AppError> {
    let checks: Vec<NamedCheckRow> = sqlx::query_as(concat!(
        "SELECT pin.check_id, pin.evidence_revision_digest,
                COALESCE(receipt.evidence->>'title', pin.check_id) AS title,
                receipt.evidence->'selfReported' AS self_reported,
                receipt.tombstoned_at,
                pin.redaction_id,
                pin.withdrawn_by_member_id,
                withdrawn_by.display_name AS withdrawn_by_name, ",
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
                withdrawn_by.display_name AS withdrawn_by_name, ",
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

        if member.is_reviewer() && (redaction_missing || row.withdrawn_at.is_some()) {
            self_reported = None;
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

async fn selections(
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

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/revoke", operation_id = "revokeAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Revocation recorded or already in effect", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    binding.validate(&member)?;
    let mut engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.revoked_at.is_none() {
        sqlx::query(
            "UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        event(
            &mut tx,
            &member,
            "audit_engagement_revoked",
            AuditTarget::Engagement(&id),
        )
        .await?;
        team::end_closed_sessions(&mut tx, &member.workspace_id, &id).await?;
        engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}

#[derive(sqlx::FromRow)]
pub(crate) struct SelectedCheckMeta {
    pub withdrawn_by_member_id: Option<String>,
    pub withdrawn_by_name: Option<String>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    pub withdrawn_reason: Option<String>,
    pub redaction_id: Option<i64>,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct WithdrawnMeta {
    pub withdrawn_by_member_id: Option<String>,
    pub withdrawn_by_name: Option<String>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    pub withdrawn_reason: Option<String>,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/checks/{check_id}/revisions/{digest}", operation_id = "readAuditCheckRevision",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("check_id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Selected evidence revision digest"),
        ("variant" = Option<document_versions::DownloadVariant>, Query, description = "Optional variant (`original` or `redacted`); reviewers are refused unredacted originals on restricted engagements")
    ),
    responses(
        (status = 200, description = "Exact check evidence (or its immutable redacted derivative when restricted) selected for the engagement", body = AuditCheckEvidence),
        (status = 400, description = "Invalid variant query", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Check access was withdrawn or restricted to redacted derivatives only; refusal is logged in Activity", body = ApiError),
        (status = 404, description = "Check revision unavailable in this scope", body = ApiError),
        (status = 409, description = "Original check receipt was tombstoned under retention, or a redacted derivative is required", body = ApiError)
    )
)]
pub async fn read_check(
    State(state): State<AppState>,
    Path((id, check_id, digest)): Path<(String, String, String)>,
    headers: HeaderMap,
    query: Result<Query<document_versions::DownloadVariantQuery>, QueryRejection>,
) -> Result<Json<AuditCheckEvidence>, AppError> {
    let Query(query) = query.map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let meta = selected_check_meta(&mut tx, &member, &engagement, &check_id, &digest).await?;
    if meta.withdrawn_at.is_some() {
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "check_receipt",
            &check_id,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }

    let restricted = engagement.restricts_checks() || meta.redaction_id.is_some();
    let (receipt, redacted, redaction) = if restricted {
        if query.variant == Some(document_versions::DownloadVariant::Original) {
            if member.is_reviewer() {
                return Err(deny_audit_record_access(
                    tx,
                    &member,
                    Some(&engagement.id),
                    "check_receipt",
                    &check_id,
                    "unredacted_export_restricted",
                    ErrorCode::UnredactedExportRestricted,
                )
                .await);
            }
            let receipt = reviews::receipt(&mut tx, &member, &check_id, &digest)
                .await
                .map_err(receipt_error)?;
            (receipt, false, None)
        } else if let Some(resolved) = redactions::resolve_check_redaction(
            &mut tx,
            &member.workspace_id,
            &check_id,
            &digest,
            meta.redaction_id,
        )
        .await?
        {
            let receipt = Receipt {
                evidence_revision_digest: resolved.summary.redacted_digest.clone(),
                evidence: resolved.payload,
                capture_digest: None,
            };
            (receipt, true, Some(resolved.summary))
        } else if member.is_reviewer() {
            return Err(deny_audit_record_access(
                tx,
                &member,
                Some(&engagement.id),
                "check_receipt",
                &check_id,
                "unredacted_export_restricted",
                ErrorCode::UnredactedExportRestricted,
            )
            .await);
        } else {
            // Confirm whether the original itself was tombstoned before reporting missing redaction.
            if let Err(reviews::Error::Tombstoned) =
                reviews::receipt(&mut tx, &member, &check_id, &digest).await
            {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            return Err(conflict(ErrorCode::RedactedDerivativeRequired));
        }
    } else if query.variant == Some(document_versions::DownloadVariant::Redacted) {
        let Some(resolved) = redactions::resolve_check_redaction(
            &mut tx,
            &member.workspace_id,
            &check_id,
            &digest,
            meta.redaction_id,
        )
        .await?
        else {
            return Err(conflict(ErrorCode::RedactedDerivativeRequired));
        };
        let receipt = Receipt {
            evidence_revision_digest: resolved.summary.redacted_digest.clone(),
            evidence: resolved.payload,
            capture_digest: None,
        };
        (receipt, true, Some(resolved.summary))
    } else {
        let receipt = reviews::receipt(&mut tx, &member, &check_id, &digest)
            .await
            .map_err(receipt_error)?;
        (receipt, false, None)
    };

    let mut exception =
        check_review::exceptions::on_revision(&mut tx, &member.workspace_id, &check_id, &digest)
            .await
            .map_err(errors::database_unavailable)?;
    let mut covered_by = check_review::exceptions::coverage::covering_selected(
        &mut tx,
        &member.workspace_id,
        &check_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let mut remediation_closures_without_proof =
        remediation_tasks::store::closures_without_proof(&mut tx, &member.workspace_id, &check_id)
            .await
            .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut exception);
    people::as_seen_by(member.role, &mut covered_by);
    people::as_seen_by(member.role, &mut remediation_closures_without_proof);
    event(
        &mut tx,
        &member,
        "audit_check_read",
        AuditTarget::Check(&id, &check_id, &digest),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditCheckEvidence {
        access: member,
        receipt,
        exception,
        covered_by,
        remediation_closures_without_proof,
        redacted,
        redaction,
    }))
}

async fn selected_check(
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

async fn selected_check_meta(
    tx: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    check_id: &str,
    digest: &str,
) -> Result<SelectedCheckMeta, AppError> {
    sqlx::query_as(
        "SELECT c.withdrawn_by_member_id, p.display_name AS withdrawn_by_name,
                c.withdrawn_at, c.withdrawn_reason, c.redaction_id
         FROM audit_engagement_checks c
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (c.workspace_id, c.withdrawn_by_member_id)
         WHERE c.workspace_id = $1 AND c.engagement_id = $2
           AND c.check_id = $3 AND c.evidence_revision_digest = $4
           AND ($5::date IS NULL OR c.effective_on >= $5) AND c.effective_on < $6",
    )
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

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}", operation_id = "readAuditExternalReport",
    params(("id" = String, Path, description = "Audit engagement ID"), ("finding_id" = String, Path, description = "External finding ID"), ("report_id" = String, Path, description = "Selected report ID")),
    responses(
        (status = 200, description = "Exact external report selected for the engagement", body = AuditReportEvidence),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Report access was withdrawn; refusal is logged in Activity", body = ApiError),
        (status = 404, description = "Report unavailable in this scope", body = ApiError)
    )
)]
pub async fn read_report(
    State(state): State<AppState>,
    Path((id, finding_id, report_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuditReportEvidence>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let withdrawn =
        selected_report_withdrawal(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    if withdrawn.withdrawn_at.is_some() {
        let target_ref = format!("{finding_id}:{report_id}");
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "external_report",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    let mut report =
        selected_report(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    event(
        &mut tx,
        &member,
        "audit_report_read",
        AuditTarget::Report(&id, &finding_id, &report_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut report]);
    Ok(Json(AuditReportEvidence {
        access: member,
        report,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/file", operation_id = "downloadAuditExternalReportFile",
    params(("id" = String, Path, description = "Audit engagement ID"), ("finding_id" = String, Path, description = "External finding ID"), ("report_id" = String, Path, description = "Selected report ID")),
    responses(
        (status = 200, description = "The selected report's stored file as an attachment, never rendered inline", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Report access was withdrawn; refusal is logged in Activity", body = ApiError),
        (status = 404, description = "Report or its stored file unavailable in this scope", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn read_report_file(
    State(state): State<AppState>,
    Path((id, finding_id, report_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let withdrawn =
        selected_report_withdrawal(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    if withdrawn.withdrawn_at.is_some() {
        let target_ref = format!("{finding_id}:{report_id}");
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "external_report",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    selected_report(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    let file = report_files::stored(
        &state,
        &mut tx,
        &member,
        Some(&engagement.id),
        &finding_id,
        &report_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(file)
}

async fn selected_report_withdrawal(
    tx: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    finding_id: &str,
    report_id: &str,
) -> Result<WithdrawnMeta, AppError> {
    sqlx::query_as(
        "SELECT selection.withdrawn_by_member_id,
                p.display_name AS withdrawn_by_name,
                selection.withdrawn_at,
                selection.withdrawn_reason
         FROM audit_engagement_reports selection
         JOIN external_finding_reports r ON (r.workspace_id, r.finding_id, r.id) =
             (selection.workspace_id, selection.finding_id, selection.report_id)
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (selection.workspace_id, selection.withdrawn_by_member_id)
         WHERE selection.workspace_id = $1 AND selection.engagement_id = $2
           AND selection.finding_id = $3 AND selection.report_id = $4
           AND ($5::date IS NULL OR r.assessed_on >= $5) AND r.assessed_on < $6",
    )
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

async fn selected_report(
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
    sqlx::query_as(&format!(
        "SELECT {REPORT_COLUMNS}, {RECORDED_BY} FROM audit_engagement_reports selection
         JOIN external_finding_reports r ON (r.workspace_id, r.finding_id, r.id) =
             (selection.workspace_id, selection.finding_id, selection.report_id)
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

async fn attach(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    actor: &Member,
    engagement: &AuditEngagement,
    selection: &AuditSelection,
) -> Result<(), AppError> {
    let inserted = match selection {
        AuditSelection::Check { check_id, evidence_revision_digest } => {
            let governing = pin_check(state, tx, actor, check_id, evidence_revision_digest).await?;
            if !governing.inside(engagement.window()) {
                return Err(selection_unavailable());
            }
            let effective_on = governing.date;
            sqlx::query(
                "INSERT INTO audit_engagement_checks (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&actor.workspace_id)
            .bind(&engagement.id)
            .bind(check_id)
            .bind(evidence_revision_digest)
            .bind(effective_on)
            .execute(&mut **tx)
            .await
        }
        AuditSelection::Report { finding_id, report_id } => sqlx::query(
            "INSERT INTO audit_engagement_reports (workspace_id, engagement_id, finding_id, report_id)
             SELECT workspace_id, $2, finding_id, id FROM external_finding_reports
             WHERE workspace_id = $1 AND finding_id = $3 AND id = $4
               AND ($5::date IS NULL OR assessed_on >= $5) AND assessed_on < $6",
        )
        .bind(&actor.workspace_id)
        .bind(&engagement.id)
        .bind(finding_id)
        .bind(report_id)
        .bind(engagement.window().from)
        .bind(engagement.window().until)
        .execute(&mut **tx)
        .await,
    }
    .map_err(errors::database_input)?;
    if inserted.rows_affected() != 1 {
        return Err(selection_unavailable());
    }
    Ok(())
}

/// Locks every check row referenced by engagement creation or period preview once in canonical
/// `CR.0` (`id COLLATE "C" ASC`) order before caller-ordered `pin_check` calls run.
async fn prelock_checks_for_share(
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

async fn pin_check(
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
async fn check_digest(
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

/// Every record the engagement pins and counts toward `MAX_SELECTIONS`: its evidence selections,
/// statement, GitHub window, vendors, document versions, policies, program scope entries and risks.
async fn pinned_records(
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
              + (SELECT count(*) FROM audit_engagement_policies WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_policy_versions WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_policy_rosters WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_scope_entries WHERE workspace_id = $1 AND engagement_id = $2)
              + (SELECT count(*) FROM audit_engagement_risks WHERE workspace_id = $1 AND engagement_id = $2)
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

async fn engagement_in_scope(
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
    sqlx::query_as::<_, AuditEngagement>(&query)
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .map(AuditEngagement::with_lifecycle)
        .ok_or_else(not_found)
}

#[derive(Clone, Copy)]
enum AuditTarget<'a> {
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
}

async fn event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    target: AuditTarget<'_>,
) -> Result<(), AppError> {
    let (engagement, check, finding, item, statement) = match target {
        AuditTarget::List => (None, None, None, None, None),
        AuditTarget::Engagement(id) => (Some(id), None, None, None, None),
        AuditTarget::Check(id, check, digest) => (Some(id), Some(check), None, Some(digest), None),
        AuditTarget::Report(id, finding, report) => {
            (Some(id), None, Some(finding), Some(report), None)
        }
        AuditTarget::Feedback(id, feedback) => (Some(id), None, None, Some(feedback), None),
        AuditTarget::ManualEvidence(id, evidence) | AuditTarget::TeamRecord(id, evidence) => {
            (Some(id), None, None, Some(evidence), None)
        }
        AuditTarget::ApplicabilityStatement(id, statement) => {
            (Some(id), None, None, None, Some(statement))
        }
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, check_id,
             external_finding_id, audit_item_id, applicability_statement_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(engagement)
    .bind(check)
    .bind(finding)
    .bind(item)
    .bind(statement)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

pub(super) async fn policy_event(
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

impl AuditSelection {
    fn valid(&self) -> bool {
        let valid_key =
            |value: &str| !value.is_empty() && value.len() <= 256 && !value.contains('\0');
        match self {
            Self::Check {
                check_id,
                evidence_revision_digest,
            } => valid_key(check_id) && check_review::valid_revision(evidence_revision_digest),
            Self::Report {
                finding_id,
                report_id,
            } => valid_key(finding_id) && valid_key(report_id),
        }
    }
}

/// Checks the request and returns the period to store: the operating period, or for a
/// point-in-time type the one day of its as-of date.
pub fn validate(input: &mut CreateAuditEngagement) -> Result<(NaiveDate, NaiveDate), AppError> {
    input.title = input.title.trim().to_owned();
    let window = period::window_of(input.period_from, input.period_until, input.as_of_on)
        .filter(|_| input.assurance_type.point_in_time() == input.as_of_on.is_some())
        .ok_or_else(invalid)?;
    let period_from = window.from.or(input.as_of_on).ok_or_else(invalid)?;
    let period_until = window.until;
    let total = input.selections.len()
        + input.policy_ids.len()
        + input.policy_version_selections.len()
        + input.policy_roster_selections.len()
        + input.manual_evidence_selections.len()
        + input.prowler_evidence_selections.len()
        + usize::from(input.applicability_statement_id.is_some())
        + usize::from(input.github_window_sample.is_some())
        + input.vendor_ids.len()
        + input.document_version_selections.len()
        + input.internal_audit_ids.len()
        + input.management_review_ids.len()
        + input.nonconformity_ids.len()
        + usize::from(input.iso27001_soa_version_id.is_some())
        + input.risk_snapshot_ids.len();
    if input.title.is_empty()
        || input.title.chars().count() > limits::TITLE_MAX
        || input.title.chars().any(char::is_control)
        || !valid_id(&input.request_id)
        || input
            .reviewer_member_id
            .as_deref()
            .is_some_and(|reviewer| !valid_id(reviewer) || reviewer == input.actor.member_id)
        || period_from.year() < 1
        || period_until.year() > 9999
        || total == 0
        || total + input.scope_entry_ids.len() > MAX_SELECTIONS
    {
        return Err(invalid());
    }
    team::require_ordered_window(input.access_starts_on, input.access_ends_on)?;
    if input.selections.iter().any(|selection| !selection.valid())
        || input
            .policy_version_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .policy_roster_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .prowler_evidence_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .manual_evidence_selections
            .iter()
            .any(|selection| !selection.valid())
        || !vendors::selection::valid(&input.vendor_ids)
        || input
            .document_version_selections
            .iter()
            .any(|selection| !selection.valid())
    {
        return Err(invalid());
    }
    if let Some(window_sample) = &mut input.github_window_sample {
        window_sample.normalize()?;
    }
    input.selections.sort();
    input.policy_version_selections.sort();
    input.policy_roster_selections.sort();
    input.manual_evidence_selections.sort();
    input.prowler_evidence_selections.sort();
    input.vendor_ids.sort();
    input.document_version_selections.sort();
    input.restricted_export_classes =
        export_restrictions::normalize(&input.restricted_export_classes);
    let mut policy_ids = input
        .policy_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    policy_ids.sort_unstable();
    input.policy_ids = policy_ids.iter().map(i64::to_string).collect();
    governance_records::normalize_ids(&mut input.internal_audit_ids)?;
    governance_records::normalize_ids(&mut input.management_review_ids)?;
    governance_records::normalize_ids(&mut input.nonconformity_ids)?;
    if let Some(soa_id) = input.iso27001_soa_version_id.as_deref() {
        input.iso27001_soa_version_id = Some(positive_id(soa_id)?.to_string());
    }
    governance_records::normalize_ids(&mut input.risk_snapshot_ids)?;
    if input.selections.windows(2).any(|pair| pair[0] == pair[1])
        || policy_ids.windows(2).any(|pair| pair[0] == pair[1])
        || input
            .policy_version_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .policy_roster_selections
            .windows(2)
            .any(|pair| pair[0].key() == pair[1].key())
        || input.vendor_ids.windows(2).any(|pair| pair[0] == pair[1])
        || input
            .prowler_evidence_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .manual_evidence_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .document_version_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
    {
        return Err(invalid());
    }
    Ok((period_from, period_until))
}

fn selection_unavailable() -> AppError {
    conflict(ErrorCode::SelectionUnavailable)
}

fn receipt_error(error: reviews::Error) -> AppError {
    match error {
        reviews::Error::NotFound => not_found(),
        reviews::Error::Tombstoned => conflict(ErrorCode::EvidenceTombstoned),
        _ => evidence_unavailable(),
    }
}

fn evidence_unavailable() -> AppError {
    AppError::internal(ErrorCode::EvidenceUnavailable)
}
