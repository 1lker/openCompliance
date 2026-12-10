use crate::people::person_sql;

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

pub mod added_evidence;
pub mod applicability_statement;
pub mod assurance;
pub mod candidates;
pub mod continuity;
mod create_input;
mod creation;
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
mod pinning;
pub mod policies;
pub mod policy_rosters;
mod prowler;
mod queries;
pub mod risk_snapshots;
pub mod risks;
mod selected;
mod selection_queries;
pub mod team;
mod types;
pub mod withdrawals;

pub use create_input::*;
pub use creation::*;
pub use queries::*;
pub use selected::*;
pub use types::{
    AuditEngagement, AuditEngagementDetail, AuditEngagementPage, EngagementActor, ReviewSummary,
};

pub(crate) use pinning::policy_event;
pub(crate) use types::{AuditSelection, PinnedSelection, SelectedCheckMeta, WithdrawnMeta};

use pinning::{
    AuditTarget, attach, check_digest, engagement_in_scope, event, pin_check, pinned_records,
    prelock_checks_for_share, receipt_error, selection_unavailable,
};
use selection_queries::{
    named_selections, selected_check, selected_check_meta, selected_report,
    selected_report_withdrawal, selections,
};
use types::is_false;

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

/// The engagement's people by display name, selected next to the columns of `audit_engagements e`.
const PEOPLE_SQL: &str = concat!(
    person_sql!("e.workspace_id", "e.created_by_member_id"),
    " AS created_by, ",
    person_sql!("e.workspace_id", "e.revoked_by_member_id"),
    " AS revoked_by, ",
    person_sql!("e.workspace_id", "e.completed_by_member_id"),
    " AS completed_by"
);
