use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, route_guard::Admits};

/// Findings assigned to the tester whose latest report is not a confirmed resolution. They have no
/// due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Finding,
    action: WorkAction::RecordReport,
    asks: Admits::external(&[Role::Tester]),
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

fn query(member_filter: &str) -> String {
    format!(
        "SELECT finding.id AS id,NULL::text AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,finding.title AS title,finding.scope AS detail,
                NULL::date AS due_on,NULL::date AS waiting_since,
                assignment.member_id AS owner_member_id,
                TRUE AS owner_active,FALSE AS can_move_due_date
         FROM external_findings finding
         JOIN external_finding_assignments assignment
           ON (assignment.workspace_id,assignment.finding_id)=(finding.workspace_id,finding.id)
         WHERE finding.workspace_id=$1{member_filter}
           AND COALESCE((
               SELECT report.outcome<>'resolved' FROM external_finding_reports report
               WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
               ORDER BY report.revision_number DESC LIMIT 1
           ),true)"
    )
}

fn items() -> String {
    query(" AND assignment.member_id=$2")
}

fn everyone() -> String {
    query("")
}
