use super::super::{Source, WorkAction, WorkKind};
use crate::{
    access::Role,
    route_guard::{ASSIGNED_WORK, Admits, MANAGE_PROGRAM},
};

/// Findings assigned to the tester that have no report yet: the tester records the original
/// report. They have no due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Finding,
    action: WorkAction::RecordReport,
    asks: Admits::external(&[Role::Tester]),
    grouped: false,
    items: report_items,
    everyone_items: Some(report_everyone),
    no_owner_items: None,
};

/// Findings assigned to the tester that are ready for a retest: a fix was verified after the latest
/// report, or that report was inconclusive. They have no due date. Until a fix is verified the finding
/// waits on whoever fixes it, not on the tester.
pub(super) const RETESTS: Source = Source {
    kind: WorkKind::Finding,
    action: WorkAction::RecordRetest,
    asks: Admits::external(&[Role::Tester]),
    grouped: false,
    items: retest_items,
    everyone_items: Some(retest_everyone),
    no_owner_items: None,
};

/// Confirmed findings that are not resolved and have no remediation task, or whose last verified
/// fix a later retest found still open (an inconclusive retest asks for nothing), for their
/// remediation owner to assign one when the owner may open a remediation task, and otherwise for
/// every member who may, naming the owner (`owner_active` false only when the owner can no longer
/// take work at all). They have no due date: each waits on those members from the day a report said
/// it needs a fix.
pub(super) const REMEDIATIONS: Source = Source {
    kind: WorkKind::Finding,
    action: WorkAction::AssignRemediation,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: remediation_items,
    everyone_items: Some(remediation_everyone),
    no_owner_items: None,
};

/// SQL: the outcome of the finding aliased `finding`'s latest report, NULL when it has none.
const LATEST_OUTCOME: &str = "(SELECT report.outcome FROM external_finding_reports report
     WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
     ORDER BY report.revision_number DESC LIMIT 1)";

fn tester_query(member_filter: &str, ready: &str) -> String {
    format!(
        "SELECT finding.id AS id,NULL::text AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,finding.title AS title,finding.scope AS detail,
                NULL::date AS due_on,NULL::timestamptz AS waiting_since,
                assignment.member_id AS owner_member_id,
                TRUE AS owner_active,FALSE AS can_move_due_date
         FROM external_findings finding
         JOIN external_finding_assignments assignment
           ON (assignment.workspace_id,assignment.finding_id)=(finding.workspace_id,finding.id)
         WHERE finding.workspace_id=$1{member_filter}
           AND {ready}"
    )
}

/// SQL: when the first report that says the finding aliased `finding` needs a fix was recorded, after
/// its last verified fix when it had one.
const NEEDS_FIX_SINCE: &str = "(SELECT min(report.recorded_at)
     FROM external_finding_reports report
     WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
       AND report.outcome IN ('finding_confirmed','still_open')
       AND NOT EXISTS (
           SELECT 1 FROM remediation_tasks task
           WHERE (task.workspace_id,task.source_kind,task.source_id)
               =(finding.workspace_id,'external_finding',finding.id)
             AND task.verified_at>=report.recorded_at
       ))";

const MINE: &str = " AND assignment.member_id=$2";
const NOT_RESOLVED: &str = "<>'resolved'";

/// SQL: whether the finding aliased `finding` is ready for its retest.
const RETEST_DUE: &str = "EXISTS (
     SELECT 1 FROM (
         SELECT report.outcome,report.recorded_at FROM external_finding_reports report
         WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
         ORDER BY report.revision_number DESC LIMIT 1
     ) latest
     WHERE latest.outcome='inconclusive'
        OR (latest.outcome<>'resolved' AND EXISTS (
            SELECT 1 FROM remediation_tasks task
            WHERE (task.workspace_id,task.source_kind,task.source_id)
                =(finding.workspace_id,'external_finding',finding.id)
              AND task.verified_at>latest.recorded_at
        )))";

fn no_report() -> String {
    format!("{LATEST_OUTCOME} IS NULL")
}

fn report_items() -> String {
    tester_query(MINE, &no_report())
}

fn report_everyone() -> String {
    tester_query("", &no_report())
}

fn retest_items() -> String {
    tester_query(MINE, RETEST_DUE)
}

fn retest_everyone() -> String {
    tester_query("", RETEST_DUE)
}

/// SQL: whether the finding aliased `finding`'s remediation owner is a member `admits` admits.
fn owner_is(admits: &Admits) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE (member.workspace_id,member.member_id)
                     =(finding.workspace_id,finding.remediation_owner_member_id)
                   AND {})",
        admits.member_sql("member"),
    )
}

fn remediation_items() -> String {
    remediation_query(&format!(
        " AND (finding.remediation_owner_member_id=$2 OR NOT {})",
        owner_is(&MANAGE_PROGRAM)
    ))
}

fn remediation_everyone() -> String {
    remediation_query("")
}

fn remediation_query(member_filter: &str) -> String {
    format!(
        "SELECT finding.id AS id,NULL::text AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,finding.title AS title,finding.scope AS detail,
                NULL::date AS due_on,{NEEDS_FIX_SINCE} AS waiting_since,
                finding.remediation_owner_member_id AS owner_member_id,
                {owner_active} AS owner_active,FALSE AS can_move_due_date
         FROM external_findings finding
         WHERE finding.workspace_id=$1{member_filter}
           AND {LATEST_OUTCOME}{NOT_RESOLVED}
           AND NOT EXISTS (
               SELECT 1 FROM remediation_tasks task
               WHERE (task.workspace_id,task.source_kind,task.source_id)
                   =(finding.workspace_id,'external_finding',finding.id)
                 AND (task.verified_at IS NULL OR NOT EXISTS (
                     SELECT 1 FROM external_finding_reports report
                     WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
                       AND report.recorded_at>task.verified_at
                       AND report.outcome='still_open'
                       AND NOT EXISTS (
                           SELECT 1 FROM external_finding_reports later
                           WHERE (later.workspace_id,later.finding_id)
                               =(report.workspace_id,report.finding_id)
                             AND later.revision_number>report.revision_number
                             AND later.outcome='resolved'
                       )
                 ))
           )",
        owner_active = owner_is(&ASSIGNED_WORK),
    )
}
