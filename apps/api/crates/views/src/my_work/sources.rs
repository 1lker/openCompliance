use std::collections::HashMap;

use chrono::NaiveDate;
use sqlx::PgConnection;

use super::Source;
use crate::route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM};

mod access_reviews;
mod ad_hoc_tasks;
mod audit_requests;
pub(super) mod check_results;
mod connector_attention;
mod control_reviews;
mod dated_registers;
mod device_statements;
mod document_signatures;
mod engagement_follow_ups;
mod engagements;
mod evidence_requests;
mod evidence_reviews;
pub(super) mod exception_decisions;
mod expired_exceptions;
mod findings;
pub(crate) mod governance;
mod leaver_memberships;
mod missing_owners;
mod new_hires;
mod offboarding;
mod policy_acknowledgement_follow_ups;
mod policy_acknowledgements;
mod policy_approvals;
mod policy_exceptions;
mod policy_reviews;
mod policy_steps;
mod privacy_approvals;
mod remediation_tasks;
pub(super) mod review_follow_ups;
mod risk_acceptances;
mod risk_reviews;
pub(super) mod setup;
mod trainings;
mod treatment_items;
mod vendor_agreements;
mod vendor_certificates;
mod vendor_reviews;
mod vendor_signals;

mod change_records;
mod data_subject_requests;
mod incidents;
mod mentions;
mod processing_activities;
mod vulnerabilities;

/// Every kind of work in the queue. Add a work type by writing one source module and listing it here.
pub const SOURCES: &[&Source] = &[
    &control_reviews::SOURCE,
    &evidence_requests::SOURCE,
    &remediation_tasks::SOURCE,
    &remediation_tasks::VERIFICATIONS,
    &exception_decisions::SOURCE,
    &expired_exceptions::SOURCE,
    &policy_acknowledgements::SOURCE,
    &findings::SOURCE,
    &findings::RETESTS,
    &findings::REMEDIATIONS,
    &engagements::SOURCE,
    &vendor_reviews::SOURCE,
    &vendor_agreements::SOURCE,
    &vendor_certificates::SOURCE,
    &vendor_signals::SOURCE,
    &check_results::FAILED,
    &check_results::INSUFFICIENT_EVIDENCE,
    &policy_approvals::SOURCE,
    &risk_acceptances::DECISIONS,
    &risk_acceptances::REVIEWS,
    &risk_acceptances::OWNER_ACCEPTANCES,
    &missing_owners::CONTROLS,
    &missing_owners::RISKS,
    &missing_owners::REQUESTS,
    &missing_owners::REMEDIATIONS,
    &connector_attention::SOURCE,
    &governance::MANAGEMENT_REVIEWS,
    &governance::INTERNAL_AUDITS,
    &governance::CORRECTIVE_ACTIONS,
    &missing_owners::CORRECTIVE_ACTIONS,
    &review_follow_ups::SOURCE,
    &engagement_follow_ups::SOURCE,
    &setup::EVIDENCE,
    &setup::POLICIES,
    &setup::PROGRAM_STEPS,
    &setup::CONNECTOR_STEP,
    &processing_activities::SOURCE,
    &data_subject_requests::SOURCE,
    &vulnerabilities::SOURCE,
    &change_records::SOURCE,
    &change_records::IMPLEMENTATIONS,
    &incidents::BREACHES,
    &incidents::REPORTS,
    &incidents::STUCK,
    &incidents::FOLLOW_UPS,
    &policy_acknowledgement_follow_ups::OVERDUE,
    &policy_acknowledgement_follow_ups::RENEWALS,
    &trainings::SOURCE,
    &device_statements::SOURCE,
    &mentions::SOURCE,
    &ad_hoc_tasks::SOURCE,
    &ad_hoc_tasks::MISSING_OWNERS,
    &offboarding::SOURCE,
    &leaver_memberships::SOURCE,
    &new_hires::SOURCE,
    &access_reviews::SOURCE,
    &access_reviews::SIGN_OFFS,
    &audit_requests::ANSWERS,
    &audit_requests::UNASSIGNED,
    &audit_requests::SENDS,
    &audit_requests::DECISIONS,
    &evidence_reviews::SOURCE,
    &change_records::APPROVALS,
    &vulnerabilities::ACCEPTANCE_DECISIONS,
    &vulnerabilities::FALSE_POSITIVE_DECISIONS,
    &treatment_items::SOURCE,
    &risk_reviews::SOURCE,
    &policy_reviews::SOURCE,
    &policy_steps::PUBLICATIONS,
    &policy_steps::CHANGES,
    &policy_exceptions::DECISIONS,
    &policy_exceptions::ENDING,
    &document_signatures::POLICIES,
    &document_signatures::REQUESTS,
    &privacy_approvals::SOURCE,
    &dated_registers::AI_SYSTEMS,
    &dated_registers::OBLIGATIONS,
    &dated_registers::PROCESSES,
    &dated_registers::DPIAS,
    &dated_registers::TRANSFERS,
    &dated_registers::MANAGEMENT_REVIEW_ACTIONS,
];

/// SQL predicate: the member named by `column` may open and act on a record that needs program
/// management. An owner who left, or whose role never included it, does not count.
fn program_member(column: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members program_member
                 WHERE program_member.workspace_id = $1
                   AND program_member.member_id = {column}
                   AND {})",
        MANAGE_PROGRAM.member_sql("program_member"),
    )
}

/// SQL predicate: the owner named by `column` still works here. An owner who does, but cannot open the
/// record, keeps it: assigning the record to them must not leave it under No owner.
fn current_owner(column: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members current_owner
                 WHERE current_owner.workspace_id = $1
                   AND current_owner.member_id = {column}
                   AND {})",
        ANY_INTERNAL_MEMBER.member_sql("current_owner"),
    )
}

/// SQL filter of work its owner finishes whatever their permissions are: each owner sees their own,
/// and members who manage the program also see the work of an owner who has left.
fn owned_or_left(column: &str) -> String {
    let manages = MANAGE_PROGRAM.member_sql("viewer");
    format!(
        "({column} = $2 OR (NOT ({}) AND EXISTS (
             SELECT 1 FROM workspace_members viewer
             WHERE viewer.workspace_id = $1 AND viewer.member_id = $2 AND {manages})))",
        current_owner(column)
    )
}

/// SQL filter of a queue for members who manage the program: records the reader owns, and records
/// whose named owner cannot open them, which would otherwise reach nobody. A record without any
/// owner stays under No owner.
fn owned_or_stuck(column: &str) -> String {
    format!(
        " AND ({column} = $2 OR ({column} IS NOT NULL AND NOT ({})))",
        program_member(column)
    )
}

/// SQL: the open remediation tasks of the member. Read from the table and not from My work's source, which
/// leaves out what the queue's precomputed inputs say.
const OWN_REMEDIATIONS: &str = "SELECT id::text AS id,due_on FROM remediation_tasks
     WHERE workspace_id=$1 AND owner_member_id=$2 AND verified_at IS NULL";

/// The kinds `assigned_due_days` reads whose records always have a due date: one it leaves out is no longer the
/// member's open work.
pub(crate) const ALWAYS_DATED: [&str; 5] = [
    "evidence_request",
    "ad_hoc_task",
    "risk_treatment_item",
    "nonconformity",
    "management_review_action",
];

/// The last day of each dated piece of work that is assigned to the member, by the kind and the ID a
/// notice about the assignment names.
pub(crate) async fn assigned_due_days(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<HashMap<(String, String), NaiveDate>, sqlx::Error> {
    let read = [
        ("evidence_request", (evidence_requests::SOURCE.items)()),
        ("audit_request", (audit_requests::ANSWERS.items)()),
        ("training", (trainings::SOURCE.items)()),
        ("ad_hoc_task", (ad_hoc_tasks::SOURCE.items)()),
        ("risk_treatment_item", (treatment_items::SOURCE.items)()),
        ("incident_follow_up", (incidents::FOLLOW_UPS.items)()),
        (
            "nonconformity",
            // My work shows every corrective action to members who manage the program.
            format!(
                "SELECT * FROM ({}) corrective_action WHERE owner_member_id=$2",
                (governance::CORRECTIVE_ACTIONS.items)()
            ),
        ),
        (
            "management_review_action",
            (dated_registers::MANAGEMENT_REVIEW_ACTIONS.items)(),
        ),
        ("vulnerability", (vulnerabilities::SOURCE.items)()),
        ("remediation_task", OWN_REMEDIATIONS.to_owned()),
    ]
    .map(|(kind, items)| {
        format!(
            "SELECT '{kind}',item.id,item.due_on FROM ({items}) item WHERE item.due_on IS NOT NULL"
        )
    })
    .join(" UNION ALL ");
    let days: Vec<(String, String, NaiveDate)> = sqlx::query_as(sqlx::AssertSqlSafe(read))
        .bind(workspace)
        .bind(member)
        .fetch_all(connection)
        .await?;
    Ok(days
        .into_iter()
        .map(|(kind, id, due_on)| ((kind, id), due_on))
        .collect())
}
