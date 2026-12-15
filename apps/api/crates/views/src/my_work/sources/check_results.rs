use super::super::{Source, WorkAction, WorkKind};
use crate::{
    check_review::exceptions::{EXCEPTION_STATE, of_subject},
    connector_contract::github,
    github_inventory,
    remediation_tasks::store::{TASK_OPEN, follows_check},
    route_guard::MANAGE_PROGRAM,
};

/// Checks whose latest result failed and that no one is following yet.
pub(super) const FAILED: Source = Source {
    kind: WorkKind::FailedCheck,
    action: WorkAction::OpenCheck,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: failed,
    everyone_items: Some(failed),
    no_owner_items: None,
};

/// Checks whose latest result is insufficient evidence and that no one is following yet.
pub(super) const INSUFFICIENT_EVIDENCE: Source = Source {
    kind: WorkKind::InsufficientEvidence,
    action: WorkAction::OpenCheck,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: insufficient_evidence,
    everyone_items: Some(insufficient_evidence),
    no_owner_items: None,
};

fn failed() -> String {
    items("failed")
}

fn insufficient_evidence() -> String {
    items("insufficient_evidence")
}

/// SQL: the pull request number carried in a `github.change-approval` connector record's
/// `run.requestedScope` (written by `connector_contract::github::collection` as
/// `["<owner>/<repo>#<number>"]`), or NULL when the record does not name a single pull request.
fn pull_request_number(alias: &str) -> String {
    format!(
        "(CASE WHEN jsonb_typeof({alias}.record->'run'->'requestedScope')='array' THEN
              CASE WHEN jsonb_array_length({alias}.record->'run'->'requestedScope')=1
                    AND jsonb_typeof({alias}.record->'run'->'requestedScope'->0)='string'
                   THEN substring({alias}.record->'run'->'requestedScope'->>0 FROM '#([1-9][0-9]*)$')
              END
          END)"
    )
}

/// Checks of the workspace with the result `status` that are the latest run of their subject (a
/// connector check's provider, rule and target, plus the pull request number for
/// `github.change-approval`; a custom rule's result its rule and subject; any other check stands
/// alone),
/// waiting since the day they were checked. Every member who manages the program is asked. A check
/// is someone else's work, by the rules its own screen applies, while:
/// - an open remediation task follows it: the task owner's;
/// - an exception on its subject waits for a decision an approver can still make (`$9` holds
///   those that can no longer be decided): the approver's;
/// - an exception was approved on it, or covered it when it arrived: accepted, and once that
///   exception expires, its owner's.
fn items(status: &str) -> String {
    format!(
        "SELECT recorded.id AS id,NULL::text AS parent_id,NULL::int AS revision,recorded.id AS check_id,
                NULL::text AS evidence_revision_digest,recorded.title AS title,recorded.repository AS detail,
                NULL::date AS due_on,(recorded.checked_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date,
                CASE WHEN record.check_id IS NOT NULL THEN jsonb_build_object(
                    'provider',record.provider,'targetId',record.target_id,'targetName',record.target_name
                ) END AS check_account
         FROM checks recorded
         LEFT JOIN connector_check_records record
           ON (record.workspace_id,record.check_id)=(recorded.workspace_id,recorded.id)
         WHERE recorded.workspace_id=$1
           AND recorded.tombstoned_at IS NULL
           AND recorded.status='{status}'
           AND {current_record}
           AND NOT EXISTS (
               SELECT 1 FROM connector_check_records later_record
               JOIN checks later ON (later.workspace_id,later.id)=(later_record.workspace_id,later_record.check_id)
               WHERE (later_record.workspace_id,later_record.provider,later_record.rule_id,later_record.target_id)
                     =(record.workspace_id,record.provider,record.rule_id,record.target_id)
                 AND ((record.provider,record.rule_id)<>('{github_provider}','{github_rule}')
                      OR {later_pr}={recorded_pr})
                 AND {current_later_record}
                 AND (later.checked_at,later.id)>(recorded.checked_at,recorded.id)
           )
           AND NOT EXISTS (
               SELECT 1 FROM custom_rule_results result
               JOIN custom_rule_results later_result
                 ON (later_result.workspace_id,later_result.rule_id,later_result.subject)
                   =(result.workspace_id,result.rule_id,result.subject)
               JOIN checks later ON (later.workspace_id,later.id)=(later_result.workspace_id,later_result.check_id)
               WHERE (result.workspace_id,result.check_id)=(recorded.workspace_id,recorded.id)
                 AND (later.checked_at,later.id)>(recorded.checked_at,recorded.id)
           )
           AND NOT EXISTS (
               SELECT 1 FROM remediation_tasks task
               WHERE task.workspace_id=$1
                 AND ({TASK_OPEN} OR (task.source_kind IN ('connector_check','github_scheduled_check')
                      AND (task.closure_note IS NOT NULL OR task.proof_check_id IS NOT NULL OR task.fix_document_id IS NOT NULL)
                      AND task.verified_at IS NOT NULL
                      AND (task.failure_check_id=recorded.id OR recorded.checked_at<=task.verified_at)))
                 AND {follows}
                 AND {current_task}
           )
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_proposals p
               LEFT JOIN check_exception_decisions d
                 ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
               WHERE p.workspace_id=$1 AND {subject}
                 AND {current_proposal}
                 AND ({EXCEPTION_STATE})='pending' AND p.id <> ALL($9::bigint[])
           )
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_proposals p
               JOIN check_exception_decisions d
                 ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
               WHERE (p.workspace_id,p.check_id)=(recorded.workspace_id,recorded.id) AND d.decision='approved'
           )
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_coverage coverage
               WHERE (coverage.workspace_id,coverage.covered_check_id)=(recorded.workspace_id,recorded.id)
           )",
        github_provider = github::RULE.provider.as_str(),
        github_rule = github::RULE.id,
        later_pr = pull_request_number("later_record"),
        recorded_pr = pull_request_number("record"),
        follows = follows_check("recorded.id"),
        subject = of_subject("recorded.id"),
        current_record = github_inventory::current_organization_record("record", "$10", "$11"),
        current_later_record =
            github_inventory::current_organization_record("later_record", "$10", "$11"),
        current_task = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            "$10",
            "$11",
        ),
        current_proposal = github_inventory::current_organization_check(
            "p.workspace_id",
            "p.check_id",
            "$10",
            "$11",
        ),
    )
}
