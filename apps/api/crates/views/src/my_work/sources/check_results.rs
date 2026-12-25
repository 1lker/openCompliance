use super::super::{PROVEN_TASK, Source, WorkAction, WorkKind};
use crate::{
    check_review::exceptions::{EXCEPTION_STATE, of_subject},
    checks::{follows_check_subject, left_behind, on_earlier_failure, settles_until},
    github_inventory,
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

/// The failed and insufficient checks of the workspace that [`items`] may list, for the queue's
/// `unproven_checks`: it keeps the history of earlier runs unread. A connector check is its target's
/// latest, every check that stands alone has its own row in `check_result_heads`, and all results of
/// custom rules and of the current GitHub installation are named. A recorded result never changes, so
/// one that `check_result_heads` knows as passed or not applicable is not looked up. `OFFSET 0` looks
/// each of the others up by its key instead of reading every check of the workspace.
pub(crate) const UNPROVEN_CHECKS: &str = "SELECT recorded.* FROM (
         (SELECT check_id FROM live_connector_heads WHERE workspace_id=$1
          UNION
          SELECT check_id FROM custom_rule_results WHERE workspace_id=$1
          UNION
          SELECT check_id FROM github_organization_reads
          WHERE workspace_id=$1 AND installation_id=$11::text::numeric
          EXCEPT
          SELECT check_id FROM check_result_heads
          WHERE workspace_id=$1 AND result IN ('passed','not_applicable'))
         UNION
         SELECT check_id FROM check_result_heads
         WHERE workspace_id=$1 AND result IN ('failed','insufficient_evidence')
     ) named
     CROSS JOIN LATERAL (
         SELECT workspace_id,id,title,repository,checked_at,status FROM checks
         WHERE (workspace_id,id)=($1,named.check_id) AND tombstoned_at IS NULL
           AND status IN ('failed','insufficient_evidence')
         OFFSET 0
     ) recorded";

fn failed() -> String {
    items("failed")
}

fn insufficient_evidence() -> String {
    items("insufficient_evidence")
}

/// Checks of the workspace with the result `status` that are the latest run of their subject (a
/// connector check's provider, rule and target, plus the pull request number for
/// `github.change-approval`; a custom rule's result its rule and subject; any other check stands
/// alone),
/// waiting since the day they were checked. Every member who manages the program is asked. A check
/// is someone else's work, by the rules its own screen applies, while:
/// - an open remediation task follows it, and its failure was not over before: the task owner's;
/// - an exception on its subject waits for a decision an approver can still make (`$9` holds
///   those that can no longer be decided): the approver's;
/// - an exception was approved on it, or covered it when it arrived: accepted, and once that
///   exception expires, its owner's.
///
/// A connector check of a test the workspace does not follow (`test_rule_needed`) asks no one, and
/// neither does one its account or repository left behind ([`left_behind`]).
fn items(status: &str) -> String {
    // Resolve task state once per task, not once for each candidate check, and match tasks by ID
    // and by subject in two steps, so each check's subject is read once.
    // `test_rule_needed` is asked once for each rule: `OFFSET 0` keeps PostgreSQL from moving it
    // below the `DISTINCT`.
    // `OFFSET 0` also looks each check's record up by its key, not every record of the workspace.
    // GitHub organization checks need the latest run from this installation,
    // which can precede the workspace-wide head.
    format!(
        "WITH tasks AS MATERIALIZED (
             SELECT task.failure_check_id, task.source_kind, task.source_id, task.proof_check_id, {settled} AS settled_until,
                    (task.verified_at IS NULL AND NOT {PROVEN_TASK}) AS open,
                    (task.source_kind IN ('connector_check','github_scheduled_check')
                     AND (task.closure_note IS NOT NULL OR task.proof_check_id IS NOT NULL OR task.fix_document_id IS NOT NULL)
                     AND task.verified_at IS NOT NULL) AS resolved
             FROM remediation_tasks task
             WHERE task.workspace_id=$1 AND {current_task}
         ), named AS (
             SELECT task.failure_check_id AS check_id FROM tasks task WHERE task.open OR task.resolved
             UNION
             SELECT task.source_id FROM tasks task
             WHERE task.source_kind='review_disposition' AND task.open
         ), candidates AS MATERIALIZED (
             SELECT recorded.workspace_id,recorded.id,recorded.title,recorded.repository,recorded.checked_at,
                    record.check_id AS record_id,record.provider,record.rule_id,record.target_id,record.target_name
             FROM unproven_checks recorded
             LEFT JOIN LATERAL (
                 SELECT * FROM connector_check_records
                 WHERE (workspace_id,check_id)=($1,recorded.id)
                 OFFSET 0
             ) record ON TRUE
             WHERE recorded.status='{status}'
               AND {current_record}
               AND NOT COALESCE({left},FALSE)
               AND (record.check_id IS NULL
                    OR record.check_id IN (SELECT check_id FROM live_connector_heads WHERE workspace_id=$1)
                    OR (record.provider='github' AND record.rule_id=ANY($10::text[]) AND NOT EXISTS (
                        SELECT 1 FROM connector_check_records later_record
                        JOIN checks later ON (later.workspace_id,later.id)=(later_record.workspace_id,later_record.check_id)
                        WHERE (later_record.workspace_id,later_record.provider,later_record.rule_id,later_record.target_id)
                              =(record.workspace_id,record.provider,record.rule_id,record.target_id)
                          AND {current_later_record}
                          AND (later.checked_at,later.id)>(recorded.checked_at,recorded.id)
                    )))
         )
         SELECT recorded.id AS id,NULL::text AS parent_id,NULL::int AS revision,recorded.id AS check_id,
                NULL::text AS evidence_revision_digest,recorded.title AS title,recorded.repository AS detail,
                NULL::date AS due_on,recorded.checked_at AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date,
                CASE WHEN recorded.record_id IS NOT NULL THEN jsonb_build_object(
                    'provider',recorded.provider,'targetId',recorded.target_id,'targetName',recorded.target_name
                ) END AS check_account
         FROM candidates recorded
         WHERE (recorded.record_id IS NULL OR (recorded.provider,recorded.rule_id) IN (
                   SELECT listed.provider,listed.rule_id
                   FROM (SELECT DISTINCT provider,rule_id FROM candidates
                         WHERE record_id IS NOT NULL OFFSET 0) listed
                   WHERE test_rule_needed($1,listed.provider,listed.rule_id)))
           AND NOT EXISTS (
               SELECT 1 FROM custom_rule_results result
               JOIN custom_rule_results later_result
                 ON (later_result.workspace_id,later_result.rule_id,later_result.subject)
                   =(result.workspace_id,result.rule_id,result.subject)
               JOIN checks later ON (later.workspace_id,later.id)=(later_result.workspace_id,later_result.check_id)
               WHERE (result.workspace_id,result.check_id)=(recorded.workspace_id,recorded.id)
                 AND (later.checked_at,later.id)>(recorded.checked_at,recorded.id)
           )
           AND NOT EXISTS (SELECT 1 FROM named WHERE named.check_id=recorded.id)
           AND NOT EXISTS (SELECT 1 FROM tasks task
                           WHERE (task.open OR (task.resolved AND recorded.checked_at<=task.settled_until))
                             AND {same_subject} AND NOT {earlier})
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
                 AND check_exception_accepts_run(p.workspace_id,p.check_id,p.accepted_resources)
           )
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_coverage coverage
               WHERE (coverage.workspace_id,coverage.covered_check_id)=(recorded.workspace_id,recorded.id)
           )",
        same_subject = follows_check_subject("recorded.id"),
        settled = settles_until("task"),
        earlier = on_earlier_failure("task", "recorded.id"),
        left = left_behind(
            "$1",
            "record.provider",
            "record.target_id",
            "recorded.checked_at",
        ),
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
