use super::types::REMEDIATION_OWNERS;
use crate::{
    checks::self_reported_json,
    control_register::{LATEST_CONTROL_REVISION, date_overdue, member_admitted},
    people::person_json,
    route_guard::MANAGE_PROGRAM,
};

/// SQL: the first check that proves the connector task `task` fixed, or null. A task already
/// closed (by decision, verified fix document, without proof, or a persisted proof check) never
/// gains a later proof run retroactively.
const FIXED_BY: &str =
    "CASE WHEN task.source_kind = 'connector_check' AND task.verified_at IS NULL AND task.closure_note IS NULL AND task.proof_check_id IS NULL
    THEN connector_check_fixed_by(task.workspace_id, task.failure_check_id) END";

/// SQL: whether the task `task` was closed without proof: its connector was disconnected, or the
/// test passed with resources left out of it.
pub(super) const CLOSED_WITHOUT_PROOF: &str = "(task.closed_connector_disconnected_at IS NOT NULL
    OR task.closed_resources_left_out_at IS NOT NULL)";

/// SQL: whether a member of the workspace `$1` other than `member` holds program management, and
/// so verifies a fix `member` recorded.
pub fn another_verifier(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members verifier
                 WHERE verifier.workspace_id=$1 AND verifier.member_id<>{member} AND {})",
        MANAGE_PROGRAM.member_sql("verifier")
    )
}

/// SQL: whether a fix recorded at `fixed_at` came on or before the due date `due_on`, by the UTC
/// calendar the overdue rule uses (or had no due date, as on migrated legacy GitHub tasks). Such
/// a fix waits for verification without reading overdue.
pub fn fixed_on_time(fixed_at: &str, due_on: &str) -> String {
    format!(
        "({fixed_at} IS NOT NULL AND ({due_on} IS NULL OR ({fixed_at} AT TIME ZONE 'UTC')::date <= {due_on}))"
    )
}

/// SQL: serializes the tasks of one subject. `$1` is the workspace, `$2` the source kind and `$3`
/// the subject key.
pub const SUBJECT_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended(
         jsonb_build_array('remediation-subject'::text, $1::text, $2::text, $3::text)::text, 0
     ))";

/// The unique index that gives a vendor finding at most one task, ever.
pub const ONE_TASK_PER_VENDOR_FINDING: &str = "remediation_tasks_one_per_vendor_finding";

/// The unique index that gives a control review at most one task, ever.
pub const ONE_TASK_PER_CONTROL_REVIEW: &str = "remediation_tasks_one_per_control_review";

/// SQL: the current title of the nonconformity `nonconformity`.
pub fn nonconformity_title(nonconformity: &str) -> String {
    format!(
        "(SELECT rev.title FROM nonconformity_revisions rev
          WHERE (rev.workspace_id, rev.nonconformity_id) = ({nonconformity}.workspace_id, {nonconformity}.id)
          ORDER BY rev.revision DESC LIMIT 1)"
    )
}

/// SQL: the current title of the control the review `review` belongs to.
pub fn reviewed_control_title(review: &str) -> String {
    format!(
        "(SELECT COALESCE(latest.definition->>'title', c.title) FROM program_controls c
          {LATEST_CONTROL_REVISION}
          WHERE (c.workspace_id, c.id) = ({review}.workspace_id, {review}.control_id))"
    )
}

/// SQL: the task a vendor finding `finding` opened, as [`FindingRemediation`] JSON, or SQL null
/// when it opened none. `$1` is the workspace.
pub fn finding_remediation_json(finding: &str) -> String {
    format!(
        "(SELECT jsonb_build_object(
             'id', task.id::text,
             'status', CASE WHEN task.verified_at IS NOT NULL THEN 'verified'
                            WHEN task.fixed_at IS NOT NULL THEN 'fixed'
                            ELSE 'open' END,
             'owner', {owner}, 'unowned', NOT {owned}, 'severity', task.severity,
             'dueOn', task.due_on,
             'overdue', COALESCE(task.verified_at IS NULL AND {overdue} AND NOT {on_time}, false),
             'closureNote', task.closure_note)
          FROM remediation_tasks task
          WHERE (task.workspace_id, task.id) = ({finding}.workspace_id, {finding}.remediation_task_id))",
        owner = person_json("task.workspace_id", "task.owner_member_id"),
        owned = member_admitted(REMEDIATION_OWNERS),
        overdue = date_overdue("task.due_on"),
        on_time = fixed_on_time("task.fixed_at", "task.due_on"),
    )
}

/// SQL: the fix document named on `alias` (`task` or `entry`), as [`FixDocument`] JSON, or SQL null.
fn fix_document_json(alias: &str) -> String {
    format!(
        "(SELECT jsonb_strip_nulls(jsonb_build_object(
              'id', document.id::text, 'version', {alias}.fix_document_version,
              'title', document.title,
              'uploadedThrough', (SELECT token.name FROM api_tokens token
                                  WHERE (token.workspace_id, token.id)
                                      = (version.workspace_id, version.api_token_id))
          ))
          FROM evidence_documents document
          JOIN evidence_document_versions version
            ON (version.workspace_id, version.document_id, version.version)
             = ({alias}.workspace_id, {alias}.fix_document_id, {alias}.fix_document_version)
          WHERE (document.workspace_id, document.id) = ({alias}.workspace_id, {alias}.fix_document_id))"
    )
}

/// Task columns for the workspace `$1`; the overdue and owner rules are the program's own.
pub(super) fn task_select() -> String {
    format!(
        "SELECT task.id::text AS id, task.source_kind,
                COALESCE(task.failure_check_id, task.source_id) AS source_id, subject.id AS check_id,
                COALESCE(subject.title, finding.title, vendor_finding.title, {control_title}, {nc_title},
                         CASE WHEN dsr_source.dsr_id IS NOT NULL
                              THEN dsr_source.requester_ref || ' · ' || dsr_source.system_name END,
                         task.source_id) AS title,
                COALESCE(subject.repository, dsr_source.system_name) AS target_name,
                COALESCE(
                    record.provider,
                    CASE WHEN task.source_kind = 'github_scheduled_check'
                           OR task.failure_run_id IS NOT NULL
                           OR EXISTS (
                               SELECT 1 FROM github_change_captures capture
                               WHERE (capture.workspace_id, capture.check_id)
                                   = (subject.workspace_id, subject.id)
                           )
                           OR EXISTS (
                               SELECT 1 FROM github_scheduled_check_run_checks run_check
                               WHERE (run_check.workspace_id, run_check.check_id)
                                   = (subject.workspace_id, subject.id)
                           )
                         THEN 'github' END
                ) AS provider,
                COALESCE(
                    record.rule_id,
                    CASE WHEN task.source_kind = 'connector_check'
                          AND starts_with(task.source_id, '[\"github\", \"github.change-approval\", ')
                         THEN 'github.change-approval' END
                ) AS rule_id,
                connector_state.disconnected_at IS NOT NULL AS connector_disconnected,
                connector_state.disconnected_at AS connector_disconnected_at,
                task.closed_connector_disconnected_at,
                CASE WHEN task.verified_at IS NULL THEN marker.left_out_at END AS resources_left_out_at,
                task.closed_resources_left_out_at,
                COALESCE(first_failure.checked_at, subject.checked_at, finding.created_at,
                         vendor_review.reviewed_on::timestamp AT TIME ZONE 'UTC', control_review.reviewed_at,
                         nonconformity.discovered_on::timestamp AT TIME ZONE 'UTC',
                         dsr_source.accepted_at, task.opened_at) AS failed_at,
                COALESCE({owner}, 'null'::jsonb) AS owner, NOT {owned} AS unowned, task.severity, task.default_due_on,
                task.due_on, task.due_reason,
                COALESCE(closure.proof_id IS NULL AND task.verified_at IS NULL AND {overdue}
                         AND NOT {on_time}, false) AS overdue,
                CASE WHEN task.source_kind IN ('connector_check', 'github_scheduled_check') AND {CLOSED_WITHOUT_PROOF} THEN 'closed_without_proof'
                     WHEN task.verified_at IS NOT NULL OR closure.proof_id IS NOT NULL THEN 'verified'
                     WHEN task.fixed_at IS NOT NULL THEN 'fixed' ELSE 'open' END AS status,
                CASE WHEN task.source_kind = 'nonconformity' AND task.verified_at IS NOT NULL THEN 'effectiveness_review'
                     WHEN task.source_kind IN ('connector_check', 'github_scheduled_check') AND {CLOSED_WITHOUT_PROOF} THEN 'without_proof'
                     WHEN task.closed_not_relevant THEN 'not_relevant'
                     WHEN task.closure_note IS NOT NULL THEN 'decision'
                     WHEN task.fix_document_id IS NOT NULL AND task.verified_at IS NOT NULL THEN 'evidence'
                     WHEN task.verified_at IS NOT NULL OR closure.proof_id IS NOT NULL THEN 'run' END AS closed_by,
                task.proof_run_id::text AS proof_run_id,
                proof.id AS proof_check_id,
                COALESCE(proof_run.recorded_at, proof.checked_at) AS proof_checked_at,
                COALESCE({task_fix_document}, 'null'::jsonb) AS fix_document,
                task.fixed_at, COALESCE({fixer}, 'null'::jsonb) AS fixed_by,
                COALESCE(task.verified_at IS NOT NULL AND task.verified_by = task.fixed_by, false) AS self_verified,
                task.opened_automatically,
                COALESCE(task.fixed_by IS NOT NULL AND NOT {another_verifier}, false) AS fixer_may_verify,
                CASE WHEN subject.id IS NOT NULL THEN jsonb_build_object(
                    'result', subject.status, 'description', subject.description,
                    'observations', COALESCE((
                        SELECT jsonb_agg(jsonb_build_object(
                            'label', observation.label, 'detail', observation.detail,
                            'recordedAt', observation.recorded_at
                        ) ORDER BY observation.recorded_at, observation.id)
                        FROM observations observation
                        WHERE (observation.workspace_id, observation.check_id) = (subject.workspace_id, subject.id)
                    ), '[]'::jsonb),
                    'selfReported', {self_reported}
                ) END AS check_detail,
                task.closure_note,
                CASE WHEN vendor_finding.id IS NOT NULL THEN jsonb_build_object(
                    'vendorId', vendor_review.vendor_id::text,
                    'vendorName', (SELECT revision.name FROM vendor_revisions revision
                                   WHERE (revision.workspace_id, revision.vendor_id)
                                       = (vendor_review.workspace_id, vendor_review.vendor_id)
                                   ORDER BY revision.revision DESC LIMIT 1),
                    'reviewId', vendor_review.id::text, 'reviewedOn', vendor_review.reviewed_on,
                    'findingId', vendor_finding.id::text, 'findingTitle', vendor_finding.title
                ) END AS vendor,
                CASE WHEN dsr_source.dsr_id IS NOT NULL THEN jsonb_build_object(
                    'dsrId', dsr_source.dsr_id::text,
                    'requesterRef', dsr_source.requester_ref,
                    'requestTypes', to_jsonb(dsr_source.request_types),
                    'scopeEntryId', dsr_source.scope_entry_id::text,
                    'systemName', dsr_source.system_name,
                    'systemKind', dsr_source.system_kind
                ) END AS data_subject_request,
                CASE WHEN control_review.id IS NOT NULL THEN jsonb_build_object(
                    'controlId', control_review.control_id::text,
                    'controlRevision', (SELECT COALESCE(max(revision.revision), 1)
                                        FROM program_control_revisions revision
                                        WHERE (revision.workspace_id, revision.control_id)
                                            = (control_review.workspace_id, control_review.control_id)),
                    'reviewId', control_review.id::text
                ) END AS control_review,
                COALESCE(task.verified_at, proof.checked_at) AS verified_at,
                COALESCE({verifier}, 'null'::jsonb) AS verified_by,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'kind', entry.kind, 'actor', {actor}, 'owner', {entry_owner}, 'recordedAt', entry.recorded_at
                    ) || jsonb_strip_nulls(jsonb_build_object(
                        'severity', entry.severity, 'defaultDueOn', entry.default_due_on, 'dueOn', entry.due_on,
                        'dueReason', entry.due_reason, 'fixDocument', {entry_fix_document}, 'note', entry.note,
                        'handover', (SELECT jsonb_build_object('reason', handover.reason, 'from', {handover_from})
                                     FROM member_handover_items handover
                                     WHERE (handover.workspace_id, handover.remediation_history_id)
                                         = (entry.workspace_id, entry.id))
                    )) ORDER BY entry.recorded_at, entry.id)
                    FROM remediation_task_history entry
                    WHERE (entry.workspace_id, entry.task_id) = (task.workspace_id, task.id)
                ), '[]'::jsonb) AS history
         FROM remediation_tasks task
         CROSS JOIN LATERAL (SELECT {FIXED_BY} AS proof_id) closure
         LEFT JOIN checks subject
           ON (subject.workspace_id, subject.id) = (task.workspace_id, COALESCE(task.failure_check_id,
               CASE WHEN task.source_kind = 'review_disposition' THEN task.source_id END))
         LEFT JOIN checks first_failure
           ON (first_failure.workspace_id, first_failure.id) = (task.workspace_id, task.first_failure_check_id)
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (subject.workspace_id, subject.id)
         CROSS JOIN LATERAL (
             SELECT connector_disconnected_at(
                 task.workspace_id,
                 CASE WHEN task.source_kind = 'connector_check'
                           AND NOT starts_with(task.source_id, '[\"github\", \"github.change-approval\", ')
                           AND record.provider IS NOT NULL
                           AND record.target_id NOT LIKE 'prowler:%' THEN record.provider
                      WHEN task.source_kind = 'github_scheduled_check'
                      THEN 'github' END
             ) AS live_disconnected_at
         ) live_state
         LEFT JOIN LATERAL (
             SELECT CASE WHEN removed.left_out THEN removed.removed_at END AS left_out_at,
                    CASE WHEN NOT removed.left_out THEN removed.removed_at END AS removed_at
             FROM removed_connector_check_records removed
             WHERE task.source_kind IN ('connector_check', 'github_scheduled_check')
               AND (removed.workspace_id, removed.check_id) = (task.workspace_id, task.failure_check_id)
         ) marker ON true
         CROSS JOIN LATERAL (
             -- A connector removed from Open Compliance (Heroku, migration 0573) listed the
             -- task's failing check in `removed_connector_check_records`: it counts as
             -- disconnected since the removal, so the task can be closed without proof. So does
             -- the failure of a repository out of scope, or of an account the connector left.
             SELECT COALESCE(live_state.live_disconnected_at, marker.removed_at) AS disconnected_at
         ) connector_state
         LEFT JOIN external_findings finding
           ON task.source_kind = 'external_finding' AND (finding.workspace_id, finding.id) = (task.workspace_id, task.source_id)
         LEFT JOIN vendor_findings vendor_finding
           ON (vendor_finding.workspace_id, vendor_finding.remediation_task_id) = (task.workspace_id, task.id)
         LEFT JOIN vendor_reviews vendor_review
           ON (vendor_review.workspace_id, vendor_review.id) = (vendor_finding.workspace_id, vendor_finding.review_id)
         LEFT JOIN program_control_reviews control_review
           ON task.source_kind = 'control_review'
          AND (control_review.workspace_id, control_review.id::text) = (task.workspace_id, task.source_id)
         LEFT JOIN nonconformities nonconformity
           ON task.source_kind = 'nonconformity'
          AND (nonconformity.workspace_id, nonconformity.id::text) = (task.workspace_id, task.source_id)
         LEFT JOIN LATERAL (
             SELECT d.id AS dsr_id, d.requester_ref, d.request_types, d.accepted_at,
                    entry.id AS scope_entry_id, entry.name AS system_name, entry.kind::text AS system_kind
             FROM dsr_affected_systems s
             JOIN data_subject_requests d
               ON (d.workspace_id, d.id) = (s.workspace_id, s.dsr_id)
             JOIN program_scope_current_entries entry
               ON (entry.workspace_id, entry.id) = (s.workspace_id, s.scope_entry_id)
             WHERE task.source_kind = 'data_subject_request'
               AND (s.workspace_id, s.remediation_task_id) = (task.workspace_id, task.id)
             LIMIT 1
         ) dsr_source ON TRUE
         LEFT JOIN checks proof
           ON (proof.workspace_id, proof.id) = (task.workspace_id, COALESCE(task.proof_check_id, closure.proof_id))
         LEFT JOIN github_scheduled_check_runs proof_run
           ON (proof_run.workspace_id, proof_run.id) = (task.workspace_id, task.proof_run_id)
         WHERE task.workspace_id = $1",
        owner = person_json("$1", "task.owner_member_id"),
        owned = member_admitted(REMEDIATION_OWNERS),
        verifier = person_json("$1", "task.verified_by"),
        fixer = person_json("$1", "task.fixed_by"),
        actor = person_json("$1", "entry.actor_member_id"),
        entry_owner = person_json("$1", "entry.owner_member_id"),
        handover_from = person_json("$1", "handover.from_member_id"),
        task_fix_document = fix_document_json("task"),
        entry_fix_document = fix_document_json("entry"),
        overdue = date_overdue("task.due_on"),
        on_time = fixed_on_time("task.fixed_at", "task.due_on"),
        another_verifier = another_verifier("task.fixed_by"),
        control_title = reviewed_control_title("control_review"),
        nc_title = nonconformity_title("nonconformity"),
        self_reported = self_reported_json("subject.workspace_id", "subject.id"),
    )
}
