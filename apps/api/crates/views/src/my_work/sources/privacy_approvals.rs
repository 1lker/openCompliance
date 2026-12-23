use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// DPIAs, transfer assessments and DPIA screenings that wait for the approver they name. Only that
/// person approves them, from their own account.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::PrivacyApproval,
    action: WorkAction::ApprovePrivacyAssessment,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || waiting(" AND item.approver = $2"),
    everyone_items: Some(|| waiting("")),
    no_owner_items: None,
};

/// `id` tells the three registers apart. `parent_id` is what the item opens: the assessment's own ID,
/// or the activity of a screening.
fn waiting(filter: &str) -> String {
    format!(
        "SELECT item.id,item.parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,item.title,item.detail,NULL::date AS due_on,
                (item.submitted_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM (
             SELECT version.kind || ':' || version.id AS id,version.id::text AS parent_id,
                    version.kind AS detail,version.recorded_at AS submitted_at,
                    version.fields->>'approverId' AS approver,
                    CASE WHEN version.kind='transfer' THEN vendor.name ELSE activity.name END AS title
             FROM privacy_assessment_versions version
             LEFT JOIN vendor_current vendor
               ON version.kind='transfer' AND vendor.status<>'ended'
              AND (vendor.workspace_id,vendor.vendor_id)=(version.workspace_id,version.vendor_id)
             LEFT JOIN LATERAL ({activity}) activity
               ON version.kind='dpia' AND activity.status='active'
             WHERE version.workspace_id=$1 AND version.awaiting_approval AND NOT version.superseded
             UNION ALL
             SELECT 'screening:' || version.id,version.activity_id::text,'screening',version.screened_at,
                    version.approver_member_id,activity.name
             FROM processing_activity_dpia_screenings version
             JOIN LATERAL ({activity}) activity ON activity.status='active'
             WHERE version.workspace_id=$1 AND version.awaiting_approval
               -- Without the reason such an activity needs, nobody can approve it: it is screened again.
               AND (version.reason IS NOT NULL OR NOT activity.needs_reason)
               AND NOT EXISTS (
                   SELECT 1 FROM processing_activity_dpia_screenings later
                   WHERE (later.workspace_id,later.activity_id)=(version.workspace_id,version.activity_id)
                     AND later.id>version.id)
         ) item
         WHERE item.title IS NOT NULL{filter}",
        activity = "SELECT r.name,r.status,r.special_categories AND r.large_scale AS needs_reason
                    FROM processing_activity_revisions r
                    WHERE (r.workspace_id,r.activity_id)=(version.workspace_id,version.activity_id)
                    ORDER BY r.revision DESC LIMIT 1",
    )
}
