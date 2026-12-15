use super::super::{Source, WorkAction, WorkKind};
use crate::{route_guard::MANAGE_PROGRAM, workspace_activity::AUDIT_FEEDBACK_ITEM_TITLE};

/// Follow-ups an auditor opened on an engagement record that no operator has answered and the
/// auditor has not resolved: auditor follow-ups, like those on a check, named by the record they
/// ask about together with the engagement's title so follow-ups on a record shared across
/// engagements are told apart (falling back to the engagement's title when no record is named). A
/// follow-up is listed only while it can still be answered and its answer read: the engagement is
/// neither revoked nor completed, its access has not ended, at least one active reviewer remains
/// on the engagement, and the check revision, report or document version it asks about was not
/// withdrawn. Its ID is `engagement:<follow-up ID>`, so it never meets a check's follow-up, and its
/// parent is the engagement whose thread it opens. The work has no deadline: it waits from the UTC
/// date the auditor asked.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ReviewFollowUp,
    action: WorkAction::Respond,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(items),
    no_owner_items: None,
};

fn items() -> String {
    format!(
        "SELECT 'engagement:' || f.id::text AS id,f.engagement_id AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                COALESCE(
                    NULLIF(btrim({AUDIT_FEEDBACK_ITEM_TITLE}), '') || ' · ' || engagement.title,
                    engagement.title
                ) AS title,f.message AS detail,
                NULL::date AS due_on,(f.recorded_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,FALSE AS can_move_due_date
         FROM audit_engagement_feedback f
         JOIN audit_engagements engagement
           ON (engagement.workspace_id,engagement.id)=(f.workspace_id,f.engagement_id)
         WHERE f.workspace_id=$1 AND f.kind='follow_up'
           AND engagement.revoked_at IS NULL AND engagement.completed_at IS NULL
           AND (engagement.access_ends_on IS NULL
                OR engagement.access_ends_on>=(now() AT TIME ZONE 'UTC')::date)
           AND EXISTS (
               SELECT 1 FROM audit_engagement_reviewers reviewer
               JOIN workspace_members member
                 ON (member.workspace_id,member.member_id)=(reviewer.workspace_id,reviewer.member_id)
               WHERE (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
                 AND reviewer.removed_at IS NULL
                 AND member.role='reviewer'
           )
           AND NOT EXISTS (
               SELECT 1 FROM audit_engagement_checks shared
               WHERE (shared.workspace_id,shared.engagement_id,shared.check_id,shared.evidence_revision_digest)
                   =(f.workspace_id,f.engagement_id,f.check_id,f.evidence_revision_digest)
                 AND shared.withdrawn_at IS NOT NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM audit_engagement_reports shared
               WHERE (shared.workspace_id,shared.engagement_id,shared.finding_id,shared.report_id)
                   =(f.workspace_id,f.engagement_id,f.finding_id,f.report_id)
                 AND shared.withdrawn_at IS NOT NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM audit_engagement_document_versions shared
               WHERE (shared.workspace_id,shared.engagement_id,shared.document_id,shared.document_version)
                   =(f.workspace_id,f.engagement_id,f.document_id,f.document_version)
                 AND shared.withdrawn_at IS NOT NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM audit_engagement_feedback answer
               WHERE (answer.workspace_id,answer.engagement_id,answer.follow_up_id)
                   =(f.workspace_id,f.engagement_id,f.id)
                 AND answer.kind IN ('response','resolution')
           )"
    )
}
