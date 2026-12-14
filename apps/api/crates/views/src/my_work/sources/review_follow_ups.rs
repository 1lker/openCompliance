use std::num::NonZeroU64;

use axum::http::StatusCode;
use sqlx::{Postgres, Transaction};

use super::super::{Source, WorkAction, WorkKind};
use crate::{
    AppError, AppState, access::Member, check_review, errors, github_inventory,
    route_guard::MANAGE_PROGRAM,
};

/// Open auditor follow-ups waiting for a first operator response on the check's current evidence
/// revision. Superseded follow-ups are read-only and excluded via `$12`. The work has no deadline:
/// it waits from the UTC date the auditor asked.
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
        "SELECT fu.id::text AS id,
                NULL::text AS parent_id,
                NULL::int AS revision,
                fu.check_id AS check_id,
                fu.evidence_revision_digest AS evidence_revision_digest,
                COALESCE(receipt.evidence->>'title', fu.check_id) AS title,
                fu.prompt AS detail,
                NULL::date AS due_on,
                (fu.requested_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,
                NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         {open}
           AND fu.id <> ALL($12::bigint[])",
        open = open_follow_ups("$10", "$11"),
    )
}

/// Open, unanswered follow-ups in `$1`, scoped to the workspace's current GitHub App installation.
fn open_follow_ups(org_rules_param: &str, installation_param: &str) -> String {
    format!(
        "FROM review_follow_ups fu
         JOIN review_evidence_receipts receipt
           ON (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
            = (fu.workspace_id, fu.check_id, fu.evidence_revision_digest)
          AND receipt.tombstoned_at IS NULL
         WHERE fu.workspace_id = $1
           AND fu.resolved_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM review_follow_up_responses r
               WHERE (r.workspace_id, r.check_id, r.follow_up_id)
                   = (fu.workspace_id, fu.check_id, fu.id)
           )
           AND {current_org}",
        current_org = github_inventory::current_organization_check(
            "fu.workspace_id",
            "fu.check_id",
            org_rules_param,
            installation_param,
        ),
    )
}

/// Open follow-up IDs whose check evidence revision has moved past the revision they were opened
/// on, or whose check no longer exists. Transient evidence-store read failures do not mark a
/// follow-up superseded so open auditor follow-ups are never silently hidden.
pub(in crate::my_work) async fn superseded_ids(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    github_installation: Option<NonZeroU64>,
) -> Result<Vec<i64>, AppError> {
    if !MANAGE_PROGRAM.admits(member) {
        return Ok(Vec::new());
    }
    let workspace = &member.workspace_id;
    let organization_rules = github_inventory::organization_rule_ids();
    let candidates = sqlx::query_as::<_, (i64, String, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT fu.id, fu.check_id, fu.evidence_revision_digest
         {open}
         ORDER BY fu.id",
        open = open_follow_ups("$2", "$3"),
    )))
    .bind(workspace)
    .bind(&organization_rules)
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_all(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut checks: Vec<&str> = candidates
        .iter()
        .map(|(_, check_id, _)| check_id.as_str())
        .collect();
    checks.sort_unstable();
    checks.dedup();
    let revisions =
        check_review::workspace_evidence_revisions(state, tx, workspace, &checks).await?;
    for (check, _) in revisions.iter().filter(|(_, revision)| {
        revision
            .as_ref()
            .is_err_and(|failure| failure.status() != StatusCode::NOT_FOUND)
    }) {
        tracing::error!(
            check = %check,
            "Evidence of a check with an open review follow-up could not be read"
        );
    }
    Ok(candidates
        .iter()
        .filter(|(_, check_id, digest)| match revisions.get(check_id) {
            None => true,
            Some(Ok(revision)) => revision.digest != *digest,
            Some(Err(failure)) => failure.status() == StatusCode::NOT_FOUND,
        })
        .map(|(id, _, _)| *id)
        .collect())
}
