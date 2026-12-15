//! The handover of a departing member's work (IAN-103) as the record's own history shows it.
//! A handover changes an item's owner through the item's own history row (a control, risk or
//! corrective action revision, or a policy governance revision) and writes that row's request ID
//! as `{request_id}:handover:{item_kind}:{item_id}`. The handover record in
//! `member_handover_items` keeps the reason, so a history page names the reason beside the owner
//! change it came with.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{AppError, errors};

/// Why an administrator handed a record over to a new owner, shown on the history entry the
/// handover wrote.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoverNote {
    /// The reason the administrator gave when handing the record over.
    pub reason: String,
}

/// A kind of record whose history rows a handover writes.
#[derive(Clone, Copy, Debug)]
pub enum HandedOver {
    Control,
    Risk,
    CorrectiveAction,
    Policy,
}

impl HandedOver {
    /// The kind's history table, the table's record ID and actor columns, and the kind's name in
    /// `member_handover_items`. Each history table has a `revision` and a `request_id` column.
    const fn history(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Control => (
                "program_control_revisions",
                "control_id",
                "revised_by_member_id",
                "control",
            ),
            Self::Risk => (
                "program_risk_revisions",
                "risk_id",
                "revised_by_member_id",
                "risk",
            ),
            Self::CorrectiveAction => (
                "nonconformity_revisions",
                "nonconformity_id",
                "revised_by_member_id",
                "corrective_action",
            ),
            Self::Policy => (
                "program_policy_governance_revisions",
                "policy_id",
                "changed_by_member_id",
                "policy",
            ),
        }
    }
}

/// The handovers that wrote the given `revisions` of record `id`, by revision number.
pub async fn revision_notes(
    connection: &mut PgConnection,
    workspace_id: &str,
    record: HandedOver,
    id: i64,
    revisions: &[i32],
) -> Result<BTreeMap<i32, HandoverNote>, AppError> {
    if revisions.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (table, id_column, actor_column, kind) = record.history();
    let rows = sqlx::query_as::<_, (i32, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT history.revision, item.reason
         FROM {table} history
         JOIN member_handover_items item
           ON item.workspace_id = history.workspace_id
          AND item.item_kind = '{kind}'
          AND item.item_id = history.{id_column}
          AND item.handed_over_by_member_id = history.{actor_column}
          AND history.request_id = item.request_id || ':handover:{kind}:' || item.item_id::text
         WHERE history.workspace_id = $1 AND history.{id_column} = $2
           AND history.revision = ANY($3)"
    )))
    .bind(workspace_id)
    .bind(id)
    .bind(revisions)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(revision, reason)| (revision, HandoverNote { reason }))
        .collect())
}
