//! Exceptions that can no longer be decided. A proposal is decided against the evidence revision
//! of the run it was proposed on (`require_current`). When that run's evidence moves, for example
//! when a connector health event changes the revision of past runs, `decide` refuses it for good
//! and a new proposal is the way forward. Nothing is stored: every list that shows or counts
//! pending exceptions asks `undecidable_ids`, which applies the same rule `decide` does
//! (`refused`), and reads the exceptions it names as `undecidable`.

use sqlx::{Postgres, Transaction};

use super::{CheckException, EXCEPTION_STATE, ExceptionState, refusal, refused};
use crate::{
    AppState,
    check_review::{ReviewFailure, workspace_evidence_revisions},
};

/// An exception in a list that reads as `undecidable` once it is pending and cannot be decided.
pub(crate) trait Listed {
    fn id(&self) -> &str;
    fn state(&self) -> &ExceptionState;
    fn set_state(&mut self, state: ExceptionState);

    /// The exception's ID while it is pending, and none once it is decided or expired.
    fn pending_id(&self) -> Option<i64> {
        matches!(self.state(), ExceptionState::Pending)
            .then(|| self.id().parse().ok())
            .flatten()
    }
}

impl Listed for CheckException {
    fn id(&self) -> &str {
        &self.id
    }

    fn state(&self) -> &ExceptionState {
        &self.state
    }

    fn set_state(&mut self, state: ExceptionState) {
        self.state = state;
    }
}

/// SQL: the state of the exception `p` (joined to its decision `d`), with the pending proposals
/// among the `bigint[]` parameter `ids` read as `undecidable`. The text of a state.
pub(crate) fn settled_state_sql(ids: &str) -> String {
    format!(
        "CASE WHEN p.id = ANY({ids}::bigint[]) AND ({EXCEPTION_STATE}) = 'pending'
              THEN 'undecidable' ELSE ({EXCEPTION_STATE})::text END"
    )
}

/// The exceptions of the workspace that nobody decided and `decide` would refuse for good: the
/// run's evidence has moved, the check can no longer carry an exception, or the check is gone.
/// With `among`, only those of that list are examined. The evidence of every check involved is
/// read once, together. A check whose evidence cannot be read now is no verdict: its proposals stay
/// pending, and the failure is logged once.
pub(crate) async fn undecidable_ids(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    among: Option<&[i64]>,
) -> Result<Vec<i64>, ReviewFailure> {
    let pending = sqlx::query_as::<_, (i64, String, String)>(&format!(
        "SELECT p.id, p.check_id, p.evidence_revision_digest
         FROM check_exception_proposals p
         LEFT JOIN check_exception_decisions d
           ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
         WHERE p.workspace_id=$1 AND ($2::bigint[] IS NULL OR p.id = ANY($2))
           AND ({EXCEPTION_STATE})='pending'
         ORDER BY p.id"
    ))
    .bind(workspace)
    .bind(among)
    .fetch_all(&mut **tx)
    .await
    .map_err(super::database_error)?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let mut checks: Vec<&str> = pending.iter().map(|(_, check, _)| check.as_str()).collect();
    checks.sort_unstable();
    checks.dedup();
    let revisions = workspace_evidence_revisions(state, tx, workspace, &checks).await?;
    for (check, _) in revisions
        .iter()
        .filter(|(_, revision)| revision.as_ref().is_err_and(|failure| !refused(failure)))
    {
        tracing::error!(
            check = %check,
            "Evidence of a check with a pending exception could not be read"
        );
    }
    Ok(pending
        .iter()
        .filter(|(_, check, digest)| match revisions.get(check) {
            None => true,
            Some(Ok(revision)) => refusal(state, workspace, revision, digest).is_some(),
            Some(Err(failure)) => refused(failure),
        })
        .map(|(id, _, _)| *id)
        .collect())
}

/// Reads the pending exceptions among `items` that can no longer be decided as `undecidable`.
pub(crate) async fn settle<'a, T: Listed + 'a>(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    items: impl IntoIterator<Item = &'a mut T>,
) -> Result<(), ReviewFailure> {
    let pending: Vec<&mut T> = items
        .into_iter()
        .filter(|item| item.pending_id().is_some())
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let ids: Vec<i64> = pending
        .iter()
        .filter_map(|item| item.pending_id())
        .collect();
    let moved = undecidable_ids(state, tx, workspace, Some(&ids)).await?;
    for item in pending {
        if item.pending_id().is_some_and(|id| moved.contains(&id)) {
            item.set_state(ExceptionState::Undecidable);
        }
    }
    Ok(())
}
