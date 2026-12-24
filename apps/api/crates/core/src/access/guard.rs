use axum::http::HeaderMap;
use sqlx::{PgConnection, Postgres, Transaction};

use super::{Member, Role, admitted, lock_workspace, transaction_member, unauthorized, undeclared};
use crate::{AppError, AppState, ErrorCode, connection_wait, errors, route_guard};

/// The one guard of a route's transaction. It reads the session again inside the transaction,
/// holding the membership row, applies the route's declared requirement, and for a write holds
/// the sign-in policy row until the transaction ends.
pub async fn guard(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let member = transaction_member(&mut tx, state, headers, admission).await?;
    admitted(&member, admission)?;
    route_guard::record_writes::begin(&mut tx).await?;
    Ok((tx, member))
}

/// `guard` for membership administration: a write locks the session's workspace row before any
/// membership row, so concurrent membership changes in one workspace run one after another.
pub async fn guard_locking_workspace(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let digest = state
        .access
        .session_digest(headers)
        .ok_or_else(unauthorized)?;
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    if admission.write {
        let workspace =
            sqlx::query_scalar::<_, String>("SELECT workspace_id FROM sessions WHERE digest = $1")
                .bind(digest.as_slice())
                .fetch_optional(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?
                .ok_or_else(unauthorized)?;
        lock_workspace(&mut tx, &workspace)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let member = transaction_member(&mut tx, state, headers, admission).await?;
    admitted(&member, admission)?;
    Ok((tx, member))
}

/// The outcome of `guard_recording_refusal`.
pub enum Guarded {
    Admitted(Transaction<'static, Postgres>, Member),
    /// The route does not admit the member's role: the caller records the attempt in this
    /// transaction and answers with `route_guard::WRONG_ROLE`.
    WrongRole(Transaction<'static, Postgres>, Member),
}

/// `guard` for a route declared with `Requirement::MembersRecordingRefusals`.
pub async fn guard_recording_refusal(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Guarded, AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let member = transaction_member(&mut tx, state, headers, admission).await?;
    match admitted(&member, admission) {
        Ok(()) => Ok(Guarded::Admitted(tx, member)),
        Err(failure) if failure.status() == route_guard::WRONG_ROLE => {
            Ok(Guarded::WrongRole(tx, member))
        }
        Err(failure) => Err(failure),
    }
}

/// The admitted member of the route being served, for a handler that does slow work before it
/// opens the transaction that writes. That transaction calls `require_same_member` first.
pub async fn current_member(state: &AppState, headers: &HeaderMap) -> Result<Member, AppError> {
    let (tx, member) = guard(state, headers).await?;
    tx.rollback().await.map_err(errors::database_unavailable)?;
    Ok(member)
}

/// Inside a later transaction: the session still belongs to `expected`, whose role the route
/// still admits; for a write, the sign-in policy row is held until the transaction ends.
pub async fn require_same_member(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    headers: &HeaderMap,
    expected: &Member,
) -> Result<(), AppError> {
    let admission = route_guard::admission().ok_or_else(undeclared)?;
    let member = transaction_member(tx, state, headers, admission).await?;
    admitted(&member, admission)?;
    if member.workspace_id != expected.workspace_id || member.member_id != expected.member_id {
        return Err(errors::forbidden(ErrorCode::SessionChanged));
    }
    Ok(())
}

pub async fn require_workspace_role(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    role: Role,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM workspace_members
         WHERE workspace_id = $1 AND member_id = $2 AND role = $3 FOR SHARE",
    )
    .bind(workspace)
    .bind(member_id)
    .bind(role)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    Ok(())
}

/// [`require_admitted_member`] for the new owner of a record, refused with a code of its own, so a
/// form that also names other records can say that it is the owner. It tells no more than that: a
/// person of another workspace, an unknown one and one without the permission read the same.
pub async fn require_owner(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    admits: &route_guard::Admits,
) -> Result<(), AppError> {
    require_admitted_member(connection, workspace, member_id, admits)
        .await
        .map_err(|error| {
            if error.is_not_found() {
                AppError::not_found_code(ErrorCode::OwnerNotFound)
            } else {
                error
            }
        })
}

/// Refuses as not found unless `member_id` is a member of `workspace` whom `admits` admits by
/// their role and presets, and holds their row against a concurrent change until the
/// transaction ends: for naming the owner or assignee of a record, who must be able to act on it.
pub async fn require_admitted_member(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    admits: &route_guard::Admits,
) -> Result<(), AppError> {
    let member = sqlx::query_as::<_, Member>(
        "SELECT * FROM effective_workspace_members
         WHERE workspace_id = $1 AND member_id = $2 FOR SHARE",
    )
    .bind(workspace)
    .bind(member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if admits.admits(&member) {
        Ok(())
    } else {
        Err(errors::not_found())
    }
}
