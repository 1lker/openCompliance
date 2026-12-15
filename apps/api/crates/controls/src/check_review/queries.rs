use std::collections::HashMap;

use axum::http::HeaderMap;
use sqlx::{Postgres, Transaction};

use super::types::EvidenceRevision;
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review_store as store, checks, errors,
    github_store::{self, ReviewCapture},
};

pub(crate) async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    write: bool,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let (tx, member) = authorize_member(state, headers).await?;
    let mut tx = checks::reviewer_guard::enforce_reviewer_check_access(tx, &member, id).await?;
    let lock = if write {
        CheckLock::Write
    } else {
        CheckLock::Read
    };
    require_check(&mut tx, &member, id, lock).await?;
    Ok((tx, member))
}

pub(crate) async fn authorize_member(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    access::guard(state, headers).await
}

pub enum CheckLock {
    None,
    Read,
    Write,
}

pub async fn require_check(
    connection: &mut sqlx::PgConnection,
    member: &Member,
    id: &str,
    lock: CheckLock,
) -> Result<(), AppError> {
    require_check_row(connection, member, id, lock, false).await
}

pub(super) async fn require_check_row(
    connection: &mut sqlx::PgConnection,
    member: &Member,
    id: &str,
    lock: CheckLock,
    allow_tombstoned: bool,
) -> Result<(), AppError> {
    // An assignee reads only the checks their open tasks name, and an approval-only member reads
    // only the checks that have an exception proposal (pending or decided). A member holding both
    // sees their union; another check reads as not found, as an unshared check does for a reviewer.
    if !member.is_operator() {
        if member.task_scope().is_some() || member.exception_approval_scope() {
            let mut clauses = Vec::new();
            if member.task_scope().is_some() {
                clauses.push(checks::open_task_names("$2", "$3"));
            }
            if member.exception_approval_scope() {
                clauses.push(checks::exception_proposal_check("$2", "$3"));
            }
            sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
                "SELECT true WHERE {}",
                clauses.join(" OR ")
            )))
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(database_error)?
            .ok_or_else(errors::not_found)?;
        } else {
            sqlx::query_scalar::<_, i32>(
                "SELECT 1 FROM review_grants WHERE workspace_id = $1 AND check_id = $2 AND member_id = $3 FOR SHARE"
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(database_error)?
            .ok_or_else(errors::not_found)?;
        }
    }
    let query = match (lock, allow_tombstoned) {
        (CheckLock::None, false) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL"
        }
        (CheckLock::Read, false) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL FOR SHARE"
        }
        (CheckLock::Write, false) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 AND tombstoned_at IS NULL FOR UPDATE"
        }
        (CheckLock::None, true) => "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2",
        (CheckLock::Read, true) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 FOR SHARE"
        }
        (CheckLock::Write, true) => {
            "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE"
        }
    };
    sqlx::query_scalar::<_, i32>(query)
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(database_error)?
        .ok_or_else(errors::not_found)?;
    Ok(())
}

pub async fn evidence_revision(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: &str,
) -> Result<EvidenceRevision, AppError> {
    let check = checks::read(tx, Some(member), id)
        .await
        .map_err(database_error)?
        .pop()
        .ok_or_else(errors::not_found)?;
    revision_of(state, tx, &member.workspace_id, id, check).await
}

/// The current evidence revision of a check as the workspace's operators read it. A member who
/// may open the check reads the same revision, so this answers for any of them.
pub(crate) async fn workspace_evidence_revision(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: &str,
) -> Result<EvidenceRevision, AppError> {
    let check = checks::read_for_operators(tx, workspace, id)
        .await
        .map_err(database_error)?
        .pop()
        .ok_or_else(errors::not_found)?;
    revision_of(state, tx, workspace, id, check).await
}

/// The current evidence revisions of several checks of a workspace, as `workspace_evidence_revision`
/// reads each, by check ID: one read of the checks and one of their captures. A check that does not
/// exist has no entry, and a check whose evidence cannot be read has its own failure.
pub async fn workspace_evidence_revisions(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    ids: &[&str],
) -> Result<HashMap<String, Result<EvidenceRevision, AppError>>, AppError> {
    let checks = checks::read_many_for_operators(tx, workspace, ids)
        .await
        .map_err(database_error)?;
    let located: Vec<(&str, &str)> = checks
        .iter()
        .map(|check| (check.id(), check.repository()))
        .collect();
    let captures =
        github_store::review_captures(tx, state.evidence_store.as_ref(), workspace, &located)
            .await
            .map_err(|_| unavailable())?;
    Ok(checks
        .into_iter()
        .zip(captures)
        .map(|(check, capture)| {
            let id = check.id().to_owned();
            let revision = capture
                .map_err(|_| unavailable())
                .and_then(|capture| revision_from(workspace, check, capture));
            (id, revision)
        })
        .collect())
}

async fn revision_of(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: &str,
    check: checks::Check,
) -> Result<EvidenceRevision, AppError> {
    let capture = github_store::review_capture(
        tx,
        state.evidence_store.as_ref(),
        workspace,
        id,
        check.repository(),
    )
    .await
    .map_err(|_| unavailable())?;
    revision_from(workspace, check, capture)
}

fn revision_from(
    workspace: &str,
    check: checks::Check,
    capture: Option<ReviewCapture>,
) -> Result<EvidenceRevision, AppError> {
    let mut evidence = serde_json::to_value(check).map_err(|_| unavailable())?;
    evidence.sort_all_objects();
    let digest = store::revision_digest(
        workspace,
        &evidence,
        capture.as_ref().map(|capture| capture.digest.as_str()),
    )
    .map_err(|error| store_error(error.into()))?;
    Ok(EvidenceRevision {
        digest,
        evidence,
        capture,
    })
}

pub fn valid_revision(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

pub(super) fn valid_reference(value: &str) -> bool {
    if value.contains(':') {
        return url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        });
    }
    !value.starts_with("//")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./#".contains(&byte))
}

pub(super) fn unavailable() -> AppError {
    AppError::internal(ErrorCode::ReviewUnavailable)
}

pub(super) fn database_error(error: sqlx::Error) -> AppError {
    AppError::database_unavailable(error, ErrorCode::ReviewUnavailable)
}

pub(super) fn database_write_error(error: sqlx::Error) -> AppError {
    errors::database_write(error, ErrorCode::ReviewUnavailable)
}

pub(super) fn store_error(error: store::Error) -> AppError {
    match error {
        store::Error::NotFound => errors::not_found(),
        store::Error::Tombstoned => errors::conflict(ErrorCode::EvidenceTombstoned),
        store::Error::InvalidObservation => errors::invalid_code(ErrorCode::InvalidObservation),
        store::Error::Conflict(code) => errors::conflict(code),
        store::Error::Storage(error) | store::Error::InputWrite(error) => database_error(error),
    }
}

pub(super) fn store_write_error(error: store::Error) -> AppError {
    match error {
        store::Error::NotFound => errors::not_found(),
        store::Error::Tombstoned => errors::conflict(ErrorCode::EvidenceTombstoned),
        store::Error::InvalidObservation => errors::invalid_code(ErrorCode::InvalidObservation),
        store::Error::Conflict(code) => errors::conflict(code),
        store::Error::InputWrite(error) => database_write_error(error),
        store::Error::Storage(error) => database_error(error),
    }
}
