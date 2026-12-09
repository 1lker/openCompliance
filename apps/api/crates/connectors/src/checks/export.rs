//! The request and the transaction every check export shares: the session's workspace, the check
//! in its scope, and the export event.

use axum::{Json, extract::rejection::JsonRejection, http::HeaderMap};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::Check;
use crate::{AppError, AppState, access, errors};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportRequest {
    workspace_id: String,
}

pub async fn scoped_export(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<(Transaction<'static, Postgres>, access::Member, Check), AppError> {
    let (tx, member) = access::guard(state, headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if payload.workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    let mut tx = super::reviewer_guard::enforce_reviewer_check_access(tx, &member, id).await?;
    let check = super::read(&mut tx, Some(&member), id)
        .await
        .map_err(errors::database_unavailable)?
        .pop()
        .ok_or_else(errors::not_found)?;
    Ok((tx, member, check))
}

pub async fn finish_export(
    mut tx: Transaction<'_, Postgres>,
    member: &access::Member,
    id: &str,
) -> Result<(), AppError> {
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "evidence_exported",
        Some(id),
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)
}
