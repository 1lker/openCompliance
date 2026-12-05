//! The request and the transaction every check export shares: the session's workspace, the check
//! in its scope, and the export event.

use axum::{
    Json,
    extract::rejection::JsonRejection,
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::Check;
use crate::{ApiFailure, AppState, access, api_error};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExportRequest {
    workspace_id: String,
}

pub(crate) async fn scoped_export(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<(Transaction<'static, Postgres>, access::Member, Check), ApiFailure> {
    let (mut tx, member) = access::guard(state, headers).await?;
    let Json(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if payload.workspace_id != member.workspace_id {
        return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
    }
    let check = super::read(&mut tx, Some(&member), id)
        .await
        .map_err(access::unavailable)?
        .pop()
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    Ok((tx, member, check))
}

pub(crate) async fn finish_export(
    mut tx: Transaction<'_, Postgres>,
    member: &access::Member,
    id: &str,
) -> Result<(), ApiFailure> {
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "evidence_exported",
        Some(id),
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)
}
