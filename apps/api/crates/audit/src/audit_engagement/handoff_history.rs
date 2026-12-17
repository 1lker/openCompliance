//! Every signed package exported for an engagement, newest first, with the key that signs the
//! next one.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{PAGE_SIZE, engagement_in_scope};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{self, invalid},
    handoff_package::signing::SigningSecret,
    page_cursor::{AfterQuery, after_cursor},
    people::{self, NamesPeople, PersonRef, person_sql},
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffExports {
    access: Member,
    /// Whether this server can sign packages. Without it, export answers 409 handoff_signing_not_configured.
    signing_configured: bool,
    /// Fingerprint of the key that signs the next package; none before the workspace's first key exists.
    #[schema(required = true)]
    signing_fingerprint: Option<String>,
    #[schema(required = true)]
    ml_dsa_fingerprint: Option<String>,
    exports: Vec<HandoffExport>,
    #[schema(required = true)]
    next_after: Option<String>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HandoffExport {
    id: String,
    exported_at: DateTime<Utc>,
    #[sqlx(json)]
    exported_by: PersonRef,
    /// SHA-256 of the package's signed manifest, prefixed with sha256:. verify-handoff prints the same value.
    package_digest: String,
    /// Size of the package file in bytes.
    package_size: i64,
    /// Fingerprint of the key that signed the package.
    key_fingerprint: String,
    #[schema(required = true)]
    ml_dsa_fingerprint: Option<String>,
    /// Where the engagement stood when the package was exported: completed, revoked or open.
    engagement_state: String,
}

impl NamesPeople for HandoffExport {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.exported_by]
    }
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/exports", operation_id = "listAuditHandoffExports",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("after" = Option<String>, Query, description = "nextAfter of the previous page")
    ),
    responses(
        (status = 200, description = "Packages exported for the engagement, newest first, and the fingerprint of the key that signs the next one", body = HandoffExports),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 500, description = "Export history unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    secret: Option<Extension<Arc<SigningSecret>>>,
    Path(id): Path<String>,
    cursor: Result<Query<AfterQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<HandoffExports>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let after = after_cursor(cursor)?
        .map(|after| after.parse::<i64>().map_err(|_| invalid()))
        .transpose()?;
    engagement_in_scope(&mut tx, &member, &id, false).await?;
    let mut exports = sqlx::query_as::<_, HandoffExport>(concat!(
        "SELECT x.id::text AS id, x.exported_at, ",
        person_sql!("x.workspace_id", "x.exported_by_member_id"),
        " AS exported_by, 'sha256:' || x.package_digest AS package_digest, x.package_size,
         k.fingerprint AS key_fingerprint, x.ml_dsa_fingerprint, x.engagement_state
         FROM audit_handoff_exports x
         JOIN handoff_signing_keys k ON (k.workspace_id, k.id) = (x.workspace_id, x.signing_key_id)
         WHERE x.workspace_id = $1 AND x.engagement_id = $2 AND ($3::bigint IS NULL OR x.id < $3)
         ORDER BY x.id DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(after)
    .bind(PAGE_SIZE as i64 + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = if exports.len() > PAGE_SIZE {
        exports.truncate(PAGE_SIZE);
        exports.last().map(|export| export.id.clone())
    } else {
        None
    };
    let active = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT fingerprint, ml_dsa_fingerprint FROM handoff_signing_keys WHERE workspace_id = $1 AND retired_at IS NULL",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut exports);
    Ok(Json(HandoffExports {
        access: member,
        signing_configured: secret.is_some(),
        ml_dsa_fingerprint: active.as_ref().and_then(|(_, ml)| ml.clone()),
        signing_fingerprint: active.map(|(ed, _)| ed),
        exports,
        next_after,
    }))
}
