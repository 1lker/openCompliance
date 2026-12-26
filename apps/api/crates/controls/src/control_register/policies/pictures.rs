//! The stored pictures of a workspace's policy texts. How a picture is read, prepared and named is
//! in the parsers crate.

use std::collections::BTreeSet;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use sqlx::PgConnection;

pub use open_compliance_parsers::control_register::policies::pictures::*;

use crate::{ApiError, AppError, AppState, ErrorCode, access, errors};

/// The most bytes of pictures one file with many policies holds, together.
pub const FILE_PICTURES_BYTES_MAX: usize = 32 * 1024 * 1024;

/// The pictures of `workspace` that `texts` name. The caller has checked that the texts may be read.
pub async fn load<'t>(
    connection: &mut PgConnection,
    workspace: &str,
    texts: impl IntoIterator<Item = &'t str>,
) -> Result<Pictures, AppError> {
    let digests: Vec<&str> = texts
        .into_iter()
        .flat_map(named)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if digests.is_empty() {
        return Ok(Pictures::default());
    }
    let rows: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT digest, media_type, bytes FROM policy_pictures
         WHERE workspace_id = $1 AND digest = ANY($2)",
    )
    .bind(workspace)
    .bind(digests)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut pictures = Pictures::default();
    for (digest, media_type, bytes) in rows {
        pictures.insert(digest, Picture::stored(&media_type, bytes));
    }
    Ok(pictures)
}

/// Keeps `pictures` for the texts of `workspace`. One that is kept already stays as it is.
pub(super) async fn save(
    connection: &mut PgConnection,
    workspace: &str,
    pictures: &Pictures,
) -> Result<(), AppError> {
    for (digest, picture) in pictures.iter() {
        sqlx::query(
            "INSERT INTO policy_pictures (workspace_id, digest, media_type, bytes)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(digest)
        .bind(picture.media_type())
        .bind(picture.bytes())
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

#[utoipa::path(
    get, path="/api/program/policy-pictures/{digest}", operation_id="readPolicyPicture",
    params(("digest"=String,Path,description="The SHA-256 a policy text names the picture by")),
    responses(
        (status=200,description="The picture",content_type="image/*",body=Vec<u8>),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Role may not read the policy library",body=ApiError),
        (status=404,description="No such picture in this workspace",body=ApiError),
        (status=500,description="The picture could not be read",body=ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !is_digest(&digest) {
        return Err(errors::not_found());
    }
    let picture: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT media_type, bytes FROM policy_pictures WHERE workspace_id = $1 AND digest = $2",
    )
    .bind(&member.workspace_id)
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (media_type, bytes) = picture.ok_or_else(errors::not_found)?;
    let content_type = HeaderValue::from_str(&media_type)
        .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))?;
    Ok((
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
        ],
        bytes,
    )
        .into_response())
}
