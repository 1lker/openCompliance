//! Backend-only authorization. The browser knows a public challenge and proves
//! possession of its preimage with a separate partitioned, HttpOnly cookie.
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, database_unavailable as db},
    members, oidc_store,
};
use axum::{
    Extension, Json,
    extract::{Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_core::{
    FrameOrigins,
    api_tokens::{self, ApiToken},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use utoipa::ToSchema;

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FrameSettings {
    origins: Vec<String>,
    /// The origins as they were read. If someone changed them since, nothing is saved and the answer is
    /// `revision_changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_origins: Option<Vec<String>>,
}
#[derive(Serialize, ToSchema)]
pub struct FrameSettingsView {
    access: access::Member,
    origins: Vec<String>,
}

#[utoipa::path(get,path="/api/workspace/frame-origins",operation_id="getFrameOrigins",
 responses((status=200,body=FrameSettingsView,description="Allowed HTTPS origins"),(status=403,body=ApiError,description="Administrator required")))]
pub async fn read_origins(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<FrameSettingsView>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let origins = sqlx::query_scalar("SELECT frame_origins FROM workspaces WHERE id=$1")
        .bind(&actor.workspace_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    Ok(Json(FrameSettingsView {
        access: actor,
        origins,
    }))
}

#[utoipa::path(put,path="/api/workspace/frame-origins",operation_id="setFrameOrigins",request_body=FrameSettings,
 responses((status=200,body=FrameSettingsView,description="Saved origins"),(status=400,body=ApiError,description="Expected exact HTTPS origins"),(status=409,body=ApiError,description="The origins changed since expectedOrigins (revision_changed)"),(status=403,body=ApiError,description="Administrator required")))]
pub async fn save_origins(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<FrameSettings>, JsonRejection>,
) -> Result<Json<FrameSettingsView>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(mut settings) = body.map_err(|_| errors::invalid())?;
    if settings.origins.len() > 16 || !settings.origins.iter().all(|v| FrameOrigins::valid(v)) {
        return Err(errors::invalid());
    }
    settings.origins.sort();
    settings.origins.dedup();
    if let Some(mut read) = settings.expected_origins.take() {
        read.sort();
        read.dedup();
        // `guard_locking_workspace` holds the row, so the comparison stands until the commit.
        let mut current: Vec<String> =
            sqlx::query_scalar("SELECT frame_origins FROM workspaces WHERE id=$1")
                .bind(&actor.workspace_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
        current.sort();
        if current != settings.origins && current != read {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
    }
    let changed = sqlx::query(
        "UPDATE workspaces SET frame_origins=$2 WHERE id=$1 AND frame_origins IS DISTINCT FROM $2",
    )
    .bind(&actor.workspace_id)
    .bind(&settings.origins)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if changed.rows_affected() > 0 {
        access::event(
            &mut tx,
            &actor.workspace_id,
            &actor.member_id,
            "frame_origins_changed",
            None,
        )
        .await
        .map_err(db)?;
    }
    for statement in [
        "DELETE FROM embed_links WHERE workspace_id=$1 AND NOT(origin=ANY($2))",
        "DELETE FROM sessions WHERE workspace_id=$1 AND NOT(embedded_origin=ANY($2)) AND embedded_origin IS NOT NULL",
    ] {
        sqlx::query(statement)
            .bind(&actor.workspace_id)
            .bind(&settings.origins)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    tx.commit().await.map_err(db)?;
    Ok(Json(FrameSettingsView {
        access: actor,
        origins: settings.origins,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmbedRequest {
    member_id: String,
    origin: String,
    challenge: String,
}
#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmbedLink {
    secret: String,
}

fn random() -> Result<String, AppError> {
    access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

async fn eligible(
    conn: &mut PgConnection,
    state: &AppState,
    w: &str,
    id: i64,
    member: &str,
    origin: &str,
) -> Result<bool, AppError> {
    if state.access.oidc.is_some() || !oidc_store::require_preview_policy(conn).await.map_err(db)? {
        return Ok(false);
    }
    // The original administrator must still be active even for a rotated service credential.
    let grantor = sqlx::query_as::<_,access::Member>(
        "SELECT m.* FROM api_tokens t
         JOIN api_tokens original
         ON original.workspace_id=t.workspace_id AND original.id=COALESCE(t.service_account_id,t.id)
         JOIN effective_workspace_members m
         ON m.workspace_id=t.workspace_id AND m.member_id=original.created_by_member_id
         JOIN workspaces w ON w.id=t.workspace_id
         JOIN workspace_lifecycle l ON l.workspace_id=w.id AND l.suspended_at IS NULL
         JOIN workspace_members target ON target.workspace_id=t.workspace_id AND target.member_id=$3
         LEFT JOIN workspace_saml s ON s.workspace_id=t.workspace_id
         LEFT JOIN workspace_member_profiles p ON p.workspace_id=t.workspace_id AND p.member_id=$3
         WHERE t.workspace_id=$1 AND t.id=$2 AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
         AND (t.secret_expires_at IS NULL OR t.secret_expires_at>clock_timestamp())
         AND 'embed_sign_in'=ANY(t.scopes) AND $4=ANY(w.frame_origins)
         AND (s.enforced IS NOT TRUE OR NOT saml_domain_matches(p.contact_email,s.domains))
         FOR SHARE OF t, target, l",
    )
    .bind(w)
    .bind(id)
    .bind(member)
    .bind(origin)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?;
    let Some(actor) = grantor else {
        return Ok(false);
    };
    Ok(crate::route_guard::ADMINISTER.admits(&actor)
        && members::routes::changeable(&state.access, &actor, member).is_ok()
        && members::store::beyond_rights(conn, w, &[member], &actor)
            .await
            .map_err(db)?
            .is_empty()
        && !access::ended::has_ended(conn, w, member)
            .await
            .map_err(db)?)
}

// Activity uses member_id for the affected member and actor_member_id for the
// delegating principal. Rotation keeps the original service account as the named token.
async fn record_target(
    conn: &mut PgConnection,
    w: &str,
    id: i64,
    member: &str,
    kind: &str,
    origin: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,actor_member_id,kind,api_token_id,embedded_origin)
        SELECT workspace_id,$3,COALESCE('service:' || service_account_id,created_by_member_id),
               $4,COALESCE(service_account_id,id),$5 FROM api_tokens WHERE workspace_id=$1 AND id=$2",
    )
    .bind(w)
    .bind(id)
    .bind(member)
    .bind(kind)
    .bind(origin)
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(())
}

async fn refused(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    token: &ApiToken,
) -> Result<AppError, AppError> {
    api_tokens::event(&mut tx, token, "embed_link_refused")
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(errors::not_found())
}

#[utoipa::path(post,path="/api/v1/embed-links",operation_id="issueEmbedLink",request_body=EmbedRequest,
 responses((status=200,body=EmbedLink,description="Single-use backend secret, valid for at most sixty seconds"),(status=404,body=ApiError,description="Member or origin unavailable")))]
pub async fn issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<EmbedRequest>, JsonRejection>,
) -> Result<Json<EmbedLink>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let w = &token.workspace_id;
    let Ok(Json(input)) = body else {
        return Err(refused(tx, &token).await?);
    };
    if access::digest_token(&input.challenge).is_none()
        || !eligible(
            &mut tx,
            &state,
            w,
            token.id,
            &input.member_id,
            &input.origin,
        )
        .await?
    {
        return Err(refused(tx, &token).await?);
    }
    let secret = random()?;
    sqlx::query("DELETE FROM embed_links WHERE workspace_id=$1 AND expires_at<=clock_timestamp()")
        .bind(w)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    let inserted = sqlx::query(
        "INSERT INTO embed_links(challenge,digest,workspace_id,token_id,member_id,origin)
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind(input.challenge)
    .bind(access::digest_token(&secret).unwrap().as_slice())
    .bind(w)
    .bind(token.id)
    .bind(&input.member_id)
    .bind(&input.origin)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if inserted.rows_affected() == 0 {
        return Err(refused(tx, &token).await?);
    }
    record_target(
        &mut tx,
        w,
        token.id,
        &input.member_id,
        "embed_link_issued",
        &input.origin,
    )
    .await?;
    tx.commit().await.map_err(db)?;
    Ok(Json(EmbedLink { secret }))
}

#[utoipa::path(post,path="/api/v1/embed-links/redeem",operation_id="redeemEmbedLink",request_body=EmbedLink,
 responses((status=204,description="Authorized the bound browser"),(status=404,body=ApiError,description="Link unavailable")))]
pub async fn redeem(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<EmbedLink>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let digest = body
        .ok()
        .and_then(|Json(link)| access::digest_token(&link.secret));
    let row = sqlx::query_as::<_, (String, String, String)>(
        "UPDATE embed_links SET digest=NULL
         WHERE digest=$1 AND workspace_id=$2 AND token_id=$3 AND expires_at>clock_timestamp()
         RETURNING member_id,origin,challenge",
    )
    .bind(digest.as_ref().map(|v| v.as_slice()))
    .bind(&token.workspace_id)
    .bind(token.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some((member, origin, challenge)) = row else {
        return Err(refused(tx, &token).await?);
    };
    if !eligible(
        &mut tx,
        &state,
        &token.workspace_id,
        token.id,
        &member,
        &origin,
    )
    .await?
    {
        sqlx::query("DELETE FROM embed_links WHERE challenge=$1")
            .bind(challenge)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        return Err(refused(tx, &token).await?);
    }
    record_target(
        &mut tx,
        &token.workspace_id,
        token.id,
        &member,
        "embed_link_redeemed",
        &origin,
    )
    .await?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in=Query)]
pub struct Browser {
    workspace: String,
    origin: String,
}
impl Browser {
    fn challenge(&self, proof: &str) -> String {
        hex_lower(Sha256::digest(format!(
            "{}\0{}\0{}",
            self.workspace, self.origin, proof
        )))
    }
}

#[utoipa::path(get,path="/api/embed/start",operation_id="startEmbedChallenge",params(Browser),
 responses((status=200,description="Browser challenge",body=String,content_type="text/html"),(status=404,body=ApiError,description="Unavailable")))]
pub async fn start(
    State(state): State<AppState>,
    Query(browser): Query<Browser>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    let origins = sqlx::query_scalar::<_, Vec<String>>(
        "SELECT w.frame_origins FROM workspaces w JOIN workspace_lifecycle l ON l.workspace_id=w.id
         WHERE w.id=$1 AND l.suspended_at IS NULL AND $2=ANY(w.frame_origins) FOR SHARE OF l",
    )
    .bind(&browser.workspace)
    .bind(&browser.origin)
    .fetch_optional(&state.pool)
    .await
    .map_err(db)?
    .ok_or_else(errors::not_found)?;
    if !origins.iter().all(|o| FrameOrigins::valid(o)) || state.access.oidc.is_some() {
        return Err(errors::not_found());
    }
    let proof = random()?;
    let challenge = browser.challenge(&proof);
    let cookie = state.access.partitioned_cookie("proof", &proof, 60);
    let page = Html(format!(
        r#"<!doctype html><meta charset="utf-8"><script src="/embed-start.js" data-challenge="{challenge}" defer></script>"#
    ));
    Ok((
        Extension(FrameOrigins(vec![browser.origin])),
        [(header::SET_COOKIE, cookie)],
        page,
    )
        .into_response())
}

#[utoipa::path(post,path="/api/embed/finish",operation_id="finishEmbedChallenge",params(Browser),
 responses((status=204,description="Embedded session started"),(status=202,description="Awaiting redemption"),(status=404,body=ApiError,description="Unavailable")))]
pub async fn finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(browser): Query<Browser>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let proof = access::unique_cookie(&headers, "__Host-oc_proof").ok_or_else(errors::not_found)?;
    let w = &browser.workspace;
    let mut tx = state.pool.begin().await.map_err(db)?;
    let challenge = browser.challenge(proof);
    // Ordinary polling must not acquire a workspace lock. Repeat all predicates
    // on the consuming DELETE after the lock to serialize races with revocation.
    let available: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM embed_links
        WHERE workspace_id=$1 AND challenge=$2 AND origin=$3 AND digest IS NULL AND expires_at>clock_timestamp())")
        .bind(w).bind(&challenge).bind(&browser.origin).fetch_one(&mut *tx).await.map_err(db)?;
    if !available {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    open_compliance_core::platform::require_active(&mut tx, w).await?;
    access::lock_workspace(&mut tx, w).await.map_err(db)?;
    let row = sqlx::query_as::<_,(String,i64)>(
        "DELETE FROM embed_links
         WHERE workspace_id=$1 AND challenge=$2 AND origin=$3 AND digest IS NULL AND expires_at>clock_timestamp()
         RETURNING member_id,token_id",
    )
    .bind(w)
    .bind(challenge)
    .bind(&browser.origin)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some((member, id)) = row else {
        return Ok(StatusCode::ACCEPTED.into_response());
    };
    if !eligible(&mut tx, &state, w, id, &member, &browser.origin).await? {
        record_target(
            &mut tx,
            w,
            id,
            &member,
            "embed_link_refused",
            &browser.origin,
        )
        .await?;
        tx.commit().await.map_err(db)?;
        return Err(errors::not_found());
    }
    if let Some(previous) = state.access.embed_digest(&headers) {
        access::end_session(&mut tx, &previous).await.map_err(db)?;
    }
    let session = random()?;
    sqlx::query(
        "INSERT INTO sessions(digest,workspace_id,member_id,embedded_origin,embedded_token_id,embedded_grantor)
         SELECT $1,$2,$3,$4,t.id,original.created_by_member_id FROM api_tokens t
         JOIN api_tokens original ON original.workspace_id=t.workspace_id AND original.id=COALESCE(t.service_account_id,t.id)
         WHERE t.workspace_id=$2 AND t.id=$5",
    )
    .bind(access::digest_token(&session).unwrap().as_slice())
    .bind(w)
    .bind(&member)
    .bind(&browser.origin)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    record_target(&mut tx, w, id, &member, "signed_in", &browser.origin).await?;
    tx.commit().await.map_err(db)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        state
            .access
            .partitioned_cookie("embed", &session, access::SESSION_MAX_AGE_SECONDS),
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        state.access.partitioned_cookie("proof", "", 0),
    );
    Ok(response)
}
