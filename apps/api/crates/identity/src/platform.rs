//! Installation operations. No route here accepts a member, session or workspace token.
pub mod delivery;
pub mod signup;
pub mod usage;
use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{api_tokens, outbound_mail::Mailer, platform::Call};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Role},
    capabilities::Preset,
    errors::{self, database_unavailable as db},
    members::{
        store,
        types::{MemberError, NewMember, SignInSetup},
    },
    valid_id, validation,
    workspace_brand::{hidden_areas_value, record_areas_change},
};

fn unavailable() -> AppError {
    AppError::internal(ErrorCode::AccessUnavailable)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformWorkspaceInput {
    id: String,
    display_name: String,
    administrator_name: String,
    administrator_email: String,
    /// The optional areas the workspace starts without; empty when left out. Afterwards its own administrators decide.
    #[serde(default)]
    hidden_areas: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInvitation {
    id: String,
    invitation_link: String,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct PlatformUsage {
    id: String,
    state: String,
    members: i64,
    checks: i64,
    service_accounts: i64,
    delete_after: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct CompanyRequest {
    id: String,
    company: String,
    administrator: String,
    email: String,
    /// Another pending request or a signed-in administrator uses this address.
    possible_duplicate: bool,
    confirmed_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    /// The language the registration page was read in.
    language: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FirstServiceToken {
    token: String,
    expires_at: DateTime<Utc>,
}

fn private_id(id: &str) -> bool {
    valid_id(id) && !matches!(id, access::DEMO_WORKSPACE | access::WORKSPACE)
}

fn name(value: &str) -> Result<String, AppError> {
    if value.chars().any(|c| c.is_control() || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}' | '\u{feff}')) {
        return Err(errors::invalid());
    }
    validation::single_line_text(value, 160).ok_or_else(errors::invalid)
}

fn mailbox(value: &str) -> Result<String, AppError> {
    let email = validation::valid_email(value).ok_or_else(errors::invalid)?;
    let (local, domain) = email.split_once('@').ok_or_else(errors::invalid)?;
    if email != value
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        || !domain.contains('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(errors::invalid());
    }
    Ok(email.to_ascii_lowercase())
}

async fn activity(conn: &mut PgConnection, id: &str, kind: &str) -> Result<(), AppError> {
    access::event(conn, id, "system", kind, None)
        .await
        .map_err(db)
}

async fn provision(
    conn: &mut PgConnection,
    state: &AppState,
    input: PlatformWorkspaceInput,
) -> Result<(PlatformInvitation, String, [u8; 32]), AppError> {
    let id = input.id;
    if !private_id(&id) || id == "default" {
        return Err(errors::invalid());
    }
    let company = name(&input.display_name)?;
    let display_name = name(&input.administrator_name)?;
    let email = mailbox(&input.administrator_email)?;
    let hidden = hidden_areas_value(&input.hidden_areas)?;
    access::require_current_sign_in(conn, &state.access).await?;
    let inserted = sqlx::query(
        "INSERT INTO workspaces(id,display_name,hidden_areas) SELECT $1,$2,$3
        WHERE NOT EXISTS(SELECT 1 FROM platform_deleted_workspaces WHERE id=$1)
        ON CONFLICT DO NOTHING",
    )
    .bind(&id)
    .bind(company)
    .bind(&hidden)
    .execute(&mut *conn)
    .await
    .map_err(errors::database_input)?;
    if inserted.rows_affected() != 1 {
        return Err(errors::conflict(ErrorCode::Conflict));
    }
    let member_id = store::allocate_member_id(conn, &id, Some(&email), &display_name)
        .await
        .map_err(db)?;
    let admin = NewMember {
        workspace_id: id.clone(),
        member_id,
        display_name,
        contact_email: Some(email),
        role: Role::Operator,
        presets: vec![Preset::Administrator, Preset::ComplianceManager],
    };
    let method = if state.access.oidc.is_some() {
        SignInSetup::IdentityInvitation
    } else {
        SignInSetup::AccessCode
    };
    let invitation = store::add(conn, &admin, &admin.member_id, method)
        .await?
        .ok_or(MemberError::Entropy)?;
    activity(conn, &id, "platform_workspace_created").await?;
    if !hidden.is_empty() {
        record_areas_change(conn, &id, "system", &hidden, &[]).await?;
    }
    let digest = access::digest_token(&invitation.code).ok_or_else(unavailable)?;
    Ok((
        PlatformInvitation {
            id,
            invitation_link: format!("{}/#code={}", state.access.origin(), invitation.code),
            expires_at: invitation.expires_at,
        },
        admin.member_id,
        digest,
    ))
}

async fn target(conn: &mut PgConnection, call: &Call, id: &str) -> Result<(), AppError> {
    sqlx::query("UPDATE platform_calls SET target=$2 WHERE id=$1")
        .bind(call.id())
        .bind(id)
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

#[utoipa::path(post,path="/api/platform/v1/workspaces",operation_id="createPlatformWorkspace",request_body=PlatformWorkspaceInput,responses((status=201,body=PlatformInvitation),(status=400,description="Invalid workspace, administrator or optional area"),(status=409,description="ID unavailable")))]
pub async fn create(
    State(state): State<AppState>,
    Extension(call): Extension<Call>,
    Json(input): Json<PlatformWorkspaceInput>,
) -> Result<(StatusCode, Json<PlatformInvitation>), AppError> {
    let mut tx = state.pool.begin().await.map_err(db)?;
    let (invitation, _, _) = provision(&mut tx, &state, input).await?;
    target(&mut tx, &call, &invitation.id).await?;
    tx.commit().await.map_err(db)?;
    Ok((StatusCode::CREATED, Json(invitation)))
}

#[utoipa::path(get,path="/api/platform/v1/workspaces",operation_id="listPlatformWorkspaces",responses((status=200,body=Vec<PlatformUsage>)))]
pub async fn list(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
) -> Result<Json<Vec<PlatformUsage>>, AppError> {
    sqlx::query_as("SELECT l.workspace_id AS id, CASE WHEN suspended_at IS NULL THEN 'active' ELSE 'suspended' END AS state,
        (SELECT count(*) FROM workspace_members m WHERE m.workspace_id=l.workspace_id) members,
        (SELECT count(*) FROM checks c WHERE c.workspace_id=l.workspace_id) checks,
        (SELECT count(*) FROM service_accounts s WHERE s.workspace_id=l.workspace_id) service_accounts,
        suspended_at + interval '720 hours' AS delete_after
        FROM workspace_lifecycle l WHERE l.workspace_id NOT IN ('demo','approval-example')
          AND (l.workspace_id <> 'default' OR EXISTS(SELECT 1 FROM workspace_members m WHERE m.workspace_id=l.workspace_id))
        ORDER BY l.workspace_id").fetch_all(&state.pool).await.map(Json).map_err(db)
}

async fn lock(
    state: &AppState,
    id: &str,
) -> Result<(Transaction<'static, Postgres>, bool), AppError> {
    if !private_id(id) {
        return Err(errors::not_found());
    }
    let mut tx = state.pool.begin().await.map_err(db)?;
    let suspended=sqlx::query_scalar("SELECT suspended_at IS NOT NULL FROM workspace_lifecycle l
        WHERE workspace_id=$1 AND (workspace_id <> 'default' OR EXISTS(SELECT 1 FROM workspace_members m WHERE m.workspace_id=l.workspace_id))
        FOR UPDATE").bind(id).fetch_optional(&mut *tx).await.map_err(db)?.ok_or_else(errors::not_found)?;
    Ok((tx, suspended))
}

#[utoipa::path(post,path="/api/platform/v1/workspaces/{id}/suspend",operation_id="suspendPlatformWorkspace",params(("id"=String,Path)),responses((status=204,description="Suspended")))]
pub async fn suspend(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let (mut tx, _) = lock(&state, &id).await?;
    sqlx::query("UPDATE workspace_lifecycle SET suspended_at=COALESCE(suspended_at,statement_timestamp()) WHERE workspace_id=$1").bind(&id).execute(&mut *tx).await.map_err(db)?;
    sqlx::query("DELETE FROM sessions WHERE workspace_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    activity(&mut tx, &id, "platform_workspace_suspended").await?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post,path="/api/platform/v1/workspaces/{id}/resume",operation_id="resumePlatformWorkspace",params(("id"=String,Path)),responses((status=204,description="Active, previous sessions stay closed")))]
pub async fn resume(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let (mut tx, _) = lock(&state, &id).await?;
    sqlx::query("UPDATE workspace_lifecycle SET suspended_at=NULL WHERE workspace_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    activity(&mut tx, &id, "platform_workspace_resumed").await?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete,path="/api/platform/v1/workspaces/{id}",operation_id="deletePlatformWorkspace",params(("id"=String,Path)),responses((status=204,description="Permanently deleted"),(status=409,description="Requires 30 continuous days suspended and no active legal hold")))]
pub async fn delete(
    State(state): State<AppState>,
    Extension(call): Extension<Call>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let (mut tx, _) = lock(&state, &id).await?;
    let candidates: Vec<String> = if state.evidence_store.is_some() {
        sqlx::query_scalar(
            "SELECT DISTINCT digest FROM evidence_object_references WHERE workspace_id=$1",
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?
    } else {
        Vec::new()
    };
    activity(&mut tx, &id, "platform_workspace_deleted").await?;
    if !sqlx::query_scalar::<_, bool>("SELECT delete_suspended_workspace($1,$2)")
        .bind(&id)
        .bind(call.id())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?
    {
        return Err(errors::conflict(ErrorCode::Conflict));
    }
    open_compliance_core::evidence_store::queue_removals(&mut tx, &candidates)
        .await
        .map_err(db)?;
    // It has no foreign key the deletion above could follow: the server writes it before the workspace exists.
    sqlx::query("DELETE FROM github_installation_servers WHERE workspace_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    sqlx::query("UPDATE platform_calls SET status=204 WHERE id=$1")
        .bind(call.id())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    open_compliance_core::evidence_store::cleanup_unreferenced_blobs(
        &state.pool,
        state.evidence_store.as_ref(),
        &candidates,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post,path="/api/platform/v1/workspaces/{id}/service-accounts",operation_id="issueFirstServiceAccount",params(("id"=String,Path)),responses((status=201,body=FirstServiceToken),(status=409,description="Suspended or already provisioned")))]
pub async fn first_service(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
    settings: Option<Extension<api_tokens::Settings>>,
) -> Result<(StatusCode, Json<FirstServiceToken>), AppError> {
    let (mut tx, suspended) = lock(&state, &id).await?;
    if suspended {
        return Err(errors::conflict(ErrorCode::Conflict));
    }
    access::lock_workspace(&mut tx, &id).await.map_err(db)?;
    let minted = api_tokens::mint()?;
    let days = settings.map(|s| s.0).unwrap_or_default().default_days;
    let (token_id,expires_at)=sqlx::query_as::<_,(i64,DateTime<Utc>)>(
        "INSERT INTO api_tokens(workspace_id,public_id,secret_digest,name,scopes,created_by_member_id,expires_at,request_id)
        SELECT $1,$2,$3,'Platform status',ARRAY['read_status','rotate_token'],'system',
            ((statement_timestamp() AT TIME ZONE 'UTC')::date + LEAST($4::integer,
                (SELECT api_access_max_days FROM workspace_periods WHERE workspace_id=$1)))::timestamp AT TIME ZONE 'UTC','platform-bootstrap'
        WHERE NOT EXISTS (SELECT 1 FROM service_accounts WHERE workspace_id=$1)
        RETURNING id,expires_at").bind(&id).bind(minted.public_id).bind(minted.secret_digest).bind(days)
        .fetch_optional(&mut *tx).await.map_err(db)?.ok_or_else(|| errors::conflict(ErrorCode::Conflict))?;
    sqlx::query("INSERT INTO service_accounts(workspace_id,id,name,capabilities) VALUES ($1,$2,'Platform status','[]')")
        .bind(&id).bind(token_id).execute(&mut *tx).await.map_err(db)?;
    sqlx::query("UPDATE api_tokens SET service_account_id=id WHERE workspace_id=$1 AND id=$2")
        .bind(&id)
        .bind(token_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    activity(&mut tx, &id, "platform_service_account_created").await?;
    tx.commit().await.map_err(db)?;
    Ok((
        StatusCode::CREATED,
        Json(FirstServiceToken {
            token: minted.value,
            expires_at,
        }),
    ))
}

async fn requests(state: &AppState) -> Result<Transaction<'static, Postgres>, AppError> {
    if !state.access.signup_approval {
        return Err(errors::not_found());
    }
    let mut tx = state.pool.begin().await.map_err(db)?;
    sqlx::query("DELETE FROM company_signup_requests WHERE expires_at<=statement_timestamp()")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    Ok(tx)
}

const PENDING_PAGE_SIZE: usize = 100;

#[utoipa::path(get,path="/api/platform/v1/signup-requests",operation_id="listCompanyRequests",
    params(("after"=Option<String>,Query,description="Cursor from the preceding page")),
    responses((status=200,body=Vec<CompanyRequest>,headers(("X-Next-After"=String,description="Cursor for the next page, omitted on the last page"))),
              (status=400,description="Invalid cursor")))]
pub async fn pending(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    query: Result<Query<open_compliance_core::page_cursor::AfterQuery>, QueryRejection>,
) -> Result<(HeaderMap, Json<Vec<CompanyRequest>>), AppError> {
    let mut tx = requests(&state).await?;
    let after = open_compliance_core::page_cursor::after_cursor(query)?;
    let (at, id) = match after.as_deref() {
        None => (None, ""),
        Some(cursor) => {
            let (time, id) = cursor
                .split_once('.')
                .filter(|(_, id)| valid_id(id))
                .ok_or_else(errors::invalid)?;
            let at = time
                .parse::<i64>()
                .ok()
                .and_then(DateTime::<Utc>::from_timestamp_micros)
                .ok_or_else(errors::invalid)?;
            (Some(at), id)
        }
    };
    let mut rows = sqlx::query_as::<_, CompanyRequest>(
        "SELECT id,company,administrator,email,expires_at,confirmed_at,possible_duplicate,language
         FROM company_signup_requests WHERE confirmed_at IS NOT NULL
         AND ($1::timestamptz IS NULL OR (confirmed_at,id)>($1,$2))
         ORDER BY confirmed_at,id LIMIT $3",
    )
    .bind(at)
    .bind(id)
    .bind((PENDING_PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let mut headers = HeaderMap::new();
    if rows.len() > PENDING_PAGE_SIZE {
        rows.truncate(PENDING_PAGE_SIZE);
        let last = rows.last().ok_or_else(unavailable)?;
        let micros = last
            .confirmed_at
            .ok_or_else(unavailable)?
            .timestamp_micros();
        headers.insert(
            "x-next-after",
            HeaderValue::from_str(&format!("{micros}.{}", last.id)).map_err(|_| unavailable())?,
        );
    }
    Ok((headers, Json(rows)))
}

async fn take(conn: &mut PgConnection, id: &str) -> Result<CompanyRequest, AppError> {
    sqlx::query_as("DELETE FROM company_signup_requests WHERE id=$1 AND confirmed_at IS NOT NULL AND expires_at>statement_timestamp()
        RETURNING id,company,administrator,email,expires_at,confirmed_at,possible_duplicate,language").bind(id).fetch_optional(conn).await.map_err(db)?.ok_or_else(errors::not_found)
}

async fn invite(
    conn: &mut PgConnection,
    state: &AppState,
    request: CompanyRequest,
) -> Result<delivery::Delivery, AppError> {
    let id = access::random_token().map_err(|_| unavailable())?;
    let email = mailbox(&request.email)?;
    let (invitation, member, digest) = provision(
        conn,
        state,
        PlatformWorkspaceInput {
            id,
            display_name: request.company,
            administrator_name: request.administrator,
            administrator_email: email.clone(),
            hidden_areas: Vec::new(),
        },
    )
    .await?;
    // Written once, here: later directory edits never change who registered the company.
    sqlx::query(
        "UPDATE workspaces SET signup_email=$2,signup_member_id=$3,default_language=$4 WHERE id=$1",
    )
    .bind(&invitation.id)
    .bind(&email)
    .bind(&member)
    .bind(&request.language)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    delivery::Delivery::enqueue(conn, invitation, &member, email, digest).await
}

#[utoipa::path(post,path="/api/platform/v1/signup-requests/{id}/approve",operation_id="approveCompanyRequest",params(("id"=String,Path)),responses((status=204,description="Workspace created and invitation sent"),(status=202,description="Workspace created and invitation queued for retry")))]
pub async fn approve(
    State(state): State<AppState>,
    Extension(call): Extension<Call>,
    Path(id): Path<String>,
    mailer: Option<Extension<Mailer>>,
) -> Result<StatusCode, AppError> {
    let mut tx = requests(&state).await?;
    let request = take(&mut tx, &id).await?;
    // A possible duplicate is advisory. The operator makes the decision.
    let Extension(mailer) = mailer.ok_or_else(unavailable)?;
    let delivery = invite(&mut tx, &state, request).await?;
    target(&mut tx, &call, &delivery.invitation.id).await?;
    tx.commit().await.map_err(db)?;
    if delivery.send(&state, &mailer).await.is_err() {
        tracing::warn!("Approved workspace invitation deferred");
        return Ok(StatusCode::ACCEPTED);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post,path="/api/platform/v1/signup-requests/{id}/reject",operation_id="rejectCompanyRequest",params(("id"=String,Path)),responses((status=204,description="Request removed")))]
pub async fn reject(
    State(state): State<AppState>,
    Extension(_call): Extension<Call>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let mut tx = requests(&state).await?;
    take(&mut tx, &id).await?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
}
