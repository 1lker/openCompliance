//! A service account keeps the first token's object grants across credential changes.
//! No membership, login identity or browser session is created.
use super::*;
use crate::capabilities::Capability;
use errors::database_unavailable as db;

pub(super) async fn register(
    conn: &mut PgConnection,
    actor: &Member,
    id: i64,
    input: &ValidCreate,
) -> Result<(), AppError> {
    // Snapshot the creator's reach for the allow-listed delegated routes. Never
    // resolve a later promotion, custom role edit or reassignment as a new grant.
    let capabilities: Vec<_> = actor
        .capabilities()
        .into_iter()
        .filter(|g| {
            let has = |scope| input.scopes.contains(&scope);
            match g.capability {
                Capability::Contribution => {
                    has(Scope::UploadEvidence)
                        || has(Scope::ReadRecords)
                        || has(Scope::CreateEvidence)
                        || has(Scope::ExportAuditHandoff)
                }
                Capability::ProgramManagement => {
                    has(Scope::ReadRecords)
                        || has(Scope::RecordChanges)
                        || has(Scope::ExportAuditHandoff)
                        || has(Scope::CreateEvidence)
                }
                Capability::WorkspaceAdministration | Capability::TestSettings => {
                    has(Scope::RunConnectorCheck) || has(Scope::ReadRecords)
                }
                Capability::Approval => has(Scope::ReadRecords),
                _ => false,
            }
        })
        .collect();
    sqlx::query(
        "INSERT INTO service_accounts (workspace_id,id,name,capabilities) VALUES ($1,$2,$3,$4)",
    )
    .bind(&actor.workspace_id)
    .bind(id)
    .bind(&input.name)
    .bind(sqlx::types::Json(capabilities))
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    sqlx::query("UPDATE api_tokens SET service_account_id=id WHERE workspace_id=$1 AND id=$2")
        .bind(&actor.workspace_id)
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    for target in input
        .custom_rules
        .iter()
        .map(|rule| format!("rule:{rule}"))
        .chain(input.controls.iter().map(|id| format!("control:{id}")))
        .chain(
            input
                .evidence_requests
                .iter()
                .map(|id| format!("request:{id}")),
        )
    {
        grant_event(conn, actor, id, "service_grant_added", &target).await?;
    }
    Ok(())
}

async fn grant_event(
    conn: &mut PgConnection,
    actor: &Member,
    id: i64,
    kind: &str,
    target: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,api_token_id,service_grant)
                 VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(kind)
    .bind(id)
    .bind(target)
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RotateServiceToken {
    expires_on: NaiveDate,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCredential {
    value: String,
    expires_on: NaiveDate,
}

#[utoipa::path(post,path="/api/v1/service-account/tokens",operation_id="rotateServiceToken",
    request_body=RotateServiceToken,
    responses((status=200,description="Old token revoked. Store this replacement immediately.",body=ServiceCredential),
    (status=400,description="Invalid expiry",body=ApiError),
    (status=401,description="Invalid or expired credential",body=ApiError),
    (status=403,description="Requires rotate_token",body=ApiError),
    (status=422,description="Expiry exceeds deployment limit",body=ApiError),
    (status=429,description="Token rate limit exceeded",body=ApiError)))]
pub async fn rotate(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
    payload: Result<Json<RotateServiceToken>, JsonRejection>,
) -> Result<Json<ServiceCredential>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    token
        .service_account_id
        .ok_or_else(api_tokens::invalid_token)?;
    let Json(RotateServiceToken { expires_on }) = payload.map_err(|_| errors::invalid())?;
    let ExpiryAt { at, choice } = expiry_choice(&mut tx, settings(extension))
        .await
        .map_err(db)?;
    if expires_on < choice.earliest_expires_on {
        return Err(errors::invalid_code(ErrorCode::InvalidExpiry));
    }
    if expires_on > choice.latest_expires_on {
        return Err(errors::unprocessable(ErrorCode::ExpiryTooLate));
    }
    let minted = api_tokens::mint()?;
    sqlx::query(
        "UPDATE api_tokens SET replaced=true, revoked_at=$3, revoked_by_member_id=$4
                 WHERE workspace_id=$1 AND id=$2 AND revoked_at IS NULL",
    )
    .bind(&token.workspace_id)
    .bind(token.id)
    .bind(at)
    .bind(&token.actor_id)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    // Carry the window forward so rapid rotations cannot reset the budget.
    sqlx::query("INSERT INTO api_tokens (workspace_id,public_id,secret_digest,name,scopes,
        created_by_member_id,expires_at,request_id,created_at,service_account_id,window_started_at,window_requests)
        SELECT workspace_id,$3,$4,name,scopes,created_by_member_id,
               ($5::date)::timestamp AT TIME ZONE 'UTC','rotation:' || id,$6,
               service_account_id,window_started_at,window_requests
        FROM api_tokens WHERE workspace_id=$1 AND id=$2")
        .bind(&token.workspace_id).bind(token.id).bind(&minted.public_id).bind(&minted.secret_digest)
        .bind(expires_on).bind(at).execute(&mut *tx).await.map_err(db)?;
    api_tokens::event(&mut tx, &token, "service_token_rotated")
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(ServiceCredential {
        value: minted.value,
        expires_on,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceGrantKind {
    Control,
    Request,
    Rule,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeServiceGrant {
    kind: ServiceGrantKind,
    id: String,
}

async fn current(conn: &mut PgConnection, workspace: &str, account: i64) -> Result<i64, AppError> {
    sqlx::query_scalar("SELECT id FROM api_tokens WHERE workspace_id=$1 AND service_account_id=$2 AND NOT replaced FOR UPDATE")
        .bind(workspace).bind(account).fetch_optional(conn).await.map_err(db)?.ok_or_else(errors::not_found)
}

#[utoipa::path(post,path="/api/service-accounts/{account_id}/grants/revoke",operation_id="revokeServiceGrant",
    params(("account_id"=String,Path)),request_body=RevokeServiceGrant,
    responses((status=200,description="Remaining grants",body=RevokedApiToken),
    (status=404,description="Account or grant not found",body=ApiError)))]
pub async fn revoke_grant(
    State(state): State<AppState>,
    Path(account): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RevokeServiceGrant>, JsonRejection>,
) -> Result<Json<RevokedApiToken>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let account = token_id(&account)?;
    let id = current(&mut tx, &actor.workspace_id, account).await?;
    let Json(grant) = payload.map_err(|_| errors::invalid())?;
    let (kind, statement) = match grant.kind {
        ServiceGrantKind::Rule => (
            "rule",
            "DELETE FROM api_token_custom_rules WHERE workspace_id=$1 AND token_id=$2 AND rule_id=$3",
        ),
        ServiceGrantKind::Control => (
            "control",
            "DELETE FROM api_token_controls WHERE workspace_id=$1 AND token_id=$2 AND control_id::text=$3",
        ),
        ServiceGrantKind::Request => (
            "request",
            "DELETE FROM api_token_evidence_requests WHERE workspace_id=$1 AND token_id=$2 AND evidence_request_id::text=$3",
        ),
    };
    let removed = sqlx::query(statement)
        .bind(&actor.workspace_id)
        .bind(account)
        .bind(&grant.id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    if removed.rows_affected() != 1 {
        return Err(errors::not_found());
    }
    grant_event(
        &mut tx,
        &actor,
        id,
        "service_grant_revoked",
        &format!("{kind}:{}", grant.id),
    )
    .await?;
    updated(tx, actor, id).await
}

#[utoipa::path(post,path="/api/service-accounts/{account_id}/revoke",operation_id="revokeServiceAccount",
    params(("account_id"=String,Path)),
    responses((status=200,description="All credentials revoked",body=RevokedApiToken),
    (status=404,description="Account not found",body=ApiError)))]
pub async fn revoke_account(
    State(state): State<AppState>,
    Path(account): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RevokedApiToken>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let account = token_id(&account)?;
    let id = current(&mut tx, &actor.workspace_id, account).await?;
    let changed = sqlx::query(
        "UPDATE api_tokens SET revoked_at=statement_timestamp(),revoked_by_member_id=$3
        WHERE workspace_id=$1 AND service_account_id=$2 AND revoked_at IS NULL",
    )
    .bind(&actor.workspace_id)
    .bind(account)
    .bind(&actor.member_id)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if changed.rows_affected() > 0 {
        record(&mut tx, &actor, id, "api_token_revoked")
            .await
            .map_err(db)?;
    }
    updated(tx, actor, id).await
}

async fn updated(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    actor: Member,
    id: i64,
) -> Result<Json<RevokedApiToken>, AppError> {
    let token = row(&mut tx, &actor.workspace_id, id)
        .await
        .map_err(db)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(RevokedApiToken {
        access: actor,
        token,
    }))
}
