//! A round recipient, unlike a member grant, exists even when the person has no login.
use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, errors, limits,
    signin_throttle::{PeerAddr, SignInThrottle},
    validation,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{ACKNOWLEDGEMENT_LINK_DAYS, acknowledgements::revision_digest, bind_session};
use crate::control_register::{ControlQuery, PAGE_SIZE};

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
struct Outstanding {
    id: String,
    display_name: String,
    policy_id: String,
    title: String,
    assigned_at: DateTime<Utc>,
    directory_only: bool,
    overdue: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OutstandingPage {
    access: access::Member,
    assignments: Vec<Outstanding>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(get,path="/api/policy-acknowledgements/outstanding",operation_id="outstandingPolicyAcknowledgements",
    params(("before"=Option<String>,Query,description="Cursor from the preceding page")),
    responses((status=200,description="Outstanding assignments across policies",body=OutstandingPage),
    (status=400,description="Invalid cursor",body=ApiError),(status=401,description="Sign-in required",body=ApiError),
    (status=403,description="Program management required",body=ApiError)))]
pub async fn outstanding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ControlQuery>,
) -> Result<Json<OutstandingPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let (policy, before) = query
        .before
        .map(|s| {
            let (policy, id) = s.split_once('.').ok_or_else(errors::invalid)?;
            Ok::<_, AppError>((
                Some(validation::positive_id(policy)?),
                Some(id.parse::<i64>().map_err(|_| errors::invalid())?),
            ))
        })
        .transpose()?
        .unwrap_or_default();
    // Negative cursor values keep pre-round direct grants disjoint from round recipients.
    let mut assignments = sqlx::query_as::<_, Outstanding>(
        "WITH pending AS (
           SELECT r.id, p.display_name, r.policy_id, a.active_revision AS revision,
                  r.added_at AS assigned_at, r.due_on, p.member_id IS NULL AND r.member_id IS NULL AS directory_only
           FROM policy_distribution_recipients r
           JOIN policy_distribution_active_rounds a USING (workspace_id,round_id,policy_id)
           JOIN policy_directory_people p ON (p.workspace_id,p.id)=(r.workspace_id,r.person_id)
           WHERE r.workspace_id=$1 AND p.active AND r.closed_state IS NULL AND r.acknowledged_at IS NULL
           UNION ALL
           SELECT -g.assignment_id,COALESCE(m.display_name,m.contact_email,''),g.policy_id,g.revision,
                  s.assigned_at,s.due_on,false
           FROM policy_acknowledgement_grants g
           JOIN policy_acknowledgement_assignments s ON (s.workspace_id,s.id)=(g.workspace_id,g.assignment_id)
           JOIN program_policy_revision_lifecycle l ON (l.workspace_id,l.policy_id,l.revision)=(g.workspace_id,g.policy_id,g.revision)
           LEFT JOIN workspace_member_profiles m ON (m.workspace_id,m.member_id)=(g.workspace_id,g.recipient_member_id)
           WHERE g.workspace_id=$1 AND g.round_id IS NULL AND l.state='in_force' AND m.deactivated_at IS NULL
             AND NOT EXISTS (SELECT FROM policy_acknowledgements k WHERE (k.workspace_id,k.assignment_id)=(g.workspace_id,g.assignment_id))
         )
         SELECT p.id::text AS id,p.display_name,p.policy_id::text AS policy_id,d.title,p.assigned_at,p.directory_only,
                COALESCE(p.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date,false) AS overdue
         FROM pending p JOIN program_policy_revisions d ON (d.workspace_id,d.policy_id,d.revision)=($1,p.policy_id,p.revision)
         WHERE $2::bigint IS NULL OR (p.policy_id,p.id)<($2,$3)
         ORDER BY p.policy_id DESC,p.id DESC LIMIT $4")
    .bind(&member.workspace_id)
    .bind(policy)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = (assignments.len() > PAGE_SIZE).then(|| {
        let last = &assignments[PAGE_SIZE - 1];
        format!("{}.{}", last.policy_id, last.id)
    });
    assignments.truncate(PAGE_SIZE);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OutstandingPage {
        access: member,
        assignments,
        next_before,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssueAcknowledgementLink {
    workspace_id: String,
    member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssuedLink {
    access: access::Member,
    acknowledgement_link: String,
    expires_in_days: i32,
}

#[utoipa::path(post,path="/api/policy-acknowledgements/recipients/{id}/link",operation_id="issuePolicyAcknowledgementLink",
    params(("id"=String,Path,description="Round recipient ID")),request_body=IssueAcknowledgementLink,
    responses((status=200,description="One-use acknowledgement address",body=IssuedLink),
    (status=400,description="Invalid request",body=ApiError),(status=401,description="Sign-in required",body=ApiError),
    (status=403,description="Origin or operator refused",body=ApiError),(status=404,description="Recipient unavailable",body=ApiError)))]
pub async fn issue(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<IssueAcknowledgementLink>, JsonRejection>,
) -> Result<Json<IssuedLink>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = input.map_err(|_| errors::invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let (acknowledgement_link, _) = issue_in_tx(
        &mut tx,
        &member.workspace_id,
        validation::positive_id(&id)?,
        state.access.origin(),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(IssuedLink {
        access: member,
        acknowledgement_link,
        expires_in_days: ACKNOWLEDGEMENT_LINK_DAYS,
    }))
}

#[derive(FromRow)]
struct Live {
    round_id: i64,
    policy_id: i64,
    revision: i32,
    title: String,
    content: String,
    email: Option<String>,
}

impl Live {
    fn digest(&self, workspace: &str) -> Result<String, AppError> {
        revision_digest(
            workspace,
            self.policy_id,
            self.revision,
            &self.title,
            &self.content,
        )
    }
}

async fn live(db: &mut PgConnection, workspace: &str, id: i64) -> Result<Live, AppError> {
    // Serialize with publication first, then re-read the active revision and lock the recipient.
    sqlx::query(
        "SELECT p.id FROM program_policies p JOIN policy_distribution_recipients r
          ON (p.workspace_id,p.id)=(r.workspace_id,r.policy_id)
          WHERE r.workspace_id=$1 AND r.id=$2 FOR SHARE OF p",
    )
    .bind(workspace)
    .bind(id)
    .execute(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query_as(
        "SELECT r.round_id,r.policy_id,a.active_revision AS revision,d.title,d.content,p.email
        FROM policy_distribution_recipients r
        JOIN policy_distribution_active_rounds a USING (workspace_id,round_id,policy_id)
        JOIN program_policy_revisions d ON (d.workspace_id,d.policy_id,d.revision)=(r.workspace_id,r.policy_id,a.active_revision)
        JOIN policy_directory_people p ON (p.workspace_id,p.id)=(r.workspace_id,r.person_id)
        JOIN workspace_lifecycle w ON w.workspace_id=r.workspace_id
        WHERE r.workspace_id=$1 AND r.id=$2 AND r.closed_state IS NULL AND r.acknowledged_at IS NULL
          AND p.active AND p.member_id IS NULL AND r.member_id IS NULL AND w.suspended_at IS NULL
        FOR UPDATE OF r FOR SHARE OF p,w")
    .bind(workspace)
    .bind(id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)
}

/// Mint just before copying or sending. A copy must not invalidate mail already in flight.
pub async fn issue_in_tx(
    db: &mut PgConnection,
    workspace: &str,
    id: i64,
    origin: &str,
) -> Result<(String, Option<String>), AppError> {
    let row = live(db, workspace, id).await?;
    let token =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let hash = access::digest_token(&token).ok_or_else(errors::invalid)?;
    sqlx::query(
        "INSERT INTO policy_acknowledgement_links
        (workspace_id,recipient_id,revision,revision_digest,token_hash,expires_at)
        VALUES ($1,$2,$3,$4,$5,clock_timestamp()+make_interval(days=>$6))",
    )
    .bind(workspace)
    .bind(id)
    .bind(row.revision)
    .bind(row.digest(workspace)?)
    .bind(hash.as_slice())
    .bind(ACKNOWLEDGEMENT_LINK_DAYS)
    .execute(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((format!("{origin}/acknowledge#{id}.{token}"), row.email))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkProof {
    recipient_id: String,
    token: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkAcceptance {
    proof: LinkProof,
    typed_name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicPolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_name: Option<String>,
    /// Re-encoded PNG icon, never the original uploaded file.
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_logo: Option<String>,
    title: String,
    content: String,
}

async fn resolve(
    db: &mut PgConnection,
    proof: LinkProof,
) -> Result<(String, i64, Live, String), AppError> {
    let id = validation::parse_positive_id(&proof.recipient_id).ok_or_else(errors::not_found)?;
    let hash = access::digest_token(&proof.token).ok_or_else(errors::not_found)?;
    let workspace: String = sqlx::query_scalar(
        "SELECT workspace_id FROM policy_acknowledgement_links
        WHERE token_hash=$1 AND recipient_id=$2 AND expires_at>clock_timestamp()",
    )
    .bind(hash.as_slice())
    .bind(id)
    .fetch_optional(&mut *db)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let row = live(db, &workspace, id).await?;
    let digest = row.digest(&workspace)?;
    // Check again after waiting for locks. Closing, reopening or accepting deletes all sibling links.
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM policy_acknowledgement_links
        WHERE workspace_id=$1 AND recipient_id=$2 AND token_hash=$3 AND revision=$4
          AND revision_digest=$5 AND expires_at>clock_timestamp() FOR UPDATE",
    )
    .bind(&workspace)
    .bind(id)
    .bind(hash.as_slice())
    .bind(row.revision)
    .bind(&digest)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    Ok((workspace, id, row, digest))
}

fn admit(
    state: &AppState,
    headers: &HeaderMap,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    write: bool,
) -> Result<(), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    if let Some(Extension(throttle)) = throttle {
        throttle.admit_acknowledgement(throttle.source_ip(peer, headers), write)?;
    }
    Ok(())
}

#[utoipa::path(post,path="/api/public/policy-acknowledgements/read",operation_id="readPolicyByLink",
    request_body=LinkProof,responses((status=200,description="Linked policy text and the issuing workspace’s name and logo",body=PublicPolicy),
    (status=403,description="Origin refused",body=ApiError),(status=404,description="Link unavailable",body=ApiError),
    (status=429,description="Too many requests",body=ApiError)))]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    input: Result<Json<LinkProof>, JsonRejection>,
) -> Result<Json<PublicPolicy>, AppError> {
    admit(&state, &headers, peer, throttle, false)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let (workspace, _, row, _) =
        resolve(&mut tx, input.map_err(|_| errors::not_found())?.0).await?;
    let (workspace_name, updated_at): (Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT display_name,logo_updated_at FROM workspaces WHERE id=$1")
            .bind(&workspace)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let workspace_logo = if let Some(at) = updated_at {
        let mut db = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        open_compliance_core::workspace_logo::tab_icon(&mut db, &workspace, at)
            .await
            .map_err(errors::database_unavailable)?
            .map(|icon| STANDARD.encode(icon))
    } else {
        None
    };
    Ok(Json(PublicPolicy {
        workspace_name,
        workspace_logo,
        title: row.title,
        content: row.content,
    }))
}

#[utoipa::path(post,path="/api/public/policy-acknowledgements/accept",operation_id="acceptPolicyByLink",
    request_body=LinkAcceptance,responses((status=204,description="Acknowledged once"),
    (status=400,description="Invalid name",body=ApiError),(status=403,description="Origin refused",body=ApiError),
    (status=404,description="Link unavailable",body=ApiError),(status=429,description="Too many requests",body=ApiError)))]
pub async fn accept(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    input: Result<Json<LinkAcceptance>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    admit(&state, &headers, peer, throttle, true)?;
    let Json(input) = input.map_err(|_| errors::not_found())?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let (workspace, id, row, digest) = resolve(&mut tx, input.proof).await?;
    let name = validation::person_name(&input.typed_name, limits::TITLE_MAX)
        .ok_or_else(errors::invalid)?;
    let at:DateTime<Utc>=sqlx::query_scalar("UPDATE policy_distribution_recipients SET
        acknowledged_at=clock_timestamp(),acknowledged_revision_digest=$3,acknowledgement_method='by_link',typed_name=$4
        WHERE workspace_id=$1 AND id=$2 AND acknowledged_at IS NULL AND closed_state IS NULL RETURNING acknowledged_at")
        .bind(&workspace).bind(id).bind(&digest).bind(&name)
        .fetch_optional(&mut *tx).await.map_err(errors::database_unavailable)?.ok_or_else(errors::not_found)?;
    sqlx::query(
        "INSERT INTO policy_distribution_events
        (workspace_id,round_id,recipient_id,kind,detail,recorded_at)
        VALUES ($1,$2,$3,'recipient_acknowledged',$4,$5)",
    )
    .bind(&workspace)
    .bind(row.round_id)
    .bind(id)
    .bind(format!("Acknowledged by link: {name}"))
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query("INSERT INTO access_events (workspace_id,member_id,kind,policy_id,policy_revision,policy_recipient_id,occurred_at)
        VALUES ($1,'system','policy_acknowledged',$2,$3,$4,$5)")
        .bind(&workspace).bind(row.policy_id).bind(row.revision).bind(id).bind(at)
        .execute(&mut *tx).await.map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
