//! A round recipient, unlike a member grant, exists even when the person has no login.
use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::HeaderMap,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, errors, limits,
    signin_throttle::{PeerAddr, SignInThrottle},
    validation,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    ACKNOWLEDGEMENT_LINK_DAYS,
    acknowledgements::revision_digest,
    bind_session,
    pictures::{self, PolicyPicture},
    second_text::{self, SecondText, second_text_sql},
};
use crate::control_register::{PAGE_SIZE, text};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all(serialize = "camelCase"))]
#[schema(rename_all = "camelCase")]
struct Outstanding {
    person_id: String,
    revision: i32,
    #[schema(required = true)]
    round_id: Option<String>,
    #[schema(required = true)]
    round_number: Option<i32>,
    group_count: i64,
    id: String,
    display_name: String,
    policy_id: String,
    title: String,
    assigned_at: DateTime<Utc>,
    directory_only: bool,
    has_email: bool,
    mail_pending: bool,
    #[schema(required = true)]
    emailed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    as_of: NaiveDate,
    policy_count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OutstandingPage {
    access: access::Member,
    assignments: Vec<Outstanding>,
    total_count: i64,
    overdue_count: i64,
    manual_count: i64,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutstandingQuery {
    before: Option<String>,
    q: Option<String>,
    by_person: Option<bool>,
    filter: Option<PendingFilter>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum PendingFilter {
    Overdue,
    Manual,
}

#[utoipa::path(get,path="/api/policy-acknowledgements/outstanding",operation_id="outstandingPolicyAcknowledgements",
    params(("before"=Option<String>,Query,description="Cursor from the preceding page"),
           ("q"=Option<String>,Query,description="Person or policy name"),
           ("byPerson"=Option<bool>,Query,description="Group by person instead of policy"),
           ("filter"=Option<String>,Query,description="overdue or manual (directory recipients without email)")),
    responses((status=200,description="Outstanding assignments across policies",body=OutstandingPage),
    (status=400,description="Invalid cursor",body=ApiError),(status=401,description="Sign-in required",body=ApiError),
    (status=403,description="Program management required",body=ApiError)))]
pub async fn outstanding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OutstandingQuery>,
) -> Result<Json<OutstandingPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let by_person = query.by_person.unwrap_or(false);
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(|q| text(q, limits::TITLE_MAX))
        .transpose()?;
    let (policy, person, before) = query
        .before
        .as_deref()
        .map(|cursor| {
            let (group, id) = cursor.rsplit_once('.').ok_or_else(errors::invalid)?;
            let id = id.parse::<i64>().map_err(|_| errors::invalid())?;
            if by_person {
                Ok::<_, AppError>((None, Some(text(group, limits::TEXT_MAX)?), Some(id)))
            } else {
                Ok((Some(validation::positive_id(group)?), None, Some(id)))
            }
        })
        .transpose()?
        .unwrap_or_default();
    // Keep the facet totals even when the selected filter has no matches. Both the
    // totals and the bounded page see the same snapshot. Negative IDs are direct grants.
    let (total_count, overdue_count, manual_count, sqlx::types::Json(mut assignments)) =
        sqlx::query_as::<_, (i64, i64, i64, sqlx::types::Json<Vec<Outstanding>>)>(
        "WITH pending AS (
           SELECT r.id, p.display_name, r.policy_id, a.active_revision AS revision,
                  r.added_at AS assigned_at, r.due_on, p.member_id IS NULL AND r.member_id IS NULL AS directory_only,
                  p.email IS NOT NULL AS has_email, r.link_mail_due IS NOT NULL AS mail_pending,
                  r.link_emailed_at AS emailed_at, a.round_id::text AS round_id, a.round_number,
                  COALESCE('m:' || p.member_id,'m:' || r.member_id,'d:' || p.id::text) AS person_id
           FROM policy_distribution_recipients r
           JOIN policy_distribution_active_rounds a USING (workspace_id,round_id,policy_id)
           JOIN policy_directory_people p ON (p.workspace_id,p.id)=(r.workspace_id,r.person_id)
           WHERE r.workspace_id=$1 AND p.active AND r.closed_state IS NULL AND r.acknowledged_at IS NULL
           UNION ALL
           SELECT -g.assignment_id,COALESCE(m.display_name,m.contact_email,''),g.policy_id,g.revision,
                  s.assigned_at,s.due_on,false,false,false,NULL::timestamptz,NULL,NULL,'m:' || g.recipient_member_id
           FROM policy_acknowledgement_grants g
           JOIN policy_acknowledgement_assignments s ON (s.workspace_id,s.id)=(g.workspace_id,g.assignment_id)
           JOIN program_policy_revision_lifecycle l ON (l.workspace_id,l.policy_id,l.revision)=(g.workspace_id,g.policy_id,g.revision)
           LEFT JOIN workspace_member_profiles m ON (m.workspace_id,m.member_id)=(g.workspace_id,g.recipient_member_id)
           WHERE g.workspace_id=$1 AND g.round_id IS NULL AND l.state='in_force' AND m.deactivated_at IS NULL
             AND NOT EXISTS (SELECT FROM policy_acknowledgements k WHERE (k.workspace_id,k.assignment_id)=(g.workspace_id,g.assignment_id))
         ), matched AS (
           SELECT p.*, d.title, (statement_timestamp() AT TIME ZONE 'UTC')::date AS as_of
           FROM pending p JOIN program_policy_revisions d
             ON (d.workspace_id,d.policy_id,d.revision)=($1,p.policy_id,p.revision)
           WHERE $2::text IS NULL OR strpos(lower(p.display_name),lower($2))>0 OR strpos(lower(d.title),lower($2))>0
         ), counted AS (
           SELECT m.*,count(*) OVER (PARTITION BY policy_id) AS policy_count,
                  count(*) OVER (PARTITION BY person_id) AS person_count
           FROM matched m
           WHERE (NOT $3 OR due_on<as_of) AND (NOT $4 OR (directory_only AND NOT has_email))
         ), page AS (
           SELECT id::text AS id,display_name,policy_id::text AS policy_id,title,assigned_at,directory_only,
                  due_on,has_email,mail_pending,emailed_at,policy_count,as_of,revision,round_id,round_number,
                  person_id,CASE WHEN $5 THEN person_count ELSE policy_count END AS group_count
           FROM counted c
           WHERE $8::bigint IS NULL OR
             CASE WHEN $5 THEN (c.person_id,c.id)<($7::text,$8) ELSE (c.policy_id,c.id)<($6::bigint,$8) END
           ORDER BY CASE WHEN $5 THEN c.person_id END DESC,
                    CASE WHEN NOT $5 THEN c.policy_id END DESC,c.id DESC LIMIT $9
         )
         SELECT count(*),count(*) FILTER (WHERE due_on<as_of),
                count(*) FILTER (WHERE directory_only AND NOT has_email),
                COALESCE((SELECT jsonb_agg(page) FROM page),'[]'::jsonb)
         FROM matched")
    .bind(&member.workspace_id)
    .bind(search)
    .bind(matches!(query.filter,Some(PendingFilter::Overdue)))
    .bind(matches!(query.filter,Some(PendingFilter::Manual)))
    .bind(by_person)
    .bind(policy)
    .bind(person)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = (assignments.len() > PAGE_SIZE).then(|| {
        let last = &assignments[PAGE_SIZE - 1];
        let group = if by_person {
            &last.person_id
        } else {
            &last.policy_id
        };
        format!("{group}.{}", last.id)
    });
    assignments.truncate(PAGE_SIZE);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OutstandingPage {
        access: member,
        assignments,
        total_count,
        overdue_count,
        manual_count,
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
    let id = validation::positive_id(&id)?;
    let issued = issue_in_tx(&mut tx, &member.workspace_id, id, state.access.origin()).await?;
    // Activity says who took the link.
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, kind, policy_id, policy_revision, program_record)
         SELECT workspace_id, $3, 'people_acknowledgement_link_issued', policy_id, $4,
                jsonb_build_object('id', person_id::text)
         FROM policy_distribution_recipients WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(issued.revision)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(IssuedLink {
        access: member,
        acknowledgement_link: issued.link,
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
    #[sqlx(json(nullable))]
    second_text: Option<SecondText>,
    email: Option<String>,
    due_on: NaiveDate,
    workspace_name: Option<String>,
}

impl Live {
    fn digest(&self, workspace: &str) -> Result<String, AppError> {
        revision_digest(
            workspace,
            self.policy_id,
            self.revision,
            &self.title,
            &self.content,
            self.second_text.as_ref(),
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
        concat!("SELECT r.round_id,r.policy_id,a.active_revision AS revision,d.title,d.content,p.email,r.due_on,org.display_name AS workspace_name,",
        second_text_sql!("d"), " AS second_text
        FROM policy_distribution_recipients r
        JOIN policy_distribution_active_rounds a USING (workspace_id,round_id,policy_id)
        JOIN program_policy_revisions d ON (d.workspace_id,d.policy_id,d.revision)=(r.workspace_id,r.policy_id,a.active_revision)
        JOIN policy_directory_people p ON (p.workspace_id,p.id)=(r.workspace_id,r.person_id)
        JOIN workspaces org ON org.id=r.workspace_id
        JOIN workspace_lifecycle w ON w.workspace_id=r.workspace_id
        WHERE r.workspace_id=$1 AND r.id=$2 AND r.closed_state IS NULL AND r.acknowledged_at IS NULL
          AND p.active AND p.member_id IS NULL AND r.member_id IS NULL AND w.suspended_at IS NULL
        FOR UPDATE OF r FOR SHARE OF p,w"))
    .bind(workspace)
    .bind(id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)
}

/// Mail uses the same locked revision and recipient as the newly issued proof.
pub struct Delivery {
    pub link: String,
    pub email: Option<String>,
    pub workspace_name: Option<String>,
    pub title: String,
    pub revision: i32,
    pub due_on: NaiveDate,
}

/// Mint just before copying or sending. A copy must not invalidate mail already in flight.
pub async fn issue_in_tx(
    db: &mut PgConnection,
    workspace: &str,
    id: i64,
    origin: &str,
) -> Result<Delivery, AppError> {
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
    Ok(Delivery {
        link: format!("{origin}/acknowledge#{id}.{token}"),
        email: row.email,
        workspace_name: row.workspace_name,
        title: row.title,
        revision: row.revision,
        due_on: row.due_on,
    })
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
    /// The language of the text that was read: required for a policy with two texts, and refused for
    /// a policy with one.
    #[serde(default)]
    read_language: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicPolicy {
    revision: i32,
    due_on: NaiveDate,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_name: Option<String>,
    /// Re-encoded PNG icon, never the original uploaded file.
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_logo: Option<String>,
    title: String,
    content: String,
    /// The same policy in a second language; absent for a policy with one text.
    #[serde(skip_serializing_if = "Option::is_none")]
    second_text: Option<SecondText>,
    /// The pictures the text names.
    pictures: Vec<PolicyPicture>,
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
    let updated_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT logo_updated_at FROM workspaces WHERE id=$1")
            .bind(&workspace)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    let second = row.second_text.as_ref().map(|text| text.content.as_str());
    let texts = [row.content.as_str()].into_iter().chain(second);
    let pictures = pictures::load(&mut tx, &workspace, texts).await?.sent();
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
        workspace_name: row.workspace_name,
        revision: row.revision,
        due_on: row.due_on,
        workspace_logo,
        title: row.title,
        content: row.content,
        second_text: row.second_text,
        pictures,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLinkReceipt {
    acknowledged_at: DateTime<Utc>,
}

#[utoipa::path(post,path="/api/public/policy-acknowledgements/accept",operation_id="acceptPolicyByLink",
    request_body=LinkAcceptance,responses((status=200,description="Time of the recorded acknowledgement",body=PolicyLinkReceipt),
    (status=400,description="Invalid name or language",body=ApiError),(status=403,description="Origin refused",body=ApiError),
    (status=404,description="Link unavailable",body=ApiError),(status=429,description="Too many requests",body=ApiError)))]
pub async fn accept(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    throttle: Option<Extension<SignInThrottle>>,
    input: Result<Json<LinkAcceptance>, JsonRejection>,
) -> Result<Json<PolicyLinkReceipt>, AppError> {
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
    let read_language = second_text::acknowledged_language(
        row.second_text.as_ref(),
        input.read_language.as_deref(),
    )?;
    let at:DateTime<Utc>=sqlx::query_scalar("UPDATE policy_distribution_recipients SET
        acknowledged_at=clock_timestamp(),acknowledged_revision_digest=$3,acknowledgement_method='by_link',typed_name=$4,acknowledged_language=$5
        WHERE workspace_id=$1 AND id=$2 AND acknowledged_at IS NULL AND closed_state IS NULL RETURNING acknowledged_at")
        .bind(&workspace).bind(id).bind(&digest).bind(&name).bind(read_language)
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
    Ok(Json(PolicyLinkReceipt {
        acknowledged_at: at,
    }))
}
