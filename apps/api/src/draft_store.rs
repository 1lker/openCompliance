use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use crate::{
    access::{Member, Role},
    ollama::Completion,
};

pub(crate) const PAGE_SIZE: i64 = 20;
pub(crate) const MAX_EDITS: i32 = 20;

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SourceObservation {
    pub(crate) id: String,
    pub(crate) label: String,
    pub(crate) detail: String,
    recorded_at: DateTime<Utc>,
    source: String,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_draft_action", rename_all = "snake_case")]
pub(crate) enum DecisionKind {
    Edit,
    Accept,
    Reject,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum DraftStatus {
    Pending,
    Accepted,
    Rejected,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DraftDecision {
    version: i32,
    action: DecisionKind,
    text: String,
    actor_member_id: String,
    recorded_at: DateTime<Utc>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Draft {
    pub(crate) id: String,
    evidence_revision_digest: String,
    #[sqlx(json)]
    observation: SourceObservation,
    model: String,
    prompt_template: String,
    prompt_digest: String,
    requested_by: String,
    requested_at: DateTime<Utc>,
    generated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generated_text: Option<String>,
    #[sqlx(json)]
    status: DraftStatus,
    text: String,
    version: i32,
    #[sqlx(json(nullable))]
    #[serde(skip_serializing_if = "Option::is_none")]
    decisions: Option<Vec<DraftDecision>>,
}

pub(crate) async fn read(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    id: Option<i64>,
    before: Option<i64>,
) -> Result<Vec<Draft>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id::text AS id, d.evidence_revision_digest, d.observation, d.model,
                d.prompt_template, d.prompt_digest, d.requested_by, d.requested_at, d.generated_at,
                CASE WHEN $3 THEN d.generated_text END AS generated_text,
                to_jsonb(CASE latest.action WHEN 'accept' THEN 'accepted' WHEN 'reject' THEN 'rejected'
                            ELSE 'pending' END) AS status,
                COALESCE(latest.text, d.generated_text) AS text,
                COALESCE(latest.version, 0) AS version,
                CASE WHEN $3 THEN COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'version', e.version, 'action', e.action, 'text', e.text,
                        'actorMemberId', e.actor_member_id, 'recordedAt', e.recorded_at
                    ) ORDER BY e.version)
                    FROM check_draft_decisions e
                    WHERE (e.workspace_id, e.check_id, e.draft_id) = (d.workspace_id, d.check_id, d.id)
                ), '[]'::jsonb) END AS decisions
         FROM check_drafts d
         LEFT JOIN LATERAL (
             SELECT version, action, text FROM check_draft_decisions e
             WHERE (e.workspace_id, e.check_id, e.draft_id) = (d.workspace_id, d.check_id, d.id)
             ORDER BY version DESC LIMIT 1
         ) latest ON TRUE
         WHERE d.workspace_id = $1 AND d.check_id = $2 AND d.generated_at IS NOT NULL
           AND ($3 OR latest.action = 'accept')
           AND ($4::bigint IS NULL OR d.id = $4)
           AND ($5::bigint IS NULL OR d.id < $5)
         ORDER BY d.id DESC LIMIT $6",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(member.role == Role::Operator)
    .bind(id)
    .bind(before)
    .bind(PAGE_SIZE + 1)
    .fetch_all(connection)
    .await
}

#[derive(FromRow)]
pub(crate) struct GenerationRequest {
    pub(crate) id: i64,
    pub(crate) observation_id: String,
    pub(crate) evidence_revision_digest: String,
    pub(crate) generated: bool,
}

pub(crate) async fn requested(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    request: &str,
) -> Result<Option<GenerationRequest>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, observation->>'id' AS observation_id, evidence_revision_digest,
                generated_at IS NOT NULL AS generated
         FROM check_drafts
         WHERE workspace_id = $1 AND check_id = $2 AND requested_by = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(&member.member_id)
    .bind(request)
    .fetch_optional(connection)
    .await
}

pub(crate) struct NewDraft<'a> {
    pub(crate) request_id: &'a str,
    pub(crate) digest: &'a str,
    pub(crate) observation: &'a SourceObservation,
    pub(crate) model: &'a str,
    pub(crate) prompt_template: &'a str,
    pub(crate) prompt_digest: &'a str,
}

#[derive(FromRow)]
pub(crate) struct Lease {
    pub(crate) id: i64,
    token: String,
}

pub(crate) async fn claim(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    draft: NewDraft<'_>,
) -> Result<Option<Lease>, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO check_drafts
             (workspace_id,check_id,request_id,requested_by,evidence_revision_digest,observation,
              model,prompt_template,prompt_digest,lease_token,lease_until)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,gen_random_uuid()::text,statement_timestamp()+interval '60 seconds')
         ON CONFLICT (workspace_id,check_id,requested_by,request_id) DO UPDATE
         SET lease_token=excluded.lease_token, lease_until=excluded.lease_until, model=excluded.model,
             prompt_template=excluded.prompt_template, prompt_digest=excluded.prompt_digest
         WHERE check_drafts.generated_at IS NULL AND check_drafts.lease_until <= statement_timestamp()
           AND (check_drafts.evidence_revision_digest,check_drafts.observation) =
               (excluded.evidence_revision_digest,excluded.observation)
         RETURNING id, lease_token AS token",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(draft.request_id)
    .bind(&member.member_id)
    .bind(draft.digest)
    .bind(Json(draft.observation))
    .bind(draft.model)
    .bind(draft.prompt_template)
    .bind(draft.prompt_digest)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn release(
    pool: &sqlx::PgPool,
    workspace: &str,
    check: &str,
    lease: &Lease,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE check_drafts SET lease_until=statement_timestamp()
         WHERE workspace_id=$1 AND check_id=$2 AND id=$3 AND lease_token=$4",
    )
    .bind(workspace)
    .bind(check)
    .bind(lease.id)
    .bind(&lease.token)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn complete(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    lease: &Lease,
    completion: Completion,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE check_drafts SET generated_text=$6, model=$7, generated_at=statement_timestamp(),
                 lease_token=NULL, lease_until=NULL
         WHERE workspace_id=$1 AND check_id=$2 AND id=$3 AND requested_by=$4
           AND lease_token=$5 AND lease_until > statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(lease.id)
    .bind(&member.member_id)
    .bind(&lease.token)
    .bind(completion.text)
    .bind(completion.model)
    .execute(connection)
    .await
    .map(|result| result.rows_affected() == 1)
}

#[derive(FromRow)]
pub(crate) struct DecisionTarget {
    pub(crate) evidence_revision_digest: String,
    pub(crate) version: i32,
    pub(crate) action: Option<DecisionKind>,
    pub(crate) text: String,
}

pub(crate) async fn decision_target(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    id: i64,
) -> Result<Option<DecisionTarget>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.evidence_revision_digest, COALESCE(e.version,0) AS version, e.action,
                COALESCE(e.text,d.generated_text) AS text
         FROM check_drafts d
         LEFT JOIN LATERAL (
            SELECT version,action,text FROM check_draft_decisions
            WHERE workspace_id=d.workspace_id AND check_id=d.check_id AND draft_id=d.id
            ORDER BY version DESC LIMIT 1
         ) e ON TRUE
         WHERE d.workspace_id=$1 AND d.check_id=$2 AND d.id=$3 AND d.generated_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(id)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn prior_decision(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    id: i64,
    request: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT request_digest FROM check_draft_decisions
         WHERE workspace_id=$1 AND check_id=$2 AND draft_id=$3 AND actor_member_id=$4 AND request_id=$5",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(id)
    .bind(&member.member_id)
    .bind(request)
    .fetch_optional(connection)
    .await
}

pub(crate) struct NewDecision<'a> {
    pub(crate) request: &'a str,
    pub(crate) fingerprint: &'a [u8],
    pub(crate) version: i32,
    pub(crate) action: DecisionKind,
    pub(crate) text: &'a str,
}

pub(crate) async fn append_decision(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
    id: i64,
    decision: NewDecision<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO check_draft_decisions
             (workspace_id,check_id,draft_id,version,action,text,actor_member_id,request_id,request_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(&member.workspace_id)
    .bind(check)
    .bind(id)
    .bind(decision.version)
    .bind(decision.action)
    .bind(decision.text)
    .bind(&member.member_id)
    .bind(decision.request)
    .bind(decision.fingerprint)
    .execute(connection)
    .await?;
    Ok(())
}
