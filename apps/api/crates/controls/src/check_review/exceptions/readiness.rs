use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    EXCEPTION_STATE, ExceptionDecisionKind, ExceptionState,
    undecidable::{settled_state_sql, undecidable_ids},
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member, Role},
    errors::{database_unavailable, invalid},
    people::{PersonRef, person_json},
    validation::positive_id,
};

use open_compliance_core::limits::PAGE_SIZE;

#[derive(Clone, Copy, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ExceptionReadinessScope {
    #[default]
    Open,
    Closed,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExceptionReadinessQuery {
    #[serde(default)]
    scope: ExceptionReadinessScope,
    after_expires_at: Option<String>,
    after_exception_id: Option<String>,
    after_check_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExceptionReadinessCursor {
    expires_at: DateTime<Utc>,
    exception_id: String,
    check_id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum PinnedExceptionCheckResult {
    Failed,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExceptionReadinessRow {
    exception_id: String,
    check_id: String,
    check_title: String,
    evidence_revision_digest: String,
    pinned_check_result: PinnedExceptionCheckResult,
    owner_member_id: String,
    /// The owner by display name. Whether they are still a member of the workspace is
    /// `owner.active`; `ownerActive` is whether they are still an operator.
    owner: PersonRef,
    owner_active: bool,
    expires_at: DateTime<Utc>,
    state: ExceptionState,
    #[schema(required = true)]
    recorded_decision: Option<ExceptionDecisionKind>,
    /// The role the decider held when deciding: `operator` for an internal approver, `reviewer`
    /// for a decision an external reviewer recorded before exceptions were approved internally.
    /// Null until decided.
    #[schema(required = true)]
    decided_as: Option<Role>,
    /// The proposer or an owner approved it without an independent approver.
    single_operator: bool,
    has_verified_retest: bool,
    /// For an approved exception before its expiry: when its test first passed again. It covers no
    /// failure after that, so it is listed among the closed ones.
    #[schema(required = true)]
    passed_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct ExceptionReadinessCounts {
    /// Waiting for a decision an approver can still make.
    pending: i64,
    /// Approved, before its date, and its test has not passed since.
    approved: i64,
    /// Approved, before its date, and its test has passed since.
    passed: i64,
    rejected: i64,
    /// Approved, and past its date.
    expired: i64,
    /// Proposed, never decided, and past its date.
    lapsed: i64,
    /// Proposed, never decided, and withdrawn by its proposer.
    withdrawn: i64,
    /// Proposed, never decided, and past deciding: the run's evidence changed after the proposal.
    undecidable: i64,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    counts: DbJson<ExceptionReadinessCounts>,
    exceptions: DbJson<Vec<ExceptionReadinessRow>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExceptionReadinessPage {
    access: Member,
    scope: ExceptionReadinessScope,
    as_of: DateTime<Utc>,
    /// Operational state totals across both scopes and all pages at asOf.
    counts: ExceptionReadinessCounts,
    exceptions: Vec<ExceptionReadinessRow>,
    #[schema(required = true)]
    next_after: Option<ExceptionReadinessCursor>,
}

#[utoipa::path(
    get, path = "/api/workspace/readiness/exceptions", operation_id = "listExceptionReadiness",
    params(
        ("scope" = Option<ExceptionReadinessScope>, Query, description = "Open (default) for pending and approved, closed for expired, lapsed, rejected, withdrawn and undecidable, and for approved ones whose test has passed since"),
        ("afterExpiresAt" = Option<String>, Query, description = "UTC expiry from nextAfter"),
        ("afterExceptionId" = Option<String>, Query, description = "Exception ID from nextAfter"),
        ("afterCheckId" = Option<String>, Query, description = "Check ID from nextAfter")
    ),
    responses(
        (status = 200, description = "Up to 30 exceptions ordered by ascending UTC expiry, exception ID, and check ID, with unpaged operational state counts", body = ExceptionReadinessPage),
        (status = 400, description = "Invalid scope or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Exception readiness unavailable for this role", body = ApiError),
        (status = 500, description = "Exception readiness could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ExceptionReadinessQuery>, QueryRejection>,
) -> Result<Json<ExceptionReadinessPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let cursor = match (
        query.after_expires_at.as_deref(),
        query.after_exception_id.as_deref(),
        query.after_check_id.as_deref(),
    ) {
        (None, None, None) => None,
        (Some(expires), Some(id), Some(check_id)) => {
            let expires = DateTime::parse_from_rfc3339(expires).map_err(|_| invalid())?;
            if expires.offset().local_minus_utc() != 0
                || !expires.timestamp_subsec_nanos().is_multiple_of(1_000)
                || !(1..=256).contains(&check_id.len())
                || matches!(check_id, "." | "..")
                || !check_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            {
                return Err(invalid());
            }
            Some((expires.to_utc(), positive_id(id)?, check_id))
        }
        _ => return Err(invalid()),
    };
    let scope = match query.scope {
        ExceptionReadinessScope::Open => "state IN ('pending','approved') AND passed_at IS NULL",
        ExceptionReadinessScope::Closed => {
            "(state IN ('rejected','expired','lapsed','withdrawn','undecidable') OR passed_at IS NOT NULL)"
        }
    };
    let undecidable = undecidable_ids(&state, &mut tx, &member.workspace_id, None).await?;
    let state_sql = settled_state_sql("$6");
    let snapshot = sqlx::query_as::<_, Snapshot>(sqlx::AssertSqlSafe(format!(
        "WITH classified AS MATERIALIZED (
             SELECT p.workspace_id,p.check_id,p.id,p.evidence_revision_digest,p.owner_member_id,p.expires_at,
                    d.decision,d.decided_as,d.single_operator,{state_sql} AS state,
                    (SELECT proof.checked_at FROM checks proof
                     WHERE (proof.workspace_id,proof.id)=(p.workspace_id,
                         CASE WHEN ({EXCEPTION_STATE})='approved'
                              THEN connector_check_fixed_by(p.workspace_id,p.check_id) END)) AS passed_at
             FROM check_exception_proposals p
             LEFT JOIN check_exception_decisions d
               ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
             WHERE p.workspace_id=$1
               AND EXISTS (
                   SELECT 1 FROM review_evidence_receipts receipt
                   WHERE (receipt.workspace_id,receipt.check_id,receipt.evidence_revision_digest)=
                         (p.workspace_id,p.check_id,p.evidence_revision_digest)
                     AND receipt.tombstoned_at IS NULL
               )
         ), page AS (
             SELECT * FROM classified WHERE {scope}
               AND ($2::timestamptz IS NULL OR (expires_at,id,check_id COLLATE \"C\") > ($2,$3::bigint,$4::text))
             ORDER BY expires_at,id,check_id COLLATE \"C\" LIMIT $5
         )
         SELECT statement_timestamp() AS as_of,
                (SELECT jsonb_build_object(
                    'pending',count(*) FILTER (WHERE state='pending'),
                    'approved',count(*) FILTER (WHERE state='approved' AND passed_at IS NULL),
                    'passed',count(*) FILTER (WHERE passed_at IS NOT NULL),
                    'rejected',count(*) FILTER (WHERE state='rejected'),
                    'expired',count(*) FILTER (WHERE state='expired'),
                    'lapsed',count(*) FILTER (WHERE state='lapsed'),
                    'withdrawn',count(*) FILTER (WHERE state='withdrawn'),
                    'undecidable',count(*) FILTER (WHERE state='undecidable')
                ) FROM classified) AS counts,
                COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'exceptionId',page.id::text,'checkId',page.check_id,
                    'checkTitle',receipt.evidence->'title','pinnedCheckResult',receipt.evidence->'status',
                    'evidenceRevisionDigest',page.evidence_revision_digest,'expiresAt',page.expires_at,
                    'state',page.state,'recordedDecision',page.decision,'decidedAs',page.decided_as,
                    'singleOperator',COALESCE(page.single_operator,false),'ownerMemberId',page.owner_member_id,
                    'owner',{owner},
                    'ownerActive',EXISTS (
                        SELECT 1 FROM workspace_members owner WHERE owner.workspace_id=page.workspace_id
                        AND owner.member_id=page.owner_member_id AND owner.role='operator'
                    ),
                    'passedAt',page.passed_at,
                    'hasVerifiedRetest',EXISTS (
                        SELECT 1 FROM check_exception_retests retest
                        WHERE (retest.workspace_id,retest.check_id,retest.exception_id)=(page.workspace_id,page.check_id,page.id)
                    )
                ) ORDER BY page.expires_at,page.id,page.check_id COLLATE \"C\")
                FROM page
                JOIN review_evidence_receipts receipt
                  ON (receipt.workspace_id,receipt.check_id,receipt.evidence_revision_digest)=
                     (page.workspace_id,page.check_id,page.evidence_revision_digest)
                 AND receipt.tombstoned_at IS NULL), '[]'::jsonb) AS exceptions",
        owner = person_json("page.workspace_id", "page.owner_member_id"),
    )))
    .bind(&member.workspace_id)
    .bind(cursor.map(|(expires, _, _)| expires))
    .bind(cursor.map(|(_, id, _)| id))
    .bind(cursor.map(|(_, _, check)| check))
    .bind((PAGE_SIZE + 1) as i64)
    .bind(&undecidable)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    let DbJson(mut exceptions) = snapshot.exceptions;
    let next_after = if exceptions.len() > PAGE_SIZE {
        exceptions.truncate(PAGE_SIZE);
        exceptions.last().map(|row| ExceptionReadinessCursor {
            expires_at: row.expires_at,
            exception_id: row.exception_id.clone(),
            check_id: row.check_id.clone(),
        })
    } else {
        None
    };
    Ok(Json(ExceptionReadinessPage {
        access: member,
        scope: query.scope,
        as_of: snapshot.as_of,
        counts: snapshot.counts.0,
        exceptions,
        next_after,
    }))
}
