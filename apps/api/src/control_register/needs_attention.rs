use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use super::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE, operator};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum AttentionRecordKind {
    Control,
    Risk,
    Remediation,
    Exception,
    Policy,
    FollowUp,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AttentionScopeEntry {
    id: String,
    name: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AttentionRow {
    record_kind: AttentionRecordKind,
    /// Program record ID: control, risk, remediation, exception, policy or follow-up.
    id: String,
    label: String,
    /// Owner recorded on the record; null when the record has no owner.
    #[schema(required = true)]
    owner_member_id: Option<String>,
    /// Whether the owner is a current operator of this workspace.
    owner_active: bool,
    /// UTC date or timestamp that makes the record need attention, when one applies.
    #[schema(required = true)]
    since: Option<String>,
    #[schema(required = true)]
    check_id: Option<String>,
    #[schema(required = true)]
    evidence_revision_digest: Option<String>,
    #[schema(required = true)]
    revision: Option<i32>,
    scope_entries: Vec<AttentionScopeEntry>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AttentionGroup {
    /// Every matching record in the workspace at asOf.
    total: i64,
    /// At most 30 rows, oldest first.
    rows: Vec<AttentionRow>,
    /// True when total exceeds the rows returned.
    partial: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AttentionGroups {
    /// Controls whose next review date is before today in UTC.
    overdue_reviews: AttentionGroup,
    /// Approved exceptions past expiry whose check has not passed and has no verified retest.
    expired_exceptions: AttentionGroup,
    /// Controls and risks whose owner is not a current operator, and open remediations without one.
    missing_owners: AttentionGroup,
    /// Applicable controls linked to any scope entry without evidence on their current revision.
    scope_evidence_gaps: AttentionGroup,
    /// Latest policy revisions not yet reviewed.
    policy_reviews: AttentionGroup,
    /// Unresolved reviewer follow-ups.
    auditor_follow_ups: AttentionGroup,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    groups: DbJson<AttentionGroups>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NeedsAttention {
    access: Member,
    as_of: DateTime<Utc>,
    groups: AttentionGroups,
}

const OPERATOR_MEMBER: &str = "EXISTS (
    SELECT 1 FROM workspace_members member
    WHERE member.workspace_id=$1 AND member.member_id=owner_member_id AND member.role='operator'
)";

fn group(source: &str, order: &str) -> String {
    format!(
        "(SELECT jsonb_build_object(
            'total',count(*),'partial',count(*)>$2,
            'rows',COALESCE(jsonb_agg(item ORDER BY {order}) FILTER (WHERE item_rank<=$2),'[]'::jsonb)
         ) FROM (SELECT *,row_number() OVER (ORDER BY {order}) AS item_rank FROM {source}) ranked)"
    )
}

fn row(kind: &str, fields: &str) -> String {
    format!(
        "jsonb_build_object('recordKind','{kind}','checkId',NULL,'evidenceRevisionDigest',NULL,
            'revision',NULL,'since',NULL,'scopeEntries','[]'::jsonb) || jsonb_build_object({fields}) AS item"
    )
}

#[utoipa::path(
    get, path = "/api/workspace/readiness/needs-attention", operation_id = "listNeedsAttention",
    responses(
        (status = 200, description = "Program-wide records that need operator attention across every scope entry, with unpaged totals and up to 30 rows per group", body = NeedsAttention),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Needs-attention readiness unavailable for this role", body = ApiError),
        (status = 500, description = "Needs-attention readiness could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<NeedsAttention>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let control_row = |fields: &str| {
        row(
            "control",
            &format!(
                "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',owner_active,
                 'revision',revision,{fields}"
            ),
        )
    };
    let overdue_reviews = group(
        &format!(
            "(SELECT {}, next_review_on, id FROM current_controls, today WHERE next_review_on < today.day) source",
            control_row("'since',next_review_on,'scopeEntries',scope_entries")
        ),
        "next_review_on, id",
    );
    let scope_evidence_gaps = group(
        &format!(
            "(SELECT {}, scope_entry_id, id FROM current_controls control
              JOIN LATERAL (
                  SELECT scope.id AS scope_entry_id,scope.name AS scope_name
                  FROM control_scope_links link
                  JOIN program_scope_entries scope ON (scope.workspace_id,scope.id)=(link.workspace_id,link.scope_entry_id)
                  WHERE (link.workspace_id,link.control_id,link.control_revision)=($1,control.id,control.revision)
              ) linked ON TRUE
              WHERE applicable AND NOT EXISTS (
                  SELECT 1 FROM control_manual_evidence manual
                  WHERE (manual.workspace_id,manual.control_id,manual.control_revision)=($1,control.id,control.revision)
              ) AND NOT EXISTS (
                  SELECT 1 FROM control_evidence_links evidence
                  WHERE (evidence.workspace_id,evidence.control_id,evidence.control_revision)=($1,control.id,control.revision)
              )) source",
            control_row(
                "'scopeEntries',jsonb_build_array(jsonb_build_object('id',scope_entry_id::text,'name',scope_name))"
            )
        ),
        "scope_entry_id, id DESC",
    );
    let expired_exceptions = group(
        &format!(
            "(SELECT {}, expires_at, id, check_id FROM (
                SELECT proposal.id,proposal.check_id,proposal.evidence_revision_digest,proposal.expires_at,
                       proposal.owner_member_id,receipt.evidence->>'title' AS title
                FROM check_exception_proposals proposal
                JOIN check_exception_decisions decision
                  ON (decision.workspace_id,decision.check_id,decision.exception_id)=(proposal.workspace_id,proposal.check_id,proposal.id)
                JOIN review_evidence_receipts receipt
                  ON (receipt.workspace_id,receipt.check_id,receipt.evidence_revision_digest)=
                     (proposal.workspace_id,proposal.check_id,proposal.evidence_revision_digest)
                JOIN checks recorded ON (recorded.workspace_id,recorded.id)=(proposal.workspace_id,proposal.check_id)
                WHERE proposal.workspace_id=$1 AND decision.decision='approved'
                  AND proposal.expires_at <= statement_timestamp() AND recorded.status <> 'passed'
                  AND NOT EXISTS (
                      SELECT 1 FROM check_exception_retests retest
                      WHERE (retest.workspace_id,retest.check_id,retest.exception_id)=(proposal.workspace_id,proposal.check_id,proposal.id)
                  )
             ) expired) source",
            row(
                "exception",
                &format!(
                    "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',{OPERATOR_MEMBER},
                     'since',expires_at,'checkId',check_id,'evidenceRevisionDigest',evidence_revision_digest"
                )
            )
        ),
        "expires_at, id, check_id COLLATE \"C\"",
    );
    let missing_owners = group(
        &format!(
            "(SELECT {}, 0 AS kind_order, id FROM current_controls WHERE NOT owner_active
              UNION ALL
              SELECT {}, 1, id FROM (
                  SELECT risk.id,COALESCE(latest.revision,1) AS revision,
                         COALESCE(latest.title,risk.title) AS title,
                         COALESCE(latest.owner_member_id,risk.owner_member_id) AS owner_member_id
                  FROM program_risks risk
                  LEFT JOIN LATERAL (
                      SELECT revision,title,owner_member_id FROM program_risk_revisions revision
                      WHERE (revision.workspace_id,revision.risk_id)=(risk.workspace_id,risk.id)
                      ORDER BY revision DESC LIMIT 1
                  ) latest ON TRUE
                  WHERE risk.workspace_id=$1
              ) risks WHERE NOT {OPERATOR_MEMBER}
              UNION ALL
              SELECT {}, 2, id FROM (
                  SELECT remediation.id,remediation.owner_member_id,remediation.failure_check_id,
                         COALESCE(recorded.title,remediation.failure_check_id) AS title
                  FROM github_remediations remediation
                  LEFT JOIN checks recorded
                    ON (recorded.workspace_id,recorded.id)=(remediation.workspace_id,remediation.failure_check_id)
                  WHERE remediation.workspace_id=$1 AND remediation.verified_at IS NULL
              ) remediations WHERE owner_member_id IS NULL OR NOT {OPERATOR_MEMBER}) source",
            control_row("'scopeEntries',scope_entries"),
            row(
                "risk",
                "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',false,'revision',revision"
            ),
            row(
                "remediation",
                "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',false,'checkId',failure_check_id"
            ),
        ),
        "kind_order, id",
    );
    let policy_reviews = group(
        &format!(
            "(SELECT {}, created_at, policy_id FROM (
                SELECT DISTINCT ON (revision.policy_id) revision.policy_id,revision.revision,revision.title,
                       revision.created_at,revision.created_by_member_id AS owner_member_id
                FROM program_policy_revisions revision WHERE revision.workspace_id=$1
                ORDER BY revision.policy_id,revision.revision DESC
             ) latest WHERE NOT EXISTS (
                SELECT 1 FROM program_policy_reviews review
                WHERE (review.workspace_id,review.policy_id,review.revision)=($1,latest.policy_id,latest.revision)
             )) source",
            row(
                "policy",
                &format!(
                    "'id',policy_id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',{OPERATOR_MEMBER},
                     'since',created_at,'revision',revision"
                )
            )
        ),
        "created_at, policy_id",
    );
    let auditor_follow_ups = group(
        &format!(
            "(SELECT {}, requested_at, id, check_id FROM review_follow_ups
              WHERE workspace_id=$1 AND resolved_at IS NULL) source",
            row(
                "follow_up",
                "'id',id::text,'label',prompt,'ownerMemberId',NULL,'ownerActive',false,'since',requested_at,
                 'checkId',check_id,'evidenceRevisionDigest',evidence_revision_digest"
            )
        ),
        "requested_at, id, check_id COLLATE \"C\"",
    );
    let snapshot = sqlx::query_as::<_, Snapshot>(&format!(
        "WITH today AS (
             SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS day
         ), current_controls AS MATERIALIZED (
             SELECT id,revision,definition->>'title' AS title,definition->>'ownerMemberId' AS owner_member_id,
                    (definition->>'nextReviewOn')::date AS next_review_on,
                    definition->>'applicability'='applicable' AS applicable,
                    EXISTS (
                        SELECT 1 FROM workspace_members member
                        WHERE member.workspace_id=$1 AND member.member_id=definition->>'ownerMemberId'
                          AND member.role='operator'
                    ) AS owner_active,
                    COALESCE((
                        SELECT jsonb_agg(jsonb_build_object('id',scope.id::text,'name',scope.name) ORDER BY scope.id)
                        FROM control_scope_links link
                        JOIN program_scope_entries scope
                          ON (scope.workspace_id,scope.id)=(link.workspace_id,link.scope_entry_id)
                        WHERE (link.workspace_id,link.control_id,link.control_revision)=($1,snapshot.id,snapshot.revision)
                    ),'[]'::jsonb) AS scope_entries
             FROM (
                 SELECT c.id,COALESCE(latest.revision,1) AS revision,
                        COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition
                 FROM program_controls c
                 {LATEST_CONTROL_REVISION}
                 WHERE c.workspace_id=$1
             ) snapshot
         )
         SELECT statement_timestamp() AS as_of, jsonb_build_object(
             'overdueReviews',{overdue_reviews},
             'expiredExceptions',{expired_exceptions},
             'missingOwners',{missing_owners},
             'scopeEvidenceGaps',{scope_evidence_gaps},
             'policyReviews',{policy_reviews},
             'auditorFollowUps',{auditor_follow_ups}
         ) AS groups"
    ))
    .bind(&member.workspace_id)
    .bind(PAGE_SIZE as i64)
    .fetch_one(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(NeedsAttention {
        access: member,
        as_of: snapshot.as_of,
        groups: snapshot.groups.0,
    }))
}
