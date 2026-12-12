use axum::{Extension, Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use crate::my_work::sources::governance::{
    EFFECTIVE_INTERNAL_AUDIT_DUE, EFFECTIVE_MANAGEMENT_REVIEW_DUE,
};
use crate::{
    ApiError, AppError, AppState,
    access::Member,
    config::DueSoonWindow,
    control_register::{
        CONTROL_OWNERS, OPERATOR_MEMBER, PAGE_SIZE, TODAY_UTC, current_control_definitions,
        date_overdue,
        evidence_requests::{self, PINNED_REQUEST_JOINS, REQUEST_AWAITING_SUBMISSION},
        evidence_schedule::freshness_join,
        member_admitted,
        policies::distribution,
        reviews::review_due_on,
    },
    errors, github_inventory,
    people::{PersonRef, person_json},
    remediation_tasks::{self, REMEDIATION_OWNERS},
    vendors,
};

/// The OpenAPI tag the published contract groups this route under.
const OPENAPI_TAG: &str = "control_register::needs_attention";

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum AttentionRecordKind {
    Control,
    Risk,
    Remediation,
    Exception,
    Policy,
    PolicyAcknowledgement,
    FollowUp,
    Vendor,
    EvidenceRequest,
    ManagementReview,
    InternalAudit,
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
    /// Program record ID: control, risk, remediation, exception, policy, follow-up, vendor or
    /// evidence request.
    id: String,
    label: String,
    /// Owner recorded on the record; null when the record has no owner.
    #[schema(required = true)]
    owner_member_id: Option<String>,
    /// Whether the owner is a current operator of this workspace.
    owner_active: bool,
    /// The owner by display name; null when the record has no owner.
    #[schema(required = true)]
    owner: Option<PersonRef>,
    /// UTC date or timestamp that makes the record need attention, when one applies.
    #[schema(required = true)]
    since: Option<String>,
    #[schema(required = true)]
    check_id: Option<String>,
    #[schema(required = true)]
    evidence_revision_digest: Option<String>,
    #[schema(required = true)]
    revision: Option<i32>,
    /// Source kind of a remediation task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_kind: Option<crate::remediation_tasks::SourceKind>,
    /// The check or finding a remediation task was opened from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_id: Option<String>,
    /// The vendor whose review finding a remediation task was opened from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vendor_id: Option<String>,
    /// The control an evidence request asks evidence for, or whose review opened a remediation
    /// task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control_id: Option<String>,
    /// The nonconformity a remediation task was opened for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonconformity_id: Option<String>,
    /// The data subject request a remediation task was opened for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dsr_id: Option<String>,
    /// True when the remediation task's connector is currently disconnected.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    connector_disconnected: bool,
    /// When the remediation task's connector was disconnected; present when `connector_disconnected` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    connector_disconnected_at: Option<DateTime<Utc>>,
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
    /// Approved exceptions past expiry whose check still fails and has no verified retest.
    expired_exceptions: AttentionGroup,
    /// Open remediation tasks whose due date is before today in UTC.
    overdue_remediations: AttentionGroup,
    /// Open connector remediation tasks whose connector is currently disconnected.
    disconnected_remediations: AttentionGroup,
    /// Controls and risks whose owner is not a current operator, open remediations without one, and
    /// evidence requests waiting on an assignee who may no longer be asked for evidence.
    missing_owners: AttentionGroup,
    /// Applicable controls whose current revision is linked to a scope entry and has no fresh evidence (stale or never provided); one row per control.
    scope_evidence_gaps: AttentionGroup,
    /// Latest policy revisions not yet reviewed.
    policy_reviews: AttentionGroup,
    /// Unresolved reviewer follow-ups.
    auditor_follow_ups: AttentionGroup,
    /// Vendors whose next review date is before today in UTC.
    vendor_reviews_overdue: AttentionGroup,
    /// Vendors whose next review falls within the due-soon window; empty when none is set.
    vendor_reviews_due_soon: AttentionGroup,
    /// Vendors whose latest certificate expires within the due-soon window; empty when none is set.
    vendor_certificates_expiring: AttentionGroup,
    /// Vendors whose latest certificate expired before today in UTC.
    vendor_certificates_expired: AttentionGroup,
    /// Overdue draft management reviews, or the workspace's overdue management review cadence when no draft exists.
    overdue_management_reviews: AttentionGroup,
    /// Overdue planned or in-progress internal audits, or the workspace's overdue internal audit cadence when no open audit exists.
    overdue_internal_audits: AttentionGroup,
    /// Open distribution rounds of in-force policies with at least one overdue recipient.
    overdue_policy_acknowledgements: AttentionGroup,
    /// Open distribution rounds of in-force policies whose periodic renewal date has arrived.
    policy_acknowledgement_renewals_due: AttentionGroup,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    groups: DbJson<AttentionGroups>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NeedsAttention {
    access: Member,
    as_of: DateTime<Utc>,
    groups: AttentionGroups,
}

/// SQL: remediation tasks of every source in the workspace (`$1`) that are still open: no later
/// complete passing run of the subject and no recorded closure. GitHub organization results count
/// only when read through the current installation (`org_rules_param`, `installation_param`). The
/// source's title is the task's human name; the due date is fixed when the task was recorded. A
/// vendor finding's task also names its vendor, and a control review's task its control with the
/// control's current revision.
pub(crate) fn open_remediations(org_rules_param: &str, installation_param: &str) -> String {
    format!(
        "SELECT task.id,task.owner_member_id,task.source_kind,COALESCE(task.failure_check_id,task.source_id) AS source_id,
           COALESCE(task.failure_check_id,CASE WHEN task.source_kind='review_disposition' THEN task.source_id END)
             AS failure_check_id,
           COALESCE(recorded.title,finding.title,vendor_finding.title,{control_title},nonconformity_rev.title,
             CASE WHEN dsr_source.dsr_id IS NOT NULL THEN dsr_source.requester_ref || ' · ' || dsr_source.system_name END,
             task.source_id) AS title,
           task.due_on,task.fixed_at,task.fixed_by,
           vendor_review.vendor_id::text AS vendor_id,
           (SELECT revision.name FROM vendor_revisions revision
            WHERE (revision.workspace_id,revision.vendor_id)=(vendor_review.workspace_id,vendor_review.vendor_id)
            ORDER BY revision.revision DESC LIMIT 1) AS vendor_name,
           control_review.control_id::text AS control_id,
           CASE WHEN control_review.control_id IS NOT NULL THEN
             (SELECT COALESCE(max(revision.revision),1) FROM program_control_revisions revision
              WHERE (revision.workspace_id,revision.control_id)=(control_review.workspace_id,control_review.control_id))
           END AS control_revision,
           nonconformity.id::text AS nonconformity_id,
           dsr_source.dsr_id::text AS dsr_id,
           connector_disconnected_at(
               task.workspace_id,
               CASE WHEN task.source_kind='connector_check'
                         AND NOT starts_with(task.source_id, '[\"github\", \"github.change-approval\", ')
                         AND record.provider IS NOT NULL
                         AND record.target_id NOT LIKE 'prowler:%' THEN record.provider
                    WHEN task.source_kind='github_scheduled_check'
                    THEN 'github' END
           ) AS connector_disconnected_at
    FROM remediation_tasks task
    LEFT JOIN checks recorded
      ON (recorded.workspace_id,recorded.id)=(task.workspace_id,COALESCE(task.failure_check_id,
          CASE WHEN task.source_kind='review_disposition' THEN task.source_id END))
    LEFT JOIN connector_check_records record
      ON (record.workspace_id,record.check_id)=(task.workspace_id,task.failure_check_id)
    LEFT JOIN external_findings finding
      ON task.source_kind='external_finding' AND (finding.workspace_id,finding.id)=(task.workspace_id,task.source_id)
    LEFT JOIN vendor_findings vendor_finding
      ON (vendor_finding.workspace_id,vendor_finding.remediation_task_id)=(task.workspace_id,task.id)
    LEFT JOIN vendor_reviews vendor_review
      ON (vendor_review.workspace_id,vendor_review.id)=(vendor_finding.workspace_id,vendor_finding.review_id)
    LEFT JOIN program_control_reviews control_review
      ON task.source_kind='control_review'
     AND (control_review.workspace_id,control_review.id::text)=(task.workspace_id,task.source_id)
    LEFT JOIN program_controls review_control
      ON (review_control.workspace_id,review_control.id)=(control_review.workspace_id,control_review.control_id)
    LEFT JOIN nonconformities nonconformity
      ON (nonconformity.workspace_id,nonconformity.remediation_task_id)=(task.workspace_id,task.id)
    LEFT JOIN LATERAL (
        SELECT title FROM nonconformity_revisions rev
        WHERE (rev.workspace_id,rev.nonconformity_id)=(nonconformity.workspace_id,nonconformity.id)
        ORDER BY rev.revision DESC LIMIT 1
    ) nonconformity_rev ON TRUE
    LEFT JOIN LATERAL (
        SELECT d.id AS dsr_id,d.requester_ref,entry.name AS system_name
        FROM dsr_affected_systems s
        JOIN data_subject_requests d
          ON (d.workspace_id,d.id)=(s.workspace_id,s.dsr_id)
        JOIN program_scope_current_entries entry
          ON (entry.workspace_id,entry.id)=(s.workspace_id,s.scope_entry_id)
        WHERE task.source_kind='data_subject_request'
          AND (s.workspace_id,s.remediation_task_id)=(task.workspace_id,task.id)
        LIMIT 1
    ) dsr_source ON TRUE
    WHERE task.workspace_id=$1 AND task.verified_at IS NULL
      AND (task.source_kind<>'control_review' OR review_control.retired_at IS NULL)
      AND (task.source_kind<>'connector_check' OR connector_check_fixed_by($1,task.failure_check_id) IS NULL)
      AND {current_org}",
        control_title = remediation_tasks::store::reviewed_control_title("control_review"),
        current_org = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            org_rules_param,
            installation_param,
        ),
    )
}

/// SQL: approved exceptions in the workspace (`$1`) that are past expiry while their check still
/// fails (no later complete passing run of a connector check) and that have no verified retest or
/// later approved exception of the same subject (a renewal may be proposed on a later run), with
/// the evidence title as their human name. GitHub organization results count only when read
/// through the current installation (`org_rules_param`, `installation_param`).
pub(crate) fn expired_exceptions(org_rules_param: &str, installation_param: &str) -> String {
    format!(
        "SELECT proposal.id,proposal.check_id,proposal.evidence_revision_digest,proposal.expires_at,
            proposal.owner_member_id,receipt.evidence->>'title' AS title
     FROM check_exception_proposals proposal
     JOIN check_exception_decisions decision
       ON (decision.workspace_id,decision.check_id,decision.exception_id)=(proposal.workspace_id,proposal.check_id,proposal.id)
     JOIN review_evidence_receipts receipt
       ON (receipt.workspace_id,receipt.check_id,receipt.evidence_revision_digest)=
          (proposal.workspace_id,proposal.check_id,proposal.evidence_revision_digest)
      AND receipt.tombstoned_at IS NULL
     JOIN checks recorded
       ON (recorded.workspace_id,recorded.id)=(proposal.workspace_id,proposal.check_id)
      AND recorded.tombstoned_at IS NULL
     WHERE proposal.workspace_id=$1 AND decision.decision='approved'
       AND proposal.expires_at <= statement_timestamp() AND recorded.status <> 'passed'
       AND connector_check_fixed_by($1,proposal.check_id) IS NULL
       AND {current_org}
       AND NOT EXISTS (
           SELECT 1 FROM check_exception_retests retest
           WHERE (retest.workspace_id,retest.check_id,retest.exception_id)=(proposal.workspace_id,proposal.check_id,proposal.id)
       )
       AND NOT EXISTS (
           SELECT 1 FROM check_exception_proposals later
           JOIN check_exception_decisions later_decision
             ON (later_decision.workspace_id,later_decision.check_id,later_decision.exception_id)=(later.workspace_id,later.check_id,later.id)
           WHERE later.workspace_id=proposal.workspace_id
             AND (later.check_id=proposal.check_id
                  OR check_exception_subject($1,later.check_id)=check_exception_subject($1,proposal.check_id))
             AND later.id>proposal.id AND later_decision.decision='approved'
       )",
        current_org = github_inventory::current_organization_check(
            "proposal.workspace_id",
            "proposal.check_id",
            org_rules_param,
            installation_param,
        ),
    )
}

fn group(source: &str, order: &str) -> String {
    let owner = person_json("$1", "(ranked.item->>'ownerMemberId')");
    format!(
        "(SELECT jsonb_build_object(
            'total',count(*),'partial',count(*)>$2,
            'rows',COALESCE(jsonb_agg(item || jsonb_build_object('owner',{owner}) ORDER BY {order})
                            FILTER (WHERE item_rank<=$2),'[]'::jsonb)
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
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Program-wide records that need operator attention across every scope entry, with unpaged totals and up to 30 rows per group", body = NeedsAttention),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Needs-attention readiness unavailable for this role", body = ApiError),
        (status = 500, description = "Needs-attention readiness could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<NeedsAttention>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    distribution::activate_due_material_revisions_in_tx(&mut tx, Some(&member.workspace_id), None)
        .await?;
    let vendor_group = |kind: &str| {
        group(
            &format!(
                "(SELECT {}, on_date, id FROM vendor_attention WHERE kind='{kind}') source",
                row(
                    "vendor",
                    &format!(
                        "'id',id::text,'label',name,'ownerMemberId',owner_member_id,'ownerActive',{OPERATOR_MEMBER},
                         'since',on_date"
                    )
                )
            ),
            "on_date, id",
        )
    };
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
            "(SELECT {}, next_review_on, id FROM current_controls WHERE {}) source",
            control_row("'since',next_review_on,'scopeEntries',scope_entries"),
            date_overdue("next_review_on"),
        ),
        "next_review_on, id",
    );
    let scope_evidence_gaps = group(
        &format!(
            "(SELECT {}, id FROM current_controls control
              {}
              WHERE applicable AND scope_entries <> '[]'::jsonb
                AND freshness.freshness IN ('stale','never_provided')) source",
            control_row("'scopeEntries',scope_entries"),
            freshness_join("$1", "control.id", "control.revision", "control.definition"),
        ),
        "id",
    );
    let expired = expired_exceptions("$4", "$5");
    let expired_exceptions = group(
        &format!(
            "(SELECT {}, expires_at, id, check_id FROM ({expired}) expired) source",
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
    let remediation_owner = member_admitted(REMEDIATION_OWNERS);
    let open_remediations = open_remediations("$4", "$5");
    // A fix recorded by the due date waits for verification and is not overdue.
    let overdue = format!(
        "{} AND NOT {}",
        date_overdue("due_on"),
        remediation_tasks::store::fixed_on_time("fixed_at", "due_on")
    );
    let overdue_remediations = group(
        &format!(
            "(SELECT {}, due_on, id FROM ({open_remediations}) remediations WHERE {overdue}) source",
            row(
                "remediation",
                &format!(
                    "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',{remediation_owner},
                     'since',due_on,'checkId',failure_check_id,'sourceKind',source_kind,'sourceId',source_id,
                     'vendorId',vendor_id,'controlId',control_id,'revision',control_revision,
                     'nonconformityId',nonconformity_id,'dsrId',dsr_id,
                     'connectorDisconnected',connector_disconnected_at IS NOT NULL,
                     'connectorDisconnectedAt',connector_disconnected_at"
                )
            ),
        ),
        "due_on, id",
    );
    let disconnected_remediations = group(
        &format!(
            "(SELECT {}, connector_disconnected_at, due_on, id FROM ({open_remediations}) remediations
              WHERE connector_disconnected_at IS NOT NULL) source",
            row(
                "remediation",
                &format!(
                    "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',{remediation_owner},
                     'since',connector_disconnected_at,'checkId',failure_check_id,'sourceKind',source_kind,
                     'sourceId',source_id,'vendorId',vendor_id,'controlId',control_id,'revision',control_revision,
                     'nonconformityId',nonconformity_id,'dsrId',dsr_id,
                     'connectorDisconnected',true,'connectorDisconnectedAt',connector_disconnected_at"
                )
            ),
        ),
        "connector_disconnected_at, due_on NULLS LAST, id",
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
                  WHERE risk.workspace_id=$1 AND risk.closed_at IS NULL
              ) risks WHERE NOT {OPERATOR_MEMBER}
              UNION ALL
              SELECT {}, 2, id FROM ({open_remediations}) remediations
              WHERE (owner_member_id IS NULL OR NOT {remediation_owner}) AND fixed_at IS NULL
              UNION ALL
              SELECT {}, 3, id FROM (
                  SELECT request.id,request.control_id,request.assignee_member_id,
                         CASE WHEN request.control_revision=1 THEN control.title
                              ELSE revision.definition->>'title' END AS control_title
                  FROM control_evidence_requests request
                  {PINNED_REQUEST_JOINS}
                  WHERE request.workspace_id=$1
                    AND control.retired_at IS NULL
                    AND {REQUEST_AWAITING_SUBMISSION}
                    AND NOT {assignable}
              ) requests) source",
            control_row("'scopeEntries',scope_entries"),
            row(
                "risk",
                "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',false,'revision',revision"
            ),
            row(
                "remediation",
                "'id',id::text,'label',title,'ownerMemberId',owner_member_id,'ownerActive',false,'checkId',failure_check_id,
                 'sourceKind',source_kind,'sourceId',source_id,'vendorId',vendor_id,'controlId',control_id,
                 'revision',control_revision,'nonconformityId',nonconformity_id,'dsrId',dsr_id,
                 'connectorDisconnected',connector_disconnected_at IS NOT NULL,
                 'connectorDisconnectedAt',connector_disconnected_at"
            ),
            row(
                "evidence_request",
                "'id',id::text,'label',control_title,'ownerMemberId',assignee_member_id,'ownerActive',false,
                 'controlId',control_id::text"
            ),
            assignable = evidence_requests::roles::active_in(
                evidence_requests::roles::ASSIGNEES,
                "request.workspace_id",
                "request.assignee_member_id"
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
    let overdue_management_reviews = group(
        &format!(
            "(SELECT {}, due_on, id FROM (
                  SELECT review.id::text AS id, latest.title AS title,
                         review.created_by_member_id AS owner_member_id,
                         latest.review_date AS due_on, latest.revision AS revision
                  FROM management_reviews review
                  JOIN LATERAL (
                      SELECT revision, title, review_date, status
                      FROM management_review_revisions rev
                      WHERE (rev.workspace_id, rev.review_id) = (review.workspace_id, review.id)
                      ORDER BY rev.revision DESC LIMIT 1
                  ) latest ON TRUE
                  WHERE review.workspace_id = $1 AND latest.status = 'draft' AND {review_overdue}
                  UNION ALL
                  SELECT 'cadence'::text AS id, 'Scheduled management review'::text AS title,
                         NULL::text AS owner_member_id,
                         effective.due_on AS due_on, NULL::int AS revision
                  FROM program_governance_cadences cadence
                  CROSS JOIN LATERAL (SELECT {EFFECTIVE_MANAGEMENT_REVIEW_DUE} AS due_on) effective
                  WHERE cadence.workspace_id = $1
                    AND effective.due_on IS NOT NULL
                    AND {cadence_overdue}
                    AND NOT EXISTS (
                        SELECT 1 FROM management_reviews review
                        JOIN LATERAL (
                            SELECT status FROM management_review_revisions rev
                            WHERE (rev.workspace_id, rev.review_id) = (review.workspace_id, review.id)
                            ORDER BY rev.revision DESC LIMIT 1
                        ) latest ON TRUE
                        WHERE review.workspace_id = $1 AND latest.status = 'draft'
                    )
              ) reviews) source",
            row(
                "management_review",
                &format!(
                    "'id',id,'label',title,'ownerMemberId',owner_member_id,'ownerActive',{OPERATOR_MEMBER},
                     'since',due_on,'revision',revision"
                )
            ),
            review_overdue = date_overdue("latest.review_date"),
            cadence_overdue = date_overdue("effective.due_on"),
        ),
        "due_on, id COLLATE \"C\"",
    );
    let overdue_internal_audits = group(
        &format!(
            "(SELECT {}, due_on, id FROM (
                  SELECT audit.id::text AS id, latest.title AS title,
                         COALESCE(latest.auditor_member_id, audit.created_by_member_id) AS owner_member_id,
                         latest.planned_date AS due_on, latest.revision AS revision
                  FROM internal_audits audit
                  JOIN LATERAL (
                      SELECT revision, title, planned_date, status, auditor_member_id
                      FROM internal_audit_revisions rev
                      WHERE (rev.workspace_id, rev.audit_id) = (audit.workspace_id, audit.id)
                      ORDER BY rev.revision DESC LIMIT 1
                  ) latest ON TRUE
                  WHERE audit.workspace_id = $1
                    AND latest.status IN ('planned', 'in_progress')
                    AND {audit_overdue}
                  UNION ALL
                  SELECT 'cadence'::text AS id, 'Scheduled internal audit'::text AS title,
                         NULL::text AS owner_member_id,
                         effective.due_on AS due_on, NULL::int AS revision
                  FROM program_governance_cadences cadence
                  CROSS JOIN LATERAL (SELECT {EFFECTIVE_INTERNAL_AUDIT_DUE} AS due_on) effective
                  WHERE cadence.workspace_id = $1
                    AND effective.due_on IS NOT NULL
                    AND {cadence_overdue}
                    AND NOT EXISTS (
                        SELECT 1 FROM internal_audits audit
                        JOIN LATERAL (
                            SELECT status FROM internal_audit_revisions rev
                            WHERE (rev.workspace_id, rev.audit_id) = (audit.workspace_id, audit.id)
                            ORDER BY rev.revision DESC LIMIT 1
                        ) latest ON TRUE
                        WHERE audit.workspace_id = $1 AND latest.status IN ('planned', 'in_progress')
                    )
              ) audits) source",
            row(
                "internal_audit",
                &format!(
                    "'id',id,'label',title,'ownerMemberId',owner_member_id,'ownerActive',{OPERATOR_MEMBER},
                     'since',due_on,'revision',revision"
                )
            ),
            audit_overdue = date_overdue("latest.planned_date"),
            cadence_overdue = date_overdue("effective.due_on"),
        ),
        "due_on, id COLLATE \"C\"",
    );
    let overdue_policy_acknowledgements = group(
        &format!(
            "(SELECT {}, due_on, policy_id, round_id FROM (
                  SELECT round.policy_id AS policy_id,
                         active.active_revision AS revision,
                         round.id AS round_id,
                         draft.title || ' (' || count(*)::text || ' overdue)' AS label,
                         policy.owner_member_id AS owner_member_id,
                         min(r.due_on) AS due_on
                  FROM policy_distribution_recipients r
                  JOIN policy_distribution_rounds round
                    ON (round.workspace_id, round.id) = (r.workspace_id, r.round_id)
                  JOIN policy_distribution_active_rounds active
                    ON (active.workspace_id, active.round_id) = (round.workspace_id, round.id)
                  JOIN program_policies policy
                    ON (policy.workspace_id, policy.id) = (round.workspace_id, round.policy_id)
                  JOIN program_policy_revisions draft
                    ON (draft.workspace_id, draft.policy_id, draft.revision)
                     = (active.workspace_id, active.policy_id, active.active_revision)
                  WHERE r.workspace_id = $1
                    AND r.acknowledged_at IS NULL
                    AND r.closed_state IS NULL
                    AND {recipient_overdue}
                  GROUP BY round.policy_id, active.active_revision, round.id, draft.title,
                           policy.owner_member_id
              ) overdue_acknowledgements) source",
            row(
                "policy_acknowledgement",
                &format!(
                    "'id',policy_id::text,'label',label,'ownerMemberId',owner_member_id,
                     'ownerActive',{OPERATOR_MEMBER},'since',due_on,'revision',revision"
                )
            ),
            recipient_overdue = date_overdue("r.due_on"),
        ),
        "due_on, policy_id, round_id",
    );
    let policy_acknowledgement_renewals_due = group(
        &format!(
            "(SELECT {}, renewal_on, policy_id, round_id FROM (
                  SELECT round.policy_id AS policy_id,
                         active.active_revision AS revision,
                         round.id AS round_id,
                         draft.title AS label,
                         policy.owner_member_id AS owner_member_id,
                         round.next_renewal_on AS renewal_on
                  FROM policy_distribution_rounds round
                  JOIN policy_distribution_active_rounds active
                    ON (active.workspace_id, active.round_id) = (round.workspace_id, round.id)
                  JOIN program_policies policy
                    ON (policy.workspace_id, policy.id) = (round.workspace_id, round.policy_id)
                  JOIN program_policy_revisions draft
                    ON (draft.workspace_id, draft.policy_id, draft.revision)
                     = (active.workspace_id, active.policy_id, active.active_revision)
                  WHERE round.workspace_id = $1
                    AND round.next_renewal_on IS NOT NULL
                    AND round.next_renewal_on <= {TODAY_UTC}
              ) renewals_due) source",
            row(
                "policy_acknowledgement",
                &format!(
                    "'id',policy_id::text,'label',label,'ownerMemberId',owner_member_id,
                     'ownerActive',{OPERATOR_MEMBER},'since',renewal_on,'revision',revision"
                )
            ),
        ),
        "renewal_on, policy_id, round_id",
    );
    let current_controls = current_control_definitions();
    let control_owner_may_own = CONTROL_OWNERS.member_sql("member");
    let organization_rules = github_inventory::organization_rule_ids();
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id)
        .map(|installation| installation.to_string());
    let snapshot = sqlx::query_as::<_, Snapshot>(&format!(
        "WITH current_controls AS MATERIALIZED (
             SELECT id,revision,definition,definition->>'title' AS title,definition->>'ownerMemberId' AS owner_member_id,
                    {review_due_on} AS next_review_on,
                    definition->>'applicability'='applicable' AS applicable,
                    EXISTS (
                        SELECT 1 FROM workspace_members member
                        WHERE member.workspace_id=$1 AND member.member_id=definition->>'ownerMemberId'
                          AND {control_owner_may_own}
                    ) AS owner_active,
                    COALESCE((
                        SELECT jsonb_agg(jsonb_build_object('id',scope.id::text,'name',scope.name) ORDER BY scope.id)
                        FROM control_scope_links link
                        JOIN program_scope_current_entries scope
                          ON (scope.workspace_id,scope.id)=(link.workspace_id,link.scope_entry_id)
                        WHERE (link.workspace_id,link.control_id,link.control_revision)=($1,snapshot.id,snapshot.revision)
                          AND program_scope_entry_active(scope.workspace_id,scope.id)
                    ),'[]'::jsonb) AS scope_entries
             FROM ({current_controls}) snapshot
         )
         , vendor_attention AS MATERIALIZED ({vendor_attention})
         SELECT statement_timestamp() AS as_of, jsonb_build_object(
             'overdueReviews',{overdue_reviews},
             'expiredExceptions',{expired_exceptions},
             'overdueRemediations',{overdue_remediations},
             'disconnectedRemediations',{disconnected_remediations},
             'missingOwners',{missing_owners},
             'scopeEvidenceGaps',{scope_evidence_gaps},
             'policyReviews',{policy_reviews},
             'auditorFollowUps',{auditor_follow_ups},
             'vendorReviewsOverdue',{vendor_reviews_overdue},
             'vendorReviewsDueSoon',{vendor_reviews_due_soon},
             'vendorCertificatesExpiring',{vendor_certificates_expiring},
             'vendorCertificatesExpired',{vendor_certificates_expired},
             'overdueManagementReviews',{overdue_management_reviews},
             'overdueInternalAudits',{overdue_internal_audits},
             'overduePolicyAcknowledgements',{overdue_policy_acknowledgements},
             'policyAcknowledgementRenewalsDue',{policy_acknowledgement_renewals_due}
         ) AS groups",
        vendor_attention = vendors::attention::items("$3"),
        review_due_on = review_due_on("$1", "snapshot.id", "snapshot.definition"),
        vendor_reviews_overdue = vendor_group("review_overdue"),
        vendor_reviews_due_soon = vendor_group("review_due_soon"),
        vendor_certificates_expiring = vendor_group("certificate_expiring"),
        vendor_certificates_expired = vendor_group("certificate_expired"),
    ))
    .bind(&member.workspace_id)
    .bind(PAGE_SIZE as i64)
    .bind(window.map(|Extension(window)| i32::from(window.days())))
    .bind(&organization_rules)
    .bind(github_installation)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(NeedsAttention {
        access: member,
        as_of: snapshot.as_of,
        groups: snapshot.groups.0,
    }))
}
