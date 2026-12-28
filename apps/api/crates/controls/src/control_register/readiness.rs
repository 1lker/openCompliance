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
    LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE, document_pin_evidence_on,
    evidence_items::records::control_records_sql,
    evidence_items::required_item_lacking_sql,
    evidence_links::counted_link_join,
    evidence_on,
    evidence_schedule::{
        Freshness, freshness_join, own_tests_not_passing,
        periods::{PersonRef, person},
    },
    manual_evidence_on,
    program_scope::ScopeKind,
    restore_drill_evidence_on,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    custom_rules::check_not_reported,
    errors::{self, invalid, not_found},
    validation::positive_id,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadinessQuery {
    scope_entry_id: String,
    before: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct ReadinessScopeEntry {
    id: String,
    kind: ScopeKind,
    name: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum RecordedEvidenceStatus {
    /// Fresh evidence: the control's freshness is current or due soon.
    Current,
    /// Evidence on the current revision, none of it fresh: not counted as evidenced.
    Stale,
    EarlierOnly,
    None,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ScopeEvidenceControl {
    id: String,
    title: String,
    revision: i32,
    owner_member_id: String,
    owner_active: bool,
    /// The owner by display name.
    owner: PersonRef,
    evidence_status: RecordedEvidenceStatus,
    has_current_manual_evidence: bool,
    /// A check pinned to this exact control revision passed, failed or lacked evidence; a check that was not applicable is not evidence.
    has_current_check_evidence: bool,
    /// Recorded outcomes of check receipts pinned to this exact control revision.
    current_check_outcomes: ScopeCheckOutcomes,
    /// How recent the evidence on the current revision is under the control's schedule.
    freshness: Freshness,
    /// Fresh (current or due soon), no required evidence item missing or stale, and no check fails,
    /// lacks evidence or passed for a custom rule that is not reported: neither one pinned to the
    /// current revision nor one of the control's own connector tests today.
    evidenced: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ScopeCheckOutcomes {
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
    /// Pinned checks that were not applicable: listed, but never evidence and never a failure.
    not_applicable: i64,
    /// Pinned checks that passed, but whose custom rule is not reported within its cadence: not
    /// counted as passed, and they hold their control back from evidenced, as in a framework's
    /// readiness.
    not_reported: i64,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ScopeEvidenceCounts {
    /// Current applicable controls with fresh (current or due soon) evidence on their current revision.
    current_evidence: i64,
    /// Current applicable controls whose evidence on the current revision is stale.
    stale_evidence: i64,
    /// Current applicable controls linked to this scope, with evidence only on earlier revisions linked to this same scope.
    earlier_evidence_only: i64,
    /// Current applicable controls linked to this scope with no qualifying evidence on any revision.
    no_evidence: i64,
    /// Applicable current definitions linked to this scope only on earlier revisions, outside the current page and its counts.
    earlier_scope_only: i64,
    /// Outcomes of all check receipts pinned to current applicable control revisions in this scope, including controls outside the page.
    current_check_outcomes: ScopeCheckOutcomes,
    /// Freshness of the controls counted in currentEvidence, earlierEvidenceOnly and noEvidence.
    freshness: FreshnessCounts,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct FreshnessCounts {
    current: i64,
    due_soon: i64,
    stale: i64,
    never_provided: i64,
    /// Controls counted as evidenced: fresh, with every required evidence item current and no
    /// failed, incomplete or not reported check.
    evidenced: i64,
    /// Fresh controls held back from evidenced by a failed, incomplete or not reported check,
    /// pinned or of the control's own connector tests.
    check_not_passing: i64,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    scope_entry: DbJson<ReadinessScopeEntry>,
    counts: DbJson<ScopeEvidenceCounts>,
    controls: DbJson<Vec<ScopeEvidenceControl>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlEvidenceReadiness {
    access: Member,
    scope_entry: ReadinessScopeEntry,
    as_of: DateTime<Utc>,
    counts: ScopeEvidenceCounts,
    controls: Vec<ScopeEvidenceControl>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/workspace/readiness/control-evidence", operation_id = "listScopedControlEvidenceReadiness",
    params(
        ("scopeEntryId" = String, Query, description = "Exact saved program scope entry ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Evidence freshness, recorded evidence and pinned check outcomes for up to 30 current applicable controls in the selected scope, newest ID first, with unpaged counts; stale evidence never counts as current", body = ControlEvidenceReadiness),
        (status = 400, description = "Invalid scope entry ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this workspace or role", body = ApiError),
        (status = 500, description = "Recorded evidence presence could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ReadinessQuery>, QueryRejection>,
) -> Result<Json<ControlEvidenceReadiness>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let scope_entry_id = positive_id(&query.scope_entry_id)?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let snapshot = sqlx::query_as::<_, Snapshot>(sqlx::AssertSqlSafe(format!(
        "WITH scope AS (
            SELECT workspace_id,id,kind,name FROM program_scope_current_entries
            WHERE workspace_id=$1 AND id=$2 AND program_scope_entry_active(workspace_id,id)
         ), scoped_links AS NOT MATERIALIZED (
            SELECT link.workspace_id,link.control_id,link.control_revision
            FROM control_scope_links link
            JOIN scope ON (scope.workspace_id,scope.id)=(link.workspace_id,link.scope_entry_id)
            WHERE link.control_revision=1 OR EXISTS (
                SELECT 1 FROM program_control_revisions revision
                WHERE (revision.workspace_id,revision.control_id,revision.revision)=
                      (link.workspace_id,link.control_id,link.control_revision)
            )
         ), scope_history AS (
            SELECT workspace_id,control_id,max(control_revision) AS last_linked_revision
            FROM scoped_links GROUP BY workspace_id,control_id
         ), applicable AS (
            SELECT c.workspace_id,c.id,COALESCE(latest.revision,1) AS revision,
                   COALESCE(latest.revision,1)=history.last_linked_revision AS linked_current,
                   CASE WHEN latest.revision IS NULL THEN c.title ELSE latest.definition->>'title' END AS title,
                   CASE WHEN latest.revision IS NULL THEN c.owner_member_id ELSE latest.definition->>'ownerMemberId' END AS owner_member_id,
                   COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition
            FROM scope_history history
            JOIN program_controls c ON (c.workspace_id,c.id)=(history.workspace_id,history.control_id)
            {LATEST_CONTROL_REVISION}
            WHERE c.retired_at IS NULL
              AND CASE WHEN latest.revision IS NULL THEN c.applicability='applicable'
                       ELSE latest.definition->>'applicability'='applicable' END
         ), current_evidence AS MATERIALIZED (
            SELECT control.*,
                   linked_current AND {current_manual} AS has_manual,
                   pinned.total > 0 AS has_check,
                   linked_current AND {current_restore_drill} AS has_restore_drill,
                   linked_current AND ({current_document_pin}
                       OR (control.definition->>'evidenceCadence' IS DISTINCT FROM 'periodic_manual'
                           AND EXISTS ({current_records}))) AS has_document_pin,
                   pinned.passed,pinned.failed,pinned.insufficient_evidence,pinned.not_applicable,
                   pinned.not_reported,
                   freshness.freshness,freshness.freshness_on,
                   freshness.freshness IN ('current','due_soon')
                       AND NOT checks.not_passing
                       AND NOT {required_item_lacking} AS evidenced,
                   checks.not_passing AS check_not_passing
            FROM applicable control
            {freshness}
            CROSS JOIN LATERAL (
                SELECT count(*) FILTER (WHERE counted.result<>'not_applicable') AS total,
                       count(DISTINCT counted.check_id) FILTER (WHERE counted.result='passed' AND NOT unreported.value) AS passed,
                       count(DISTINCT counted.check_id) FILTER (WHERE counted.result='failed') AS failed,
                       count(DISTINCT counted.check_id) FILTER (WHERE counted.result='insufficient_evidence') AS insufficient_evidence,
                       count(*) FILTER (WHERE counted.result='not_applicable') AS not_applicable,
                       count(DISTINCT counted.check_id) FILTER (WHERE counted.result='passed' AND unreported.value) AS not_reported
                FROM control_evidence_links link
                {counted}
                CROSS JOIN LATERAL (SELECT {not_reported} AS value) unreported
                WHERE control.linked_current AND link.removed_at IS NULL AND (link.workspace_id,link.control_id,link.control_revision)=
                    (control.workspace_id,control.id,control.revision)
            ) pinned
            CROSS JOIN LATERAL (
                SELECT pinned.failed>0 OR pinned.insufficient_evidence>0 OR pinned.not_reported>0
                       OR {own_tests_not_passing}>0 AS not_passing
            ) checks
         ), classified AS MATERIALIZED (
            SELECT control.*,
                   CASE
                       WHEN NOT linked_current THEN 'earlier_scope_only'
                       WHEN freshness IN ('current','due_soon') THEN 'current'
                       WHEN has_manual OR has_check OR has_restore_drill OR has_document_pin THEN 'stale'
                       WHEN EXISTS (
                           SELECT 1 FROM scoped_links earlier
                           WHERE (earlier.workspace_id,earlier.control_id)=(control.workspace_id,control.id)
                             AND earlier.control_revision<control.revision
                             AND {earlier_evidence}
                       ) THEN 'earlier_only'
                       ELSE 'none'
                   END AS evidence_status
            FROM current_evidence control
         ), page AS (
            SELECT * FROM classified WHERE linked_current AND ($3::bigint IS NULL OR id<$3)
            ORDER BY id DESC LIMIT $4
         )
         SELECT statement_timestamp() AS as_of,
                jsonb_build_object('id',scope.id::text,'kind',scope.kind,'name',scope.name) AS scope_entry,
                (SELECT jsonb_build_object(
                    'currentEvidence',count(*) FILTER (WHERE evidence_status='current'),
                    'staleEvidence',count(*) FILTER (WHERE evidence_status='stale'),
                    'earlierEvidenceOnly',count(*) FILTER (WHERE evidence_status='earlier_only'),
                    'noEvidence',count(*) FILTER (WHERE evidence_status='none'),
                    'earlierScopeOnly',count(*) FILTER (WHERE evidence_status='earlier_scope_only'),
                    'currentCheckOutcomes',jsonb_build_object(
                        'passed',COALESCE(sum(passed),0),
                        'failed',COALESCE(sum(failed),0),
                        'insufficientEvidence',COALESCE(sum(insufficient_evidence),0),
                        'notApplicable',COALESCE(sum(not_applicable),0),
                        'notReported',COALESCE(sum(not_reported),0)
                    ),
                    'freshness',jsonb_build_object(
                        'current',count(*) FILTER (WHERE linked_current AND freshness='current'),
                        'dueSoon',count(*) FILTER (WHERE linked_current AND freshness='due_soon'),
                        'stale',count(*) FILTER (WHERE linked_current AND freshness='stale'),
                        'neverProvided',count(*) FILTER (WHERE linked_current AND freshness='never_provided'),
                        'evidenced',count(*) FILTER (WHERE linked_current AND evidenced),
                        'checkNotPassing',count(*) FILTER (
                            WHERE linked_current AND freshness IN ('current','due_soon') AND check_not_passing
                        )
                    )
                 ) FROM classified) AS counts,
                COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'id',page.id::text,'title',page.title,'revision',page.revision,
                    'ownerMemberId',page.owner_member_id,'ownerActive',EXISTS (
                        SELECT 1 FROM workspace_members owner WHERE owner.workspace_id=page.workspace_id
                        AND owner.member_id=page.owner_member_id AND {owner_may_own}
                    ),
                    'owner',{owner},
                    'evidenceStatus',page.evidence_status,'hasCurrentManualEvidence',page.has_manual,
                    'hasCurrentCheckEvidence',page.has_check,
                    'currentCheckOutcomes',jsonb_build_object(
                        'passed',page.passed,'failed',page.failed,'insufficientEvidence',page.insufficient_evidence,
                        'notApplicable',page.not_applicable,'notReported',page.not_reported
                    ),
                    'freshness',jsonb_build_object('state',page.freshness,'date',page.freshness_on),
                    'evidenced',page.evidenced
                ) ORDER BY page.id DESC) FROM page), '[]'::jsonb) AS controls
         FROM scope",
        owner = person("page.owner_member_id"),
        owner_may_own = super::CONTROL_OWNERS.member_sql("owner"),
        current_manual = manual_evidence_on("control.workspace_id", "control.id", "control.revision"),
        current_restore_drill = restore_drill_evidence_on(
            "control.workspace_id",
            "control.id",
            "control.revision"
        ),
        current_document_pin = document_pin_evidence_on(
            "control.workspace_id",
            "control.id",
            "control.revision"
        ),
        current_records = control_records_sql("control.workspace_id", "control.id", None),
        freshness = freshness_join(
            "control.workspace_id",
            "control.id",
            "control.revision",
            "control.definition"
        ),
        own_tests_not_passing = own_tests_not_passing("control.workspace_id", "control.id"),
        required_item_lacking = required_item_lacking_sql(
            "control.workspace_id",
            "control.id",
            "control.revision",
            "control.definition->>'evidenceInterval'",
        ),
        not_reported = check_not_reported(
            "link.workspace_id",
            "counted.check_id",
            "statement_timestamp()",
            None
        ),
        counted = counted_link_join("link", None),
        earlier_evidence = evidence_on(
            "earlier.workspace_id",
            "earlier.control_id",
            "earlier.control_revision"
        ),
    )))
    .bind(&member.workspace_id)
    .bind(scope_entry_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let DbJson(mut controls) = snapshot.controls;
    let next_before = if controls.len() > PAGE_SIZE {
        controls.truncate(PAGE_SIZE);
        controls.last().map(|control| control.id.clone())
    } else {
        None
    };
    Ok(Json(ControlEvidenceReadiness {
        access: member,
        scope_entry: snapshot.scope_entry.0,
        as_of: snapshot.as_of,
        counts: snapshot.counts.0,
        controls,
        next_before,
    }))
}
