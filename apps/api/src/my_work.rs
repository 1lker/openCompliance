use std::io;

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error,
    control_register::{PAGE_SIZE, TODAY_UTC, date_overdue},
    oidc_routes::setting,
};
use sources::SOURCES;

mod sources;

const DUE_SOON_SETTING: &str = "OPEN_COMPLIANCE_DUE_SOON_DAYS";

/// The kinds of work a member can be asked to do. Each kind has one module under `sources`.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkKind {
    ControlReview,
    EvidenceRequest,
    RemediationTask,
    ExceptionDecision,
    PolicyAcknowledgement,
    Finding,
    Engagement,
}

impl WorkKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ControlReview => "control_review",
            Self::EvidenceRequest => "evidence_request",
            Self::RemediationTask => "remediation_task",
            Self::ExceptionDecision => "exception_decision",
            Self::PolicyAcknowledgement => "policy_acknowledgement",
            Self::Finding => "finding",
            Self::Engagement => "engagement",
        }
    }
}

/// What the member does to complete one kind of work. The web renders it as the row's button.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkAction {
    ReviewControl,
    UploadEvidence,
    OpenCheck,
    DecideException,
    AcknowledgePolicy,
    RecordReport,
    ReviewAudit,
}

impl WorkAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ReviewControl => "review_control",
            Self::UploadEvidence => "upload_evidence",
            Self::OpenCheck => "open_check",
            Self::DecideException => "decide_exception",
            Self::AcknowledgePolicy => "acknowledge_policy",
            Self::RecordReport => "record_report",
            Self::ReviewAudit => "review_audit",
        }
    }
}

/// What one kind of work contributes to a member's queue. A new work type is one `Source`
/// in its own module under `sources`, listed once in `sources::SOURCES`.
pub(crate) struct Source {
    pub(crate) kind: WorkKind,
    /// The one action that completes this kind of work.
    pub(crate) action: WorkAction,
    /// Roles that can be asked to do this kind of work. Members of other roles never see it.
    pub(crate) roles: &'static [Role],
    /// SQL returning the member's open items. `$1` is the workspace ID and `$2` the member ID.
    /// Columns, in any order: `id`, `parent_id`, `revision`, `check_id`, `evidence_revision_digest`,
    /// `title`, `detail`, `due_on`. A source that has no governing date returns `NULL::date`.
    /// Items that are done or withdrawn are not returned.
    pub(crate) items: fn() -> String,
}

/// Days ahead of today that count as due soon. When the deployment does not set it, dated work
/// that is not overdue is upcoming.
#[derive(Clone, Copy)]
pub(crate) struct DueSoonWindow(u16);

pub(crate) fn configure() -> io::Result<Option<DueSoonWindow>> {
    setting(DUE_SOON_SETTING)
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .filter(|days| *days > 0)
                .map(DueSoonWindow)
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "{DUE_SOON_SETTING} must be a whole number of days greater than zero"
                    ))
                })
        })
        .transpose()
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkItem {
    kind: WorkKind,
    /// The action that completes the work, for the row's button.
    primary_action: WorkAction,
    /// Record ID, unique within its kind.
    id: String,
    /// Control that holds an evidence request.
    #[schema(required = true)]
    parent_id: Option<String>,
    /// Control revision the link opens.
    #[schema(required = true)]
    revision: Option<i32>,
    #[schema(required = true)]
    check_id: Option<String>,
    #[schema(required = true)]
    evidence_revision_digest: Option<String>,
    /// Human name of the record the work belongs to.
    title: String,
    /// What is being asked, when the record carries it.
    #[schema(required = true)]
    detail: Option<String>,
    /// UTC date the work is governed by; null when the work has no date.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    /// Whole UTC days past `dueOn`; set only on overdue items.
    #[schema(required = true)]
    days_late: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkGroup {
    /// Every item in the group at asOf.
    total: i64,
    /// At most 30 items, most urgent first.
    items: Vec<WorkItem>,
    /// True when total exceeds the items returned.
    partial: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkGroups {
    /// Dated work whose date is before today in UTC, oldest first.
    overdue: WorkGroup,
    /// Dated work due within the configured window, soonest first. Empty when no window is configured.
    due_soon: WorkGroup,
    /// Other dated work, soonest first.
    upcoming: WorkGroup,
    /// Work with no governing date.
    no_date: WorkGroup,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    groups: DbJson<WorkGroups>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MyWork {
    access: Member,
    as_of: DateTime<Utc>,
    /// Days ahead of today that count as due soon; null when the deployment sets no window.
    #[schema(required = true)]
    due_soon_days: Option<u16>,
    groups: WorkGroups,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueueQuery {}

const EMPTY_ITEMS: &str = "SELECT NULL::text AS kind,NULL::text AS action,NULL::text AS id,NULL::text AS parent_id,NULL::int AS revision,
    NULL::text AS check_id,NULL::text AS evidence_revision_digest,NULL::text AS title,NULL::text AS detail,
    NULL::date AS due_on WHERE false";

const ITEM_JSON: &str = "jsonb_build_object('kind',kind,'primaryAction',action,'id',id,'parentId',parent_id,'revision',revision,
    'checkId',check_id,'evidenceRevisionDigest',evidence_revision_digest,'title',title,'detail',detail,
    'dueOn',due_on,'daysLate',days_late)";

/// SQL for the queue of one role: every source open to that role, grouped by time state.
fn queue_sql(role: Role) -> String {
    let items = SOURCES
        .iter()
        .filter(|source| source.roles.contains(&role))
        .fold(EMPTY_ITEMS.to_owned(), |sql, source| {
            format!(
                "{sql} UNION ALL SELECT '{kind}','{action}',item.id,item.parent_id,item.revision,item.check_id,
                    item.evidence_revision_digest,item.title,item.detail,item.due_on
                 FROM ({items}) item",
                kind = source.kind.as_str(),
                action = source.action.as_str(),
                items = (source.items)(),
            )
        });
    let overdue = date_overdue("due_on");
    let group = |state: &str| {
        format!(
            "(SELECT jsonb_build_object(
                'total',count(*),'partial',count(*)>$3::bigint,
                'items',COALESCE(jsonb_agg({ITEM_JSON} ORDER BY item_rank) FILTER (WHERE item_rank<=$3::bigint),'[]'::jsonb)
              ) FROM ranked WHERE state='{state}')"
        )
    };
    format!(
        "WITH items AS ({items}), classified AS (
             SELECT items.*,
                    CASE WHEN due_on IS NULL THEN 'no_date'
                         WHEN {overdue} THEN 'overdue'
                         WHEN $4::int IS NOT NULL AND due_on <= {TODAY_UTC} + $4::int THEN 'due_soon'
                         ELSE 'upcoming' END AS state
             FROM items
         ), ranked AS (
             SELECT classified.*,
                    CASE WHEN state='overdue' THEN {TODAY_UTC} - due_on END AS days_late,
                    row_number() OVER (PARTITION BY state ORDER BY due_on NULLS LAST,kind,title,id) AS item_rank
             FROM classified
         )
         SELECT statement_timestamp() AS as_of, jsonb_build_object(
             'overdue',{overdue_group},'dueSoon',{due_soon_group},
             'upcoming',{upcoming_group},'noDate',{no_date_group}
         ) AS groups",
        overdue_group = group("overdue"),
        due_soon_group = group("due_soon"),
        upcoming_group = group("upcoming"),
        no_date_group = group("no_date"),
    )
}

#[utoipa::path(
    get, path = "/api/my-work", operation_id = "listMyWork",
    responses(
        (status = 200, description = "The signed-in member's own open work grouped as overdue, due soon, upcoming and no date, with unpaged totals and up to 30 items per group", body = MyWork),
        (status = 400, description = "The queue takes no parameters", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "My work is unavailable in this workspace", body = ApiError),
        (status = 500, description = "My work could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<QueueQuery>, QueryRejection>,
) -> Result<Json<MyWork>, ApiFailure> {
    let (mut tx, member) = access::signed_in_member(&state, &headers).await?;
    query.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let due_soon_days = window.map(|Extension(DueSoonWindow(days))| days);
    let snapshot = sqlx::query_as::<_, Snapshot>(&queue_sql(member.role))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(PAGE_SIZE as i64)
        .bind(due_soon_days.map(i32::from))
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(MyWork {
        access: member,
        as_of: snapshot.as_of,
        due_soon_days,
        groups: snapshot.groups.0,
    }))
}

#[cfg(test)]
mod tests;
