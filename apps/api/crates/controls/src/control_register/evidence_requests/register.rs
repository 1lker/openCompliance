//! The evidence register: every evidence request of the workspace in one list, each with the
//! state the evidence-freshness rule gives its control, and the bulk actions that reassign
//! requests or move their due date in one step.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    PINNED_REQUEST_JOINS, REQUEST_UNANSWERED, assignee_eligibility, bind_actor, by_id,
    pinned_request_fields, request_period_covered, review::ReviewDecision, roles, tell_assignee,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        ControlActivity, LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE, TEXT_MAX,
        TITLE_MAX, TODAY_UTC, date_overdue,
        evidence_schedule::{
            freshness_join,
            periods::{PersonRef, person},
        },
        record_activity,
        retirement::require_not_retired,
        revisions::require_control,
    },
    errors::{self, conflict, invalid, invalid_code},
    framework_packs::Origin,
    people::{self, NamesPeople},
    valid_id,
    validation::{positive_id, single_line_text, text},
};

/// Where a request stands, by the evidence-freshness rule of its control (the rule readiness
/// uses). A request still waiting for a submission past its due date is overdue. Otherwise it is
/// stale while its control's evidence is stale. Otherwise it is collected when a reviewer accepted
/// its latest submission as control evidence, or passing evidence covers the period it asks for
/// before anyone answered it, and that evidence is fresh. Any other request, whether it still
/// waits, waits for review or was rejected, is due soon while its control is due soon. Otherwise it
/// is not accepted while evidence was submitted for it that no reviewer accepted, and never
/// provided when none was, or when the control was revised after the evidence was accepted and has
/// none on its current revision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RegisterState {
    Collected,
    DueSoon,
    Overdue,
    Stale,
    NotAccepted,
    NeverProvided,
}

impl RegisterState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Collected => "collected",
            Self::DueSoon => "due_soon",
            Self::Overdue => "overdue",
            Self::Stale => "stale",
            Self::NotAccepted => "not_accepted",
            Self::NeverProvided => "never_provided",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(value.to_owned())).ok()
    }
}

/// SQL predicate on a `request` row: a reviewer accepted its latest submission, which became
/// control evidence.
const REQUEST_ACCEPTED: &str = "EXISTS (SELECT 1 FROM control_evidence_request_reviews accepted
    WHERE (accepted.workspace_id,accepted.control_id,accepted.evidence_request_id)=(request.workspace_id,request.control_id,request.id)
      AND accepted.manual_evidence_id IS NOT NULL
      AND accepted.attempt=(SELECT max(latest.attempt) FROM control_evidence_request_submissions latest
          WHERE (latest.workspace_id,latest.control_id,latest.evidence_request_id)=(request.workspace_id,request.control_id,request.id)))";

/// The owner filter value for requests whose assignee may no longer be asked for evidence.
const NO_OWNER: &str = "none";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterQuery {
    q: Option<String>,
    state: Option<String>,
    owner: Option<String>,
    framework: Option<String>,
    control: Option<String>,
    after_due_on: Option<String>,
    after_control_id: Option<String>,
    after_id: Option<String>,
    page: Option<String>,
}

/// The comma-separated values of a filter; an absent or empty filter matches everything.
fn values(raw: Option<&str>) -> Result<Option<Vec<&str>>, AppError> {
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    let values: BTreeSet<&str> = raw.split(',').collect();
    if values.contains("") {
        return Err(invalid());
    }
    Ok(Some(values.into_iter().collect()))
}

fn ids(raw: Option<&str>) -> Result<Option<Vec<i64>>, AppError> {
    values(raw)?
        .map(|values| values.into_iter().map(positive_id).collect())
        .transpose()
}

struct Filters {
    search: Option<String>,
    states: Option<Vec<&'static str>>,
    owners: Option<Vec<String>>,
    no_owner: bool,
    frameworks: Option<Vec<i64>>,
    controls: Option<Vec<i64>>,
    cursor: Option<(NaiveDate, i64, i64)>,
    /// Requests skipped before the page: `(page - 1) * PAGE_SIZE` for `page`, none after a cursor.
    offset: i64,
}

impl Filters {
    fn parse(query: &RegisterQuery) -> Result<Self, AppError> {
        let search = match query.q.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(value) => Some(single_line_text(value, TITLE_MAX).ok_or_else(invalid)?),
        };
        let states = values(query.state.as_deref())?
            .map(|values| {
                values
                    .into_iter()
                    .map(|value| RegisterState::parse(value).map(RegisterState::as_str))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(invalid)
            })
            .transpose()?;
        let (mut owners, mut no_owner) = (None, false);
        if let Some(values) = values(query.owner.as_deref())? {
            let mut members = Vec::new();
            for value in values {
                if value == NO_OWNER {
                    no_owner = true;
                } else if valid_id(value) {
                    members.push(value.to_owned());
                } else {
                    return Err(invalid());
                }
            }
            owners = Some(members);
        }
        let cursor = match (
            query.after_due_on.as_deref(),
            query.after_control_id.as_deref(),
            query.after_id.as_deref(),
        ) {
            (None, None, None) => None,
            (Some(due), Some(control), Some(id)) => {
                let date = due.parse::<NaiveDate>().map_err(|_| invalid())?;
                if date.to_string() != due || !(1..=9999).contains(&date.year()) {
                    return Err(invalid());
                }
                Some((date, positive_id(control)?, positive_id(id)?))
            }
            _ => return Err(invalid()),
        };
        let offset = match query.page.as_deref() {
            None => 0,
            Some(_) if cursor.is_some() => return Err(invalid()),
            Some(page) => (positive_id(page)? - 1)
                .checked_mul(PAGE_SIZE as i64)
                .ok_or_else(invalid)?,
        };
        Ok(Self {
            search,
            states,
            owners,
            no_owner,
            frameworks: ids(query.framework.as_deref())?,
            controls: ids(query.control.as_deref())?,
            cursor,
            offset,
        })
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterCursor {
    due_on: NaiveDate,
    control_id: String,
    id: String,
}

/// A framework requirement of an active framework the request's control is mapped to.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterRequirement {
    pack_id: String,
    /// The framework's name, as its pack records it.
    framework: String,
    /// The pack's framework identifier and origin: the parts of a framework shipped in parts
    /// (SOC 2) are shown as one framework.
    slug: String,
    origin: Origin,
    identifier: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterRequest {
    id: String,
    #[serde(alias = "control_id")]
    control_id: String,
    #[serde(alias = "control_revision")]
    control_revision: i32,
    /// The control's title in the revision the request is pinned to.
    #[serde(alias = "control_title")]
    control_title: String,
    /// What to provide.
    prompt: String,
    #[serde(alias = "assignee_member_id")]
    assignee_member_id: String,
    /// Whether the assignee may still be asked for evidence; when not, the request has no owner.
    #[serde(alias = "assignee_active")]
    assignee_active: bool,
    assignee: PersonRef,
    #[serde(alias = "due_on")]
    due_on: NaiveDate,
    state: RegisterState,
    /// Whether the request waits for a submission, so it can be reassigned or given a new due date.
    #[serde(alias = "awaiting_submission")]
    awaiting_submission: bool,
    requirements: Vec<RegisterRequirement>,
    /// When the latest evidence was submitted for the request; null when none was.
    #[serde(alias = "last_submitted_at")]
    #[schema(required = true)]
    last_submitted_at: Option<DateTime<Utc>>,
    /// What the reviewer decided on the latest submission; null while it waits for review and before
    /// the first submission.
    #[serde(alias = "last_decision")]
    #[schema(required = true)]
    last_decision: Option<ReviewDecision>,
}

/// Requests by state, under the owner, framework and control filters but not the state filter.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterCounts {
    collected: i64,
    due_soon: i64,
    overdue: i64,
    stale: i64,
    not_accepted: i64,
    never_provided: i64,
    /// Every request the counts cover; the six states add up to it.
    total: i64,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterControl {
    id: String,
    title: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterFramework {
    id: String,
    name: String,
    /// The pack's framework identifier and origin, as on a request's requirements.
    slug: String,
    origin: Origin,
}

#[derive(FromRow)]
struct Snapshot {
    as_of: NaiveDate,
    matching: i64,
    awaiting_matching: i64,
    counts: DbJson<RegisterCounts>,
    requests: DbJson<Vec<RegisterRequest>>,
    owners: DbJson<Vec<PersonRef>>,
    controls: DbJson<Vec<RegisterControl>>,
    frameworks: DbJson<Vec<RegisterFramework>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRegister {
    access: Member,
    as_of: NaiveDate,
    counts: RegisterCounts,
    /// Requests that match every filter, the state filter included, independent of paging.
    matching: i64,
    /// The matching requests that wait for a submission: the ones a bulk action over every matching
    /// request changes, and the count it confirms.
    awaiting_matching: i64,
    /// Up to 30 requests, earliest due first.
    requests: Vec<RegisterRequest>,
    #[schema(required = true)]
    next_after: Option<RegisterCursor>,
    /// Every active member who holds a request, for the owner filter. A request whose assignee is
    /// no longer active is found with `owner=none`.
    owners: Vec<PersonRef>,
    /// Controls with a request, for the control filter.
    controls: Vec<RegisterControl>,
    /// Active frameworks, for the framework filter.
    frameworks: Vec<RegisterFramework>,
}

impl NamesPeople for EvidenceRegister {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.requests
            .iter_mut()
            .map(|request| &mut request.assignee)
            .chain(self.owners.iter_mut())
            .collect()
    }
}

/// SQL predicate: framework pack `pack` is active in its workspace.
const PACK_ACTIVE: &str =
    "COALESCE((SELECT activation.active FROM framework_pack_activations activation
    WHERE (activation.workspace_id,activation.pack_id)=(pack.workspace_id,pack.id)
    ORDER BY activation.id DESC LIMIT 1),FALSE)";

/// The register's requests under its filters, as the CTEs `classified` (every request with its
/// state), `filtered` (the owner, control, framework and search filters) and `matching` (the state
/// filter too). Binds `$1` workspace, `$2` owners, `$3` no owner, `$4` controls, `$5` frameworks,
/// `$6` states and `$7` search.
fn register_ctes() -> String {
    let definition = format!("COALESCE(latest.definition,{ORIGINAL_DEFINITION})");
    format!(
        "WITH input AS NOT MATERIALIZED (SELECT {TODAY_UTC} AS as_of),
         control_freshness AS MATERIALIZED (
            SELECT c.workspace_id,c.id,c.title AS original_title,{definition}->>'title' AS title,freshness.freshness
            FROM program_controls c
            {LATEST_CONTROL_REVISION}
            {freshness}
            WHERE c.workspace_id=$1 AND c.retired_at IS NULL AND EXISTS (SELECT 1 FROM control_evidence_requests listed
                WHERE (listed.workspace_id,listed.control_id)=(c.workspace_id,c.id))
         ), classified AS MATERIALIZED (
            SELECT request.workspace_id,request.control_id,request.id,request.due_on,request.assignee_member_id,
                   request.prompt,
                   CASE WHEN request.control_revision=1 THEN control.original_title ELSE pinned_revision.definition->>'title' END AS control_title,
                   {active} AS assignee_active,
                   answer.unanswered AND NOT answer.covered AS awaiting_submission,
                   CASE WHEN answer.unanswered AND NOT answer.covered AND {overdue} THEN 'overdue'
                        WHEN control.freshness='stale' THEN 'stale'
                        WHEN ({REQUEST_ACCEPTED} OR (answer.unanswered AND answer.covered))
                             AND control.freshness IN ('current','due_soon') THEN 'collected'
                        WHEN control.freshness='due_soon' THEN 'due_soon'
                        WHEN NOT {REQUEST_ACCEPTED} AND EXISTS (SELECT 1 FROM control_evidence_request_submissions sent
                            WHERE (sent.workspace_id,sent.control_id,sent.evidence_request_id)=(request.workspace_id,request.control_id,request.id))
                             THEN 'not_accepted'
                        ELSE 'never_provided' END AS state
            FROM control_evidence_requests request
            JOIN control_freshness control ON (control.workspace_id,control.id)=(request.workspace_id,request.control_id)
            LEFT JOIN program_control_revisions pinned_revision
              ON (pinned_revision.workspace_id,pinned_revision.control_id,pinned_revision.revision)
               = (request.workspace_id,request.control_id,request.later_control_revision)
            CROSS JOIN LATERAL (
                SELECT reply.unanswered,
                       CASE WHEN reply.unanswered THEN {covered} ELSE FALSE END AS covered
                FROM (SELECT {REQUEST_UNANSWERED} AS unanswered) reply
            ) answer
            WHERE request.workspace_id=$1
         ), filtered AS MATERIALIZED (
            SELECT classified.* FROM classified
            WHERE (($2::text[] IS NULL AND NOT $3)
                   OR classified.assignee_member_id=ANY(COALESCE($2::text[],'{{}}'))
                   OR ($3 AND NOT classified.assignee_active))
              AND ($4::bigint[] IS NULL OR classified.control_id=ANY($4))
              AND ($5::bigint[] IS NULL OR EXISTS (
                    SELECT 1 FROM framework_requirement_mappings mapping
                    JOIN framework_pack_requirements requirement
                      ON (requirement.workspace_id,requirement.id)=(mapping.workspace_id,mapping.requirement_id)
                    JOIN framework_packs pack ON (pack.workspace_id,pack.id)=(requirement.workspace_id,requirement.pack_id)
                    WHERE (mapping.workspace_id,mapping.control_id)=(classified.workspace_id,classified.control_id)
                      AND mapping.unmapped_at IS NULL
                      AND pack.id=ANY($5) AND {PACK_ACTIVE}))
              AND ($7::text IS NULL
                   OR strpos(lower(classified.prompt), lower($7)) > 0
                   OR strpos(lower(classified.control_title), lower($7)) > 0
                   OR EXISTS (
                        SELECT 1 FROM framework_requirement_mappings mapping
                        JOIN framework_pack_requirements requirement
                          ON (requirement.workspace_id,requirement.id)=(mapping.workspace_id,mapping.requirement_id)
                        JOIN framework_packs pack ON (pack.workspace_id,pack.id)=(requirement.workspace_id,requirement.pack_id)
                        WHERE (mapping.workspace_id,mapping.control_id)=(classified.workspace_id,classified.control_id)
                          AND mapping.unmapped_at IS NULL
                          AND {PACK_ACTIVE}
                          AND (strpos(lower(requirement.identifier), lower($7)) > 0
                               OR strpos(lower(pack.name), lower($7)) > 0)))
         ), matching AS MATERIALIZED (
            SELECT filtered.* FROM filtered WHERE $6::text[] IS NULL OR filtered.state=ANY($6)
         )",
        freshness = freshness_join(
            "c.workspace_id",
            "c.id",
            "COALESCE(latest.revision,1)",
            &definition
        ),
        active = roles::active_in(
            roles::ASSIGNEES,
            "request.workspace_id",
            "request.assignee_member_id"
        ),
        overdue = date_overdue("request.due_on"),
        covered = request_period_covered("request"),
    )
}

/// One page of the register: `$8`..`$10` the cursor, `$11` the page size plus one, `$12` the offset.
fn register_sql() -> String {
    format!(
        "{ctes}, page AS MATERIALIZED (
            SELECT matching.* FROM matching
            WHERE $8::date IS NULL OR (matching.due_on,matching.control_id,matching.id)>($8,$9,$10)
            ORDER BY matching.due_on,matching.control_id,matching.id LIMIT $11 OFFSET $12
         )
         SELECT input.as_of,
            (SELECT count(*) FROM matching) AS matching,
            (SELECT count(*) FROM matching WHERE awaiting_submission) AS awaiting_matching,
            (SELECT jsonb_build_object(
                'collected',count(*) FILTER (WHERE state='collected'),
                'dueSoon',count(*) FILTER (WHERE state='due_soon'),
                'overdue',count(*) FILTER (WHERE state='overdue'),
                'stale',count(*) FILTER (WHERE state='stale'),
                'notAccepted',count(*) FILTER (WHERE state='not_accepted'),
                'neverProvided',count(*) FILTER (WHERE state='never_provided'),
                'total',count(*)) FROM filtered) AS counts,
            COALESCE((SELECT jsonb_agg(projection ORDER BY projection.due_on,projection.control_id::bigint,projection.id::bigint) FROM (
                SELECT {fields},{assignee} AS assignee,page.state,page.awaiting_submission,
                    COALESCE((SELECT jsonb_agg(jsonb_build_object('packId',pack.id::text,'framework',pack.name,'slug',pack.framework,'origin',pack.origin,
                                    'identifier',requirement.identifier) ORDER BY pack.name,pack.id,requirement.position)
                        FROM framework_requirement_mappings mapping
                        JOIN framework_pack_requirements requirement
                          ON (requirement.workspace_id,requirement.id)=(mapping.workspace_id,mapping.requirement_id)
                        JOIN framework_packs pack ON (pack.workspace_id,pack.id)=(requirement.workspace_id,requirement.pack_id)
                        WHERE (mapping.workspace_id,mapping.control_id)=(request.workspace_id,request.control_id)
                          AND mapping.unmapped_at IS NULL
                          AND {PACK_ACTIVE}),'[]'::jsonb) AS requirements,
                    (SELECT max(submission.submitted_at) FROM control_evidence_request_submissions submission
                     WHERE (submission.workspace_id,submission.control_id,submission.evidence_request_id)
                         =(request.workspace_id,request.control_id,request.id)) AS last_submitted_at,
                    (SELECT review.decision FROM control_evidence_request_submissions submission
                     LEFT JOIN control_evidence_request_reviews review
                       ON (review.workspace_id,review.control_id,review.evidence_request_id,review.attempt)
                         =(submission.workspace_id,submission.control_id,submission.evidence_request_id,submission.attempt)
                     WHERE (submission.workspace_id,submission.control_id,submission.evidence_request_id)
                         =(request.workspace_id,request.control_id,request.id)
                     ORDER BY submission.attempt DESC LIMIT 1) AS last_decision
                FROM page
                JOIN control_evidence_requests request
                  ON (request.workspace_id,request.control_id,request.id)=(page.workspace_id,page.control_id,page.id)
                {PINNED_REQUEST_JOINS}
            ) projection),'[]'::jsonb) AS requests,
            COALESCE((SELECT jsonb_agg({owner} ORDER BY held.assignee_member_id)
                FROM (SELECT DISTINCT assignee_member_id FROM classified WHERE assignee_active) held),'[]'::jsonb) AS owners,
            COALESCE((SELECT jsonb_agg(jsonb_build_object('id',control.id::text,'title',control.title)
                          ORDER BY control.title,control.id)
                FROM control_freshness control),'[]'::jsonb) AS controls,
            COALESCE((SELECT jsonb_agg(jsonb_build_object('id',pack.id::text,'name',pack.name,'slug',pack.framework,'origin',pack.origin) ORDER BY pack.name,pack.id)
                FROM framework_packs pack WHERE pack.workspace_id=$1 AND NOT pack.superseded AND {PACK_ACTIVE}),'[]'::jsonb) AS frameworks
         FROM input",
        ctes = register_ctes(),
        fields = pinned_request_fields(),
        assignee = person("request.assignee_member_id"),
        owner = person("held.assignee_member_id"),
    )
}

#[utoipa::path(
    get, path="/api/workspace/evidence-requests", operation_id="listEvidenceRegister",
    params(
        ("q"=Option<String>,Query,description="Text the request prompt, control title, or mapped requirement contains, ignoring case; at most 160 characters"),
        ("state"=Option<String>,Query,description="Comma-separated states: collected, due_soon, overdue, stale, not_accepted, never_provided"),
        ("owner"=Option<String>,Query,description="Comma-separated member IDs; none for requests whose assignee may no longer be asked"),
        ("framework"=Option<String>,Query,description="Comma-separated IDs of active framework packs"),
        ("control"=Option<String>,Query,description="Comma-separated control IDs"),
        ("afterDueOn"=Option<String>,Query,description="Due date from nextAfter"),
        ("afterControlId"=Option<String>,Query,description="Control ID from nextAfter"),
        ("afterId"=Option<String>,Query,description="Request ID from nextAfter"),
        ("page"=Option<u32>,Query,minimum=1,description="Page number from 1, 30 requests a page; not with a cursor")
    ),
    responses(
        (status=200, description="Every evidence request of the workspace with its state, counts by state and up to 30 requests, earliest due first", body=EvidenceRegister),
        (status=400, description="Invalid filter, cursor or page, or a page with a cursor", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=500, description="The register could not be read", body=ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<RegisterQuery>, QueryRejection>,
) -> Result<Json<EvidenceRegister>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let filters = Filters::parse(&query)?;
    let snapshot: Snapshot = sqlx::query_as(sqlx::AssertSqlSafe(&(register_sql())[..]))
        .bind(&member.workspace_id)
        .bind(filters.owners.as_deref())
        .bind(filters.no_owner)
        .bind(filters.controls.as_deref())
        .bind(filters.frameworks.as_deref())
        .bind(filters.states.as_deref())
        .bind(filters.search.as_deref())
        .bind(filters.cursor.map(|(due, _, _)| due))
        .bind(filters.cursor.map(|(_, control, _)| control))
        .bind(filters.cursor.map(|(_, _, id)| id))
        .bind((PAGE_SIZE + 1) as i64)
        .bind(filters.offset)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let DbJson(mut requests) = snapshot.requests;
    let next_after = if requests.len() > PAGE_SIZE {
        requests.truncate(PAGE_SIZE);
        requests.last().map(|request| RegisterCursor {
            due_on: request.due_on,
            control_id: request.control_id.clone(),
            id: request.id.clone(),
        })
    } else {
        None
    };
    let mut register = EvidenceRegister {
        access: member,
        as_of: snapshot.as_of,
        counts: snapshot.counts.0,
        matching: snapshot.matching,
        awaiting_matching: snapshot.awaiting_matching,
        requests,
        next_after,
        owners: snapshot.owners.0,
        controls: snapshot.controls.0,
        frameworks: snapshot.frameworks.0,
    };
    people::as_seen_by(register.access.role, [&mut register]);
    Ok(Json(register))
}

/// One request of the register, by its control and its own ID.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterRequestKey {
    control_id: String,
    id: String,
}

/// Why a bulk action left a request as it was.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum SkipReason {
    /// The request no longer waits for a submission.
    NotOpen,
    /// The request already had the asked-for assignee or due date.
    Unchanged,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SkippedRequest {
    control_id: String,
    id: String,
    reason: SkipReason,
}

#[derive(Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BulkResult {
    updated: Vec<RegisterRequestKey>,
    skipped: Vec<SkippedRequest>,
    #[serde(default)]
    remaining: Option<i64>,
    #[serde(default)]
    next_after: Option<RegisterRequestKey>,
    #[serde(default)]
    fingerprint: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkOutcome {
    access: Member,
    updated: Vec<RegisterRequestKey>,
    skipped: Vec<SkippedRequest>,
    /// With `matching`: the matching requests after this call's, still to act on. While it is above
    /// zero, the next call sends it as `count` with `nextAfter` as `after`. Null for a list.
    #[schema(required = true)]
    remaining: Option<i64>,
    /// With `matching` while `remaining` is above zero: the last request this call reached. Null
    /// otherwise.
    #[schema(required = true)]
    next_after: Option<RegisterRequestKey>,
    /// With `matching` while `remaining` is above zero: a digest of the requests still to act on,
    /// which the next call sends as `fingerprint`. Null otherwise.
    #[schema(required = true)]
    fingerprint: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassign {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// One to 30 distinct requests; leave empty with `matching`.
    #[serde(default)]
    requests: Vec<RegisterRequestKey>,
    /// The requests the register's filters match that wait for a submission, a page at a time;
    /// instead of `requests`.
    #[serde(default)]
    matching: Option<MatchingRequests>,
    /// An active operator or participant.
    assignee_member_id: String,
    reason: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkDueDate {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// One to 30 distinct requests; leave empty with `matching`.
    #[serde(default)]
    requests: Vec<RegisterRequestKey>,
    /// The requests the register's filters match that wait for a submission, a page at a time;
    /// instead of `requests`.
    #[serde(default)]
    matching: Option<MatchingRequests>,
    due_on: NaiveDate,
    reason: String,
}

/// The requests of the register that match its filters and wait for a submission, on any page: the
/// filters as the list takes them, and how many the person confirmed. One call acts on at most a
/// page of them, the first by control and request ID after `after`, and its answer's `remaining`,
/// `nextAfter` and `fingerprint` name the next call.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MatchingRequests {
    q: Option<String>,
    state: Option<String>,
    owner: Option<String>,
    framework: Option<String>,
    control: Option<String>,
    /// The matching requests after `after` still to act on: on the first call the register's
    /// `awaitingMatching` under these filters, as the person confirmed it, and on each later call
    /// the previous answer's `remaining`. The server reads the filters again in the action's
    /// transaction and refuses with `evidence_requests_changed`, changing nothing, when it counts
    /// another number, so the action never changes more requests than the person was told.
    #[schema(minimum = 1)]
    count: i64,
    /// The previous answer's `nextAfter`; left out on the first call.
    #[serde(default)]
    after: Option<RegisterRequestKey>,
    /// The previous answer's `fingerprint`, sent with `after` and left out on the first call. The
    /// server also refuses with `evidence_requests_changed` when other requests remain after
    /// `after` than that answer left, or when one at or before `after` that the action would
    /// still change now matches the filters.
    #[serde(default)]
    fingerprint: Option<String>,
}

/// The length of a fingerprint: a SHA-256 digest in lowercase hex.
const FINGERPRINT_LEN: usize = 64;

/// Where a run over the filters stands: the last request a call reached, as `(control, request)`
/// IDs, and the fingerprint of the requests that call left after it.
type RunCursor = ((i64, i64), String);

impl MatchingRequests {
    fn filters(&self) -> Result<Filters, AppError> {
        if self.count < 1 {
            return Err(invalid());
        }
        Filters::parse(&RegisterQuery {
            q: self.q.clone(),
            state: self.state.clone(),
            owner: self.owner.clone(),
            framework: self.framework.clone(),
            control: self.control.clone(),
            after_due_on: None,
            after_control_id: None,
            after_id: None,
            page: None,
        })
    }

    /// `after` as `(control, request)` IDs with the fingerprint sent with it; refused when only one
    /// of the two is sent, or either is malformed.
    fn after(&self) -> Result<Option<RunCursor>, AppError> {
        match (&self.after, &self.fingerprint) {
            (None, None) => Ok(None),
            (Some(key), Some(fingerprint))
                if fingerprint.len() == FINGERPRINT_LEN
                    && fingerprint
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
            {
                Ok(Some((
                    (positive_id(&key.control_id)?, positive_id(&key.id)?),
                    fingerprint.clone(),
                )))
            }
            _ => Err(invalid()),
        }
    }

    /// What the batch digest binds besides the change itself.
    fn digest_input(&self) -> impl Serialize + '_ {
        (
            "matching",
            &self.q,
            &self.state,
            &self.owner,
            &self.framework,
            &self.control,
            self.count,
            &self.after,
            &self.fingerprint,
        )
    }
}

/// The requests a bulk action names: a list of up to a page, or the matching requests after a key,
/// with the number of them the caller expects and, after a key, the fingerprint of the requests
/// the previous call left.
enum Selection {
    Keys(Vec<(i64, i64)>),
    Matching {
        filters: Filters,
        count: i64,
        after: Option<RunCursor>,
    },
}

/// The value a bulk action gives every request it changes.
#[derive(Clone, Copy)]
enum Target<'a> {
    Assignee(&'a str),
    DueOn(NaiveDate),
}

/// What a call over the filters leaves for the next one: how many matching requests come after
/// its own, and the fingerprint of those requests.
struct Rest {
    remaining: i64,
    fingerprint: String,
}

impl Selection {
    fn parse(
        requests: &[RegisterRequestKey],
        matching: Option<&MatchingRequests>,
    ) -> Result<Self, AppError> {
        match matching {
            None => Ok(Self::Keys(batch_keys(requests)?)),
            Some(_) if !requests.is_empty() => Err(invalid()),
            Some(matching) => Ok(Self::Matching {
                filters: matching.filters()?,
                count: matching.count,
                after: matching.after()?,
            }),
        }
    }

    /// The requests this call acts on, as `(control, request)` IDs, with their controls locked, and
    /// for a filter what it leaves for the next call. A list is taken as sent. A filter is read
    /// again inside the action's transaction and gives its first page after `after`, by control
    /// and request ID: an order no bulk action changes, so a request this action reached is never
    /// counted or taken again. It is refused when the requests after `after` no longer number the
    /// expected count, or are not the ones the previous call left, or when a request at or before
    /// `after` that does not hold `target` now matches, which the run would pass over; and again
    /// when a second read, once the controls are locked, finds other requests than the first.
    async fn lock(
        self,
        connection: &mut PgConnection,
        member: &Member,
        target: Target<'_>,
    ) -> Result<(Vec<(i64, i64)>, Option<Rest>), AppError> {
        let (filters, count, after) = match self {
            Self::Keys(keys) => {
                lock_controls(connection, member, &keys).await?;
                return Ok((keys, None));
            }
            Self::Matching {
                filters,
                count,
                after,
            } => (filters, count, after),
        };
        let (cursor, fingerprint) = after.unzip();
        let read = matching_read(connection, member, &filters, cursor, target).await?;
        if read.count != count
            || read.passed_over != 0
            || fingerprint.is_some_and(|fingerprint| fingerprint != read.fingerprint)
        {
            return Err(conflict(ErrorCode::EvidenceRequestsChanged));
        }
        let keys: Vec<(i64, i64)> = read
            .page_controls
            .iter()
            .copied()
            .zip(read.page_ids.iter().copied())
            .collect();
        lock_controls(connection, member, &keys).await?;
        if matching_read(connection, member, &filters, cursor, target).await? != read {
            return Err(conflict(ErrorCode::EvidenceRequestsChanged));
        }
        let remaining = count - keys.len() as i64;
        Ok((
            keys,
            Some(Rest {
                remaining,
                fingerprint: read.rest,
            }),
        ))
    }
}

/// What a call over the filters reads of the requests they match that wait for a submission: the
/// first page after `after` by control and request ID, how many come after `after`, a digest of
/// their IDs and one of the IDs after the page, and how many at or before `after` do not hold the
/// value the action gives.
#[derive(FromRow, PartialEq)]
struct MatchingRead {
    page_controls: Vec<i64>,
    page_ids: Vec<i64>,
    count: i64,
    fingerprint: String,
    rest: String,
    passed_over: i64,
}

/// A SHA-256 digest, in lowercase hex, of the `(control, request)` IDs of the `ahead` rows the
/// clause that follows it selects, in their order.
const AHEAD_DIGEST: &str = "SELECT encode(sha256(convert_to(COALESCE(
        string_agg(ahead.control_id::text || '.' || ahead.id::text,',' ORDER BY ahead.position),''),
    'UTF8')),'hex') FROM ahead";

/// Reads the requests `filters` match that wait for a submission, around `after`, for a bulk
/// action that gives `target`.
async fn matching_read(
    connection: &mut PgConnection,
    member: &Member,
    filters: &Filters,
    after: Option<(i64, i64)>,
    target: Target<'_>,
) -> Result<MatchingRead, AppError> {
    let (assignee, due_on) = match target {
        Target::Assignee(assignee) => (Some(assignee), None),
        Target::DueOn(due_on) => (None, Some(due_on)),
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{ctes}, awaiting AS MATERIALIZED (
            SELECT matching.control_id,matching.id,
                   $8::bigint IS NOT NULL AND (matching.control_id,matching.id)<=($8,$9) AS behind,
                   CASE WHEN $11::text IS NOT NULL THEN matching.assignee_member_id<>$11
                        ELSE matching.due_on<>$12::date END AS differs
            FROM matching WHERE matching.awaiting_submission
         ), ahead AS MATERIALIZED (
            SELECT awaiting.control_id,awaiting.id,
                   row_number() OVER (ORDER BY awaiting.control_id,awaiting.id) AS position
            FROM awaiting WHERE NOT awaiting.behind
         )
         SELECT
            COALESCE((SELECT array_agg(ahead.control_id ORDER BY ahead.position) FROM ahead
                      WHERE ahead.position<=$10),'{{}}') AS page_controls,
            COALESCE((SELECT array_agg(ahead.id ORDER BY ahead.position) FROM ahead
                      WHERE ahead.position<=$10),'{{}}') AS page_ids,
            (SELECT count(*) FROM ahead) AS count,
            ({AHEAD_DIGEST}) AS fingerprint,
            ({AHEAD_DIGEST} WHERE ahead.position>$10) AS rest,
            (SELECT count(*) FROM awaiting WHERE awaiting.behind AND awaiting.differs) AS passed_over",
        ctes = register_ctes(),
    )))
    .bind(&member.workspace_id)
    .bind(filters.owners.as_deref())
    .bind(filters.no_owner)
    .bind(filters.controls.as_deref())
    .bind(filters.frameworks.as_deref())
    .bind(filters.states.as_deref())
    .bind(filters.search.as_deref())
    .bind(after.map(|(control_id, _)| control_id))
    .bind(after.map(|(_, id)| id))
    .bind(PAGE_SIZE as i64)
    .bind(assignee)
    .bind(due_on)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(Clone, Copy)]
enum BatchKind {
    Reassign,
    DueDate,
}

impl BatchKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reassign => "reassign",
            Self::DueDate => "due_date",
        }
    }
}

/// The requests of a batch as `(control, request)` IDs, in the order sent; refused when empty,
/// longer than a page, malformed or repeated.
fn batch_keys(requests: &[RegisterRequestKey]) -> Result<Vec<(i64, i64)>, AppError> {
    if requests.is_empty() || requests.len() > PAGE_SIZE {
        return Err(invalid());
    }
    let keys = requests
        .iter()
        .map(|key| Ok((positive_id(&key.control_id)?, positive_id(&key.id)?)))
        .collect::<Result<Vec<_>, AppError>>()?;
    if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
        return Err(invalid());
    }
    Ok(keys)
}

/// Locks the controls of a batch's requests, lowest ID first, so two batches that share controls
/// in another order wait for each other instead of deadlocking. Not found when one is unavailable
/// in this scope.
async fn lock_controls(
    connection: &mut PgConnection,
    member: &Member,
    keys: &[(i64, i64)],
) -> Result<(), AppError> {
    let controls: BTreeSet<i64> = keys.iter().map(|&(control_id, _)| control_id).collect();
    for control_id in controls {
        require_control(connection, member, control_id, true).await?;
        require_not_retired(connection, member, control_id).await?;
    }
    Ok(())
}

/// The recorded answer to an exact retry of batch `nonce`, or a conflict when the nonce was used
/// for something else. It first takes the nonce's lock until the transaction ends, so a retry
/// that races the first call waits for it and reads its answer.
async fn replay(
    connection: &mut PgConnection,
    member: &Member,
    nonce: &str,
    kind: BatchKind,
    digest: &[u8],
) -> Result<Option<BulkResult>, AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('evidence-request-batch'::text,$1::text,$2::text,$3::text)::text,0))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(nonce)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let recorded: Option<(String, Vec<u8>, DbJson<BulkResult>)> = sqlx::query_as(
        "SELECT kind,request_digest,result FROM control_evidence_request_batches
         WHERE (workspace_id,member_id,request_id)=($1,$2,$3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(nonce)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match recorded {
        None => Ok(None),
        Some((saved_kind, saved_digest, DbJson(result)))
            if saved_kind == kind.as_str() && saved_digest == digest =>
        {
            Ok(Some(result))
        }
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
    }
}

async fn record_batch(
    connection: &mut PgConnection,
    member: &Member,
    nonce: &str,
    kind: BatchKind,
    digest: &[u8],
    result: &BulkResult,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO control_evidence_request_batches (workspace_id,member_id,request_id,kind,request_digest,result)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(nonce)
    .bind(kind.as_str())
    .bind(digest)
    .bind(DbJson(result))
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

fn outcome(member: Member, result: BulkResult) -> Json<BulkOutcome> {
    Json(BulkOutcome {
        access: member,
        updated: result.updated,
        skipped: result.skipped,
        remaining: result.remaining,
        next_after: result.next_after,
        fingerprint: result.fingerprint,
    })
}

/// What a filter leaves for the next call: how many matching requests come after this call's, and
/// while any do, the last request this call reached and the fingerprint of those that come after.
fn rest(result: &mut BulkResult, keys: &[(i64, i64)], rest: Option<Rest>) {
    result.remaining = rest.as_ref().map(|rest| rest.remaining);
    let next = rest.filter(|rest| rest.remaining > 0);
    result.next_after = next
        .as_ref()
        .and_then(|_| keys.last())
        .map(|&(control_id, id)| key(control_id, id));
    result.fingerprint = next.map(|rest| rest.fingerprint);
}

fn key(control_id: i64, id: i64) -> RegisterRequestKey {
    RegisterRequestKey {
        control_id: control_id.to_string(),
        id: id.to_string(),
    }
}

fn skipped(control_id: i64, id: i64, reason: SkipReason) -> SkippedRequest {
    SkippedRequest {
        control_id: control_id.to_string(),
        id: id.to_string(),
        reason,
    }
}

#[utoipa::path(
    post, path="/api/workspace/evidence-requests/reassign", operation_id="reassignEvidenceRequests",
    request_body=BulkReassign,
    responses(
        (status=200, description="Original answer for an exact retry", body=BulkOutcome),
        (status=201, description="Each request that waits for a submission moved to the new assignee, with the reason kept and recorded in Activity; the others are listed as skipped. With matching, at most a page of the matching requests, and how many remain", body=BulkOutcome),
        (status=400, description="Invalid reason, assignee, request list or filters, or both a list and filters", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin or actor binding refused", body=ApiError),
        (status=404, description="A control, request or the assignee is unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused, or the requests the filters match changed since the register counted them or the previous call left them, so nothing was changed (evidence_requests_changed)", body=ApiError),
        (status=422, description="The assignee's role may not be asked for evidence (evidence_request_assignee_role_not_allowed)", body=ApiError),
        (status=500, description="The reassignment could not be recorded", body=ApiError)
    )
)]
pub async fn reassign(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassign>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !valid_id(&input.assignee_member_id) {
        return Err(invalid());
    }
    input.reason = text(&input.reason, TEXT_MAX)?;
    let selection = Selection::parse(&input.requests, input.matching.as_ref())?;
    let digest = Sha256::digest(
        match (&selection, &input.matching) {
            (Selection::Keys(keys), _) => {
                serde_json::to_vec(&(keys, &input.assignee_member_id, &input.reason))
            }
            (Selection::Matching { .. }, Some(matching)) => serde_json::to_vec(&(
                matching.digest_input(),
                &input.assignee_member_id,
                &input.reason,
            )),
            (Selection::Matching { .. }, None) => return Err(invalid()),
        }
        .map_err(|_| invalid())?,
    );
    let kind = BatchKind::Reassign;
    if let Some(result) = replay(&mut tx, &member, &input.request_id, kind, &digest).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(member, result)));
    }
    assignee_eligibility(&mut tx, &member.workspace_id, &input.assignee_member_id).await??;
    let (keys, remaining) = selection
        .lock(
            &mut tx,
            &member,
            Target::Assignee(&input.assignee_member_id),
        )
        .await?;
    let mut result = BulkResult::default();
    for (index, &(control_id, request_id)) in keys.iter().enumerate() {
        let request = by_id(&mut tx, &member, control_id, request_id).await?;
        if !request.awaiting_submission() {
            result
                .skipped
                .push(skipped(control_id, request_id, SkipReason::NotOpen));
            continue;
        }
        if request.assignee_member_id == input.assignee_member_id {
            result
                .skipped
                .push(skipped(control_id, request_id, SkipReason::Unchanged));
            continue;
        }
        sqlx::query(
            "INSERT INTO control_evidence_request_reassignments (workspace_id,control_id,evidence_request_id,
                 from_member_id,to_member_id,reason,reassigned_by_member_id,request_id,request_digest)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(request_id)
        .bind(&request.assignee_member_id)
        .bind(&input.assignee_member_id)
        .bind(&input.reason)
        .bind(&member.member_id)
        // A batch item's own key: a single reassignment's request ID never holds a dot.
        .bind(format!("{}.{index}", input.request_id))
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        sqlx::query(
            "UPDATE control_evidence_requests SET assignee_member_id=$4
             WHERE (workspace_id,control_id,id)=($1,$2,$3)",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(request_id)
        .bind(&input.assignee_member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_activity(
            &mut tx,
            &member,
            control_id,
            request.control_revision,
            ControlActivity::EvidenceRequestReassigned,
        )
        .await?;
        tell_assignee(
            &mut tx,
            &member.workspace_id,
            Some(&member.member_id),
            control_id,
            request_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
        result.updated.push(key(control_id, request_id));
    }
    rest(&mut result, &keys, remaining);
    record_batch(&mut tx, &member, &input.request_id, kind, &digest, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(member, result)))
}

#[utoipa::path(
    post, path="/api/workspace/evidence-requests/due-date", operation_id="changeEvidenceRequestDueDates",
    request_body=BulkDueDate,
    responses(
        (status=200, description="Original answer for an exact retry", body=BulkOutcome),
        (status=201, description="Each request that waits for a submission moved to the new due date, with the earlier date and the reason kept and recorded in Activity; the others are listed as skipped. With matching, at most a page of the matching requests, and how many remain", body=BulkOutcome),
        (status=400, description="Invalid reason, due date, request list or filters, both a list and filters, or a due date before today in UTC (invalid_due_date)", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin or actor binding refused", body=ApiError),
        (status=404, description="A control or request is unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused, or the requests the filters match changed since the register counted them or the previous call left them, so nothing was changed (evidence_requests_changed)", body=ApiError),
        (status=500, description="The new due dates could not be recorded", body=ApiError)
    )
)]
pub async fn change_due_date(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkDueDate>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkOutcome>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if !(1..=9999).contains(&input.due_on.year()) {
        return Err(invalid());
    }
    input.reason = text(&input.reason, TEXT_MAX)?;
    let selection = Selection::parse(&input.requests, input.matching.as_ref())?;
    let digest = Sha256::digest(
        match (&selection, &input.matching) {
            (Selection::Keys(keys), _) => serde_json::to_vec(&(keys, input.due_on, &input.reason)),
            (Selection::Matching { .. }, Some(matching)) => {
                serde_json::to_vec(&(matching.digest_input(), input.due_on, &input.reason))
            }
            (Selection::Matching { .. }, None) => return Err(invalid()),
        }
        .map_err(|_| invalid())?,
    );
    let kind = BatchKind::DueDate;
    if let Some(result) = replay(&mut tx, &member, &input.request_id, kind, &digest).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(member, result)));
    }
    let upcoming: bool =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT $1::date>={TODAY_UTC}")))
            .bind(input.due_on)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if !upcoming {
        return Err(invalid_code(ErrorCode::InvalidDueDate));
    }
    let (keys, remaining) = selection
        .lock(&mut tx, &member, Target::DueOn(input.due_on))
        .await?;
    let mut result = BulkResult::default();
    for &(control_id, request_id) in &keys {
        let request = by_id(&mut tx, &member, control_id, request_id).await?;
        if !request.awaiting_submission() {
            result
                .skipped
                .push(skipped(control_id, request_id, SkipReason::NotOpen));
            continue;
        }
        if request.due_on == input.due_on {
            result
                .skipped
                .push(skipped(control_id, request_id, SkipReason::Unchanged));
            continue;
        }
        let change: i64 = sqlx::query_scalar(
            "INSERT INTO control_evidence_request_due_changes (workspace_id,control_id,evidence_request_id,
                 from_due_on,to_due_on,reason,changed_by_member_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(request_id)
        .bind(request.due_on)
        .bind(input.due_on)
        .bind(&input.reason)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        sqlx::query(
            "UPDATE control_evidence_requests SET due_on=$4
             WHERE (workspace_id,control_id,id)=($1,$2,$3)",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(request_id)
        .bind(input.due_on)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_activity(
            &mut tx,
            &member,
            control_id,
            request.control_revision,
            ControlActivity::EvidenceRequestDueDateChanged(change),
        )
        .await?;
        result.updated.push(key(control_id, request_id));
    }
    rest(&mut result, &keys, remaining);
    record_batch(&mut tx, &member, &input.request_id, kind, &digest, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(member, result)))
}
