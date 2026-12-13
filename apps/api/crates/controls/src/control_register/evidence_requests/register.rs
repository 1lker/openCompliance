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
    pinned_request_fields, request_period_covered, roles,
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
    people::{self, NamesPeople},
    valid_id,
    validation::{positive_id, single_line_text, text},
};

/// Where a request stands, by the evidence-freshness rule of its control (the rule readiness
/// uses). A request still waiting for a submission past its due date is overdue. Otherwise it is
/// stale while its control's evidence is stale. Otherwise it is collected when a reviewer accepted
/// its latest submission as control evidence, or evidence covers the period it asks for before
/// anyone answered it, and that evidence is fresh. Any other request, whether it still waits,
/// waits for review or was rejected, is due soon while its control is due soon and never provided
/// otherwise.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RegisterState {
    Collected,
    DueSoon,
    Overdue,
    Stale,
    NeverProvided,
}

impl RegisterState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Collected => "collected",
            Self::DueSoon => "due_soon",
            Self::Overdue => "overdue",
            Self::Stale => "stale",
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
        Ok(Self {
            search,
            states,
            owners,
            no_owner,
            frameworks: ids(query.framework.as_deref())?,
            controls: ids(query.control.as_deref())?,
            cursor,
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
}

/// Requests by state, under the owner, framework and control filters but not the state filter.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RegisterCounts {
    collected: i64,
    due_soon: i64,
    overdue: i64,
    stale: i64,
    never_provided: i64,
    /// Every request the counts cover; the five states add up to it.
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
}

#[derive(FromRow)]
struct Snapshot {
    as_of: NaiveDate,
    matching: i64,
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

fn register_sql() -> String {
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
              AND ($11::text IS NULL
                   OR strpos(lower(classified.prompt), lower($11)) > 0
                   OR strpos(lower(classified.control_title), lower($11)) > 0
                   OR EXISTS (
                        SELECT 1 FROM framework_requirement_mappings mapping
                        JOIN framework_pack_requirements requirement
                          ON (requirement.workspace_id,requirement.id)=(mapping.workspace_id,mapping.requirement_id)
                        JOIN framework_packs pack ON (pack.workspace_id,pack.id)=(requirement.workspace_id,requirement.pack_id)
                        WHERE (mapping.workspace_id,mapping.control_id)=(classified.workspace_id,classified.control_id)
                          AND mapping.unmapped_at IS NULL
                          AND {PACK_ACTIVE}
                          AND (strpos(lower(requirement.identifier), lower($11)) > 0
                               OR strpos(lower(pack.name), lower($11)) > 0)))
         ), matching AS MATERIALIZED (
            SELECT filtered.* FROM filtered WHERE $6::text[] IS NULL OR filtered.state=ANY($6)
         ), page AS MATERIALIZED (
            SELECT matching.* FROM matching
            WHERE $7::date IS NULL OR (matching.due_on,matching.control_id,matching.id)>($7,$8,$9)
            ORDER BY matching.due_on,matching.control_id,matching.id LIMIT $10
         )
         SELECT input.as_of,
            (SELECT count(*) FROM matching) AS matching,
            (SELECT jsonb_build_object(
                'collected',count(*) FILTER (WHERE state='collected'),
                'dueSoon',count(*) FILTER (WHERE state='due_soon'),
                'overdue',count(*) FILTER (WHERE state='overdue'),
                'stale',count(*) FILTER (WHERE state='stale'),
                'neverProvided',count(*) FILTER (WHERE state='never_provided'),
                'total',count(*)) FROM filtered) AS counts,
            COALESCE((SELECT jsonb_agg(projection ORDER BY projection.due_on,projection.control_id::bigint,projection.id::bigint) FROM (
                SELECT {fields},{assignee} AS assignee,page.state,page.awaiting_submission,
                    COALESCE((SELECT jsonb_agg(jsonb_build_object('packId',pack.id::text,'framework',pack.name,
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
                         =(request.workspace_id,request.control_id,request.id)) AS last_submitted_at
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
            COALESCE((SELECT jsonb_agg(jsonb_build_object('id',pack.id::text,'name',pack.name) ORDER BY pack.name,pack.id)
                FROM framework_packs pack WHERE pack.workspace_id=$1 AND {PACK_ACTIVE}),'[]'::jsonb) AS frameworks
         FROM input",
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
        fields = pinned_request_fields(),
        assignee = person("request.assignee_member_id"),
        owner = person("held.assignee_member_id"),
    )
}

#[utoipa::path(
    get, path="/api/workspace/evidence-requests", operation_id="listEvidenceRegister",
    params(
        ("q"=Option<String>,Query,description="Text the request prompt, control title, or mapped requirement contains, ignoring case; at most 160 characters"),
        ("state"=Option<String>,Query,description="Comma-separated states: collected, due_soon, overdue, stale, never_provided"),
        ("owner"=Option<String>,Query,description="Comma-separated member IDs; none for requests whose assignee may no longer be asked"),
        ("framework"=Option<String>,Query,description="Comma-separated IDs of active framework packs"),
        ("control"=Option<String>,Query,description="Comma-separated control IDs"),
        ("afterDueOn"=Option<String>,Query,description="Due date from nextAfter"),
        ("afterControlId"=Option<String>,Query,description="Control ID from nextAfter"),
        ("afterId"=Option<String>,Query,description="Request ID from nextAfter")
    ),
    responses(
        (status=200, description="Every evidence request of the workspace with its state, counts by state and up to 30 requests, earliest due first", body=EvidenceRegister),
        (status=400, description="Invalid filter or cursor", body=ApiError),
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
    let snapshot: Snapshot = sqlx::query_as(&register_sql())
        .bind(&member.workspace_id)
        .bind(filters.owners.as_deref())
        .bind(filters.no_owner)
        .bind(filters.controls.as_deref())
        .bind(filters.frameworks.as_deref())
        .bind(filters.states.as_deref())
        .bind(filters.cursor.map(|(due, _, _)| due))
        .bind(filters.cursor.map(|(_, control, _)| control))
        .bind(filters.cursor.map(|(_, _, id)| id))
        .bind((PAGE_SIZE + 1) as i64)
        .bind(filters.search.as_deref())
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
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkOutcome {
    access: Member,
    updated: Vec<RegisterRequestKey>,
    skipped: Vec<SkippedRequest>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassign {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// One to 30 distinct requests.
    requests: Vec<RegisterRequestKey>,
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
    /// One to 30 distinct requests.
    requests: Vec<RegisterRequestKey>,
    due_on: NaiveDate,
    reason: String,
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
    })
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
        (status=201, description="Each request that waits for a submission moved to the new assignee, with the reason kept and recorded in Activity; the others are listed as skipped", body=BulkOutcome),
        (status=400, description="Invalid reason, assignee or request list", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin or actor binding refused", body=ApiError),
        (status=404, description="A control, request or the assignee is unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused", body=ApiError),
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
    let keys = batch_keys(&input.requests)?;
    let digest = Sha256::digest(
        serde_json::to_vec(&(&keys, &input.assignee_member_id, &input.reason))
            .map_err(|_| invalid())?,
    );
    let kind = BatchKind::Reassign;
    if let Some(result) = replay(&mut tx, &member, &input.request_id, kind, &digest).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(member, result)));
    }
    assignee_eligibility(&mut tx, &member.workspace_id, &input.assignee_member_id).await??;
    lock_controls(&mut tx, &member, &keys).await?;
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
        result.updated.push(key(control_id, request_id));
    }
    record_batch(&mut tx, &member, &input.request_id, kind, &digest, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(member, result)))
}

#[utoipa::path(
    post, path="/api/workspace/evidence-requests/due-date", operation_id="changeEvidenceRequestDueDates",
    request_body=BulkDueDate,
    responses(
        (status=200, description="Original answer for an exact retry", body=BulkOutcome),
        (status=201, description="Each request that waits for a submission moved to the new due date, with the earlier date and the reason kept and recorded in Activity; the others are listed as skipped", body=BulkOutcome),
        (status=400, description="Invalid reason, due date or request list, or a due date before today in UTC (invalid_due_date)", body=ApiError),
        (status=401, description="Sign-in required", body=ApiError),
        (status=403, description="Origin or actor binding refused", body=ApiError),
        (status=404, description="A control or request is unavailable in this scope", body=ApiError),
        (status=409, description="Request ID reused", body=ApiError),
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
    let keys = batch_keys(&input.requests)?;
    let digest = Sha256::digest(
        serde_json::to_vec(&(&keys, input.due_on, &input.reason)).map_err(|_| invalid())?,
    );
    let kind = BatchKind::DueDate;
    if let Some(result) = replay(&mut tx, &member, &input.request_id, kind, &digest).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, outcome(member, result)));
    }
    let upcoming: bool = sqlx::query_scalar(&format!("SELECT $1::date>={TODAY_UTC}"))
        .bind(input.due_on)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if !upcoming {
        return Err(invalid_code(ErrorCode::InvalidDueDate));
    }
    lock_controls(&mut tx, &member, &keys).await?;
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
    record_batch(&mut tx, &member, &input.request_id, kind, &digest, &result).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, outcome(member, result)))
}
