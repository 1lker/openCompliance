//! Populations an audit team samples from, and the samples it draws.
//!
//! The operator generates a population for the engagement's period: the complete list of one kind
//! of item from one source, frozen with its rule, row count, digest and completeness. Generating
//! again makes a new version and keeps the old one with its samples. The operator releases a
//! population to the audit team; only a member of the audit team draws samples, by hand or by a
//! recorded random draw that anyone holding the population can repeat (see [`draw`]). The
//! database keeps rows, draws and samples append-only (migration `0257_audit_populations.sql`).

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, NaiveDate, NaiveTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{AuditEngagement, AuditTarget, engagement_in_scope, event, team};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    attachment::CSV_BOM,
    canonical_json::sha256_prefixed,
    connector_contract::CoverageReason,
    csv_export::{CRLF, CsvSeparator, write_row},
    errors::{self, conflict, invalid, not_found},
    evidence_documents::names_as_seen_by,
    new_hires::{self, NewHireGap, NewHireRecord},
    offboarding::{self, OffboardingRecord},
    people::{self, NamesPeople, PersonRef, person_sql},
    validation::positive_id,
};

mod administrators;
mod draw;
mod github;
mod people_register;
mod records;

pub use administrators::AdministratorDirectory;

/// Rows one population may hold.
const MAX_ROWS: usize = 10_000;
/// Rows one manual pick may name.
const MAX_PICK: usize = 1_000;
/// Rows one page of a population carries.
const ROW_PAGE: i64 = 500;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PopulationKind {
    /// Pull requests merged in one GitHub repository during the period.
    GithubMergedPullRequests,
    /// People whose first day falls in the period, from the People register.
    PeopleJoined,
    /// People whose last day falls in the period, from the People register.
    PeopleLeft,
    /// The people on a policy acknowledgement roster frozen for the engagement.
    PolicyAcknowledgements,
    /// Exceptions to checks proposed in the period.
    CheckExceptions,
    /// Remediation tasks opened in the period.
    RemediationTasks,
    /// Accounts that held an administrator role when the directory was last read in full.
    AdministratorAccounts,
}

impl PopulationKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::GithubMergedPullRequests => "github_merged_pull_requests",
            Self::PeopleJoined => "people_joined",
            Self::PeopleLeft => "people_left",
            Self::PolicyAcknowledgements => "policy_acknowledgements",
            Self::CheckExceptions => "check_exceptions",
            Self::RemediationTasks => "remediation_tasks",
            Self::AdministratorAccounts => "administrator_accounts",
        }
    }
}

impl TryFrom<String> for PopulationKind {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "github_merged_pull_requests" => Ok(Self::GithubMergedPullRequests),
            "people_joined" => Ok(Self::PeopleJoined),
            "people_left" => Ok(Self::PeopleLeft),
            "policy_acknowledgements" => Ok(Self::PolicyAcknowledgements),
            "check_exceptions" => Ok(Self::CheckExceptions),
            "remediation_tasks" => Ok(Self::RemediationTasks),
            "administrator_accounts" => Ok(Self::AdministratorAccounts),
            _ => Err(value),
        }
    }
}

/// Whether the population can be shown to hold every item of its kind in the period.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PopulationCompleteness {
    /// The source covered the whole period and every item could be read.
    Complete,
    /// Part of the period was not covered, or some items could not be read: see `gaps`.
    Incomplete,
    /// The list is kept by hand; the product cannot show it is complete.
    Unverified,
}

impl PopulationCompleteness {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Unverified => "unverified",
        }
    }
}

impl TryFrom<String> for PopulationCompleteness {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "complete" => Ok(Self::Complete),
            "incomplete" => Ok(Self::Incomplete),
            "unverified" => Ok(Self::Unverified),
            _ => Err(value),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GapState {
    /// Only collection windows that recorded a failure cover the interval.
    Incomplete,
    /// No collection window covers the interval.
    NotCollected,
    /// No collection window covers the interval and the connector was not connected.
    NotConnected,
    /// Some captured items can no longer be read (removed under retention, or damaged).
    EvidenceUnavailable,
}

/// An interval of the period the source did not cover.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationGap {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    state: GapState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<CoverageReason>,
}

/// A population as it was built, before it is stored.
struct Built {
    /// The end of the period the rows cover: the requested end, or for a period still in
    /// progress, the end of the latest collection.
    until: DateTime<Utc>,
    source_key: String,
    source_label: String,
    rule: String,
    rows: Vec<NewRow>,
    completeness: PopulationCompleteness,
    gaps: Vec<PopulationGap>,
}

struct NewRow {
    item_key: String,
    label: String,
    occurred_at: DateTime<Utc>,
    facts: serde_json::Value,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationSummary {
    id: String,
    #[sqlx(try_from = "String")]
    kind: PopulationKind,
    source_label: String,
    /// The engagement control this population tests, if the operator named one.
    #[schema(required = true)]
    control_id: Option<String>,
    #[schema(required = true)]
    control_title: Option<String>,
    version: i32,
    /// Whether no newer version of this population exists.
    latest: bool,
    period_from: DateTime<Utc>,
    period_until: DateTime<Utc>,
    rule: String,
    row_count: i32,
    digest: String,
    #[sqlx(try_from = "String")]
    completeness: PopulationCompleteness,
    #[sqlx(json)]
    gaps: Vec<PopulationGap>,
    #[sqlx(json)]
    generated_by: PersonRef,
    generated_at: DateTime<Utc>,
    /// When the operator released it to the audit team.
    #[schema(required = true)]
    released_at: Option<DateTime<Utc>>,
    /// Rows the audit team has sampled.
    sample_count: i64,
    /// Sampled rows whose evidence the product does not hold yet.
    outstanding_samples: i64,
}

impl NamesPeople for PopulationSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.generated_by]
    }
}

/// Whether the product holds the evidence for a sampled row.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SampleEvidence {
    /// The row is its own evidence, a captured pull request with its approval result, or the audit
    /// team accepted an answer to the sample's request.
    Held,
    /// The audit team has not accepted an answer to the sample's request yet.
    Outstanding,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationRow {
    /// 1-based position in the population (oldest first).
    ordinal: i32,
    item_key: String,
    label: String,
    occurred_at: DateTime<Utc>,
    #[sqlx(json)]
    #[schema(value_type = Object)]
    facts: serde_json::Value,
    /// The draw that sampled this row, if one did.
    #[schema(required = true)]
    draw_id: Option<String>,
    /// For a sampled row, whether its evidence is held.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    evidence: Option<SampleEvidence>,
    /// Whether the sampled person has an offboarding record the audit team can open.
    #[sqlx(default)]
    offboarding_record: bool,
    /// Whether the sampled person has a new hire checklist the audit team can open.
    #[sqlx(default)]
    new_hire_record: bool,
    /// For a sampled person who joined and has no new hire checklist, why not.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    new_hire_gap: Option<NewHireGap>,
    /// The evidence request the draw opened for this sample, if its evidence was not held.
    #[schema(required = true)]
    request_id: Option<String>,
    /// That request's number in the engagement, shown as R-<number>.
    #[schema(required = true)]
    request_number: Option<i32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DrawMethod {
    /// The auditor picked the rows.
    Manual,
    /// The rows were drawn with `sha256-rank-v1` from the seed.
    Random,
}

impl TryFrom<String> for DrawMethod {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "manual" => Ok(Self::Manual),
            "random" => Ok(Self::Random),
            _ => Err(value),
        }
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationDraw {
    id: String,
    #[sqlx(try_from = "String")]
    method: DrawMethod,
    #[schema(required = true)]
    seed: Option<String>,
    #[schema(required = true)]
    algorithm: Option<String>,
    population_digest: String,
    size: i32,
    #[sqlx(json)]
    drawn_by: PersonRef,
    drawn_at: DateTime<Utc>,
    /// The ordinals the draw sampled, ascending.
    ordinals: Vec<i32>,
}

impl NamesPeople for PopulationDraw {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.drawn_by]
    }
}

/// A source the operator can build a population from.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationSource {
    kind: PopulationKind,
    /// The GitHub repository, for pull request populations.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    repository_id: Option<String>,
    /// The frozen acknowledgement roster, for policy acknowledgement populations.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    roster_id: Option<String>,
    /// The directory, for administrator account populations.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    directory: Option<AdministratorDirectory>,
    /// For administrator account populations, when the list the population would hold was read to
    /// its end. Left out when no read since the period started was complete: such a list is
    /// refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    read_at: Option<DateTime<Utc>>,
    /// Sent with true when `readAt` is left out although the last run missed nothing: running the
    /// connection again is all it takes. Otherwise the connection shows what could not be read.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    needs_run: bool,
    label: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementPopulations {
    access: Member,
    /// Newest first. The audit team sees released populations only.
    populations: Vec<PopulationSummary>,
    /// What the operator can generate from; empty for the audit team.
    sources: Vec<PopulationSource>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationDetail {
    access: Member,
    population: PopulationSummary,
    /// Up to 500 rows in population order, from `after`.
    rows: Vec<PopulationRow>,
    /// Pass as `after` for the next page.
    #[schema(required = true)]
    next_after: Option<i32>,
    /// Oldest first.
    draws: Vec<PopulationDraw>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PopulationResponse {
    access: Member,
    population: PopulationSummary,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DrawResponse {
    access: Member,
    population: PopulationSummary,
    draw: PopulationDraw,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeneratePopulation {
    workspace_id: String,
    member_id: String,
    kind: PopulationKind,
    /// The GitHub repository, for pull request populations.
    #[serde(default)]
    repository_id: Option<String>,
    /// The frozen acknowledgement roster of the engagement, for policy acknowledgement
    /// populations.
    #[serde(default)]
    roster_id: Option<String>,
    /// The directory, for administrator account populations. Google Workspace when left out.
    #[serde(default)]
    directory: Option<AdministratorDirectory>,
    /// An engagement control the population tests.
    #[serde(default)]
    control_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleasePopulation {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DrawSamples {
    workspace_id: String,
    member_id: String,
    method: DrawMethod,
    /// For a random draw: how many rows to draw.
    #[serde(default)]
    size: Option<u32>,
    /// For a random draw: the seed. One is chosen at random when left out.
    #[serde(default)]
    seed: Option<String>,
    /// For a manual pick: the ordinals of the rows.
    #[serde(default)]
    #[schema(max_items = 1000)]
    ordinals: Option<Vec<i32>>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RowPageQuery {
    /// `nextAfter` from the preceding page.
    after: Option<i32>,
}

fn actor(workspace_id: &str, member_id: &str, member: &Member) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// The engagement's period: from its first moment to the first moment after it.
fn period(engagement: &AuditEngagement) -> (DateTime<Utc>, DateTime<Utc>) {
    (
        engagement.period_from.and_time(NaiveTime::MIN).and_utc(),
        engagement.period_until.and_time(NaiveTime::MIN).and_utc(),
    )
}

/// Summary columns of populations aliased `p`; `$1` is the workspace.
fn summary_sql(where_clause: &str) -> String {
    let generated_by = person_sql!("p.workspace_id", "p.generated_by_member_id");
    format!(
        "SELECT p.id::text AS id, p.kind, p.source_label, p.control_id::text AS control_id,
                (SELECT COALESCE(rev.definition->>'title', c.title)
                 FROM audit_engagement_controls s
                 JOIN program_controls c ON (c.workspace_id, c.id) = (s.workspace_id, s.control_id)
                 LEFT JOIN program_control_revisions rev
                   ON (rev.workspace_id, rev.control_id, rev.revision)
                    = (s.workspace_id, s.control_id, s.control_revision)
                 WHERE (s.workspace_id, s.engagement_id, s.control_id)
                     = (p.workspace_id, p.engagement_id, p.control_id)) AS control_title,
                p.version,
                NOT EXISTS (
                    SELECT 1 FROM audit_engagement_populations newer
                    WHERE (newer.workspace_id, newer.engagement_id, newer.kind, newer.source_key)
                        = (p.workspace_id, p.engagement_id, p.kind, p.source_key)
                      AND newer.control_id IS NOT DISTINCT FROM p.control_id
                      AND newer.version > p.version
                ) AS latest,
                p.period_from, p.period_until, p.rule, p.row_count, p.digest, p.completeness,
                p.gaps, {generated_by} AS generated_by, p.generated_at, p.released_at,
                (SELECT count(*) FROM audit_engagement_population_samples s
                 WHERE (s.workspace_id, s.population_id) = (p.workspace_id, p.id)) AS sample_count,
                CASE WHEN p.kind = 'github_merged_pull_requests' THEN 0
                     ELSE (SELECT count(*) FROM audit_engagement_population_samples s
                           WHERE (s.workspace_id, s.population_id) = (p.workspace_id, p.id)
                             AND NOT EXISTS (
                                 SELECT 1 FROM audit_engagement_requests q
                                 WHERE (q.workspace_id, q.population_id, q.sample_ordinal)
                                     = (s.workspace_id, s.population_id, s.ordinal)
                                   AND q.state = 'accepted'))
                END AS outstanding_samples
         FROM audit_engagement_populations p
         WHERE p.workspace_id = $1 AND {where_clause}"
    )
}

/// The population of the engagement in this member's scope: every one for the operator, a
/// released one for the audit team. Anything else reads as missing.
async fn population_in_scope(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    population_id: &str,
) -> Result<PopulationSummary, AppError> {
    let id = positive_id(population_id).map_err(|_| not_found())?;
    let mut summary = sqlx::query_as::<_, PopulationSummary>(sqlx::AssertSqlSafe(summary_sql(
        "p.engagement_id = $2 AND p.id = $3 AND ($4 OR p.released_at IS NOT NULL)",
    )))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(id)
    .bind(member.is_operator())
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut summary]);
    Ok(summary)
}

async fn draws(
    connection: &mut PgConnection,
    member: &Member,
    population_id: &str,
) -> Result<Vec<PopulationDraw>, AppError> {
    draws_as(connection, &member.workspace_id, member.role, population_id).await
}

async fn draws_as(
    connection: &mut PgConnection,
    workspace_id: &str,
    viewer: access::Role,
    population_id: &str,
) -> Result<Vec<PopulationDraw>, AppError> {
    let drawn_by = person_sql!("d.workspace_id", "d.drawn_by_member_id");
    let mut draws = sqlx::query_as::<_, PopulationDraw>(sqlx::AssertSqlSafe(format!(
        "SELECT d.id::text AS id, d.method, d.seed, d.algorithm, d.population_digest, d.size,
                {drawn_by} AS drawn_by, d.drawn_at,
                ARRAY(SELECT s.ordinal FROM audit_engagement_population_samples s
                      WHERE (s.workspace_id, s.population_id, s.draw_id)
                          = (d.workspace_id, d.population_id, d.id)
                      ORDER BY s.ordinal) AS ordinals
         FROM audit_engagement_population_draws d
         WHERE d.workspace_id = $1 AND d.population_id = $2::bigint
         ORDER BY d.drawn_at, d.id"
    )))
    .bind(workspace_id)
    .bind(population_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    people::as_seen_by(viewer, &mut draws);
    Ok(draws)
}

/// SQL predicate: population row `r` of a "people who left" population has an offboarding record,
/// the departure of that person on that last day.
const HAS_OFFBOARDING_RECORD: &str = "EXISTS (
    SELECT 1 FROM policy_directory_person_departures departure
    WHERE departure.workspace_id = r.workspace_id
      AND 'person:' || departure.person_id = r.item_key
      AND departure.left_on::text = r.facts->>'date'
      AND departure.undone_at IS NULL)";

/// Whether a row of this kind is its own evidence. Only a captured pull request is: every other
/// sample is answered through the evidence request its draw opens. A leaver's offboarding record
/// or a new hire's checklist is shown with the sample but never settles it, because something may
/// still be open in it.
const fn holds_evidence(kind: PopulationKind) -> bool {
    matches!(kind, PopulationKind::GithubMergedPullRequests)
}

/// The canonical digest of a population: its kind, source, period and rows in order.
fn digest(
    kind: PopulationKind,
    source_key: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    rows: &[NewRow],
) -> String {
    sha256_prefixed(&canonical_bytes(kind, source_key, from, until, rows))
}

/// The canonical JSON of a population whose SHA-256 is its digest. The handoff package carries
/// these exact bytes, so anyone can check the digest without the product.
fn canonical_bytes(
    kind: PopulationKind,
    source_key: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    rows: &[NewRow],
) -> Vec<u8> {
    let mut value = json!({
        "kind": kind.as_str(),
        "sourceKey": source_key,
        "periodFrom": from.to_rfc3339_opts(SecondsFormat::Secs, true),
        "periodUntil": until.to_rfc3339_opts(SecondsFormat::Secs, true),
        "rows": rows.iter().enumerate().map(|(index, row)| json!({
            "ordinal": index + 1,
            "itemKey": row.item_key,
            "label": row.label,
            "occurredAt": row.occurred_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            "facts": row.facts,
        })).collect::<Vec<_>>(),
    });
    value.sort_all_objects();
    serde_json::to_vec(&value).expect("population JSON serializes")
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/populations", operation_id = "listAuditEngagementPopulations",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Populations of the engagement, newest first; the audit team sees released ones only", body = EngagementPopulations),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngagementPopulations>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let mut populations = sqlx::query_as::<_, PopulationSummary>(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY p.generated_at DESC, p.id DESC",
        summary_sql("p.engagement_id = $2 AND ($3 OR p.released_at IS NOT NULL)")
    )))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(member.is_operator())
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut sources = Vec::new();
    if member.is_operator() {
        for (repository_id, label) in
            github::sources(&mut tx, state.evidence_store.as_ref(), &member.workspace_id).await?
        {
            sources.push(PopulationSource {
                kind: PopulationKind::GithubMergedPullRequests,
                repository_id: Some(repository_id),
                roster_id: None,
                directory: None,
                read_at: None,
                needs_run: false,
                label,
            });
        }
        let record_sources = [
            (PopulationKind::PeopleJoined, "People register"),
            (PopulationKind::PeopleLeft, "People register"),
            (PopulationKind::CheckExceptions, "Check exceptions"),
            (PopulationKind::RemediationTasks, "Remediation tasks"),
        ];
        for (kind, label) in record_sources {
            sources.push(PopulationSource {
                kind,
                repository_id: None,
                roster_id: None,
                directory: None,
                read_at: None,
                needs_run: false,
                label: label.to_owned(),
            });
        }
        let (from, until) = period(&engagement);
        for source in administrators::sources(&mut tx, &member.workspace_id, from, until).await? {
            sources.push(PopulationSource {
                kind: PopulationKind::AdministratorAccounts,
                repository_id: None,
                roster_id: None,
                directory: Some(source.directory),
                read_at: source.read_at,
                needs_run: source.needs_run,
                label: source.directory.label().to_owned(),
            });
        }
        for (roster_id, label) in
            records::roster_sources(&mut tx, &member.workspace_id, &engagement.id).await?
        {
            sources.push(PopulationSource {
                kind: PopulationKind::PolicyAcknowledgements,
                repository_id: None,
                roster_id: Some(roster_id),
                directory: None,
                read_at: None,
                needs_run: false,
                label,
            });
        }
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_read",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut populations);
    Ok(Json(EngagementPopulations {
        access: member,
        populations,
        sources,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/populations", operation_id = "generateAuditEngagementPopulation",
    params(("id" = String, Path, description = "Audit engagement ID")), request_body = GeneratePopulation,
    responses(
        (status = 201, description = "Population generated and frozen as a new version", body = PopulationResponse),
        (status = 400, description = "Invalid kind, source or control", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or source unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked, its period has not started, the control is not in the engagement, the population is too large, or no complete list of administrators was read since the period started", body = ApiError)
    )
)]
pub async fn generate(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<GeneratePopulation>, JsonRejection>,
) -> Result<(StatusCode, Json<PopulationResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let (repository_id, roster_id) = match (
        input.kind,
        input.repository_id.as_deref(),
        input.roster_id.as_deref(),
    ) {
        (PopulationKind::GithubMergedPullRequests, Some(repository), None) => {
            positive_id(repository)?;
            (Some(repository.to_owned()), None)
        }
        (PopulationKind::PolicyAcknowledgements, None, Some(roster)) => {
            (None, Some(positive_id(roster)?))
        }
        (PopulationKind::GithubMergedPullRequests | PopulationKind::PolicyAcknowledgements, ..) => {
            return Err(invalid());
        }
        (_, None, None) => (None, None),
        _ => return Err(invalid()),
    };
    if input.directory.is_some() && input.kind != PopulationKind::AdministratorAccounts {
        return Err(invalid());
    }
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    if let Some(control) = control_id {
        let pinned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_engagement_controls
                            WHERE workspace_id = $1 AND engagement_id = $2 AND control_id = $3)",
        )
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(control)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !pinned {
            return Err(conflict(ErrorCode::ControlNotInEngagement));
        }
    }
    let now = sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let (from, period_until) = period(&engagement);
    let until = period_until.min(now);
    if from >= until {
        return Err(conflict(ErrorCode::PopulationPeriodNotStarted));
    }
    let built = match repository_id {
        Some(repository) => github::build(
            &mut tx,
            state.evidence_store.as_ref(),
            &member.workspace_id,
            &repository,
            from,
            until,
            until == now,
        )
        .await?
        .ok_or_else(not_found)?,
        None if matches!(
            input.kind,
            PopulationKind::PeopleJoined | PopulationKind::PeopleLeft
        ) =>
        {
            people_register::build(&mut tx, &member.workspace_id, input.kind, from, until).await?
        }
        None if input.kind == PopulationKind::AdministratorAccounts => {
            administrators::build(
                &mut tx,
                &member.workspace_id,
                input
                    .directory
                    .unwrap_or(AdministratorDirectory::GoogleWorkspace),
                from,
                until,
            )
            .await?
        }
        None => records::build(
            &mut tx,
            &member.workspace_id,
            &engagement.id,
            input.kind,
            roster_id,
            from,
            until,
        )
        .await?
        .ok_or_else(not_found)?,
    };
    if built.rows.len() > MAX_ROWS {
        return Err(conflict(ErrorCode::PopulationTooLarge));
    }
    let until = built.until;
    let digest = digest(input.kind, &built.source_key, from, until, &built.rows);
    let gaps = serde_json::to_value(&built.gaps).map_err(|_| invalid())?;
    let population_id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_populations
             (workspace_id, engagement_id, kind, source_key, source_label, control_id, version,
              period_from, period_until, rule, row_count, digest, completeness, gaps,
              generated_by_member_id)
         SELECT $1, $2, $3, $4, $5, $6,
                COALESCE((SELECT max(version) FROM audit_engagement_populations
                          WHERE workspace_id = $1 AND engagement_id = $2 AND kind = $3
                            AND source_key = $4 AND control_id IS NOT DISTINCT FROM $6), 0) + 1,
                $7, $8, $9, $10, $11, $12, $13, $14
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(input.kind.as_str())
    .bind(&built.source_key)
    .bind(&built.source_label)
    .bind(control_id)
    .bind(from)
    .bind(until)
    .bind(&built.rule)
    .bind(i32::try_from(built.rows.len()).unwrap_or(i32::MAX))
    .bind(&digest)
    .bind(built.completeness.as_str())
    .bind(sqlx::types::Json(&gaps))
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    for (chunk_index, chunk) in built.rows.chunks(1000).enumerate() {
        let offset = i32::try_from(chunk_index * 1000).unwrap_or(i32::MAX);
        let ordinals: Vec<i32> = (1..=i32::try_from(chunk.len()).unwrap_or(0))
            .map(|ordinal| offset + ordinal)
            .collect();
        let keys: Vec<&str> = chunk.iter().map(|row| row.item_key.as_str()).collect();
        let labels: Vec<&str> = chunk.iter().map(|row| row.label.as_str()).collect();
        let times: Vec<DateTime<Utc>> = chunk.iter().map(|row| row.occurred_at).collect();
        let facts: Vec<sqlx::types::Json<&serde_json::Value>> = chunk
            .iter()
            .map(|row| sqlx::types::Json(&row.facts))
            .collect();
        sqlx::query(
            "INSERT INTO audit_engagement_population_rows
                 (workspace_id, population_id, ordinal, item_key, label, occurred_at, facts)
             SELECT $1, $2, ordinal, item_key, label, occurred_at, facts
             FROM unnest($3::int[], $4::text[], $5::text[], $6::timestamptz[], $7::jsonb[])
                  AS row (ordinal, item_key, label, occurred_at, facts)",
        )
        .bind(&member.workspace_id)
        .bind(population_id)
        .bind(&ordinals)
        .bind(&keys)
        .bind(&labels)
        .bind(&times)
        .bind(&facts)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    let population_key = population_id.to_string();
    event(
        &mut tx,
        &member,
        "audit_population_generated",
        AuditTarget::Population(&id, &population_key),
    )
    .await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_key).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PopulationResponse {
            access: member,
            population,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/populations/{population_id}", operation_id = "getAuditEngagementPopulation",
    params(("id" = String, Path, description = "Audit engagement ID"), ("population_id" = String, Path, description = "Population ID"), RowPageQuery),
    responses(
        (status = 200, description = "The population, a page of its rows, and every draw", body = PopulationDetail),
        (status = 400, description = "Invalid page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Population unavailable in this scope", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path((id, population_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<RowPageQuery>, QueryRejection>,
) -> Result<Json<PopulationDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(page) = query.map_err(|_| invalid())?;
    let after = page.after.unwrap_or(0);
    if after < 0 {
        return Err(invalid());
    }
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_id).await?;
    let has_new_hire_record = new_hires::has_record_sql();
    let new_hire_gap = new_hires::gap_sql();
    let mut rows = sqlx::query_as::<_, PopulationRow>(
        sqlx::AssertSqlSafe(format!(
            "SELECT r.ordinal, r.item_key, r.label, r.occurred_at, r.facts, s.draw_id::text AS draw_id,
                (s.draw_id IS NOT NULL AND {HAS_OFFBOARDING_RECORD}) AS offboarding_record,
                (s.draw_id IS NOT NULL AND {has_new_hire_record}) AS new_hire_record,
                CASE WHEN s.draw_id IS NOT NULL AND r.item_key LIKE 'person:%'
                          AND NOT {has_new_hire_record}
                     THEN {new_hire_gap} END AS new_hire_gap,
                request.id::text AS request_id, request.number AS request_number
         FROM audit_engagement_population_rows r
         LEFT JOIN audit_engagement_population_samples s
           ON (s.workspace_id, s.population_id, s.ordinal) = (r.workspace_id, r.population_id, r.ordinal)
         LEFT JOIN LATERAL (
             SELECT q.id, q.number, q.state FROM audit_engagement_requests q
             WHERE (q.workspace_id, q.population_id, q.sample_ordinal)
                 = (s.workspace_id, s.population_id, s.ordinal)
             ORDER BY (q.state = 'accepted') DESC, (q.state = 'withdrawn'), q.number
             LIMIT 1
         ) request ON true
         WHERE r.workspace_id = $1 AND r.population_id = $2::bigint AND r.ordinal > $3
         ORDER BY r.ordinal
         LIMIT $4"
        )),
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .bind(after)
    .bind(ROW_PAGE + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = if rows.len() as i64 > ROW_PAGE {
        rows.truncate(ROW_PAGE as usize);
        rows.last().map(|row| row.ordinal)
    } else {
        None
    };
    let accepted: BTreeSet<i32> = sqlx::query_scalar(
        "SELECT sample_ordinal FROM audit_engagement_requests
         WHERE workspace_id = $1 AND population_id = $2::bigint AND state = 'accepted'",
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .collect();
    for row in &mut rows {
        row.offboarding_record &= population.kind == PopulationKind::PeopleLeft;
        row.new_hire_record &= population.kind == PopulationKind::PeopleJoined;
        row.new_hire_gap = row
            .new_hire_gap
            .filter(|_| population.kind == PopulationKind::PeopleJoined);
        if row.draw_id.is_some() {
            row.evidence = Some(
                if holds_evidence(population.kind) || accepted.contains(&row.ordinal) {
                    SampleEvidence::Held
                } else {
                    SampleEvidence::Outstanding
                },
            );
        }
    }
    let draws = draws(&mut tx, &member, &population.id).await?;
    event(
        &mut tx,
        &member,
        "audit_population_read",
        AuditTarget::Population(&id, &population.id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PopulationDetail {
        access: member,
        population,
        rows,
        next_after,
        draws,
    }))
}

/// The person and the day a sampled row of a people population names. Only a sampled row shares its
/// record: the rest of the population stays a list of names.
async fn sampled_person(
    connection: &mut PgConnection,
    workspace: &str,
    population: &str,
    ordinal: i32,
) -> Result<(i64, NaiveDate), AppError> {
    let sampled = sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT r.facts->>'personId', r.facts->>'date'
         FROM audit_engagement_population_rows r
         JOIN audit_engagement_population_samples s
           ON (s.workspace_id, s.population_id, s.ordinal) = (r.workspace_id, r.population_id, r.ordinal)
         WHERE r.workspace_id = $1 AND r.population_id = $2::bigint AND r.ordinal = $3",
    )
    .bind(workspace)
    .bind(population)
    .bind(ordinal)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let person = sampled.0.and_then(|raw| raw.parse::<i64>().ok());
    let day = sampled.1.and_then(|raw| raw.parse::<NaiveDate>().ok());
    person.zip(day).ok_or_else(not_found)
}

/// The offboarding record of a sampled leaver.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SampledOffboarding {
    access: Member,
    record: OffboardingRecord,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/populations/{population_id}/samples/{ordinal}/offboarding", operation_id = "getAuditEngagementSampledOffboarding",
    params(("id" = String, Path, description = "Audit engagement ID"), ("population_id" = String, Path, description = "Population ID"), ("ordinal" = String, Path, description = "The sampled row's position in the population")),
    responses(
        (status = 200, description = "The offboarding record of a sampled leaver: every system their access was removed from and what proves it. The audit team sees the proof documents the engagement shares with it", body = SampledOffboarding),
        (status = 400, description = "Invalid position", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Population unavailable in this scope, the row was not sampled, or the leaver has no offboarding record", body = ApiError)
    )
)]
pub async fn sampled_offboarding(
    State(state): State<AppState>,
    Path((id, population_id, ordinal)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<SampledOffboarding>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let ordinal = i32::try_from(positive_id(&ordinal)?).map_err(|_| invalid())?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_id).await?;
    if population.kind != PopulationKind::PeopleLeft {
        return Err(not_found());
    }
    let (person, left_on) =
        sampled_person(&mut tx, &member.workspace_id, &population.id, ordinal).await?;
    let shared_with = member.reviewer_scope().map(|_| engagement.id.as_str());
    let mut record =
        offboarding::sampled_record(&mut tx, &member.workspace_id, person, left_on, shared_with)
            .await?
            .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut record]);
    names_as_seen_by(&member, [&mut record]);
    event(
        &mut tx,
        &member,
        "audit_population_read",
        AuditTarget::Population(&id, &population.id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SampledOffboarding {
        access: member,
        record,
    }))
}

/// The checklist of a sampled new hire.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SampledNewHire {
    access: Member,
    record: NewHireRecord,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/populations/{population_id}/samples/{ordinal}/new-hire", operation_id = "getAuditEngagementSampledNewHire",
    params(("id" = String, Path, description = "Audit engagement ID"), ("population_id" = String, Path, description = "Population ID"), ("ordinal" = String, Path, description = "The sampled row's position in the population")),
    responses(
        (status = 200, description = "The checklist of a sampled new hire: every step asked of or for them and what proves it. The audit team sees the proof documents the engagement shares with it", body = SampledNewHire),
        (status = 400, description = "Invalid position", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Population unavailable in this scope, the row was not sampled, or the person has no new hire checklist", body = ApiError)
    )
)]
pub async fn sampled_new_hire(
    State(state): State<AppState>,
    Path((id, population_id, ordinal)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<SampledNewHire>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let ordinal = i32::try_from(positive_id(&ordinal)?).map_err(|_| invalid())?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_id).await?;
    if population.kind != PopulationKind::PeopleJoined {
        return Err(not_found());
    }
    let (person, joined_on) =
        sampled_person(&mut tx, &member.workspace_id, &population.id, ordinal).await?;
    let shared_with = member.reviewer_scope().map(|_| engagement.id.as_str());
    let mut record = new_hires::sampled_record(
        &mut tx,
        &member.workspace_id,
        person,
        joined_on,
        shared_with,
    )
    .await?
    .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut record]);
    names_as_seen_by(&member, [&mut record]);
    event(
        &mut tx,
        &member,
        "audit_population_read",
        AuditTarget::Population(&id, &population.id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SampledNewHire {
        access: member,
        record,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/populations/{population_id}/release", operation_id = "releaseAuditEngagementPopulation",
    params(("id" = String, Path, description = "Audit engagement ID"), ("population_id" = String, Path, description = "Population ID")),
    request_body = ReleasePopulation,
    responses(
        (status = 200, description = "Population released to the audit team (or already released)", body = PopulationResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Population unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked", body = ApiError)
    )
)]
pub async fn release(
    State(state): State<AppState>,
    Path((id, population_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReleasePopulation>, JsonRejection>,
) -> Result<Json<PopulationResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_id).await?;
    if population.released_at.is_some() {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(PopulationResponse {
            access: member,
            population,
        }));
    }
    team::require_changeable(&engagement)?;
    sqlx::query(
        "UPDATE audit_engagement_populations
         SET released_at = statement_timestamp(), released_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2::bigint AND released_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    event(
        &mut tx,
        &member,
        "audit_population_released",
        AuditTarget::Population(&id, &population.id),
    )
    .await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population.id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PopulationResponse {
        access: member,
        population,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/populations/{population_id}/draws", operation_id = "drawAuditEngagementSamples",
    params(("id" = String, Path, description = "Audit engagement ID"), ("population_id" = String, Path, description = "Population ID")),
    request_body = DrawSamples,
    responses(
        (status = 201, description = "Samples drawn and recorded", body = DrawResponse),
        (status = 400, description = "Invalid method, size, seed or rows", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only the audit team draws samples; origin or actor binding refused", body = ApiError),
        (status = 404, description = "Population unavailable in this scope", body = ApiError),
        (status = 409, description = "Fewer rows are left to sample than requested, a row is already sampled, the engagement is completed or revoked, or it would hold more evidence requests than it may", body = ApiError)
    )
)]
pub async fn draw_samples(
    State(state): State<AppState>,
    Path((id, population_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DrawSamples>, JsonRejection>,
) -> Result<(StatusCode, Json<DrawResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_id).await?;
    if population.released_at.is_none() {
        return Err(not_found());
    }
    // One draw at a time per population: later draws rank against the rows already sampled.
    sqlx::query(
        "SELECT 1 FROM audit_engagement_populations
         WHERE workspace_id = $1 AND id = $2::bigint FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let already: BTreeSet<i32> = sqlx::query_scalar(
        "SELECT ordinal FROM audit_engagement_population_samples
         WHERE workspace_id = $1 AND population_id = $2::bigint",
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .collect();
    let (seed, ordinals) = match (input.method, input.size, input.seed, input.ordinals) {
        (DrawMethod::Random, Some(size), seed, None) => {
            let size = usize::try_from(size).map_err(|_| invalid())?;
            if size == 0 || size > MAX_ROWS {
                return Err(invalid());
            }
            let seed = match seed {
                Some(seed) if draw::valid_seed(&seed) => seed,
                Some(_) => return Err(invalid()),
                None => access::random_token()
                    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?,
            };
            let ordinals = draw::random(
                &seed,
                &population.digest,
                population.row_count,
                size,
                &already,
            )
            .ok_or_else(|| conflict(ErrorCode::SampleTooLarge))?;
            (Some(seed), ordinals)
        }
        (DrawMethod::Manual, None, None, Some(mut ordinals)) => {
            ordinals.sort_unstable();
            if ordinals.is_empty()
                || ordinals.len() > MAX_PICK
                || ordinals.windows(2).any(|pair| pair[0] == pair[1])
                || ordinals
                    .iter()
                    .any(|ordinal| !(1..=population.row_count).contains(ordinal))
            {
                return Err(invalid());
            }
            if ordinals.iter().any(|ordinal| already.contains(ordinal)) {
                return Err(conflict(ErrorCode::SampleTooLarge));
            }
            (None, ordinals)
        }
        _ => return Err(invalid()),
    };
    let draw_id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_population_draws
             (workspace_id, population_id, method, seed, algorithm, population_digest, size,
              drawn_by_member_id)
         VALUES ($1, $2::bigint, $3, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .bind(match input.method {
        DrawMethod::Manual => "manual",
        DrawMethod::Random => "random",
    })
    .bind(&seed)
    .bind(seed.as_ref().map(|_| draw::ALGORITHM))
    .bind(&population.digest)
    .bind(i32::try_from(ordinals.len()).unwrap_or(i32::MAX))
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO audit_engagement_population_samples (workspace_id, population_id, ordinal, draw_id)
         SELECT $1, $2::bigint, ordinal, $4 FROM unnest($3::int[]) AS ordinal",
    )
    .bind(&member.workspace_id)
    .bind(&population.id)
    .bind(&ordinals)
    .bind(draw_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if !holds_evidence(population.kind) {
        super::requests::open_for_samples(
            &mut tx,
            &member,
            &engagement,
            &population.id,
            population.control_id.as_deref(),
            &ordinals,
        )
        .await?;
    }
    event(
        &mut tx,
        &member,
        "audit_population_sample_drawn",
        AuditTarget::Population(&id, &population.id),
    )
    .await?;
    let draw_key = draw_id.to_string();
    let draw = draws(&mut tx, &member, &population.id)
        .await?
        .into_iter()
        .find(|draw| draw.id == draw_key)
        .ok_or_else(|| AppError::internal(ErrorCode::AccessUnavailable))?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population.id).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(DrawResponse {
            access: member,
            population,
            draw,
        }),
    ))
}

/// Every row as CSV, with the draw that sampled it.
fn rows_csv(rows: &[PopulationRow]) -> Result<Vec<u8>, AppError> {
    let fail = |_| AppError::internal(ErrorCode::ExportUnavailable);
    let mut out = CSV_BOM.as_bytes().to_vec();
    write_row(
        &mut out,
        [
            "ordinal",
            "item",
            "label",
            "occurred_at",
            "sampled_by_draw",
            "facts",
        ],
        CsvSeparator::Comma,
        CRLF,
    )
    .map_err(fail)?;
    for row in rows {
        write_row(
            &mut out,
            [
                row.ordinal.to_string().as_str(),
                &row.item_key,
                &row.label,
                &row.occurred_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                row.draw_id.as_deref().unwrap_or_default(),
                &row.facts.to_string(),
            ],
            CsvSeparator::Comma,
            CRLF,
        )
        .map_err(fail)?;
    }
    Ok(out)
}

/// Rows of a population in order, each with the draw that sampled it.
async fn all_rows(
    connection: &mut PgConnection,
    workspace_id: &str,
    population_id: &str,
) -> Result<Vec<PopulationRow>, AppError> {
    sqlx::query_as::<_, PopulationRow>(
        "SELECT r.ordinal, r.item_key, r.label, r.occurred_at, r.facts, s.draw_id::text AS draw_id,
                request.id::text AS request_id, request.number AS request_number
         FROM audit_engagement_population_rows r
         LEFT JOIN audit_engagement_population_samples s
           ON (s.workspace_id, s.population_id, s.ordinal) = (r.workspace_id, r.population_id, r.ordinal)
         LEFT JOIN LATERAL (
             SELECT q.id, q.number, q.state FROM audit_engagement_requests q
             WHERE (q.workspace_id, q.population_id, q.sample_ordinal)
                 = (s.workspace_id, s.population_id, s.ordinal)
             ORDER BY (q.state = 'accepted') DESC, (q.state = 'withdrawn'), q.number
             LIMIT 1
         ) request ON true
         WHERE r.workspace_id = $1 AND r.population_id = $2::bigint
         ORDER BY r.ordinal",
    )
    .bind(workspace_id)
    .bind(population_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/populations/{population_id}/export", operation_id = "exportAuditEngagementPopulation",
    params(("id" = String, Path, description = "Audit engagement ID"), ("population_id" = String, Path, description = "Population ID")),
    responses(
        (status = 200, description = "Every row as CSV, with the draw that sampled it", content_type = "text/csv", body = String),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Population unavailable in this scope", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    Path((id, population_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let population = population_in_scope(&mut tx, &member, &engagement, &population_id).await?;
    let rows = all_rows(&mut tx, &member.workspace_id, &population.id).await?;
    event(
        &mut tx,
        &member,
        "audit_population_exported",
        AuditTarget::Population(&id, &population.id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let csv = rows_csv(&rows)?;
    let file_name = format!(
        "population-{}-v{}-{}.csv",
        population.id,
        population.version,
        &population.digest["sha256:".len().."sha256:".len() + 12]
    );
    let mut response = csv.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(
        "x-population-digest",
        HeaderValue::from_str(&population.digest)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?,
    );
    Ok(response)
}

/// A population the operator released to the audit team, as the handoff package carries it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffPopulation {
    #[serde(flatten)]
    population: PopulationSummary,
    /// Every draw on this population, oldest first.
    draws: Vec<PopulationDraw>,
    /// Package path of the population's canonical JSON. Its SHA-256 is `digest`.
    json_file: String,
    /// Package path of the same rows as CSV, each with the draw that sampled it.
    csv_file: String,
}

/// A released population with the files the handoff package carries for it.
pub(super) struct PackagedPopulation {
    pub population: HandoffPopulation,
    /// `(path, bytes)` of the canonical JSON and the CSV.
    pub files: [(String, Vec<u8>); 2],
}

impl PopulationSummary {
    /// Rows the audit team has sampled.
    pub(super) fn sample_count(&self) -> i64 {
        self.sample_count
    }
}

/// Populations of the engagement released to the audit team, oldest first, people named as the
/// audit team sees them. Unreleased populations never leave the workspace.
pub(super) async fn released(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<PopulationSummary>, AppError> {
    let mut populations = sqlx::query_as::<_, PopulationSummary>(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY p.released_at, p.id",
        summary_sql("p.engagement_id = $2 AND p.released_at IS NOT NULL")
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    people::as_seen_by(access::Role::Reviewer, &mut populations);
    Ok(populations)
}

/// The package files and handoff entry of each released population. `path` names the package
/// path of a population file from its ID, version and extension.
pub(super) async fn package(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    populations: Vec<PopulationSummary>,
    path: impl Fn(&str, i32, &str) -> String,
) -> Result<Vec<PackagedPopulation>, AppError> {
    let mut packaged = Vec::with_capacity(populations.len());
    for population in populations {
        let source_key = sqlx::query_scalar::<_, String>(
            "SELECT source_key FROM audit_engagement_populations
             WHERE workspace_id = $1 AND id = $2::bigint",
        )
        .bind(&engagement.workspace_id)
        .bind(&population.id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let rows = all_rows(connection, &engagement.workspace_id, &population.id).await?;
        let canonical_rows = rows
            .iter()
            .map(|row| NewRow {
                item_key: row.item_key.clone(),
                label: row.label.clone(),
                occurred_at: row.occurred_at,
                facts: row.facts.clone(),
            })
            .collect::<Vec<_>>();
        let json = canonical_bytes(
            population.kind,
            &source_key,
            population.period_from,
            population.period_until,
            &canonical_rows,
        );
        if sha256_prefixed(&json) != population.digest {
            tracing::error!(
                population = %population.id,
                "A released population's rows no longer match its digest"
            );
            return Err(AppError::internal(ErrorCode::AuditHandoffUnavailable));
        }
        let csv = rows_csv(&rows)?;
        let draws = draws_as(
            connection,
            &engagement.workspace_id,
            access::Role::Reviewer,
            &population.id,
        )
        .await?;
        let json_file = path(&population.id, population.version, "json");
        let csv_file = path(&population.id, population.version, "csv");
        packaged.push(PackagedPopulation {
            files: [(json_file.clone(), json), (csv_file.clone(), csv)],
            population: HandoffPopulation {
                population,
                draws,
                json_file,
                csv_file,
            },
        });
    }
    Ok(packaged)
}
