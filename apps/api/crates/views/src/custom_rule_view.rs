//! Custom rules as the catalog and a rule's record show them: the definition, whether a result
//! arrived within the rule's cadence, the latest result per subject and the results newest first.
//! Every result is self-reported: a token pushed it. A reviewer reads only the results selected for
//! their engagements, and only the rules with such a result.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
};
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    checks::{CheckStatus, ResultCoverage},
    control_register::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE, not_found},
    page_cursor::{AfterQuery, after_cursor},
    test_catalog_view::{PinnedControl, VISIBLE, Viewer},
};
use open_compliance_controls::custom_rules::{
    CustomRuleDefinition, definition_columns, valid_rule_id,
};

/// Whether a custom rule has a result within its cadence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = CustomRuleState)]
pub enum ReportState {
    /// A result arrived within the rule's cadence.
    Reported,
    /// No result arrived within the rule's cadence, or none ever did. It never counts as passed.
    NotReported,
}

/// The latest self-reported result for one subject.
#[derive(Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomSubjectResult)]
pub struct SubjectResult {
    subject: String,
    /// The stored outcome, after the coverage rule.
    result: CheckStatus,
    coverage: ResultCoverage,
    #[schema(required = true)]
    coverage_reason: Option<String>,
    checked_at: DateTime<Utc>,
    check_id: String,
    /// The API token that pushed it.
    token_name: String,
}

#[derive(FromRow)]
struct EntryRow {
    #[sqlx(flatten)]
    rule: CustomRuleDefinition,
    state: ReportState,
    latest_reported_at: Option<DateTime<Utc>>,
}

/// A custom rule in the catalog. Its results are self-reported.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomCatalogEntry)]
pub struct CustomEntry {
    rule: CustomRuleDefinition,
    state: ReportState,
    /// When the latest result was observed; null before the first.
    #[schema(required = true)]
    latest_reported_at: Option<DateTime<Utc>>,
    /// The latest result per subject, by subject.
    subjects: Vec<SubjectResult>,
}

/// The visible results of the workspace's custom rules, `record` being the result.
const RESULTS: &str = "FROM custom_rule_results record
     JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
     JOIN api_tokens token ON (token.workspace_id, token.id) = (record.workspace_id, record.api_token_id)";

/// The workspace's custom rules, or the one named, with whether each is reported and its latest
/// result per subject. A reviewer gets only the rules with a result selected for them.
pub async fn entries(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rule_id: Option<&str>,
) -> Result<Vec<CustomEntry>, sqlx::Error> {
    let rows: Vec<EntryRow> = sqlx::query_as(&format!(
        "SELECT {columns}, latest.at AS latest_reported_at,
                CASE WHEN latest.at IS NOT NULL
                          AND EXTRACT(EPOCH FROM statement_timestamp() - latest.at)
                              <= rule.cadence_hours * 3600.0
                     THEN 'reported' ELSE 'not_reported' END AS state
         FROM custom_rules rule
         CROSS JOIN LATERAL (
             SELECT max(checks.checked_at) AS at {RESULTS}
             WHERE {VISIBLE} AND record.rule_id = rule.id
         ) latest
         WHERE rule.workspace_id = $1 AND ($3::text IS NULL OR rule.id = $3)
           AND ($2::text IS NULL OR latest.at IS NOT NULL)
         ORDER BY rule.id COLLATE \"C\"",
        columns = definition_columns(),
    ))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut subjects: BTreeMap<String, Vec<SubjectResult>> = BTreeMap::new();
    let rows_by_subject: Vec<SubjectOfRule> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (record.rule_id, record.subject) record.rule_id, record.subject,
                checks.status AS result, record.coverage, record.coverage_reason,
                checks.checked_at, record.check_id, token.name AS token_name
         {RESULTS}
         WHERE {VISIBLE} AND ($3::text IS NULL OR record.rule_id = $3)
         ORDER BY record.rule_id, record.subject, checks.checked_at DESC, record.check_id DESC"
    ))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(rule_id)
    .fetch_all(&mut *connection)
    .await?;
    for row in rows_by_subject {
        subjects.entry(row.rule_id).or_default().push(row.subject);
    }
    Ok(rows
        .into_iter()
        .map(|row| CustomEntry {
            subjects: subjects.remove(&row.rule.id).unwrap_or_default(),
            rule: row.rule,
            state: row.state,
            latest_reported_at: row.latest_reported_at,
        })
        .collect())
}

#[derive(FromRow)]
struct SubjectOfRule {
    rule_id: String,
    #[sqlx(flatten)]
    subject: SubjectResult,
}

/// One self-reported result of a custom rule.
#[derive(Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomRuleResult)]
pub struct ResultRow {
    check_id: String,
    subject: String,
    /// The stored outcome, after the coverage rule.
    result: CheckStatus,
    /// The outcome the script reported.
    reported_outcome: CheckStatus,
    coverage: ResultCoverage,
    #[schema(required = true)]
    coverage_reason: Option<String>,
    /// The observation time, or the time the result arrived when the reported time is later.
    checked_at: DateTime<Utc>,
    /// The API token that pushed it.
    token_name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleDetail {
    entry: CustomEntry,
    /// Newest first.
    results: Vec<ResultRow>,
    /// Pass as `after` to read older results.
    #[schema(required = true)]
    next_after: Option<String>,
    /// Controls that pin one of the rule's results as evidence; operators only.
    controls: Vec<PinnedControl>,
    access: Member,
}

#[utoipa::path(
    get, path = "/api/custom-rules/{ruleId}", operation_id = "readCustomRule",
    params(
        ("ruleId" = String, Path, description = "The custom rule's identifier"),
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page of results")
    ),
    responses(
        (status = 200, description = "The rule, whether it is reported, its self-reported results newest first and the controls that pin one", body = CustomRuleDetail),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "Unknown rule, or no result of it selected for this reviewer", body = ApiError),
        (status = 500, description = "The rule could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<CustomRuleDetail>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| not_found())?;
    if !valid_rule_id(&rule_id) {
        return Err(not_found());
    }
    let after = after_cursor(query)?;
    let viewer = Viewer {
        workspace: &member.workspace_id,
        reviewer: member.reviewer_scope(),
    };
    let entry = entries(&mut tx, viewer, Some(&rule_id))
        .await
        .map_err(access::unavailable)?
        .pop()
        .ok_or_else(not_found)?;
    let cursor = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as::<_, (DateTime<Utc>, String)>(&format!(
                "SELECT checks.checked_at, checks.id {RESULTS}
                 WHERE {VISIBLE} AND record.rule_id = $3 AND record.check_id = $4"
            ))
            .bind(viewer.workspace)
            .bind(viewer.reviewer)
            .bind(&rule_id)
            .bind(&after)
            .fetch_optional(&mut *tx)
            .await
            .map_err(access::unavailable)?
            .ok_or_else(access::invalid)?,
        ),
    };
    let mut results = sqlx::query_as::<_, ResultRow>(&format!(
        "SELECT record.check_id, record.subject, checks.status AS result, record.reported_outcome,
                record.coverage, record.coverage_reason, checks.checked_at, token.name AS token_name
         {RESULTS}
         WHERE {VISIBLE} AND record.rule_id = $3
           AND ($4::timestamptz IS NULL OR (checks.checked_at, checks.id) < ($4, $5))
         ORDER BY checks.checked_at DESC, checks.id DESC
         LIMIT $6"
    ))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(&rule_id)
    .bind(cursor.as_ref().map(|(checked_at, _)| *checked_at))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_after = (results.len() > PAGE_SIZE)
        .then(|| {
            results.truncate(PAGE_SIZE);
            results.last().map(|row| row.check_id.clone())
        })
        .flatten();
    let controls = if viewer.reviewer.is_some() {
        Vec::new()
    } else {
        sqlx::query_as::<_, PinnedControl>(&format!(
            "SELECT DISTINCT ON (link.control_id)
                    link.control_id::text AS control_id, link.control_revision, link.check_id,
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title
             FROM control_evidence_links link
             JOIN custom_rule_results record
               ON (record.workspace_id, record.check_id) = (link.workspace_id, link.check_id)
             JOIN program_controls c ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE link.workspace_id = $1 AND record.rule_id = $2
             ORDER BY link.control_id, link.linked_at DESC, link.id DESC"
        ))
        .bind(viewer.workspace)
        .bind(&rule_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(access::unavailable)?
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(CustomRuleDetail {
        entry,
        results,
        next_after,
        controls,
        access: member,
    }))
}
