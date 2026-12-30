//! Custom rules as the catalog and a rule's record show them: the definition, whether a result
//! arrived within the rule's cadence, how many subjects' latest results have each outcome, and the
//! results newest first. A token pushed a result, which makes it self-reported, or Open Compliance
//! worked it out from connected data (`custom_tests`). A reviewer reads only the results selected for their engagements, and only the rules with such a result.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::{
        CheckStatus, ResultCoverage,
        reviewer_guard::{ReviewerCheckAccess, evaluate_reviewer_check_access},
        source_gone,
    },
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE, health::source_connected,
    },
    errors,
    limits::TITLE_MAX,
    page_cursor::{AfterQuery, after_cursor},
    test_catalog_view::{PinnedControl, VISIBLE, Viewer, stopped_at},
    test_owners::{TestOwner, custom_test_owners},
};
use open_compliance_controls::custom_rules::{
    CustomRuleDefinition, definition_columns, reported_at, valid_rule_id,
};
use open_compliance_controls::custom_tests::{
    conditions::Conditions, evaluate::Evaluation, source::Source,
};
use open_compliance_core::route_guard::READ_CHECKS_OR_APPROVE;

/// The contract's tag of every custom rule route.
const OPENAPI_TAG: &str = "custom_rules";

/// Whether a custom rule has a result that still counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = CustomRuleState)]
pub enum ReportState {
    /// A result arrived within the rule's cadence.
    Reported,
    /// No result arrived within the rule's cadence, or none ever did. It never counts as passed.
    NotReported,
    /// The source of a test on connected data is disconnected, so an earlier pass no longer counts.
    SourceDisconnected,
    /// The source of a test on connected data was connected again after the latest result, so an
    /// earlier pass no longer counts. The test runs after the source is read.
    SourceWaiting,
    /// The rule is retired: it takes no result and none is expected.
    Retired,
}

/// How many subjects a rule has results for, and how many of their latest results have each
/// outcome.
#[derive(Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomResultCounts)]
pub struct ResultCounts {
    /// Subjects with a result.
    subjects: i64,
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
    not_applicable: i64,
}

#[derive(FromRow)]
struct EntryRow {
    #[sqlx(flatten)]
    rule: CustomRuleDefinition,
    state: ReportState,
    latest_reported_at: Option<DateTime<Utc>>,
    #[sqlx(flatten)]
    results: ResultCounts,
}

/// A custom rule in the catalog. Its results are self-reported unless it has conditions.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomCatalogEntry)]
pub struct CustomEntry {
    rule: CustomRuleDefinition,
    state: ReportState,
    /// When the latest result was observed; null before the first.
    #[schema(required = true)]
    latest_reported_at: Option<DateTime<Utc>>,
    /// Each subject's latest result, counted by outcome.
    results: ResultCounts,
}

/// The visible results of the workspace's custom rules, `record` being the result.
const RESULTS: &str = "FROM custom_rule_results record
     JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
       AND checks.tombstoned_at IS NULL
     LEFT JOIN api_tokens token ON (token.workspace_id, token.id) = (record.workspace_id, record.api_token_id)";

/// The custom rules the viewer may see, `latest` holding the time of each one's latest visible
/// result: `$1` is the workspace, `$2` the reviewer, `$3` one rule's identifier, `$4` text the
/// rule's title or identifier contains, ignoring case, and `$5` whether only retired rules (true)
/// or only rules in use (false) are read, or both (null).
fn seen_rules() -> String {
    format!(
        "FROM custom_rules rule
         CROSS JOIN LATERAL (
             SELECT max(checks.checked_at) AS at {RESULTS}
             WHERE {VISIBLE} AND record.rule_id = rule.id
         ) latest
         WHERE rule.workspace_id = $1 AND ($3::text IS NULL OR rule.id = $3)
           AND ($2::text IS NULL OR latest.at IS NOT NULL)
           AND ($4::text IS NULL OR strpos(lower(rule.title), lower($4)) > 0
                OR strpos(lower(rule.id), lower($4)) > 0)
           AND ($5::boolean IS NULL OR $5 = (rule.retired_at IS NOT NULL))"
    )
}

/// What a read of the custom rules asks for.
#[derive(Clone, Copy, Default)]
struct Selection<'a> {
    /// Only this rule.
    rule_id: Option<&'a str>,
    /// Only rules whose title or identifier contains this text, ignoring case.
    search: Option<&'a str>,
    /// Only rules after this identifier.
    after: Option<&'a str>,
    /// Only retired rules (true) or only rules in use (false); both when unset.
    retired: Option<bool>,
}

/// Up to `limit` of the custom rules the viewer may see, by identifier, with whether each is
/// reported and its subjects' latest results counted by outcome. A reviewer gets only the rules
/// with a result selected for them, counted over those results.
async fn entries(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    selection: Selection<'_>,
    limit: usize,
) -> Result<Vec<CustomEntry>, sqlx::Error> {
    let provider = Source::provider_sql("rule.conditions");
    let rows: Vec<EntryRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT seen.*, counts.*
         FROM (
             SELECT {columns}, latest.at AS latest_reported_at,
                    CASE WHEN rule.retired_at IS NOT NULL THEN 'retired'
                         WHEN {gone} THEN
                             CASE WHEN {connected} THEN 'source_waiting' ELSE 'source_disconnected' END
                         WHEN {reported} THEN 'reported' ELSE 'not_reported' END AS state
             {seen}
               AND ($6::text IS NULL OR rule.id COLLATE \"C\" > $6)
             ORDER BY rule.id COLLATE \"C\"
             LIMIT $7
         ) seen
         CROSS JOIN LATERAL (
             SELECT count(*) AS subjects,
                    count(*) FILTER (WHERE latest_result.status = 'passed') AS passed,
                    count(*) FILTER (WHERE latest_result.status = 'failed') AS failed,
                    count(*) FILTER (WHERE latest_result.status = 'insufficient_evidence')
                        AS insufficient_evidence,
                    count(*) FILTER (WHERE latest_result.status = 'not_applicable')
                        AS not_applicable
             FROM (
                 SELECT DISTINCT ON (record.subject COLLATE \"C\") checks.status
                 {RESULTS}
                 WHERE {VISIBLE} AND record.rule_id = seen.id
                 ORDER BY record.subject COLLATE \"C\", checks.checked_at DESC, checks.id DESC
             ) latest_result
         ) counts
         ORDER BY seen.id COLLATE \"C\"",
        columns = definition_columns(),
        seen = seen_rules(),
        reported = reported_at("latest.at", "rule.cadence_hours", "statement_timestamp()"),
        connected = source_connected("rule.workspace_id", &provider),
        gone = source_gone(
            "rule.workspace_id",
            &provider,
            "latest.at",
            "statement_timestamp()",
        ),
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(selection.rule_id)
    .bind(selection.search)
    .bind(selection.retired)
    .bind(selection.after)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(&mut *connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| CustomEntry {
            rule: row.rule,
            state: row.state,
            latest_reported_at: row.latest_reported_at,
            results: row.results,
        })
        .collect())
}

/// How many custom rules the viewer may see match `search`, retired or in use as `retired` says.
async fn total(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    search: Option<&str>,
    retired: bool,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) {}",
        seen_rules()
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(None::<&str>)
    .bind(search)
    .bind(retired)
    .fetch_one(connection)
    .await
}

#[derive(Deserialize)]
pub struct CatalogQuery {
    after: Option<String>,
    search: Option<String>,
    archived: Option<bool>,
}

/// The workspace's custom rules in the catalog, a page at a time.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomCatalogPage {
    access: Member,
    /// By identifier.
    rules: Vec<CustomEntry>,
    /// Pass as `after` to read the next page.
    #[schema(required = true)]
    next_after: Option<String>,
    /// How many rules match the search and the archived filter, of those this viewer may see.
    total: i64,
}

#[utoipa::path(
    get, path = "/api/test-catalog/custom-rules", operation_id = "listCustomCatalog",
    tag = OPENAPI_TAG,
    params(
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page"),
        ("search" = Option<String>, Query, description = "Text the rule's title or identifier contains, ignoring case; at most 160 characters"),
        ("archived" = Option<bool>, Query, description = "true reads only retired rules; omitted or false only the rules in use")
    ),
    responses(
        (status = 200, description = "The workspace's custom rules in use, or with archived=true its retired ones, by identifier, a page at a time, each with whether it is reported and its subjects' latest results counted by outcome. A reviewer gets only the rules with a result selected for them", body = CustomCatalogPage),
        (status = 400, description = "Invalid page cursor or search", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The rules could not be read", body = ApiError)
    )
)]
pub async fn catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CatalogQuery>, QueryRejection>,
) -> Result<Json<CustomCatalogPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    if query
        .after
        .as_deref()
        .is_some_and(|after| !valid_rule_id(after))
    {
        return Err(errors::invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    if search.is_some_and(|search| search.contains('\0') || search.chars().count() > TITLE_MAX) {
        return Err(errors::invalid());
    }
    let viewer = Viewer {
        workspace: &member.workspace_id,
        reviewer: member.reviewer_scope(),
    };
    let retired = query.archived.unwrap_or(false);
    let selection = Selection {
        rule_id: None,
        search,
        after: query.after.as_deref(),
        retired: Some(retired),
    };
    let mut rules = entries(&mut tx, viewer, selection, PAGE_SIZE + 1)
        .await
        .map_err(errors::database_unavailable)?;
    let total = total(&mut tx, viewer, search, retired)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if viewer.reviewer.is_some() {
        for entry in &mut rules {
            entry.rule.control_ids.clear();
        }
    }
    let next_after = (rules.len() > PAGE_SIZE)
        .then(|| {
            rules.truncate(PAGE_SIZE);
            rules.last().map(|entry| entry.rule.id.clone())
        })
        .flatten();
    Ok(Json(CustomCatalogPage {
        access: member,
        rules,
        next_after,
        total,
    }))
}

/// One result of a custom rule.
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
    /// The API token that pushed it; null for a result worked out from connected data.
    #[schema(required = true)]
    token_name: Option<String>,
    /// The version of the rule it was reported under.
    rule_version: i32,
    /// The conditions of that version; null for a pushed result.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    conditions: Option<Conditions>,
    /// What a test on connected data found; null for a pushed result. Only the newest result lists
    /// its resources, and only for a viewer who may read the check: they may name people.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    evaluation: Option<Evaluation>,
}

/// A control a test on connected data checks.
#[derive(Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestControl)]
pub struct CheckedControl {
    control_id: String,
    title: String,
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
    /// The controls a test on connected data checks; operators only.
    checked_controls: Vec<CheckedControl>,
    /// The member who answers for a test on connected data; operators only.
    #[schema(required = true)]
    owner: Option<TestOwner>,
    /// Since when a source of a test on connected data is disconnected, so that its results are
    /// from before then; null while it is connected.
    #[schema(required = true)]
    source_disconnected_at: Option<DateTime<Utc>>,
    access: Member,
}

/// Whether the viewer may open the check itself (`GET /api/checks/{id}`), which names the same
/// resources. Somebody who only sets up tests may not.
async fn may_read_check(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
) -> Result<bool, sqlx::Error> {
    if !member.is_reviewer() {
        return Ok(READ_CHECKS_OR_APPROVE.admits(member));
    }
    let access = evaluate_reviewer_check_access(
        connection,
        &member.workspace_id,
        &member.member_id,
        check_id,
    )
    .await?;
    Ok(matches!(access, ReviewerCheckAccess::Allowed { .. }))
}

#[utoipa::path(
    get, path = "/api/custom-rules/{ruleId}", operation_id = "readCustomRule",
    tag = OPENAPI_TAG,
    params(
        ("ruleId" = String, Path, description = "The custom rule's identifier"),
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page of results")
    ),
    responses(
        (status = 200, description = "The rule, whether it is reported, its results newest first, the controls that pin one and, for a test on connected data, the controls it checks and its owner", body = CustomRuleDetail),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "Unknown rule, no result of it selected for this reviewer, or unavailable in the public demo", body = ApiError),
        (status = 500, description = "The rule could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<CustomRuleDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    if !valid_rule_id(&rule_id) {
        return Err(errors::not_found());
    }
    let after = after_cursor(query)?;
    let viewer = Viewer {
        workspace: &member.workspace_id,
        reviewer: member.reviewer_scope(),
    };
    let selection = Selection {
        rule_id: Some(&rule_id),
        ..Selection::default()
    };
    let mut entry = entries(&mut tx, viewer, selection, 1)
        .await
        .map_err(errors::database_unavailable)?
        .pop()
        .ok_or_else(errors::not_found)?;
    if viewer.reviewer.is_some() {
        entry.rule.control_ids.clear();
    }
    let cursor = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as::<_, (DateTime<Utc>, String)>(sqlx::AssertSqlSafe(format!(
                "SELECT checks.checked_at, checks.id {RESULTS}
                 WHERE {VISIBLE} AND record.rule_id = $3 AND record.check_id = $4"
            )))
            .bind(viewer.workspace)
            .bind(viewer.reviewer)
            .bind(&rule_id)
            .bind(&after)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::invalid)?,
        ),
    };
    let mut results = sqlx::query_as::<_, ResultRow>(sqlx::AssertSqlSafe(format!(
        "SELECT record.check_id, record.subject, checks.status AS result, record.reported_outcome,
                record.coverage, record.coverage_reason, checks.checked_at, token.name AS token_name,
                record.rule_version, version.conditions, record.evaluation
         {RESULTS}
         JOIN custom_rule_versions version
           ON (version.workspace_id, version.rule_id, version.version)
            = (record.workspace_id, record.rule_id, record.rule_version)
         WHERE {VISIBLE} AND record.rule_id = $3
           AND ($4::timestamptz IS NULL OR (checks.checked_at, checks.id) < ($4, $5))
         ORDER BY checks.checked_at DESC, checks.id DESC
         LIMIT $6"
    )))
    .bind(viewer.workspace)
    .bind(viewer.reviewer)
    .bind(&rule_id)
    .bind(cursor.as_ref().map(|(checked_at, _)| *checked_at))
    .bind(cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = (results.len() > PAGE_SIZE)
        .then(|| {
            results.truncate(PAGE_SIZE);
            results.last().map(|row| row.check_id.clone())
        })
        .flatten();
    let controls = if viewer.reviewer.is_some() {
        Vec::new()
    } else {
        sqlx::query_as::<_, PinnedControl>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT ON (link.control_id)
                    link.control_id::text AS control_id, link.control_revision, link.check_id,
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title
             FROM control_evidence_links link
             JOIN custom_rule_results record
               ON (record.workspace_id, record.check_id) = (link.workspace_id, link.check_id)
             JOIN checks
               ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
              AND checks.tombstoned_at IS NULL
             JOIN program_controls c ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE link.workspace_id = $1 AND link.removed_at IS NULL AND record.rule_id = $2
             ORDER BY link.control_id, link.linked_at DESC, link.id DESC"
        )))
        .bind(viewer.workspace)
        .bind(&rule_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
    };
    let (checked_controls, owner) = if viewer.reviewer.is_some() {
        (Vec::new(), None)
    } else {
        let checked = sqlx::query_as::<_, CheckedControl>(sqlx::AssertSqlSafe(format!(
            "SELECT c.id::text AS control_id,
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = $1 AND c.id::text = ANY($2)
             ORDER BY c.id"
        )))
        .bind(viewer.workspace)
        .bind(&entry.rule.control_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let owner = custom_test_owners(&mut tx, viewer.workspace)
            .await
            .map_err(errors::database_unavailable)?
            .remove(&rule_id);
        (checked, owner)
    };
    let source_disconnected_at = match &entry.rule.conditions {
        Some(conditions) => {
            let compared = conditions.compared_with.as_ref().map(|with| with.source);
            let mut stopped = None;
            for source in std::iter::once(conditions.source).chain(compared) {
                let since = stopped_at(&mut tx, viewer.workspace, source.provider())
                    .await
                    .map_err(errors::database_unavailable)?;
                stopped = stopped.or(since);
            }
            stopped
        }
        _ => None,
    };
    let names_newest = match results.first().filter(|_| cursor.is_none()) {
        Some(newest) => may_read_check(&mut tx, &member, &newest.check_id)
            .await
            .map_err(errors::database_unavailable)?,
        None => false,
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    // Only the next run compares it.
    for evaluation in results.iter_mut().filter_map(|row| row.evaluation.as_mut()) {
        evaluation.open_digest = None;
    }
    if let Some(newer) = results.get_mut(usize::from(names_newest)..) {
        for evaluation in newer.iter_mut().filter_map(|row| row.evaluation.as_mut()) {
            evaluation.resources.clear();
        }
    }
    Ok(Json(CustomRuleDetail {
        entry,
        results,
        next_after,
        controls,
        checked_controls,
        owner,
        source_disconnected_at,
        access: member,
    }))
}
