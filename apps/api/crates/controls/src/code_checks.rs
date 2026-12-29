//! What `oc check plan` said about pull requests of infrastructure code, before anything was
//! applied. A report is a hint for the test's owner: it is never a check, never evidence and never
//! part of a test's result, because a pull request can change the job that sends it.

use axum::{
    Json,
    body::Bytes,
    extract::{State, rejection::BytesRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    api_tokens::{self, ApiToken},
    route_guard::MANAGE_PROGRAM,
};
use open_compliance_posture::code_tests;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use url::Url;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    errors::{database_unavailable, invalid_code},
};

/// Longest address of a pull request, in bytes.
const URL_BYTES: usize = 500;
/// Longest name of a plan, in characters.
const PLAN_CHARS: usize = 64;
/// Longest address of a resource, in characters.
const RESOURCE_CHARS: usize = 300;
/// The most resources a result names.
const RESOURCES_NAMED: usize = 3;
/// The most resources a result counts.
const RESOURCES_COUNTED: i32 = 1_000_000;
/// The largest number of a pull request.
const PULL_REQUEST_MAX: i32 = 999_999_999;
/// How long a report is kept, in days.
const KEPT_DAYS: i32 = 90;
/// How long a report holds off one of an earlier run, in hours. A job may state any number, and a wrong
/// one must not hold off the right ones for good.
const RUN_HOLDS_HOURS: i32 = 24;
/// The most reports a workspace keeps, newest first.
const REPORTS_KEPT: i64 = 1000;
/// The most pull requests a test's page lists.
const LISTED: i64 = 30;

/// What the check said about one test.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum CodeCheckOutcome {
    /// The change would leave the test failed.
    Failed,
    /// The plan does not say enough.
    InsufficientEvidence,
    Passed,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CodeCheckReport {
    /// The https address of the pull request, `https://<host>/<owner>/<repository>/pull/<number>`.
    url: String,
    /// Which plan of the pull request it is, such as an environment. At most 64 characters.
    plan: String,
    /// The number of the job's run. For a day, a report of an earlier run than the stored one is not stored.
    #[schema(minimum = 1)]
    run: i64,
    /// One result for each test that had something to read.
    results: Vec<CodeCheckResult>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CodeCheckResult {
    /// The test's rule ID.
    test: String,
    result: CodeCheckOutcome,
    /// Whether the change brings this result or makes it worse. False when the test passes.
    is_new: bool,
    /// Whether exceptions cover every resource that does not pass. False when the test passes.
    is_excepted: bool,
    /// The first resources that do not pass, by their address in the plan. At most 3.
    resources: Vec<String>,
    /// How many resources do not pass.
    #[schema(minimum = 0)]
    resource_count: i32,
}

#[derive(Serialize, ToSchema)]
pub struct StoredCodeCheckReport {
    /// False when the report of a later run was stored less than a day ago.
    stored: bool,
}

/// What the check of infrastructure code said about one plan of a pull request.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CodeCheck {
    url: String,
    /// The repository's owner and name.
    #[sqlx(skip)]
    repository: String,
    #[sqlx(skip)]
    pull_request: i32,
    /// Which plan of the pull request it is.
    plan: String,
    result: CodeCheckOutcome,
    /// Whether the change brings this result or makes it worse.
    is_new: bool,
    /// Whether exceptions cover every resource that does not pass.
    is_excepted: bool,
    /// The first resources that do not pass.
    resources: Vec<String>,
    /// How many resources do not pass.
    resource_count: i32,
    reported_at: DateTime<Utc>,
}

/// The repository and number a pull request's address names, when it is written the one way that is
/// stored. The page links it, so nothing else may be in it.
fn pull_request(address: &str) -> Option<(String, i32)> {
    let url = Url::parse(address).ok()?;
    let plain = url.scheme() == "https" && address.len() <= URL_BYTES && url.as_str() == address;
    let path: Vec<&str> = url.path_segments()?.collect();
    let [owner, name, "pull", number] = path[..] else {
        return None;
    };
    let bare = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && [owner, name].iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        });
    let number: i32 = number
        .parse()
        .ok()
        .filter(|n: &i32| number == n.to_string() && (1..=PULL_REQUEST_MAX).contains(n))?;
    (plain && bare).then(|| (format!("{owner}/{name}"), number))
}

/// Text on one line, at most `most` characters long.
fn is_line(text: &str, most: usize) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.chars().count() <= most
        && !text.chars().any(char::is_control)
}

impl CodeCheckReport {
    fn is_valid(&self) -> bool {
        let mut tests: Vec<&str> = self.results.iter().map(|one| one.test.as_str()).collect();
        tests.sort_unstable();
        tests.dedup();
        pull_request(&self.url).is_some()
            && is_line(&self.plan, PLAN_CHARS)
            && self.run > 0
            && tests.len() == self.results.len()
            && self.results.iter().all(CodeCheckResult::is_valid)
    }
}

impl CodeCheckResult {
    fn is_valid(&self) -> bool {
        let named = i32::try_from(self.resources.len()).unwrap_or(i32::MAX);
        let passed = self.result == CodeCheckOutcome::Passed;
        code_tests::ALL.contains(&self.test.as_str())
            && self.resources.len() <= RESOURCES_NAMED
            && self
                .resources
                .iter()
                .all(|address| is_line(address, RESOURCE_CHARS))
            && (named..=RESOURCES_COUNTED).contains(&self.resource_count)
            && passed == (self.resource_count == 0)
            && !(passed && (self.is_new || self.is_excepted))
    }
}

#[utoipa::path(
    post, path = "/api/v1/code-check-results", operation_id = "sendCodeCheckResults",
    request_body = CodeCheckReport,
    responses(
        (status = 200, description = "The report replaced the earlier one of the same pull request and plan, unless that one comes from a later run and is less than a day old (push_code_check_results). It is no evidence and changes no test's result", body = StoredCodeCheckReport),
        (status = 400, description = "Invalid report", body = ApiError),
        (status = 401, description = "Invalid token", body = ApiError),
        (status = 403, description = "Scope or program access denied", body = ApiError),
        (status = 413, description = "The body is too large", body = ApiError),
        (status = 503, description = "The report could not be stored", body = ApiError)
    )
)]
pub async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<StoredCodeCheckReport>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    if !MANAGE_PROGRAM.admits(&token.creator) {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    }
    let body = body.map_err(|error| match error.status() {
        StatusCode::PAYLOAD_TOO_LARGE => AppError::payload_too_large(ErrorCode::PayloadTooLarge),
        _ => invalid_code(ErrorCode::InvalidResult),
    })?;
    let report: CodeCheckReport = serde_json::from_slice(&body)
        .ok()
        .filter(CodeCheckReport::is_valid)
        .ok_or_else(|| invalid_code(ErrorCode::InvalidResult))?;
    let stored = store(&mut tx, &token, &report)
        .await
        .map_err(database_unavailable)?;
    api_tokens::event(&mut tx, &token, "code_check_sent")
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(StoredCodeCheckReport { stored }))
}

/// Replaces the report of the same pull request and plan, whole: a test that is no longer in it
/// has nothing to read any more. Answers whether it was stored.
async fn store(
    connection: &mut PgConnection,
    token: &ApiToken,
    report: &CodeCheckReport,
) -> Result<bool, sqlx::Error> {
    let workspace = &token.workspace_id;
    let replaced = sqlx::query(
        "INSERT INTO code_check_reports (workspace_id, url, plan, run, api_token_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, url, plan) DO UPDATE
         SET run = EXCLUDED.run, api_token_id = EXCLUDED.api_token_id,
             reported_at = EXCLUDED.reported_at
         WHERE code_check_reports.run <= EXCLUDED.run
            OR code_check_reports.reported_at < statement_timestamp() - make_interval(hours => $6)",
    )
    .bind(workspace)
    .bind(&report.url)
    .bind(&report.plan)
    .bind(report.run)
    .bind(token.principal_id())
    .bind(RUN_HOLDS_HOURS)
    .execute(&mut *connection)
    .await?;
    if replaced.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "DELETE FROM code_check_results WHERE workspace_id = $1 AND url = $2 AND plan = $3",
    )
    .bind(workspace)
    .bind(&report.url)
    .bind(&report.plan)
    .execute(&mut *connection)
    .await?;
    for one in &report.results {
        sqlx::query(
            "INSERT INTO code_check_results
                 (workspace_id, url, plan, test, result, is_new, is_excepted, resources, resource_count)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(workspace)
        .bind(&report.url)
        .bind(&report.plan)
        .bind(&one.test)
        .bind(one.result)
        .bind(one.is_new)
        .bind(one.is_excepted)
        .bind(&one.resources)
        .bind(one.resource_count)
        .execute(&mut *connection)
        .await?;
    }
    sqlx::query(
        "DELETE FROM code_check_reports WHERE workspace_id = $1
           AND (reported_at < statement_timestamp() - make_interval(days => $2)
                OR (url, plan) IN (SELECT url, plan FROM code_check_reports WHERE workspace_id = $1
                                   ORDER BY reported_at DESC, url, plan OFFSET $3))",
    )
    .bind(workspace)
    .bind(KEPT_DAYS)
    .bind(REPORTS_KEPT)
    .execute(connection)
    .await?;
    Ok(true)
}

/// The latest reports on `test` in `workspace`, newest first, without any access check.
pub async fn of_test(
    connection: &mut PgConnection,
    workspace: &str,
    test: &str,
) -> Result<Vec<CodeCheck>, sqlx::Error> {
    let rows: Vec<CodeCheck> = sqlx::query_as(
        "SELECT report.url, report.plan, result.result, result.is_new, result.is_excepted,
                result.resources, result.resource_count, report.reported_at
         FROM code_check_results result
         JOIN code_check_reports report
           ON (report.workspace_id, report.url, report.plan) = (result.workspace_id, result.url, result.plan)
         WHERE result.workspace_id = $1 AND result.test = $2
           AND report.reported_at >= statement_timestamp() - make_interval(days => $3)
         ORDER BY report.reported_at DESC, report.url, report.plan
         LIMIT $4",
    )
    .bind(workspace)
    .bind(test)
    .bind(KEPT_DAYS)
    .bind(LISTED)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let (repository, pull_request) = pull_request(&row.url)?;
            Some(CodeCheck {
                repository,
                pull_request,
                ..row
            })
        })
        .collect())
}
