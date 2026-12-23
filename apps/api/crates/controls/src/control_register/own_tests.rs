//! A control's own tests one by one: the connector and custom tests that check it, each with
//! today's result, behind the counts of the control's health.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlJson;
use utoipa::ToSchema;

use super::{
    current_control_definitions_including_retired,
    evidence_schedule::{OnDay, control_test_results, control_test_rules, freshness_join},
    health::{
        ControlHealth, health_join, own_tests_not_pinned, rule_provider_sql, source_connected,
    },
    revisions::require_control,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::CheckStatus,
    custom_tests::source::Source,
    errors,
    validation::positive_id,
};

/// One of the control's own tests with its current result: the worst across the newest run on
/// each of its targets, as the Tests page reads it.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlTest {
    /// The test's rule without its version, as the Tests page addresses it.
    rule_id: String,
    /// The connector the test reads.
    provider: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlTests {
    access: Member,
    /// Failed tests first, then those with insufficient evidence, then the passing ones.
    tests: Vec<ControlTest>,
    /// Tests of the control that have no result to count today: a pass that is too old or whose
    /// source is disconnected, and a test of a connected source that has not run. A test whose newest
    /// run was not applicable, that no active framework needs, or whose source was never connected is
    /// not one of them.
    tests_without_result: i64,
    /// The control's health read together with `tests`: it counts exactly these beside the checks
    /// linked to the current revision, so the rest of its counts are the linked checks'.
    health: ControlHealth,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/tests", operation_id = "listControlTests",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "The control's own tests with today's result, and its health read with them. A test with no result to count is only numbered, and one whose result a check linked to the current revision already gives is left out", body = ControlTests),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Tests could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ControlTests>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_control(&mut tx, &member, id, false).await?;
    let definitions = current_control_definitions_including_retired();
    let freshness = freshness_join("$1", "$2", "current.revision", "current.definition");
    let health = health_join(
        "$1",
        "$2",
        "current.revision",
        "current.definition",
        "control.retired_at",
        "freshness.freshness",
        "freshness.freshness_on",
    );
    let own = own_tests_not_pinned("$1", "$2", "current.revision");
    let rules = control_test_rules("$1", "$2", OnDay::TODAY);
    let results = control_test_results("$1", "$2");
    let shipped_provider = rule_provider_sql("named.rule_id");
    let custom_provider = Source::provider_sql("custom.conditions");
    let connected = source_connected("$1", "test.provider");
    // One statement reads the tests and the health, so their counts can't disagree.
    let (tests, tests_without_result, health) =
        sqlx::query_as::<_, (SqlJson<Vec<ControlTest>>, i64, SqlJson<ControlHealth>)>(
            sqlx::AssertSqlSafe(format!(
                "SELECT own_tests.tests, without_result.total, current_health.health
                 FROM ({definitions}) current
                 JOIN program_controls control ON (control.workspace_id, control.id) = ($1, current.id)
                 {freshness}
                 {health}
                 CROSS JOIN LATERAL (
                     SELECT COALESCE(jsonb_agg(
                         jsonb_build_object('ruleId', own.rule_id, 'provider', own.provider, 'title', own.title,
                                            'result', own.result, 'checkedAt', own.checked_at)
                         ORDER BY CASE own.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1 ELSE 2 END,
                                  own.provider, own.rule_id
                     ), '[]'::jsonb) AS tests
                     FROM ({own}) own
                 ) own_tests
                 CROSS JOIN LATERAL (
                     SELECT count(*) AS total FROM (
                         SELECT listed.rule_id, listed.provider, newest.has_run, newest.is_applicable
                         FROM (
                             SELECT named.rule_id, COALESCE({shipped_provider}, (
                                 SELECT {custom_provider} FROM custom_rules custom
                                 WHERE (custom.workspace_id, custom.id) = ($1, named.rule_id)
                             )) AS provider
                             FROM ({rules}) named
                             OFFSET 0
                         ) listed
                         CROSS JOIN LATERAL (
                             SELECT count(*) > 0 AS has_run,
                                    COALESCE(bool_or(checks.status::text <> 'not_applicable'), FALSE) AS is_applicable
                             FROM (
                                 SELECT DISTINCT ON (head.provider, head.target_id) head.check_id
                                 FROM live_connector_heads head
                                 WHERE (head.workspace_id, head.rule_id) = ($1, listed.rule_id)
                                   AND head.target_id NOT LIKE 'prowler:%'
                                 ORDER BY head.provider, head.target_id, head.checked_at DESC, head.check_id DESC
                             ) head
                             JOIN checks ON (checks.workspace_id, checks.id) = ($1, head.check_id)
                             WHERE checks.tombstoned_at IS NULL
                         ) newest
                         WHERE test_rule_needed($1, listed.provider, listed.rule_id)
                         OFFSET 0
                     ) test
                     WHERE (test.is_applicable OR (NOT test.has_run AND {connected}))
                       AND test.rule_id NOT IN (SELECT counted.rule_id FROM ({results}) counted)
                 ) without_result
                 WHERE current.id = $2"
            )),
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ControlTests {
        access: member,
        tests: tests.0,
        tests_without_result,
        health: health.0,
    }))
}
