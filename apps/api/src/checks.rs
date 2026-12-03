use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use crate::{
    access::{DEMO_WORKSPACE, Member, Role},
    connector_contract::{CoverageReason, CoverageState, Provider, health::HealthState},
};

const CHECK_SCOPE: &str = "checks.workspace_id = $1
    AND ($2::text IS NULL OR EXISTS (
        SELECT 1 FROM review_grants
        WHERE workspace_id = checks.workspace_id AND check_id = checks.id AND member_id = $2
    ))";

#[derive(Serialize, ToSchema)]
pub(crate) struct Checks {
    pub(crate) checks: Vec<Check>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CheckDetail {
    pub(crate) check: Check,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Check {
    id: String,
    title: String,
    description: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: CheckStatus,
    rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_available: Option<bool>,
    #[schema(value_type = Vec<Observation>)]
    observations: Json<Vec<Observation>>,
    /// Connector rule source and coverage; absent for checks recorded before the contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<CheckSource>)]
    source: Option<Json<CheckSource>>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckSource {
    provider: Provider,
    target_name: String,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    /// Latest recorded connection health of the provider; null when none is recorded.
    #[schema(required = true)]
    health: Option<HealthState>,
}

impl Check {
    pub(crate) fn repository(&self) -> &str {
        &self.repository
    }
}

#[derive(Debug, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_status", rename_all = "snake_case")]
pub(crate) enum CheckStatus {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

#[derive(Default, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Overview {
    total: i64,
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
    /// Distinct repositories among checks whose source is not a Google Workspace tenant.
    repository_count: i64,
    /// Distinct Google Workspace tenants among checks.
    tenant_count: i64,
    #[schema(required = true)]
    latest_checked_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    recent_checks: Vec<CheckSummary>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(Debug, Deserialize, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckSummary {
    id: String,
    title: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: CheckStatus,
    /// Connector provider of the check's source; absent for checks recorded before the contract.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<Provider>,
}

#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckSummaries {
    checks: Vec<CheckSummary>,
    #[schema(required = true)]
    next_cursor: Option<CheckCursor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access: Option<Member>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckCursor {
    pub(crate) checked_at: DateTime<Utc>,
    pub(crate) id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Observation {
    id: String,
    label: String,
    detail: String,
    recorded_at: DateTime<Utc>,
    source: String,
}

fn scope(member: Option<&Member>) -> Option<(&str, Option<&str>)> {
    match member {
        Some(member) => match member.role {
            Role::Operator => Some((&member.workspace_id, None)),
            Role::Reviewer => Some((&member.workspace_id, Some(&member.member_id))),
            Role::Tester | Role::Participant => None,
        },
        None => Some((DEMO_WORKSPACE, None)),
    }
}

pub(crate) async fn read(
    connection: &mut PgConnection,
    member: Option<&Member>,
    check_id: Option<&str>,
) -> Result<Vec<Check>, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(Vec::new());
    };
    sqlx::query_as(&format!(
        r#"
        SELECT checks.*,
               CASE WHEN EXISTS (
                   SELECT 1 FROM github_change_captures
                   WHERE workspace_id = checks.workspace_id AND check_id = checks.id
               ) THEN TRUE END AS bundle_available,
               COALESCE(evidence.observations, '[]'::jsonb) AS observations,
               CASE WHEN record.check_id IS NOT NULL THEN jsonb_build_object(
                   'provider', record.provider,
                   'targetName', record.target_name,
                   'coverage', record.coverage,
                   'coverageReasons', to_jsonb(record.coverage_reasons),
                   'health', (
                       SELECT health.state FROM connector_health_events health
                       WHERE health.workspace_id = checks.workspace_id
                         AND health.provider = record.provider
                       ORDER BY health.id DESC LIMIT 1
                   )
               ) END AS source
        FROM checks
        LEFT JOIN connector_check_records record
          ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id
        CROSS JOIN LATERAL (
            SELECT jsonb_agg(
                jsonb_build_object(
                    'id', id,
                    'label', label,
                    'detail', detail,
                    'recordedAt', recorded_at,
                    'source', source
                ) ORDER BY recorded_at, id
            ) AS observations
            FROM observations
            WHERE workspace_id = checks.workspace_id AND check_id = checks.id
        ) AS evidence
        WHERE {CHECK_SCOPE} AND ($3::text IS NULL OR checks.id = $3)
        ORDER BY checked_at DESC, id
        "#,
    ))
    .bind(workspace)
    .bind(reviewer)
    .bind(check_id)
    .fetch_all(connection)
    .await
}

pub(crate) async fn summaries(
    connection: &mut PgConnection,
    member: Option<&Member>,
    limit: u16,
    cursor: Option<CheckCursor>,
) -> Result<CheckSummaries, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(CheckSummaries::default());
    };
    let after = if cursor.is_some() {
        "AND checked_at <= $4 AND (checked_at < $4 OR id > $5)"
    } else {
        ""
    };
    let sql = format!(
        "SELECT id, title, repository, checked_at, status FROM checks
         WHERE {CHECK_SCOPE} {after}
         ORDER BY checked_at DESC, id LIMIT $3"
    );
    let query = sqlx::query_as::<_, CheckSummary>(&sql)
        .bind(workspace)
        .bind(reviewer)
        .bind(i64::from(limit) + 1);
    let query = if let Some(cursor) = cursor {
        query.bind(cursor.checked_at).bind(cursor.id)
    } else {
        query
    };
    let mut checks = query.fetch_all(connection).await?;
    let next_cursor = if checks.len() > usize::from(limit) {
        checks.truncate(usize::from(limit));
        checks.last().map(|check| CheckCursor {
            checked_at: check.checked_at,
            id: check.id.clone(),
        })
    } else {
        None
    };
    Ok(CheckSummaries {
        checks,
        next_cursor,
        access: None,
    })
}

pub(crate) async fn overview(
    connection: &mut PgConnection,
    member: Option<&Member>,
) -> Result<Overview, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(Overview::default());
    };
    sqlx::query_as(&format!(
        r#"
        WITH authorized AS NOT MATERIALIZED (
            SELECT checks.id, checks.title, checks.repository, checks.checked_at, checks.status,
                   record.provider
            FROM checks
            LEFT JOIN connector_check_records record
              ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id
            WHERE {CHECK_SCOPE}
        ), recent AS (
            SELECT * FROM authorized ORDER BY checked_at DESC, id LIMIT 5
        )
        SELECT count(*) AS total,
               count(*) FILTER (WHERE status = 'passed') AS passed,
               count(*) FILTER (WHERE status = 'failed') AS failed,
               count(*) FILTER (WHERE status = 'insufficient_evidence') AS insufficient_evidence,
               count(DISTINCT repository COLLATE "C")
                   FILTER (WHERE provider IS DISTINCT FROM 'google_workspace') AS repository_count,
               count(DISTINCT repository COLLATE "C")
                   FILTER (WHERE provider = 'google_workspace') AS tenant_count,
               max(checked_at) AS latest_checked_at,
               (SELECT COALESCE(jsonb_agg(jsonb_build_object(
                   'id', id, 'title', title, 'repository', repository,
                   'checkedAt', checked_at, 'status', status, 'provider', provider
               ) ORDER BY checked_at DESC, id), '[]'::jsonb) FROM recent) AS recent_checks
        FROM authorized
        "#,
    ))
    .bind(workspace)
    .bind(reviewer)
    .fetch_one(connection)
    .await
}

pub(crate) async fn seed_demo(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(include_str!("../demo.sql"))
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}

#[cfg(test)]
mod tests;
