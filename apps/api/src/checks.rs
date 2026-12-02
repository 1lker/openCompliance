use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use crate::access::{DEMO_WORKSPACE, Member, Role};

#[derive(Serialize, ToSchema)]
pub(crate) struct Checks {
    pub(crate) checks: Vec<Check>,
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
}

impl Check {
    pub(crate) fn repository(&self) -> &str {
        &self.repository
    }
}

#[derive(Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_status", rename_all = "snake_case")]
enum CheckStatus {
    Passed,
    Failed,
    InsufficientEvidence,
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

pub(crate) async fn read(
    connection: &mut PgConnection,
    member: Option<&Member>,
    check_id: Option<&str>,
) -> Result<Vec<Check>, sqlx::Error> {
    let (workspace, reviewer) = match member {
        Some(member) => match member.role {
            Role::Operator => (member.workspace_id.as_str(), None),
            Role::Reviewer => (
                member.workspace_id.as_str(),
                Some(member.member_id.as_str()),
            ),
            Role::Tester => return Ok(Vec::new()),
        },
        None => (DEMO_WORKSPACE, None),
    };
    sqlx::query_as(
        r#"
        SELECT checks.*,
               CASE WHEN EXISTS (
                   SELECT 1 FROM github_change_captures
                   WHERE workspace_id = checks.workspace_id AND check_id = checks.id
               ) THEN TRUE END AS bundle_available,
               COALESCE(evidence.observations, '[]'::jsonb) AS observations
        FROM checks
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
        WHERE checks.workspace_id = $1
          AND ($2::text IS NULL OR EXISTS (
            SELECT 1 FROM review_grants
            WHERE workspace_id = checks.workspace_id AND check_id = checks.id AND member_id = $2
          ))
          AND ($3::text IS NULL OR checks.id = $3)
        ORDER BY checked_at DESC, id
        "#,
    )
    .bind(workspace)
    .bind(reviewer)
    .bind(check_id)
    .fetch_all(connection)
    .await
}

pub(crate) async fn seed_demo(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(include_str!("../demo.sql"))
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}
