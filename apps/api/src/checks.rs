use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, types::Json};
use utoipa::ToSchema;

#[derive(Serialize, ToSchema)]
pub(crate) struct Checks {
    checks: Vec<Check>,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Check {
    id: String,
    title: String,
    description: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: CheckStatus,
    rule: String,
    #[schema(value_type = Vec<Observation>)]
    observations: Json<Vec<Observation>>,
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

pub(crate) async fn read(pool: &PgPool) -> Result<Checks, sqlx::Error> {
    let checks = sqlx::query_as(
        r#"
        SELECT checks.*,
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
            WHERE check_id = checks.id
        ) AS evidence
        ORDER BY checked_at DESC, id
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(Checks { checks })
}

pub(crate) async fn seed_demo(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(include_str!("../demo.sql"))
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}
