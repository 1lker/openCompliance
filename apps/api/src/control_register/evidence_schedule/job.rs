//! Asks for each period's evidence when the period begins. Every run is idempotent: a control
//! gets one request per period however often or concurrently the job runs.

use chrono::NaiveDate;
use sqlx::PgPool;

use super::{
    TODAY,
    periods::{PeriodRequestInput, PeriodRequestOutcome, request_period},
};
use crate::{
    AppState,
    control_register::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION},
    github_schedule::POLL_INTERVAL,
};

pub(crate) async fn run(state: AppState) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = run_once(&state.pool, None).await {
            tracing::warn!(%error, "Recurring evidence requests could not be created");
        }
    }
}

/// Creates the missing request for the period containing `day` (today on the database clock
/// when absent) for every applicable control with a periodic schedule. Returns how many
/// requests were created.
pub(crate) async fn run_once(pool: &PgPool, day: Option<NaiveDate>) -> Result<u64, sqlx::Error> {
    run_for(pool, day, None).await
}

/// [`run_once`] limited to one workspace when `workspace` is given.
pub(crate) async fn run_for(
    pool: &PgPool,
    day: Option<NaiveDate>,
    workspace: Option<&str>,
) -> Result<u64, sqlx::Error> {
    let due: Vec<(String, i64)> = sqlx::query_as(&format!(
        "SELECT c.workspace_id,c.id
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (SELECT COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition) snapshot
         WHERE snapshot.definition->>'evidenceCadence'='periodic_manual'
           AND snapshot.definition->>'applicability'='applicable'
           AND ($2::text IS NULL OR c.workspace_id=$2)
           AND NOT EXISTS (
               SELECT 1 FROM control_evidence_request_periods period
               WHERE (period.workspace_id,period.control_id)=(c.workspace_id,c.id)
                 AND period.period_start=lower(control_evidence_period(
                     snapshot.definition->>'evidenceInterval',COALESCE($1::date,{TODAY})))
           )
         ORDER BY c.workspace_id,c.id"
    ))
    .bind(day)
    .bind(workspace)
    .fetch_all(pool)
    .await?;
    let mut created = 0;
    for (workspace, control) in due {
        let mut tx = pool.begin().await?;
        let locked: Option<bool> = sqlx::query_scalar(
            "SELECT true FROM program_controls WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(&workspace)
        .bind(control)
        .fetch_optional(&mut *tx)
        .await?;
        if locked.is_none() {
            continue;
        }
        let outcome = request_period(
            &mut tx,
            PeriodRequestInput {
                workspace: &workspace,
                control,
                day,
                exact_start: false,
                expected_revision: None,
                requested_by: None,
                request_id: None,
            },
        )
        .await
        .map_err(|_| sqlx::Error::RowNotFound)?;
        if let PeriodRequestOutcome::Created { .. } = outcome {
            created += 1;
        }
        tx.commit().await?;
    }
    Ok(created)
}
