//! Asks for each period's evidence when the period begins. Every run is idempotent: a control
//! gets one request per period however often or concurrently the job runs.

use chrono::NaiveDate;
use sqlx::PgPool;

use super::periods::{PeriodRequestInput, PeriodRequestOutcome, request_period};
use crate::{
    AppState,
    control_register::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, TODAY_UTC},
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

/// [`run_once`] limited to one workspace when `workspace` is given. A control whose request
/// cannot be created is logged and skipped; the run continues with the next control.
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
         CROSS JOIN LATERAL (
             SELECT period FROM control_evidence_schedule_periods(c.workspace_id,c.id,COALESCE($1::date,{TODAY_UTC})) period
             WHERE period @> COALESCE($1::date,{TODAY_UTC})
         ) current
         WHERE snapshot.definition->>'evidenceCadence'='periodic_manual'
           AND snapshot.definition->>'applicability'='applicable'
           AND ($2::text IS NULL OR c.workspace_id=$2)
           AND NOT EXISTS (
               SELECT 1 FROM control_evidence_request_periods existing
               WHERE (existing.workspace_id,existing.control_id)=(c.workspace_id,c.id)
                 AND daterange(existing.period_start,existing.period_end,'[]') && current.period
           )
         ORDER BY c.workspace_id,c.id"
    ))
    .bind(day)
    .bind(workspace)
    .fetch_all(pool)
    .await?;
    let mut created = 0;
    for (workspace, control) in due {
        match request_for(pool, &workspace, control, day).await {
            Ok(true) => created += 1,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace,
                    control,
                    %error,
                    "Recurring evidence request could not be created for a control"
                );
            }
        }
    }
    Ok(created)
}

/// Requests the period containing `day` for one control under its row lock. Returns whether a
/// request was created.
async fn request_for(
    pool: &PgPool,
    workspace: &str,
    control: i64,
    day: Option<NaiveDate>,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let locked: Option<bool> = sqlx::query_scalar(
        "SELECT true FROM program_controls WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(control)
    .fetch_optional(&mut *tx)
    .await?;
    if locked.is_none() {
        return Ok(false);
    }
    let outcome = request_period(
        &mut tx,
        PeriodRequestInput {
            workspace,
            control,
            day,
            exact_start: false,
            expected_revision: None,
            requested_by: None,
            request_id: None,
        },
    )
    .await?;
    let PeriodRequestOutcome::Created { .. } = outcome else {
        return Ok(false);
    };
    tx.commit().await?;
    Ok(true)
}
