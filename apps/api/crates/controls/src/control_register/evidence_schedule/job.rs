//! Asks for each period's evidence when the period begins, unless passing evidence already counts
//! for it or none is required for it. A failed or insufficient check linked to the period does not
//! stop the request, as it would never close one: the outcome is the same whether such a check was
//! linked before or after the job ran. Every run is idempotent: a control gets one request per period however often or
//! concurrently the job runs. A control added from the starter library with a recurring
//! schedule is first asked for the first period that begins on or after the day it was added:
//! the period already under way stays on its schedule, open for evidence, but opens no request.
//! A schedule a person set later, on a starter control or on an imported control (imports are
//! created without one), is asked for as any other.

use chrono::NaiveDate;
use sqlx::PgPool;

use super::{
    passing_period_answer,
    periods::{PeriodRequestInput, PeriodRequestOutcome, request_period},
};
use crate::{
    AppState,
    connector_contract::schedule::POLL_INTERVAL,
    control_register::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, TODAY_UTC},
};

pub async fn run(state: AppState) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = run_once(&state.pool, None).await {
            tracing::warn!(%error, "Recurring evidence requests could not be created");
        }
    }
}

/// Creates the missing request for the period containing `day` (today on the database clock
/// when absent) for every applicable control with a periodic schedule whose period no evidence
/// counts for yet ([`passing_period_answer`]). Returns how many requests were created.
pub(crate) async fn run_once(pool: &PgPool, day: Option<NaiveDate>) -> Result<u64, sqlx::Error> {
    run_for(pool, day, None).await
}

/// SQL: the applicable controls with a periodic schedule, of workspace `$2` and control `$3`
/// when given, whose schedule period containing `$1` (today when null) has no request and is
/// `uncovered` under [`passing_period_answer`]: it requires evidence and no passing evidence counts
/// for it yet, the same answer that closes a person's request for the period. A
/// control created by an adoption (`control_adoption_entries`) with a recurring schedule of its
/// own (`program_controls.evidence_cadence` holds the type it was created with, NULL for an
/// import, which is created without a schedule) is left out while that period began before the
/// day it was created.
fn due_controls() -> String {
    let day = format!("COALESCE($1::date,{TODAY_UTC})");
    let answer = passing_period_answer("c.workspace_id", "c.id", "current.period");
    format!(
        "SELECT c.workspace_id,c.id
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (SELECT COALESCE(latest.definition,{ORIGINAL_DEFINITION}) AS definition) snapshot
         CROSS JOIN LATERAL (
             SELECT period FROM control_evidence_schedule_periods(c.workspace_id,c.id,{day}) period
             WHERE period @> {day}
         ) current
         WHERE c.retired_at IS NULL
           AND snapshot.definition->>'evidenceCadence'='periodic_manual'
           AND snapshot.definition->>'applicability'='applicable'
           AND ($2::text IS NULL OR c.workspace_id=$2)
           AND ($3::bigint IS NULL OR c.id=$3)
           AND NOT EXISTS (
               SELECT 1 FROM control_evidence_request_periods existing
               WHERE (existing.workspace_id,existing.control_id)=(c.workspace_id,c.id)
                 AND daterange(existing.period_start,existing.period_end,'[]') && current.period
           )
           AND NOT (
               lower(current.period)<(c.created_at AT TIME ZONE 'UTC')::date
               AND c.evidence_cadence IS NOT DISTINCT FROM 'periodic_manual'
               AND EXISTS (
                   SELECT 1 FROM control_adoption_entries adopted
                   WHERE (adopted.workspace_id,adopted.control_id)=(c.workspace_id,c.id)
               )
           )
           AND {answer}='uncovered'
         ORDER BY c.workspace_id,c.id"
    )
}

/// [`run_once`] limited to one workspace when `workspace` is given. A control whose request
/// cannot be created is logged and skipped; the run continues with the next control.
pub async fn run_for(
    pool: &PgPool,
    day: Option<NaiveDate>,
    workspace: Option<&str>,
) -> Result<u64, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(pool).await? {
        return Ok(0);
    }
    let due: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(&(due_controls())[..]))
        .bind(day)
        .bind(workspace)
        .bind(None::<i64>)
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

/// Requests the period containing `day` for one control under its row lock, if it is still due:
/// evidence writes take the same lock, so none lands between this check and the request.
/// Returns whether a request was created.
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
    let still_due: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS ({})",
        due_controls()
    )))
    .bind(day)
    .bind(workspace)
    .bind(control)
    .fetch_one(&mut *tx)
    .await?;
    if !still_due {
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
