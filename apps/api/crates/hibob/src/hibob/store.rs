//! PostgreSQL persistence and schedule leasing for HiBob runs: stores checks through the
//! connector contract, updates connection health, records run receipts, and manages fenced
//! schedule claims.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, types::Json};

use super::{
    COLLECTED, Collected, Config, Failure, Trigger,
    rules::{self, Person, ROSTER_RULE},
};
use crate::{
    access,
    connector_contract::{CheckResult, Provider, health, schedule::LEASE_SECONDS, store},
    connector_inventory, hr_roster,
};

#[derive(Debug)]
pub enum RunError {
    Disconnected,
    Superseded,
    /// Somebody's details or the roster were erased here since the run began. It may have written them
    /// back, so it recorded nothing.
    Erased,
    Store,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<store::StoreError> for RunError {
    fn from(_: store::StoreError) -> Self {
        Self::Store
    }
}

/// A run's hold on the workspace's schedule row and its connector inventory change fence: only the
/// newest claim from the same connected session may record.
#[derive(Clone, Debug)]
pub struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
}

/// Whether a run finished without a connection or provider gap. Checks left undecided only by an
/// unset test setting do not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, check: &CheckResult) -> bool {
    collected.failure.is_none() && check.collection().coverage.complete_for_connection()
}

/// SQL: whom workspace `$1`'s runs read, each as they were last read, as `person` in `listed`: those
/// HiBob showed (`shown`), and those it already missed. The latest run that read everyone carries
/// everybody known until then, and every run after it stopped early, so whom it did read is added. The
/// service user of a run does not matter, because the confirmation that nobody has left holds for the
/// workspace, not for one service user. A run that was shown nobody counts as one that stopped early,
/// as [`super::observe`] does not compare it, so it cannot make the next one forget anyone.
const LISTED: &str = "runs AS (
     SELECT id, receipt #> '{inputs,people}' AS people,
            receipt #> '{inputs,noLongerShown}' AS missing
     FROM hibob_runs
     WHERE workspace_id = $1 AND id >= COALESCE(
         (SELECT max(id) FROM hibob_runs
          WHERE workspace_id = $1 AND receipt #>> '{inputs,peopleError}' IS NULL
            AND receipt #> '{inputs,people}' <> '[]'), 0)),
 listed AS (
     SELECT DISTINCT ON (person->>'id') person, shown
     FROM runs CROSS JOIN LATERAL (
         SELECT person, true AS shown, place
         FROM jsonb_array_elements(runs.people) WITH ORDINALITY AS shown_people(person, place)
         UNION ALL
         SELECT person, false, place
         FROM jsonb_array_elements(runs.missing) WITH ORDINALITY AS missing_people(person, place)) read
     ORDER BY person->>'id', runs.id DESC, shown DESC, place DESC)";

/// Lets a run that is being recorded and an erasure take turns, also while no roster is stored. Both
/// hold the shared `evidence-retention-rule:` lock of people records first, and take the row in
/// `hr_rosters` after this one.
pub async fn lock_erasures(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('hibob-erasure:' || $1, 0))")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

/// [`lock_erasures`], and ends every run that has begun: it may hold what is erased now.
async fn begin_erasure(connection: &mut PgConnection, workspace: &str) -> Result<(), sqlx::Error> {
    lock_erasures(connection, workspace).await?;
    // Before the first run there is no schedule row and nothing to end.
    sqlx::query(
        "INSERT INTO hibob_erasures AS known (workspace_id, erasures)
         SELECT workspace_id, 1 FROM hibob_check_schedules WHERE workspace_id = $1
         ON CONFLICT (workspace_id) DO UPDATE SET erasures = known.erasures + 1",
    )
    .bind(workspace)
    .execute(connection)
    .await?;
    Ok(())
}

/// How many erasures took people off HiBob's here. A run reads it before anything else and again
/// before it records: another number means that it may hold somebody erased since.
pub(crate) async fn erasures(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<i64, sqlx::Error> {
    Ok(
        sqlx::query_scalar("SELECT erasures FROM hibob_erasures WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_optional(connection)
            .await?
            .unwrap_or(0),
    )
}

/// The people the next run should still see, as they were last read, without those whose details
/// were erased here.
pub(crate) async fn expected_people(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Person>, sqlx::Error> {
    let expected = sqlx::query_scalar::<_, Json<Person>>(sqlx::AssertSqlSafe(format!(
        "WITH {LISTED}
         SELECT person FROM listed
         WHERE NOT EXISTS (SELECT 1 FROM hibob_erased_people erased
                           WHERE erased.workspace_id = $1 AND erased.person_id = person->>'id')"
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(expected.into_iter().map(|Json(person)| person).collect())
}

/// Takes the person behind an entry in People off the people later runs still expect. Called by an
/// erasure of someone who left, before it clears the entry. The entry names the person by its
/// reference to HiBob, and by an email nobody else in People has, the entry's or the one HiBob has under
/// that reference: somebody who came back can have a second HiBob ID, which the entry does not hold.
pub async fn erase_person(
    connection: &mut PgConnection,
    workspace: &str,
    entry: i64,
) -> Result<(), sqlx::Error> {
    begin_erasure(connection, workspace).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH {LISTED},
         entry AS (
             SELECT id, external_ref, email FROM policy_directory_people
             WHERE workspace_id = $1 AND id = $2 AND NOT active),
         addresses AS (
             SELECT lower(btrim(entry.email)) AS address FROM entry
             UNION
             SELECT lower(btrim(listed.person->>'email')) FROM listed
             JOIN entry ON entry.external_ref = 'hibob:' || (listed.person->>'id'))
         INSERT INTO hibob_erased_people (workspace_id, person_id)
         SELECT DISTINCT $1, listed.person->>'id'
         FROM listed CROSS JOIN entry
         WHERE entry.external_ref = 'hibob:' || (listed.person->>'id')
            OR (EXISTS (SELECT 1 FROM addresses
                        WHERE addresses.address = lower(btrim(listed.person->>'email')))
                AND NOT EXISTS (
                    SELECT 1 FROM policy_directory_people other
                    WHERE other.workspace_id = $1 AND other.id <> entry.id
                      AND (other.external_ref = 'hibob:' || (listed.person->>'id')
                           OR lower(btrim(other.email)) = lower(btrim(listed.person->>'email')))))
         ON CONFLICT (workspace_id, person_id) DO UPDATE SET erased_at = EXCLUDED.erased_at"
    )))
    .bind(workspace)
    .bind(entry)
    .execute(connection)
    .await?;
    Ok(())
}

/// Takes the people HiBob no longer shows, and those it shows as having left, off the people later
/// runs still expect, because the whole roster was erased. Whoever HiBob shows as working here stays
/// expected: they may leave before the next run, and their accounts must then be looked at. Called
/// after the roster was deleted.
pub async fn erase_roster(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    begin_erasure(connection, workspace).await?;
    let latest: Vec<(Json<Person>, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH {LISTED} SELECT person, shown FROM listed"
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let settled: Vec<String> = latest
        .into_iter()
        .filter(|(person, shown)| !shown || person.has_left())
        .map(|(Json(person), _)| person.id)
        .collect();
    sqlx::query(
        "INSERT INTO hibob_erased_people (workspace_id, person_id)
         SELECT DISTINCT $1, person_id FROM unnest($2::text[]) AS person_id
         ON CONFLICT (workspace_id, person_id) DO UPDATE SET erased_at = EXCLUDED.erased_at",
    )
    .bind(workspace)
    .bind(&settled)
    .execute(connection)
    .await?;
    Ok(())
}

/// Persists a run's check, health, receipt, and optional manual Activity event in
/// the caller's transaction after the caller has verified connection state and claim ownership.
/// `erasures_before` is how many [`erasures`] there were when the run began; one since then ends it.
pub(crate) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
    erasures_before: i64,
) -> Result<i64, RunError> {
    let receipt = &collected.receipt;
    let check = rules::roster_result(
        config.workspace(),
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let check_id = store::record(connection, config.workspace(), &check).await?;
    health::record_change(
        connection,
        config.workspace(),
        Provider::Hibob,
        collected.health,
    )
    .await?;
    let complete = run_complete(&collected, &check);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO hibob_runs (workspace_id, scope_id, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(config.workspace())
    .bind(config.scope_id())
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    // The erasure's order, so that neither waits for the other or for a change of the retention period
    // while it holds what the other needs: this shared lock, the erasure lock, then the roster.
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-rule:' || $1 || ':people_records', 0)
         )",
    )
    .bind(config.workspace())
    .execute(&mut *connection)
    .await?;
    lock_erasures(connection, config.workspace()).await?;
    if erasures(connection, config.workspace()).await? != erasures_before {
        return Err(RunError::Erased);
    }
    hr_roster::record(
        connection,
        config.workspace(),
        Provider::Hibob,
        &rules::roster(&receipt.inputs),
    )
    .await?;
    // Whoever HiBob shows after an erasure without having left works here again, and counts as anybody
    // else. One it still lists as having left stays erased, also once it lists them no more.
    let returned: Vec<&str> = receipt
        .inputs
        .people
        .iter()
        .filter(|person| person.works_here())
        .map(|person| person.id.as_str())
        .collect();
    sqlx::query(
        "DELETE FROM hibob_erased_people
         WHERE workspace_id = $1 AND person_id = ANY($2)",
    )
    .bind(config.workspace())
    .bind(&returned)
    .execute(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            config.workspace(),
            member,
            COLLECTED,
            Some(&check_id),
        )
        .await?;
    }
    Ok(id)
}

/// Whether a run of `(workspace, scope_id)` was recorded, so the rule counts toward connector
/// coverage. The rule has no required setting.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    scope_id: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id != ROSTER_RULE.id {
        return Ok(false);
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM hibob_runs WHERE workspace_id = $1 AND scope_id = $2)",
    )
    .bind(workspace)
    .bind(scope_id)
    .fetch_one(connection)
    .await
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = hibob_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::Hibob).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE hibob_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    });
    tx.commit().await?;
    Ok(claim)
}

pub(crate) async fn claim_now_with_fence(
    connection: &mut PgConnection,
    workspace: &str,
    inventory_fence: Option<DateTime<Utc>>,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Hibob,
        workspace,
    )
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    }))
}

pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM hibob_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

/// Makes an enabled schedule due now, for a run that has to be read again.
pub(crate) async fn read_again(pool: &PgPool, workspace: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hibob_check_schedules SET next_due_at = statement_timestamp()
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn release(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hibob_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}
