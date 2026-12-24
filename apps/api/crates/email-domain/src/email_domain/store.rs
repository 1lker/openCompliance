//! The email domains, their schedule and run history.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row, postgres::PgRow};

use super::{
    records,
    resolver::Dnssec,
    rules::{Domain, Rule, TEXT_SEPARATOR},
};
use crate::connector_contract::CoverageReason;
use crate::connector_contract::schedule::{LEASE_SECONDS, may_claim};
use crate::connector_contract::{
    Provider,
    health::{self, HealthChange, HealthState},
};

pub(crate) struct StoredDomain {
    pub(crate) domain: Domain,
    pub(crate) dnssec: Option<Dnssec>,
    pub(crate) last_checked_at: Option<DateTime<Utc>>,
    pub(crate) added_at: DateTime<Utc>,
}

fn stored_domain(row: &PgRow) -> Result<StoredDomain, sqlx::Error> {
    let dnssec: Option<String> = row.try_get("dnssec")?;
    Ok(StoredDomain {
        domain: Domain {
            name: row.try_get("name")?,
            sends_mail: row.try_get("sends_mail")?,
            selectors: row.try_get("selectors")?,
        },
        dnssec: dnssec.as_deref().and_then(Dnssec::parse),
        last_checked_at: row.try_get("last_checked_at")?,
        added_at: row.try_get("added_at")?,
    })
}

pub(crate) async fn domains(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredDomain>, sqlx::Error> {
    sqlx::query(
        "SELECT name, sends_mail, selectors, dnssec, last_checked_at, added_at
         FROM email_domains WHERE workspace_id = $1 ORDER BY name",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?
    .iter()
    .map(stored_domain)
    .collect()
}

/// Adds a domain. Nothing runs until the operator saves a schedule or chooses Run now. Returns
/// false when the domain is already listed.
pub(crate) async fn add(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    domain: &Domain,
) -> Result<bool, sqlx::Error> {
    let added = sqlx::query(
        "INSERT INTO email_domains (workspace_id, name, sends_mail, selectors, added_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, name) DO NOTHING",
    )
    .bind(workspace)
    .bind(&domain.name)
    .bind(domain.sends_mail)
    .bind(&domain.selectors)
    .bind(member)
    .execute(&mut *connection)
    .await?
    .rows_affected()
        == 1;
    if added {
        health::record_change(
            connection,
            workspace,
            Provider::EmailDomain,
            HealthChange {
                state: HealthState::Configured,
                reason: None,
            },
        )
        .await?;
    }
    Ok(added)
}

/// Result of updating a listed domain's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateOutcome {
    NotFound,
    Unchanged,
    Updated,
}

/// Updates whether a listed domain sends mail and the DKIM selectors it signs with. Recorded
/// results stay in the checks; the next run reads the updated configuration.
pub(crate) async fn update(
    connection: &mut PgConnection,
    workspace: &str,
    name: &str,
    sends_mail: bool,
    selectors: &[String],
) -> Result<UpdateOutcome, sqlx::Error> {
    let row = sqlx::query(
        "SELECT sends_mail, selectors FROM email_domains
         WHERE workspace_id = $1 AND name = $2
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(name)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(row) = row else {
        return Ok(UpdateOutcome::NotFound);
    };
    let current_sends_mail: bool = row.try_get("sends_mail")?;
    let current_selectors: Vec<String> = row.try_get("selectors")?;
    if current_sends_mail == sends_mail && current_selectors == selectors {
        return Ok(UpdateOutcome::Unchanged);
    }
    sqlx::query(
        "UPDATE email_domains SET sends_mail = $3, selectors = $4
         WHERE workspace_id = $1 AND name = $2",
    )
    .bind(workspace)
    .bind(name)
    .bind(sends_mail)
    .bind(selectors)
    .execute(connection)
    .await?;
    Ok(UpdateOutcome::Updated)
}

/// Removes a domain. Its recorded results stay in the checks. Returns false when it was not listed.
pub(crate) async fn remove(
    connection: &mut PgConnection,
    workspace: &str,
    name: &str,
) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM email_domains WHERE workspace_id = $1 AND name = $2")
        .bind(workspace)
        .bind(name)
        .execute(&mut *connection)
        .await?
        .rows_affected()
        == 1;
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM email_domains WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_one(&mut *connection)
            .await?;
    if removed && remaining == 0 {
        health::record_change(
            connection,
            workspace,
            Provider::EmailDomain,
            HealthChange {
                state: HealthState::NotConfigured,
                reason: None,
            },
        )
        .await?;
    }
    Ok(removed)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Schedule {
    pub(crate) interval_hours: i32,
    pub(crate) next_due_at: DateTime<Utc>,
}

/// The workspace's saved schedule, if any, and whether a run holds the lease now.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ScheduleState {
    pub(crate) schedule: Option<Schedule>,
    pub(crate) running: bool,
}

pub(crate) async fn schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<ScheduleState, sqlx::Error> {
    let row = sqlx::query(
        "SELECT interval_hours, next_due_at,
                COALESCE(lease_expires_at > statement_timestamp(), false) AS running
         FROM email_domain_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    let Some(row) = row else {
        return Ok(ScheduleState {
            schedule: None,
            running: false,
        });
    };
    let interval_hours: Option<i32> = row.try_get("interval_hours")?;
    let next_due_at: Option<DateTime<Utc>> = row.try_get("next_due_at")?;
    Ok(ScheduleState {
        schedule: interval_hours
            .zip(next_due_at)
            .map(|(interval_hours, next_due_at)| Schedule {
                interval_hours,
                next_due_at,
            }),
        running: row.try_get("running")?,
    })
}

/// Saves the schedule, starting it when there was none, and counts the next run from the last
/// one.
pub(crate) async fn save_schedule(
    connection: &mut PgConnection,
    workspace: &str,
    interval_hours: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO email_domain_schedules (workspace_id, interval_hours, next_due_at)
         VALUES ($1, $2, COALESCE(
             (SELECT max(finished_at) FROM email_domain_runs WHERE workspace_id = $1),
             statement_timestamp()
         ) + make_interval(hours => $2))
         ON CONFLICT (workspace_id) DO UPDATE SET
             interval_hours = EXCLUDED.interval_hours, next_due_at = EXCLUDED.next_due_at",
    )
    .bind(workspace)
    .bind(interval_hours)
    .execute(connection)
    .await?;
    Ok(())
}

/// Turns the schedule off: no interval and no due time, as before one was saved. A run that holds
/// the lease finishes and leaves the due time empty. Returns false when no schedule was saved.
pub(crate) async fn clear_schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE email_domain_schedules SET interval_hours = NULL, next_due_at = NULL
         WHERE workspace_id = $1 AND interval_hours IS NOT NULL",
    )
    .bind(workspace)
    .execute(connection)
    .await?
    .rows_affected()
        == 1)
}

const TAKE: &str = "claim_fence = email_domain_schedules.claim_fence + 1,
     lease_expires_at = statement_timestamp() + make_interval(secs => $1)";

/// A run's hold on the schedule: only the newest claim may record, so a run that outlived its
/// lease records nothing once another run has taken it.
#[derive(Clone, Debug)]
pub(crate) struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Takes the schedule of the workspace that is due and has a domain, if no run holds it.
pub(crate) async fn claim_due(connection: &mut PgConnection) -> Result<Option<Claim>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(format!(
            "UPDATE email_domain_schedules SET {TAKE}
         WHERE workspace_id = (
             SELECT workspace_id FROM email_domain_schedules AS due
             WHERE due.next_due_at <= statement_timestamp()
               AND {}
               AND EXISTS (SELECT 1 FROM email_domains WHERE workspace_id = due.workspace_id)
             ORDER BY due.next_due_at LIMIT 1 FOR UPDATE SKIP LOCKED
         )
         RETURNING workspace_id, claim_fence",
            may_claim("due.lease_expires_at")
        )))
        .bind(f64::from(LEASE_SECONDS))
        .fetch_optional(connection)
        .await?
        .map(|(workspace, fence)| Claim { workspace, fence }),
    )
}

/// Takes the run lease for a run the operator asked for, with or without a saved schedule.
/// None when a run holds it or no domain is listed.
pub(crate) async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO email_domain_schedules (workspace_id, lease_expires_at)
         SELECT $2::text, statement_timestamp() + make_interval(secs => $1)
         WHERE EXISTS (SELECT 1 FROM email_domains WHERE workspace_id = $2)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE email_domain_schedules.lease_expires_at IS NULL
            OR email_domain_schedules.lease_expires_at <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

/// Locks the schedule for the run that holds the newest claim. False when a later claim took
/// it, so the run must record nothing.
pub(crate) async fn lock_claim(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM email_domain_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

/// The domains listed now, locked so a removal or update waits until the run that reads them has
/// recorded.
pub(crate) async fn listed_domains(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Domain>, sqlx::Error> {
    sqlx::query(
        "SELECT name, sends_mail, selectors FROM email_domains
         WHERE workspace_id = $1 ORDER BY name FOR SHARE",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?
    .iter()
    .map(|row| {
        Ok(Domain {
            name: row.try_get("name")?,
            sends_mail: row.try_get("sends_mail")?,
            selectors: row.try_get("selectors")?,
        })
    })
    .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trigger {
    Manual,
    Scheduled,
}

impl Trigger {
    fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Scheduled => "scheduled",
        }
    }
}

pub(crate) struct Finished {
    pub(crate) trigger: Trigger,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
    pub(crate) domains: i32,
}

/// Ends a run: the run's record, the next due time, the lease and the connection's health.
/// With no domain left to record, health stays as the removal set it.
pub(crate) async fn finish(
    connection: &mut PgConnection,
    workspace: &str,
    run: &Finished,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO email_domain_runs (workspace_id, trigger, started_at, finished_at, complete, domains)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(run.trigger.as_str())
    .bind(run.started_at)
    .bind(run.finished_at)
    .bind(run.complete)
    .bind(run.domains)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "UPDATE email_domain_schedules SET lease_expires_at = NULL,
             next_due_at = CASE WHEN interval_hours IS NULL THEN NULL
                 ELSE $2 + make_interval(hours => interval_hours) END
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(run.finished_at)
    .execute(&mut *connection)
    .await?;
    if run.domains == 0 {
        return Ok(());
    }
    let change = if run.complete {
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    } else {
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        }
    };
    health::record_change(connection, workspace, Provider::EmailDomain, change).await
}

pub(crate) async fn record_domain(
    connection: &mut PgConnection,
    workspace: &str,
    name: &str,
    dnssec: Dnssec,
    checked_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE email_domains SET dnssec = $3, last_checked_at = $4
         WHERE workspace_id = $1 AND name = $2",
    )
    .bind(workspace)
    .bind(name)
    .bind(dnssec.as_str())
    .bind(checked_at)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) struct LastRun {
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
}

pub(crate) async fn last_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<LastRun>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT finished_at, complete FROM email_domain_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    row.map(|row| {
        Ok(LastRun {
            finished_at: row.try_get("finished_at")?,
            complete: row.try_get("complete")?,
        })
    })
    .transpose()
}

pub(crate) struct StoredObservation {
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) source: String,
    pub(crate) observed_at: DateTime<Utc>,
}

pub(crate) struct StoredResult {
    pub(crate) domain: String,
    pub(crate) rule_id: String,
    pub(crate) status: String,
    pub(crate) coverage: String,
    pub(crate) description: String,
    pub(crate) checked_at: DateTime<Utc>,
    pub(crate) observations: Vec<StoredObservation>,
}

/// The newest result of each rule for each domain, with the records it rests on.
pub(crate) async fn latest_results(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredResult>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT DISTINCT ON (r.target_id, r.rule_id)
                r.target_id, r.rule_id, r.check_id, r.coverage,
                c.status::text AS status, c.description, c.checked_at
         FROM connector_check_records r
         JOIN checks c ON c.workspace_id = r.workspace_id AND c.id = r.check_id
         WHERE r.workspace_id = $1 AND r.provider = $2
         ORDER BY r.target_id, r.rule_id, c.checked_at DESC, r.check_id DESC",
    )
    .bind(workspace)
    .bind(Provider::EmailDomain.as_str())
    .fetch_all(&mut *connection)
    .await?;
    let ids: Vec<String> = rows
        .iter()
        .map(|row| row.try_get("check_id"))
        .collect::<Result<_, _>>()?;
    let observations = sqlx::query(
        "SELECT check_id, label, detail, source, recorded_at FROM observations
         WHERE workspace_id = $1 AND check_id = ANY($2)
         ORDER BY check_id, recorded_at, id",
    )
    .bind(workspace)
    .bind(&ids)
    .fetch_all(connection)
    .await?;
    rows.iter()
        .map(|row| {
            let check_id: String = row.try_get("check_id")?;
            let mut found = Vec::new();
            for observation in &observations {
                if observation.try_get::<String, _>("check_id")? == check_id {
                    found.push(StoredObservation {
                        label: observation.try_get("label")?,
                        detail: observation.try_get("detail")?,
                        source: observation.try_get("source")?,
                        observed_at: observation.try_get("recorded_at")?,
                    });
                }
            }
            Ok(StoredResult {
                domain: row.try_get("target_id")?,
                rule_id: row.try_get("rule_id")?,
                status: row.try_get("status")?,
                coverage: row.try_get("coverage")?,
                description: row.try_get("description")?,
                checked_at: row.try_get("checked_at")?,
                observations: found,
            })
        })
        .collect()
}

/// Each listed domain that sends mail with the other domains its SPF record lets send it. The record
/// is the newest one that could be read, so a failed read hides nothing; `None` when none was.
pub(crate) async fn spf_targets(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(String, Option<Vec<String>>)>, sqlx::Error> {
    let records = sqlx::query_as::<_, (String, Option<Vec<String>>)>(
        "SELECT listed.name, newest.texts
         FROM email_domains listed
         LEFT JOIN LATERAL (
             SELECT ARRAY(
                 SELECT observation.detail FROM observations observation
                 WHERE observation.workspace_id = record.workspace_id
                   AND observation.check_id = record.check_id
                 ORDER BY observation.id
             ) AS texts
             FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = listed.workspace_id AND record.target_id = listed.name
               AND record.provider = $2 AND record.rule_id = $3
               AND checks.status IN ('passed', 'failed')
             ORDER BY checks.checked_at DESC, record.check_id DESC
             LIMIT 1
         ) newest ON true
         WHERE listed.workspace_id = $1 AND listed.sends_mail
         ORDER BY listed.name",
    )
    .bind(workspace)
    .bind(Provider::EmailDomain.as_str())
    .bind(Rule::SpfPublished.identity().id)
    .fetch_all(connection)
    .await?;
    let targets = |texts: Vec<String>| {
        texts
            .iter()
            .flat_map(|text| text.split(TEXT_SEPARATOR))
            .filter(|text| records::is_spf(text))
            .flat_map(|text| {
                records::parse_spf(text)
                    .targets()
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    Ok(records
        .into_iter()
        .map(|(domain, texts)| (domain, texts.map(targets)))
        .collect())
}
