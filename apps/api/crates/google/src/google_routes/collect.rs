//! Records one administrator collection, from an operator's consent or from the schedule: the
//! discovery, the check through the connector contract, connection health, the run receipt and
//! its Activity event, in the caller's transaction.

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    AccountObservation, EssentialEightReading, Reading, SCOPES, SourceError,
    admins::{self, Administrator, Difference, Part},
    users::User,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::roster;
use crate::{
    access, asset_inventory,
    connector_contract::{
        CoverageReason, CoverageState, Provider, google, google_directory,
        health::{self, HealthChange},
        store,
    },
    hr_roster, test_settings,
};

pub(crate) const COLLECTED: &str = "google_workspace_collected";

/// Who started a run.
pub enum Trigger<'a> {
    /// An operator's consent; the operator is the actor.
    Consent { member: &'a str },
    /// The schedule, under the stored grant. Like scheduled GitHub runs it records no Activity
    /// event: no person ran it.
    Schedule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleAdminRunErrors)]
pub(crate) struct SourceErrors {
    /// Why role-assignment discovery did not finish.
    #[schema(required = true)]
    pub(crate) discovery: Option<SourceError>,
    /// Why the account reads did not finish.
    #[schema(required = true)]
    pub(crate) accounts: Option<SourceError>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleAdminRunCheck)]
pub(crate) struct RecordedCheck {
    pub(crate) rule_version: String,
    pub(crate) outcome: open_compliance_google_workspace::Outcome,
}

/// The receipt of one administrator collection.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleAdminReceipt)]
pub(crate) struct Receipt {
    pub(crate) customer_id: String,
    /// The confirmed roster the run evaluated.
    pub(crate) roster_user_ids: Vec<String>,
    pub(crate) coverage: CoverageState,
    pub(crate) coverage_reasons: Vec<CoverageReason>,
    pub(crate) source_errors: SourceErrors,
    /// Read-only scopes the grant lacked.
    pub(crate) missing_scopes: Vec<String>,
    pub(crate) check: RecordedCheck,
    pub(crate) enrollment: Part,
    pub(crate) enforcement: Part,
    pub(crate) suspended_user_ids: Vec<String>,
    pub(crate) archived_user_ids: Vec<String>,
    /// Administrators role assignments named; empty when discovery did not finish.
    pub(crate) administrators: Vec<Administrator>,
    pub(crate) differences: Vec<Difference>,
    pub(crate) observations: Vec<AccountObservation>,
}

pub struct Recorded {
    pub(crate) id: i64,
    pub receipt: Value,
    pub(crate) check_id: String,
}

#[derive(Debug)]
pub enum RecordError {
    Database(sqlx::Error),
    Check,
}

impl From<sqlx::Error> for RecordError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// The scopes of [`SCOPES`] that `granted` lacks.
pub(crate) fn missing_scopes(granted: &[String]) -> Vec<String> {
    SCOPES
        .iter()
        .filter(|scope| !granted.iter().any(|item| item == *scope))
        .map(|scope| (*scope).to_owned())
        .collect()
}

/// Health after a run: a credential refused before anything was read is revoked.
pub fn health_after(collection: &admins::Collection) -> HealthChange {
    let error = collection
        .administrators
        .as_ref()
        .err()
        .or(collection.accounts.as_ref().err())
        .copied();
    let observed_any = collection.accounts.as_ref().is_ok_and(|a| !a.is_empty())
        || collection
            .administrators
            .as_ref()
            .is_ok_and(|a| !a.is_empty());
    google::health(error, observed_any)
}

#[allow(clippy::too_many_arguments)]
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    customer: &str,
    trigger: Trigger<'_>,
    collection: &admins::Collection,
    users: &Result<Vec<User>, SourceError>,
    granted: &[String],
    health: HealthChange,
    started_at: DateTime<Utc>,
) -> Result<Recorded, RecordError> {
    record_with_consent_event(
        connection, workspace, customer, trigger, collection, users, granted, health, started_at,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_with_consent_event(
    connection: &mut PgConnection,
    workspace: &str,
    customer: &str,
    trigger: Trigger<'_>,
    collection: &admins::Collection,
    users: &Result<Vec<User>, SourceError>,
    granted: &[String],
    health: HealthChange,
    started_at: DateTime<Utc>,
    emit_consented: bool,
) -> Result<Recorded, RecordError> {
    roster::lock(connection, workspace).await?;
    if let Ok(found) = &collection.administrators {
        roster::record_discovery(connection, workspace, found).await?;
    }
    let snapshot = roster::read(connection, workspace).await?;
    let expected = snapshot.expected();
    let differences = snapshot.differences(collection.administrators.as_deref().ok());
    let finished_at = Utc::now();
    let assessment = google::admin_result(
        workspace,
        customer,
        &expected,
        collection,
        &differences,
        started_at,
        finished_at,
    );
    let coverage = &assessment.result.collection().coverage;
    let receipt = Receipt {
        customer_id: customer.to_owned(),
        roster_user_ids: expected.clone(),
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        source_errors: SourceErrors {
            discovery: collection.administrators.as_ref().err().copied(),
            accounts: collection.accounts.as_ref().err().copied(),
        },
        missing_scopes: missing_scopes(granted),
        check: RecordedCheck {
            rule_version: admins::RULE_VERSION.to_owned(),
            outcome: match assessment.result.outcome() {
                crate::connector_contract::Outcome::Passed => {
                    open_compliance_google_workspace::Outcome::Passed
                }
                crate::connector_contract::Outcome::Failed => {
                    open_compliance_google_workspace::Outcome::Failed
                }
                _ => open_compliance_google_workspace::Outcome::InsufficientEvidence,
            },
        },
        enrollment: assessment.evaluation.enrollment,
        enforcement: assessment.evaluation.enforcement,
        suspended_user_ids: assessment.evaluation.suspended.clone(),
        archived_user_ids: assessment.evaluation.archived.clone(),
        administrators: collection.administrators.clone().unwrap_or_default(),
        differences,
        observations: collection.accounts.clone().unwrap_or_default(),
    };
    let receipt = serde_json::to_value(&receipt).map_err(|_| RecordError::Check)?;
    let check_id = store::record(connection, workspace, &assessment.result)
        .await
        .map_err(|_| RecordError::Check)?;
    // Record `google_admin_accounts` (PR.2), then the accounts of the asset inventory (PR.14),
    // strictly after all `checks` (CR.0) writes and strictly before any `access_events` (AL.0)
    // insert per `open_compliance_audit::evidence_retention::engine`.
    if let Ok(accounts) = &collection.accounts {
        roster::record_accounts(connection, workspace, accounts).await?;
    }
    record_accounts_inventory(connection, workspace, customer, users, started_at).await?;
    health::record(connection, workspace, Provider::GoogleWorkspace, health).await?;
    let (member, trigger_name) = match trigger {
        Trigger::Consent { member } => (Some(member), "consent"),
        Trigger::Schedule => (None, "schedule"),
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO google_directory_runs (workspace_id, member_id, receipt, check_id, trigger)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(workspace)
    .bind(member)
    .bind(&receipt)
    .bind(&check_id)
    .bind(trigger_name)
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        if emit_consented {
            access::event(connection, workspace, member, super::CONSENTED, None).await?;
        }
        access::event(connection, workspace, member, COLLECTED, Some(&check_id)).await?;
    }
    Ok(Recorded {
        id,
        receipt,
        check_id,
    })
}

/// Records the checks that judge the full user list, policies, Chrome policies, managed devices,
/// and Chrome reports of one collection, in the caller's transaction and beside the administrator
/// check: the leaver check joins the list with the latest people roster an HR connector recorded
/// for the workspace. The connection's health stays with the administrator collection.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_tests(
    connection: &mut PgConnection,
    workspace: &str,
    customer: &str,
    reading: &Reading,
    essential_eight: &EssentialEightReading,
    system_alerts: &open_compliance_google_workspace::system_alerts::SystemAlertsReading,
    alert_center: &open_compliance_google_workspace::alert_center::AlertCenterReading,
    granted: &[String],
    started_at: DateTime<Utc>,
) -> Result<(), RecordError> {
    let roster = hr_roster::latest_for_checks_of_any_age(connection, workspace).await?;
    let run = google_directory::Run {
        workspace,
        customer,
        granted,
        started_at,
        finished_at: Utc::now(),
    };
    // The settings as they stand now; each result records them, so a later change applies from
    // the next run only.
    let [enrollment, super_admins, enforcement] = google_directory::PARAMETERS;
    let settings = google_directory::UserTestSettings {
        enrollment: test_settings::resolve(&mut *connection, workspace, &enrollment).await?,
        super_admins: test_settings::resolve(&mut *connection, workspace, &super_admins).await?,
        enforcement: test_settings::resolve(&mut *connection, workspace, &enforcement).await?,
    };
    let leavers = test_settings::resolve(
        &mut *connection,
        workspace,
        &google_directory::LEAVERS_PARAMETERS,
    )
    .await?;
    let [enrollment, super_admins, enforcement] =
        google_directory::user_list_results(&run, reading, &settings);
    let leavers = google_directory::leavers_result(&run, reading, &roster, &leavers);
    for result in [&enrollment, &super_admins, &enforcement, &leavers] {
        store::record(connection, workspace, result)
            .await
            .map_err(|_| RecordError::Check)?;
    }
    let [
        chrome_policies,
        device_os_eol,
        chrome_reports,
        device_os_currency,
    ] = google_directory::essential_eight::PARAMETERS;
    let e8_settings = google_directory::essential_eight::EssentialEightTestSettings {
        chrome_policies: test_settings::resolve(&mut *connection, workspace, &chrome_policies)
            .await?,
        device_os_eol: test_settings::resolve(&mut *connection, workspace, &device_os_eol).await?,
        chrome_reports: test_settings::resolve(&mut *connection, workspace, &chrome_reports)
            .await?,
        device_os_currency: test_settings::resolve(
            &mut *connection,
            workspace,
            &device_os_currency,
        )
        .await?,
    };
    for result in &google_directory::essential_eight::results(&run, essential_eight, &e8_settings) {
        store::record(connection, workspace, result)
            .await
            .map_err(|_| RecordError::Check)?;
    }
    let system_alerts_settings = test_settings::resolve(
        &mut *connection,
        workspace,
        &google_directory::SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS,
    )
    .await?;
    let system_alerts_result = google_directory::system_alert_notifications_result(
        &run,
        system_alerts,
        &system_alerts_settings,
    );
    store::record(connection, workspace, &system_alerts_result)
        .await
        .map_err(|_| RecordError::Check)?;
    let alert_center_settings = test_settings::resolve(
        &mut *connection,
        workspace,
        &google_directory::alert_center::PARAMETERS,
    )
    .await?;
    let alert_center_result = google_directory::alert_center::alert_center_result(
        &run,
        alert_center,
        &alert_center_settings,
    );
    store::record(connection, workspace, &alert_center_result)
        .await
        .map_err(|_| RecordError::Check)?;
    Ok(())
}

/// Reconciles every account of the customer in the asset inventory: all users, not only the
/// administrators, with their account type and two-step verification state. A listing that did
/// not finish changes no account.
async fn record_accounts_inventory(
    connection: &mut PgConnection,
    workspace: &str,
    customer: &str,
    users: &Result<Vec<User>, SourceError>,
    started_at: DateTime<Utc>,
) -> Result<(), RecordError> {
    let observed: Option<Vec<asset_inventory::Observed>> = users.as_ref().ok().map(|users| {
        users
            .iter()
            .map(|user| {
                let mut details = serde_json::Map::new();
                details.insert(
                    "accountType".into(),
                    Value::from(if user.super_admin {
                        "administrator"
                    } else {
                        "user"
                    }),
                );
                details.insert(
                    "suspended".into(),
                    Value::from(user.suspended || user.archived),
                );
                details.insert("twoStepEnrolled".into(), Value::from(user.enrolled));
                details.insert("twoStepEnforced".into(), Value::from(user.enforced));
                if let Some(full_name) = user.name.as_ref().and_then(|name| name.full_name.clone())
                {
                    details.insert("fullName".into(), Value::from(full_name));
                }
                if let Some(unit) = &user.org_unit_path {
                    details.insert("orgUnit".into(), Value::from(unit.clone()));
                }
                asset_inventory::Observed {
                    provider_id: user.user_id.clone(),
                    name: user
                        .primary_email
                        .clone()
                        .unwrap_or_else(|| user.user_id.clone()),
                    details,
                }
            })
            .collect()
    });
    asset_inventory::reconcile(
        connection,
        workspace,
        asset_inventory::Source {
            provider: Provider::GoogleWorkspace,
            source: customer,
            kind: asset_inventory::Kind::Account,
        },
        started_at,
        observed.as_deref(),
    )
    .await?;
    Ok(())
}
