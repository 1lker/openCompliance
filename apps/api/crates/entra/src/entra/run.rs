//! One run: get a short-lived Microsoft Graph token, read the tenant, record the rule's check for
//! the tenant and the evidence per account, then the run and connection health.

use chrono::Utc;
use sqlx::{PgConnection, PgPool};

use super::{
    Config,
    auth::{self, AuthError},
    collect::{self, PopulateStop, Read, Snapshot},
    m365, roster,
    rules::{self, EssentialEightSettings, Evidence, IdentityProtectionSettings, M365Settings},
    schedule::{self, Claim, Renewal},
    source::{Fetch, Graph, SourceError},
};
use crate::connector_contract::{
    CheckResult, CoverageReason, Provider,
    health::{self, HealthChange, HealthState},
    store,
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub(crate) accounts: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// Whether Microsoft Entra ID refused the credential before anything was read.
    pub refused: bool,
    /// Whether the connector was disconnected during the run, so nothing was stored.
    pub disconnected: bool,
}

impl Summary {
    pub fn complete(&self) -> bool {
        self.gap.is_none() && !self.refused && !self.disconnected
    }

    pub(crate) fn health(&self) -> HealthChange {
        if self.refused {
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            }
        } else if let Some(reason) = self.gap {
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(reason),
            }
        } else {
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            }
        }
    }
}

/// Why a run stopped without recording how it ended.
#[derive(Debug)]
pub enum RunError {
    /// The run was closed as incomplete while it read, because its lease ran out. It records
    /// nothing: the run that replaced it owns the results.
    Closed,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// A run's hold on its record.
#[derive(Clone, Copy)]
pub struct Lease<'a> {
    pub pool: &'a PgPool,
    pub claim: &'a Claim,
}

/// All checks produced by one Microsoft Entra ID run: the primary Administrator MFA check
/// (whose evidence sits on `entra_runs`) plus the additional Essential Eight, Microsoft 365, and
/// Entra ID Protection checks.
pub struct RunResults {
    pub primary: (CheckResult, Evidence),
    pub additional: Vec<CheckResult>,
}

/// The run's check and evidence, before they are stored. With a lease, the run renews it once
/// the tenant is read and stops when the run was closed meanwhile.
pub async fn collect(
    fetch: &impl Fetch,
    config: &Config,
    lease: Option<Lease<'_>>,
) -> Result<(CheckResult, Evidence), RunError> {
    let results = collect_all(fetch, config, &EssentialEightSettings::defaults(), lease).await?;
    Ok(results.primary)
}

/// Collects one core tenant snapshot (zero Microsoft 365 requests) and evaluates Administrator MFA
/// together with all five Essential Eight rules using the resolved workspace test settings.
pub async fn collect_all(
    fetch: &impl Fetch,
    config: &Config,
    settings: &EssentialEightSettings,
    lease: Option<Lease<'_>>,
) -> Result<RunResults, RunError> {
    let started_at = Utc::now();
    let snapshot = collect::snapshot_core(fetch, config).await;
    let finished_at = Utc::now();
    let primary = rules::result(&snapshot, config, started_at, finished_at);
    let additional =
        rules::essential_eight_results(&snapshot, config, settings, started_at, finished_at)
            .into_iter()
            .collect();
    if let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed | Renewal::Disconnected => {}
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    Ok(RunResults {
        primary,
        additional,
    })
}

/// Collects one tenant snapshot (renewing the run lease and HTTP client deadline between core
/// Entra/Essential Eight reads and optional Microsoft 365 reads) and evaluates Administrator MFA,
/// all five Essential Eight rules, and all shipped Microsoft 365 rules using resolved workspace
/// test settings.
pub async fn collect_all_with_m365(
    fetch: &impl Fetch,
    config: &Config,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    lease: Option<Lease<'_>>,
) -> Result<RunResults, RunError> {
    let started_at = Utc::now();
    let mut snapshot = collect::snapshot_core(fetch, config).await;
    let mut disconnected = false;
    if let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed => fetch.renew_deadline(),
            Renewal::Disconnected => disconnected = true,
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    if !disconnected {
        let required_workloads =
            m365::parse_required_audit_workloads(&m365_settings.audit_log_activity);
        match collect::populate_m365(
            fetch,
            &mut snapshot,
            required_workloads.as_ref(),
            lease.map(|lease| (config.workspace.as_str(), lease)),
        )
        .await
        {
            Ok(()) => {}
            Err(PopulateStop::Disconnected) => disconnected = true,
            Err(PopulateStop::Closed) => return Err(RunError::Closed),
            Err(PopulateStop::Database(error)) => return Err(RunError::Database(error)),
        }
    }
    let finished_at = Utc::now();
    let primary = rules::result(&snapshot, config, started_at, finished_at);
    let additional =
        rules::essential_eight_results(&snapshot, config, settings, started_at, finished_at)
            .into_iter()
            .chain(rules::m365_results(
                &snapshot,
                config,
                m365_settings,
                started_at,
                finished_at,
            ))
            .collect();
    if !disconnected && let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed | Renewal::Disconnected => {}
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    Ok(RunResults {
        primary,
        additional,
    })
}

/// Collects one tenant snapshot across core Entra, Essential Eight, Microsoft 365, and Entra ID
/// Protection risk detections (renewing the run lease and HTTP client deadline across endpoints
/// and pages) and evaluates every shipped Entra ID rule.
pub async fn collect_all_rules(
    fetch: &impl Fetch,
    config: &Config,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    identity_protection_settings: &IdentityProtectionSettings,
    lease: Option<Lease<'_>>,
) -> Result<RunResults, RunError> {
    let started_at = Utc::now();
    let mut snapshot = collect::snapshot_core(fetch, config).await;
    let mut disconnected = false;
    if let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed => fetch.renew_deadline(),
            Renewal::Disconnected => disconnected = true,
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    if !disconnected {
        let required_workloads =
            m365::parse_required_audit_workloads(&m365_settings.audit_log_activity);
        match collect::populate_m365(
            fetch,
            &mut snapshot,
            required_workloads.as_ref(),
            lease.map(|lease| (config.workspace.as_str(), lease)),
        )
        .await
        {
            Ok(()) => {}
            Err(PopulateStop::Disconnected) => disconnected = true,
            Err(PopulateStop::Closed) => return Err(RunError::Closed),
            Err(PopulateStop::Database(error)) => return Err(RunError::Database(error)),
        }
    }
    if !disconnected && let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed => fetch.renew_deadline(),
            Renewal::Disconnected => disconnected = true,
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    if !disconnected {
        match collect::populate_identity_protection(
            fetch,
            &mut snapshot,
            lease.map(|lease| (config.workspace.as_str(), lease)),
        )
        .await
        {
            Ok(()) => {}
            Err(PopulateStop::Disconnected) => disconnected = true,
            Err(PopulateStop::Closed) => return Err(RunError::Closed),
            Err(PopulateStop::Database(error)) => return Err(RunError::Database(error)),
        }
    }
    let finished_at = Utc::now();
    let primary = rules::result(&snapshot, config, started_at, finished_at);
    let additional =
        rules::essential_eight_results(&snapshot, config, settings, started_at, finished_at)
            .into_iter()
            .chain(rules::m365_results(
                &snapshot,
                config,
                m365_settings,
                started_at,
                finished_at,
            ))
            .chain(rules::identity_protection_results(
                &snapshot,
                config,
                identity_protection_settings,
                started_at,
                finished_at,
            ))
            .collect();
    if !disconnected && let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed | Renewal::Disconnected => {}
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    Ok(RunResults {
        primary,
        additional,
    })
}

/// Collects one tenant snapshot across core Entra, Essential Eight, Microsoft 365, and Entra ID
/// Protection risk detections using the workspace's confirmed roster and exclusions (renewing the
/// run lease and HTTP client deadline across endpoints and pages) and evaluates every shipped
/// Entra ID rule.
pub async fn collect_all_rules_with_roster(
    fetch: &impl Fetch,
    config: &Config,
    decisions: &roster::Decisions,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    identity_protection_settings: &IdentityProtectionSettings,
    lease: Option<Lease<'_>>,
) -> Result<RunResults, RunError> {
    let started_at = Utc::now();
    let mut snapshot = collect::snapshot_core_with_roster(fetch, config, decisions).await;
    let mut disconnected = false;
    if let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed => fetch.renew_deadline(),
            Renewal::Disconnected => disconnected = true,
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    if !disconnected {
        let required_workloads =
            m365::parse_required_audit_workloads(&m365_settings.audit_log_activity);
        match collect::populate_m365(
            fetch,
            &mut snapshot,
            required_workloads.as_ref(),
            lease.map(|lease| (config.workspace.as_str(), lease)),
        )
        .await
        {
            Ok(()) => {}
            Err(PopulateStop::Disconnected) => disconnected = true,
            Err(PopulateStop::Closed) => return Err(RunError::Closed),
            Err(PopulateStop::Database(error)) => return Err(RunError::Database(error)),
        }
    }
    if !disconnected && let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed => fetch.renew_deadline(),
            Renewal::Disconnected => disconnected = true,
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    if !disconnected {
        match collect::populate_identity_protection(
            fetch,
            &mut snapshot,
            lease.map(|lease| (config.workspace.as_str(), lease)),
        )
        .await
        {
            Ok(()) => {}
            Err(PopulateStop::Disconnected) => disconnected = true,
            Err(PopulateStop::Closed) => return Err(RunError::Closed),
            Err(PopulateStop::Database(error)) => return Err(RunError::Database(error)),
        }
    }
    let finished_at = Utc::now();
    let primary = rules::result_with_roster(&snapshot, config, decisions, started_at, finished_at);
    let additional =
        rules::essential_eight_results(&snapshot, config, settings, started_at, finished_at)
            .into_iter()
            .chain(rules::m365_results(
                &snapshot,
                config,
                m365_settings,
                started_at,
                finished_at,
            ))
            .chain(rules::identity_protection_results(
                &snapshot,
                config,
                identity_protection_settings,
                started_at,
                finished_at,
            ))
            .collect();
    if !disconnected && let Some(lease) = lease {
        match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
            Renewal::Renewed | Renewal::Disconnected => {}
            Renewal::Closed => return Err(RunError::Closed),
        }
    }
    Ok(RunResults {
        primary,
        additional,
    })
}

/// The check and evidence of an already read snapshot of the tenant.
pub fn result_of(snapshot: &Snapshot, config: &Config) -> (CheckResult, Evidence) {
    let now = Utc::now();
    rules::result(snapshot, config, now, now)
}

/// All six legacy checks (Administrator MFA + five Essential Eight) of an already read snapshot.
pub fn results_of(
    snapshot: &Snapshot,
    config: &Config,
    settings: &EssentialEightSettings,
) -> RunResults {
    let now = Utc::now();
    RunResults {
        primary: rules::result(snapshot, config, now, now),
        additional: rules::essential_eight_results(snapshot, config, settings, now, now)
            .into_iter()
            .collect(),
    }
}

/// All shipped Entra ID checks (Administrator MFA, five Essential Eight, and Microsoft 365 rules)
/// of an already read snapshot of the tenant.
pub fn results_of_all(
    snapshot: &Snapshot,
    config: &Config,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
) -> RunResults {
    let now = Utc::now();
    RunResults {
        primary: rules::result(snapshot, config, now, now),
        additional: rules::essential_eight_results(snapshot, config, settings, now, now)
            .into_iter()
            .chain(rules::m365_results(
                snapshot,
                config,
                m365_settings,
                now,
                now,
            ))
            .collect(),
    }
}

/// All shipped Entra ID checks (Administrator MFA, five Essential Eight, four Microsoft 365, and
/// Entra ID Protection risk detections) of an already read snapshot of the tenant.
pub fn results_of_all_rules(
    snapshot: &Snapshot,
    config: &Config,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    identity_protection_settings: &IdentityProtectionSettings,
) -> RunResults {
    let now = Utc::now();
    RunResults {
        primary: rules::result(snapshot, config, now, now),
        additional: rules::essential_eight_results(snapshot, config, settings, now, now)
            .into_iter()
            .chain(rules::m365_results(
                snapshot,
                config,
                m365_settings,
                now,
                now,
            ))
            .chain(rules::identity_protection_results(
                snapshot,
                config,
                identity_protection_settings,
                now,
                now,
            ))
            .collect(),
    }
}

fn unread_snapshot(config: &Config, error: AuthError, now: chrono::DateTime<Utc>) -> Snapshot {
    let error = match error {
        AuthError::Refused => SourceError::NoToken,
        AuthError::Unreadable | AuthError::NotRsaKey | AuthError::Unavailable => {
            SourceError::Unavailable
        }
    };
    Snapshot {
        tenant_id: config.tenant_id.clone(),
        roles: failed_read(error, now),
        active: failed_read(error, now),
        eligible: failed_read(error, now),
        via_groups: failed_read(error, now),
        unfinished: Vec::new(),
        users: config
            .accounts
            .iter()
            .map(|id| (id.clone(), failed_read(error, now)))
            .collect(),
        registration: config
            .accounts
            .iter()
            .map(|id| (id.clone(), failed_read(error, now)))
            .collect(),
        security_defaults: failed_read(error, now),
        policies: failed_read(error, now),
        devices: failed_read(error, now),
        devices_unfinished: Vec::new(),
        backup_service: failed_read(error, now),
        backup_policies: failed_read(error, now),
        backup_restore_sessions: failed_read(error, now),
        sharepoint_settings: failed_read(error, now),
        security_alerts: failed_read(error, now),
        security_alerts_unfinished: Vec::new(),
        secure_score: failed_read(error, now),
        secure_score_profiles: failed_read(error, now),
        audit_log_activity: failed_read(error, now),
        risk_detections: failed_read(error, now),
        risk_detections_unfinished: Vec::new(),
    }
}

/// The check of a run whose token could not be had: nothing was read, so it is insufficient
/// evidence and names why. Only Microsoft Entra ID refusing the credential reads as a refusal;
/// a credential file the server cannot read, a certificate whose key is not RSA and an
/// unreachable token endpoint read as the source being unavailable.
pub fn unread(config: &Config, error: AuthError) -> (CheckResult, Evidence) {
    let now = Utc::now();
    let snapshot = unread_snapshot(config, error, now);
    rules::result(&snapshot, config, now, now)
}

/// All six legacy checks of a run whose token could not be had.
pub fn unread_all(
    config: &Config,
    settings: &EssentialEightSettings,
    error: AuthError,
) -> RunResults {
    let now = Utc::now();
    let snapshot = unread_snapshot(config, error, now);
    RunResults {
        primary: rules::result(&snapshot, config, now, now),
        additional: rules::essential_eight_results(&snapshot, config, settings, now, now)
            .into_iter()
            .collect(),
    }
}

/// All shipped Entra ID checks (including Microsoft 365 rules) of a run whose token could not be
/// had.
pub fn unread_all_with_m365(
    config: &Config,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    error: AuthError,
) -> RunResults {
    let now = Utc::now();
    let snapshot = unread_snapshot(config, error, now);
    RunResults {
        primary: rules::result(&snapshot, config, now, now),
        additional: rules::essential_eight_results(&snapshot, config, settings, now, now)
            .into_iter()
            .chain(rules::m365_results(
                &snapshot,
                config,
                m365_settings,
                now,
                now,
            ))
            .collect(),
    }
}

/// All shipped Entra ID checks (including Microsoft 365 and Entra ID Protection rules) of a run
/// whose token could not be had.
pub fn unread_all_rules(
    config: &Config,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    identity_protection_settings: &IdentityProtectionSettings,
    error: AuthError,
) -> RunResults {
    let now = Utc::now();
    let snapshot = unread_snapshot(config, error, now);
    RunResults {
        primary: rules::result(&snapshot, config, now, now),
        additional: rules::essential_eight_results(&snapshot, config, settings, now, now)
            .into_iter()
            .chain(rules::m365_results(
                &snapshot,
                config,
                m365_settings,
                now,
                now,
            ))
            .chain(rules::identity_protection_results(
                &snapshot,
                config,
                identity_protection_settings,
                now,
                now,
            ))
            .collect(),
    }
}

fn unread_snapshot_with_roster(
    config: &Config,
    decisions: &roster::Decisions,
    error: AuthError,
    now: chrono::DateTime<Utc>,
) -> Snapshot {
    let error = match error {
        AuthError::Refused => SourceError::NoToken,
        AuthError::Unreadable | AuthError::NotRsaKey | AuthError::Unavailable => {
            SourceError::Unavailable
        }
    };
    let expected = decisions.expected();
    Snapshot {
        tenant_id: config.tenant_id.clone(),
        roles: failed_read(error, now),
        active: failed_read(error, now),
        eligible: failed_read(error, now),
        via_groups: failed_read(error, now),
        unfinished: Vec::new(),
        users: expected
            .iter()
            .map(|id| (id.clone(), failed_read(error, now)))
            .collect(),
        registration: expected
            .iter()
            .map(|id| (id.clone(), failed_read(error, now)))
            .collect(),
        security_defaults: failed_read(error, now),
        policies: failed_read(error, now),
        devices: failed_read(error, now),
        devices_unfinished: Vec::new(),
        backup_service: failed_read(error, now),
        backup_policies: failed_read(error, now),
        backup_restore_sessions: failed_read(error, now),
        sharepoint_settings: failed_read(error, now),
        security_alerts: failed_read(error, now),
        security_alerts_unfinished: Vec::new(),
        secure_score: failed_read(error, now),
        secure_score_profiles: failed_read(error, now),
        audit_log_activity: failed_read(error, now),
        risk_detections: failed_read(error, now),
        risk_detections_unfinished: Vec::new(),
    }
}

/// All shipped Entra ID checks (including Microsoft 365 and Entra ID Protection rules) of a run
/// whose token could not be had, evaluated against the workspace's confirmed roster.
pub fn unread_all_rules_with_roster(
    config: &Config,
    decisions: &roster::Decisions,
    settings: &EssentialEightSettings,
    m365_settings: &M365Settings,
    identity_protection_settings: &IdentityProtectionSettings,
    error: AuthError,
) -> RunResults {
    let now = Utc::now();
    let snapshot = unread_snapshot_with_roster(config, decisions, error, now);
    RunResults {
        primary: rules::result_with_roster(&snapshot, config, decisions, now, now),
        additional: rules::essential_eight_results(&snapshot, config, settings, now, now)
            .into_iter()
            .chain(rules::m365_results(
                &snapshot,
                config,
                m365_settings,
                now,
                now,
            ))
            .chain(rules::identity_protection_results(
                &snapshot,
                config,
                identity_protection_settings,
                now,
                now,
            ))
            .collect(),
    }
}

fn failed_read<T>(error: SourceError, at: chrono::DateTime<Utc>) -> Read<T> {
    Read {
        value: Err(error),
        observed_at: at,
    }
}

/// Runs the rules once for the tenant and records the run, checks and health. A run that cannot
/// read records insufficient evidence; it never stops the schedule.
pub async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
) -> Result<Summary, RunError> {
    let mut connection = pool.acquire().await?;
    let settings = EssentialEightSettings::resolve(&mut connection, &config.workspace).await?;
    let m365_settings = M365Settings::resolve(&mut connection, &config.workspace).await?;
    let identity_protection_settings =
        IdentityProtectionSettings::resolve(&mut connection, &config.workspace).await?;
    let decisions = roster::read(&mut connection, &config.workspace).await?;
    drop(connection);
    let lease = Lease { pool, claim };
    let (results, sign_in) = match auth::token(client, &config.tenant_id, &config.credentials).await
    {
        Ok(token) => (
            collect_all_rules_with_roster(
                &Graph::new(client.clone(), token),
                config,
                &decisions,
                &settings,
                &m365_settings,
                &identity_protection_settings,
                Some(lease),
            )
            .await?,
            None,
        ),
        Err(error) => (
            unread_all_rules_with_roster(
                config,
                &decisions,
                &settings,
                &m365_settings,
                &identity_protection_settings,
                error,
            ),
            Some(error),
        ),
    };
    record_run_all(pool, config, claim, &results, sign_in).await
}

/// Stores the run's primary Administrator MFA check and evidence, finishes the run and records
/// health. Preserved for callers and tests recording only the primary check.
pub async fn record_run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    primary: &(CheckResult, Evidence),
    sign_in: Option<AuthError>,
) -> Result<Summary, RunError> {
    record_run_checks(pool, config, claim, primary, &[], sign_in).await
}

/// Stores the primary Administrator MFA check, every additional Essential Eight, Microsoft 365,
/// and Entra ID Protection check, the run row, and connection health in one transaction.
pub async fn record_run_all(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    results: &RunResults,
    sign_in: Option<AuthError>,
) -> Result<Summary, RunError> {
    record_run_checks(
        pool,
        config,
        claim,
        &results.primary,
        &results.additional,
        sign_in,
    )
    .await
}

async fn record_run_checks(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    (check, evidence): &(CheckResult, Evidence),
    additional: &[CheckResult],
    sign_in: Option<AuthError>,
) -> Result<Summary, RunError> {
    let mut tx = pool.begin().await?;
    let connected = schedule::connected_since(&mut tx, &config.workspace, claim).await?;
    if !unfinished(&mut tx, &config.workspace, claim.id).await? {
        return Err(RunError::Closed);
    }
    let (summary, stored) = if connected {
        // The evidence is kept only beside the check it decided: a check that was not stored
        // leaves the run without a result.
        let stored = match store::record(&mut tx, &config.workspace, check).await {
            Ok(check_id) => Some((check_id, evidence)),
            Err(error) => {
                tracing::warn!(rule = check.collection().rule.id, %error, "Entra check was not stored");
                None
            }
        };
        for extra in additional {
            if let Err(error) = store::record(&mut tx, &config.workspace, extra).await {
                tracing::warn!(
                    rule = extra.collection().rule.id,
                    %error,
                    "Entra Essential Eight, Microsoft 365, or Entra ID Protection check was not stored"
                );
            }
        }
        roster::record_accounts(&mut tx, &config.workspace, evidence).await?;
        (
            Summary {
                accounts: evidence.accounts.len(),
                gap: check
                    .collection()
                    .coverage
                    .reasons()
                    .iter()
                    .copied()
                    .find(|reason| reason.is_connection_gap()),
                refused: sign_in == Some(AuthError::Refused),
                disconnected: false,
            },
            stored,
        )
    } else {
        (
            Summary {
                accounts: evidence.accounts.len(),
                gap: None,
                refused: false,
                disconnected: true,
            },
            None,
        )
    };
    finish(&mut tx, config, claim.id, &summary, stored, sign_in).await?;
    tx.commit().await?;
    Ok(summary)
}

/// Whether the run is still unfinished, holding its row until the caller's transaction ends.
async fn unfinished(
    connection: &mut PgConnection,
    workspace: &str,
    run: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM entra_runs
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL FOR UPDATE",
    )
    .bind(workspace)
    .bind(run)
    .fetch_optional(connection)
    .await
    .map(|row| row.is_some())
}

/// Finishes the run, with the stored check and the evidence it was decided on when there is one.
async fn finish(
    tx: &mut PgConnection,
    config: &Config,
    run_id: i64,
    summary: &Summary,
    stored: Option<(String, &Evidence)>,
    sign_in: Option<AuthError>,
) -> Result<(), sqlx::Error> {
    let (check_id, evidence) = match stored {
        Some((check_id, evidence)) => (
            Some(check_id),
            Some(
                serde_json::to_value(evidence)
                    .map_err(|error| sqlx::Error::Encode(Box::new(error)))?,
            ),
        ),
        None => (None, None),
    };
    sqlx::query(
        "UPDATE entra_runs
         SET finished_at = statement_timestamp(), complete = $3, evidence = $4, check_id = $5,
             sign_in_failure = $6
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(summary.complete())
    .bind(evidence)
    .bind(check_id)
    .bind(sign_in.map(AuthError::as_str))
    .execute(&mut *tx)
    .await?;
    if !summary.disconnected {
        health::record_change(
            &mut *tx,
            &config.workspace,
            Provider::Entra,
            summary.health(),
        )
        .await?;
    }
    Ok(())
}
